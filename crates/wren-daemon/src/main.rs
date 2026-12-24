//! # wren — the routing daemon binary
//!
//! Ties the pieces together: read the [`wren_config::Config`], seed a
//! [`wren_core::Rib`] with the static routes, and then run the [central router
//! loop](router) — the sole owner of the RIB and the forwarding plane — while the
//! protocol engines run in their own tasks and feed it [`router::RouteUpdate`]s.
//!
//! Today the one wired protocol is **RIP** ([`rip`], RFC 2453): when `[rip]` is
//! enabled it opens its multicast sockets, learns routes from neighbours and
//! announces them to the router, which installs the winners via the chosen
//! [`Fib`] backend (the kernel over netlink, or the in-memory dry-run plane).

#[cfg(any(feature = "ospf", feature = "ospf3"))]
mod auth_seq;
#[cfg(feature = "babel")]
mod babel;
mod bfd;
mod bfd_bgp;
mod bfd_echo;
mod bfd_net;
mod bfd_path;
mod bfd_rx;
mod bfd_vrf;
mod bgp;
mod bgp_reload;
mod bgp_vpn;
mod bmp;
mod bmp_feed;
mod connected;
mod control;
mod ecmp;
mod fib;
mod fibwatch;
#[cfg(feature = "igmp")]
mod igmp;
#[cfg(feature = "isis")]
mod isis;
#[cfg_attr(not(feature = "rip"), allow(dead_code))]
mod links;
#[cfg(any(feature = "ospf", feature = "ospf3"))]
mod local_addrs;
mod loglimit;
mod logwriter;
mod metrics;
#[cfg(feature = "igmp")]
mod mld;
mod monitor;
#[cfg(feature = "pim")]
mod mroute;
#[cfg(feature = "ospf")]
mod ospf;
#[cfg(feature = "ospf3")]
mod ospf3;
#[cfg(any(feature = "ospf", feature = "ospf3"))]
mod ospf_exchange;
#[cfg(any(feature = "ospf", feature = "ospf3"))]
mod ospf_mtu;
#[cfg(feature = "pim")]
mod pim;
mod query;
mod redist;
mod refuse;
mod reload;
mod reload_queue;
#[cfg(feature = "rip")]
mod rip;
#[cfg(feature = "rip")]
mod ripng;
mod router;
mod rtr;
#[cfg(feature = "spb")]
mod spb;
#[cfg(feature = "vrrp")]
mod vrrp;
// Every protocol uses some of it; only a build with all of them uses everything.
#[cfg_attr(
    not(all(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "isis",
        feature = "pim"
    )),
    allow(dead_code)
)]
mod waiting;
// Always compiled: BFD (always-on) uses `setsockopt_int` for IPv6 hop limit /
// `IPV6_V6ONLY`, on top of every `_rawsock` protocol runner.
mod sockopt;

use std::collections::HashSet;
use std::io::IsTerminal;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use tokio::signal::unix::{signal, Signal, SignalKind};
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use wren_core::{Fib, MemoryFib, Protocol, Rib, RouteDistinguisher};
use wren_filter::{parse_action, Action, Decision, Filter, Match, Modify, PrefixList, Rule};
use wren_netlink::KernelFib;

/// Which forwarding plane to drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Backend {
    /// Install routes into the Linux kernel table over netlink (needs
    /// `CAP_NET_ADMIN`).
    Kernel,
    /// Compute routes in memory only — never touch the kernel (a dry run).
    Memory,
}

/// Command-line arguments.
#[derive(Parser, Debug)]
#[command(name = "wren", version, about = "Wren — a routing daemon in Rust")]
struct Args {
    /// Path to the TOML configuration file.
    ///
    /// Global, so it can be given after the subcommand as well as before it —
    /// `wren check -c ./wren.toml` is what somebody checking a file in front of
    /// them types, and having that fail on argument order would be a poor
    /// welcome for the one subcommand meant to be run by hand.
    #[arg(short, long, global = true, default_value = "/etc/wren/wren.toml")]
    config: PathBuf,

    /// Forwarding-plane backend. Defaults to the safe in-memory one; `kernel`
    /// programs real routes via netlink.
    #[arg(long, value_enum, default_value_t = Backend::Memory)]
    backend: Backend,

    /// Alias for `--backend memory`: compute and log routes but never touch the
    /// kernel.
    #[arg(long)]
    dry_run: bool,

    /// Control socket the daemon serves (and the `show` client connects to).
    #[arg(long, default_value = DEFAULT_CONTROL_SOCKET)]
    socket: PathBuf,

    /// Without a subcommand, run the daemon; `show …` queries a running one.
    #[command(subcommand)]
    command: Option<Command>,
}

/// Subcommands. Absent → run the daemon.
#[derive(Subcommand, Debug)]
enum Command {
    /// Reload the daemon's configured file and await routing convergence.
    Reload,
    /// Query a running wren daemon over its control socket, e.g. `wren show
    /// routes` or `wren show routes ospf`.
    Show {
        /// The query words, e.g. `routes` or `routes ospf`.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Run a BGP action on a running wren daemon, e.g. `wren bgp refresh
    /// 10.0.0.2` to send that peer a ROUTE-REFRESH (RFC 2918).
    Bgp {
        /// The action words, e.g. `refresh 10.0.0.2`.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Run an EVPN action on a running wren daemon, e.g. `wren evpn advertise 100
    /// aa:bb:cc:dd:ee:ff 10.0.0.5` to dynamically originate a type-2 MAC/IP route
    /// (or `evpn withdraw …` to remove it). The write-side counterpart to `monitor
    /// evpn`; the fabric datapath calls this as it learns/ages local MACs. A trailing
    /// `interface <name>` names the interface the MAC was learned on: on an interface
    /// of a `[[bgp.evpn.segment]]` the route carries the segment's ESI.
    Evpn {
        /// The action words, e.g. `advertise 100 aa:bb:cc:dd:ee:ff 10.0.0.5`.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Read the configuration, resolve everything that can be resolved without a
    /// network, and exit — `wren check -c wren.toml`. Exactly the work a SIGHUP
    /// reload does before it commits: parse, compile the filters, resolve the
    /// import/export attachments and the VRF route-maps, build the static routes
    /// and the BGP neighbour set. A file that passes here is one the running
    /// daemon would accept; a file that does not names what is wrong with it.
    /// Interfaces that do not exist (yet) are named in a warning.
    ///
    /// Nothing is started, no socket is opened and the kernel is not touched, so
    /// this is safe to run against a box that is already routing — which is the
    /// point, since the alternative is finding out by restarting.
    Check,
    /// Stream the forwarding table from a running wren daemon as it changes
    /// (`wren monitor routes`): an initial snapshot followed by live route
    /// install/withdraw events. The FPM-style feed an external forwarding plane
    /// consumes; runs until interrupted.
    Monitor {
        /// What to monitor, e.g. `routes`.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Join a multicast group on an interface and hold the membership (a diagnostic
    /// / test helper). The kernel then emits genuine IGMP membership reports for the
    /// group; runs until interrupted. Used by the IGMP querier smoke to stand in for
    /// a receiving host.
    #[cfg(feature = "igmp")]
    McastJoin {
        /// The multicast group to join, e.g. `239.1.1.1`.
        group: String,
        /// The interface to join it on, e.g. `eth0`.
        #[arg(long)]
        iface: String,
    },
}

/// The mpsc capacity for protocol → router updates.
const UPDATE_QUEUE: usize = 1024;

/// The mpsc capacity for router → protocol redistribution pushes.
const REDIST_QUEUE: usize = 1024;

/// The mpsc capacity for control → router queries.
const QUERY_QUEUE: usize = 16;

/// The mpsc capacity for protocol → BFD-engine registration commands. Generous so a
/// burst of OSPF neighbours reaching Full at once never blocks the protocol task.
const BFD_QUEUE: usize = 256;

/// The mpsc capacity for the BGP engine → BMP client event feed. Generous, since the
/// engine offers events with `try_send` and, on a full queue, resynchronises the
/// station from a snapshot instead (monitoring must never back-pressure routing).
const BMP_QUEUE: usize = 1024;

/// Where the daemon serves — and the client connects to — by default.
const DEFAULT_CONTROL_SOCKET: &str = "/run/wren/wren.sock";

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    if matches!(args.command, Some(Command::Reload)) {
        return control::run_reload_client(&args.socket).await;
    }

    // Client mode: connect to a running daemon, print its answer, and exit —
    // without standing up the daemon or its logging.
    if let Some(Command::Show { args: words }) = &args.command {
        let command = format!("show {}", words.join(" "));
        return control::run_client(&args.socket, command.trim()).await;
    }
    if let Some(Command::Bgp { args: words }) = &args.command {
        let command = format!("bgp {}", words.join(" "));
        return control::run_client(&args.socket, command.trim()).await;
    }
    if let Some(Command::Evpn { args: words }) = &args.command {
        let command = format!("evpn {}", words.join(" "));
        return control::run_client(&args.socket, command.trim()).await;
    }
    // Monitor mode: open a long-lived route-export stream and print events as they
    // arrive, until interrupted.
    if let Some(Command::Monitor { args: words }) = &args.command {
        let command = format!("monitor {}", words.join(" "));
        return control::run_monitor_client(&args.socket, command.trim()).await;
    }
    // `check` resolves the configuration and exits. It runs before logging is set
    // up because its answer belongs on stdout as a report, not in a log stream —
    // and before anything is started, because the whole point is that it is safe
    // to run on a box that is currently routing.
    if let Some(Command::Check) = &args.command {
        // No extra context: `reload_config` already names the file, and wrapping
        // it again turns a one-line answer into a chain that says the same thing
        // twice before it says what is wrong.
        let cfg = reload_config(&args.config).map_err(for_stderr)?;
        println!("{} is valid", args.config.display());
        println!(
            "  router-id       {}",
            cfg.cfg.router_id.as_deref().unwrap_or("(unset)")
        );
        println!("  static routes   {}", cfg.statics.len());
        println!("  vrfs            {}", cfg.cfg.vrfs.len());
        println!("  filters         {}", cfg.cfg.filters.len());
        println!(
            "  import filters  {}{}",
            cfg.imports.len(),
            if cfg.fib_export.is_some() {
                ", fib export attached"
            } else {
                ""
            }
        );
        match &cfg.bgp_peers {
            Some(peers) => println!("  bgp neighbours  {}", peers.len()),
            None => println!("  bgp             disabled"),
        }
        println!("  vrrp            {}", cfg.cfg.vrrp.len());
        match cfg.cfg.spb_settings()? {
            Some(s) => println!(
                "  spb             {} ports, {} vids, {} services",
                s.interfaces.len(),
                s.bvids.len(),
                s.services.len()
            ),
            None => println!("  spb             disabled"),
        }
        for line in waiting::missing(&cfg.cfg, |name| bfd_echo::name_to_index(name) != 0) {
            eprintln!("warning: {line}");
        }
        return Ok(());
    }
    // `mcast-join` is a leaf helper: join the group and park (the kernel emits IGMP
    // reports for it). It never returns, so handle it before standing up the daemon.
    #[cfg(feature = "igmp")]
    if let Some(Command::McastJoin { group, iface }) = &args.command {
        tracing_subscriber::fmt()
            .with_env_filter(
                EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
            )
            .init();
        let g: IpAddr = group
            .parse()
            .with_context(|| format!("mcast-join group {group:?} is not an IP address"))?;
        return igmp::mcast_join_blocking(g, iface);
    }

    // Logging must never block the daemon: a journal that stops reading would
    // otherwise stall every task that logs, the HA lease renewals included
    // (see `logwriter`).
    let log = logwriter::LossyStdout::stdout();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(log.clone())
        .init();
    let _flush_log = logwriter::FlushOnExit(log);

    // Supervision: each routing protocol runs in its own spawned task. With
    // unwinding (no panic=abort, see the workspace Cargo.toml), a panic in one
    // protocol's FSM terminates only that task rather than the whole daemon.
    // This hook makes such a panic visible via tracing instead of being lost
    // when the discarded JoinHandle drops, so the operator sees which protocol
    // died and where. (Restart-on-panic supervision is future work.)
    {
        let default_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let location = info
                .location()
                .map(|l| format!("{}:{}", l.file(), l.line()))
                .unwrap_or_else(|| "<unknown>".to_string());
            tracing::error!(location = %location, "task panicked: {info}");
            default_hook(info);
        }));
    }

    // Before the configuration is read: whoever changes the file afterwards and says so gets
    // a reload as soon as the daemon runs. Without a handler the signal would end it.
    let mut hup = listen(SignalKind::hangup(), "SIGHUP");
    #[cfg(any(feature = "ospf", feature = "ospf3"))]
    auth_seq::set_dir(&args.socket);

    let cfg = wren_config::Config::load(&args.config)
        .with_context(|| format!("loading {}", args.config.display()))
        .map_err(for_stderr)?;
    validate_bfd(&cfg).with_context(|| format!("loading {}", args.config.display()))?;
    info!(router_id = ?cfg.router_id, "configuration loaded");

    // Pick the forwarding plane. `--dry-run` forces the in-memory backend.
    let backend = if args.dry_run {
        Backend::Memory
    } else {
        args.backend
    };
    // A missing privilege never resolves itself, unlike an unreachable gateway.
    let (fib_backend, may_write): (Box<dyn Fib + Send>, bool) = match backend {
        Backend::Kernel => {
            let opening = |e| anyhow::anyhow!("opening kernel FIB: {e}");
            let mut kernel = KernelFib::new().map_err(opening)?;
            let may_write = kernel.may_write().map_err(opening)?;
            (Box::new(kernel), may_write)
        }
        Backend::Memory => (Box::new(MemoryFib::default()), true),
    };
    // Move the forwarding plane onto its own OS thread (review C7): its blocking
    // netlink syscalls then never run on — and never stall — the async runtime.
    // Everything below talks to it through this async handle.
    let fib = fib::spawn(fib_backend);
    // What the kernel says changes, for the router to restore routes promptly.
    // Subscribed before the first route is written: a link that goes down during
    // startup is then seen, not missed. The in-memory backend loses nothing.
    let kernel_events = match backend {
        Backend::Kernel => fibwatch::watch_kernel(),
        Backend::Memory => mpsc::channel(1).1,
    };

    // Resolve configured statics before reconciling previous owned FIB state.
    let statics = cfg.static_routes().context("resolving static routes")?;

    // Compile the configured filters and resolve the import (per-protocol, into the
    // RIB) and export (RIB → FIB) attachments. A bad filter fails startup. Done before
    // seeding the statics so a VRF's route-map can be applied to its static routes.
    let by_name = compile_named_filters(&cfg).context("compiling filters")?;
    let imports = resolve_import_filters(&cfg, &by_name).context("resolving import filters")?;
    let fib_export = resolve_fib_export(&cfg, &by_name).context("resolving export filters")?;
    let (vrf_imports, vrf_exports) =
        build_vrf_routemaps(&cfg, &by_name).context("resolving vrf route-maps")?;
    let vrfs = build_vrf_infos(&cfg).context("resolving vrfs")?;
    let statics = admit_static_routes(statics, &imports, &vrf_imports);
    if !imports.is_empty() {
        info!(protocols = imports.len(), "import filters active");
    }
    if fib_export.is_some() {
        info!("FIB export filter active");
    }
    if !vrfs.is_empty() {
        info!(vrfs = vrfs.len(), "VRFs configured");
    }

    // Resolve all RIB best paths before writing the FIB. Export boundaries apply
    // VRF then global policy; retain actual successful post-export writes for the
    // router's snapshots/repair instead of claiming every configured route exists.
    // A route the kernel cannot take yet (no address, no interface) does not keep the
    // daemon from starting: the router goes on trying and reports it until then.
    let mut rib = Rib::new();
    // The static routes actually admitted into the RIB (after each VRF import
    // route-map): the baseline the router diffs a SIGHUP reload against.
    let seeded_statics = statics;
    let export = fib_export.as_ref();
    let startup = router::start(&mut rib, &fib, &seeded_statics, &vrf_exports, export)
        .await
        .context("programming startup routes")?;
    anyhow::ensure!(
        may_write || startup.pending() == 0,
        "programming startup routes: operation not permitted (CAP_NET_ADMIN is needed)"
    );
    let (installed, pending) = (startup.installed(), startup.pending());
    for r in rib.iter_best() {
        info!(prefix = %r.prefix, table = r.table, protocol = r.protocol.name(), metric = r.metric, "best route");
    }
    info!(prefixes = installed, pending, backend = ?backend, "static routes programmed");

    // The router receives updates from every protocol engine. Keep a sender in
    // hand so the channel never closes just because no protocol is enabled — the
    // daemon then idles until Ctrl-C.
    let (updates_tx, updates_rx) = mpsc::channel(UPDATE_QUEUE);

    // Redistribution targets: protocol engines the router pushes RIB best-path
    // changes to, keyed by engine. An engine generation registers its target when it
    // starts (if it declares `redistribute`) and the reload supervisor's stop removes it
    // again, so the router always feeds the generation that is running.
    let (redist_registry, redist_targets) =
        tokio::sync::watch::channel(router::RedistTargets::new());

    // The control socket forwards `show` queries to the task that owns the state:
    // `show routes` to the router, `show bgp` to the BGP task. Both `_tx` ends are
    // held for the whole run so the owning task's query branch never sees a closed
    // channel (which would busy-loop the select).
    let (queries_tx, queries_rx) = mpsc::channel(QUERY_QUEUE);
    // Route-export subscriptions (`wren monitor routes`) → the router loop. The
    // `_tx` end is held for the whole run so the router's subscribe select arm
    // never sees a closed channel.
    let (subscribe_tx, subscribe_rx) = mpsc::channel(QUERY_QUEUE);
    // Admit one coherent routing generation without awaiting the router which
    // this task must continue polling. Completion remains separately readable.
    let (reload_tx, reload_rx) = mpsc::channel::<router::RouterReload>(1);
    let (reload_requests_tx, mut reload_requests_rx) =
        mpsc::channel::<tokio::sync::oneshot::Sender<router::ReloadStatus>>(1);
    let (reload_status, mut reload_progress) = tokio::sync::watch::channel(startup.status());
    // SIGHUP BGP neighbour hot-reload → the BGP task. On SIGHUP the reload task diffs the
    // re-read neighbour set against the running one and sends the add/remove delta here;
    // the BGP engine starts the added peers and tears the removed ones down, leaving
    // unchanged peers untouched. The `_tx` end is held for the whole run (moved into the
    // reload task) so the engine's reconfig arm never sees a closed channel; the `_rx` is
    // taken into `bgp::run` only when BGP is enabled.
    let (bgp_reload_tx, bgp_reload_rx) = mpsc::channel::<bgp::BgpReconfig>(QUERY_QUEUE);
    let mut bgp_reload_rx = Some(bgp_reload_rx);
    // EVPN monitor subscriptions (`wren monitor evpn`) → the BGP task. The `_tx`
    // end is held in `Channels` (only when BGP runs) so the task's subscribe arm
    // never sees a closed channel; the `_rx` is moved into `bgp::run`.
    let (evpn_subscribe_tx, evpn_subscribe_rx) = mpsc::channel(QUERY_QUEUE);
    let mut evpn_subscribe_rx = Some(evpn_subscribe_rx);
    let (flowspec_subscribe_tx, flowspec_subscribe_rx) = mpsc::channel(QUERY_QUEUE);
    let mut flowspec_subscribe_rx = Some(flowspec_subscribe_rx);
    let (vpn_subscribe_tx, vpn_subscribe_rx) = mpsc::channel(QUERY_QUEUE);
    let mut vpn_subscribe_rx = Some(vpn_subscribe_rx);
    let (bgp_queries_tx, bgp_queries_rx) = mpsc::channel(QUERY_QUEUE);
    let mut bgp_queries_rx = Some(bgp_queries_rx);
    let bgp_enabled = cfg.bgp.as_ref().is_some_and(|b| b.enabled);
    // BFD (RFC 5880): one engine, registered with by every protocol that enables it.
    // `bfd_register` carries Register/Deregister commands to the engine; every
    // registration names the down channel the engine notifies — BGP's `bfd_down`, and
    // for each supervised IGP the channel of the engine generation that registered (see
    // `bfd_generation`). `show bfd` goes through a broker, routed once the engine runs.
    // The engine is started once, by the first protocol that enables BFD — at startup or
    // on a later reload.
    let (bfd_register_tx, bfd_register_rx) = mpsc::channel::<bfd::BfdCommand>(BFD_QUEUE);
    let (bfd_queries, bfd_query_route) =
        query::broker::<bfd::BfdQuery>(QUERY_QUEUE, query::Unrouted::protocol("bfd"));
    let (bfd_down_tx, bfd_down_rx) = mpsc::channel::<bfd_path::Target>(QUERY_QUEUE);
    let mut bfd_down_rx = Some(bfd_down_rx);
    // The BFD sessions of the BGP neighbours, once the BGP engine runs.
    let mut bgp_bfd_sessions: Option<bfd_bgp::BgpSessions> = None;
    let bgp_bfd = cfg
        .bgp
        .as_ref()
        .is_some_and(|b| b.enabled && b.neighbor.iter().any(|n| n.bfd));
    #[cfg(feature = "ospf")]
    let ospf_bfd = cfg.ospf.as_ref().is_some_and(|o| o.enabled && o.bfd);
    #[cfg(not(feature = "ospf"))]
    let ospf_bfd = false;
    #[cfg(feature = "ospf3")]
    let ospf3_bfd = cfg.ospf3.as_ref().is_some_and(|o| o.enabled && o.bfd);
    #[cfg(not(feature = "ospf3"))]
    let ospf3_bfd = false;
    #[cfg(feature = "isis")]
    let isis_bfd = cfg.isis.as_ref().is_some_and(|i| i.enabled && i.bfd);
    #[cfg(not(feature = "isis"))]
    let isis_bfd = false;
    #[cfg(feature = "rip")]
    let rip_bfd = cfg.rip.as_ref().is_some_and(|r| r.enabled && r.bfd);
    #[cfg(not(feature = "rip"))]
    let rip_bfd = false;
    #[cfg(feature = "babel")]
    let babel_bfd = cfg.babel.as_ref().is_some_and(|b| b.enabled && b.bfd);
    #[cfg(not(feature = "babel"))]
    let babel_bfd = false;
    let bfd_enabled = bgp_bfd || ospf_bfd || ospf3_bfd || isis_bfd || rip_bfd || babel_bfd;

    // Graceful shutdown (M10): a watch channel every protocol engine observes.
    // On Ctrl-C `main` flips it to `true`; each engine's select loop then emits
    // its protocol goodbye (VRRP priority-0, BGP CEASE, RIP/Babel poison, …) and
    // returns. `main` collects the engines' JoinHandles and awaits them within a
    // grace window so those goodbyes actually reach the wire before the process
    // exits. This is the ProtocolRunner lifecycle seam (Architektur-3) — the same
    // signal a future config hot-reload would ride. Engines subscribe with
    // `shutdown_tx.subscribe()`; ones not yet wired for a goodbye simply keep
    // running until the process exits, exactly as before.
    const GRACEFUL_SHUTDOWN_SECS: u64 = 2;
    let (shutdown_tx, _) = tokio::sync::watch::channel(false);
    let mut proto_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    // Full-configuration hot-reload (SIGHUP): supervises the dynamic protocol engines
    // (OSPF/OSPFv3, RIP/RIPng, Babel, IS-IS, VRRP) so a later SIGHUP can start a
    // newly-enabled one, stop a newly-disabled one, or restart one whose effective
    // settings changed — each by (re)spawning just that engine's task, never the whole
    // daemon.
    // Startup-spawned engines call `mark_started` below (getting their stop signal from
    // it); their respawn closures are registered just before the reload task.
    let mut supervisor = reload::Supervisor::new(shutdown_tx.clone());

    // Start the single BFD engine if any protocol enables it; protocols register
    // their peers over `bfd_register` once their sessions warrant it.
    let bfd_launcher = std::sync::Arc::new(bfd::Launcher::new(
        bfd_register_rx,
        bfd_query_route,
        QUERY_QUEUE,
        shutdown_tx.clone(),
    ));
    if bfd_enabled {
        bfd_launcher.ensure_running(|| bfd_engine_config(cfg.bfd.as_ref()));
    }
    // The RTR (RFC 8210) ROA feed into the BGP engine. `rtr_tx` is held here for the
    // daemon's lifetime so the channel stays open even when no RTR cache is configured
    // (the BGP select branch then simply never fires); the client task, if spawned,
    // gets a clone.
    let (rtr_tx, rtr_rx) = mpsc::channel::<Vec<wren_bgp::rpki::Roa>>(QUERY_QUEUE);
    let mut rtr_rx = Some(rtr_rx);
    // The BMP (RFC 7854) event feed from the BGP engine to the monitoring-station
    // client. Both ends are taken when the client is spawned: the client's source, and
    // the engine's feed, handed to `bgp::run` only when `[bgp.bmp]` is configured, so
    // otherwise no events are produced. The channel is bounded and the engine offers
    // events with `try_send`, so a slow/absent station never back-pressures routing.
    let mut bmp_channel = Some(bmp_feed::channel(BMP_QUEUE));
    // `show <proto>` for the protocols the reload supervisor manages goes through a
    // broker: a stable sender for the control socket that forwards each query to the
    // generation running at that moment (its `*_query_route`, swapped as the
    // supervisor starts, stops and replaces the engine), and answers "not enabled"
    // while the protocol is stopped.
    #[cfg(feature = "ospf")]
    let (ospf_queries, ospf_query_route) =
        query::broker::<ospf::OspfQuery>(QUERY_QUEUE, query::Unrouted::protocol("ospf"));
    #[cfg(feature = "ospf3")]
    let (ospf3_queries, ospf3_query_route) =
        query::broker::<ospf3::Ospf3Query>(QUERY_QUEUE, query::Unrouted::protocol("ospf3"));
    #[cfg(feature = "isis")]
    let (isis_queries, isis_query_route) =
        query::broker::<isis::IsisQuery>(QUERY_QUEUE, query::Unrouted::protocol("isis"));
    #[cfg(feature = "babel")]
    let (babel_queries, babel_query_route) =
        query::broker::<babel::BabelQuery>(QUERY_QUEUE, query::Unrouted::protocol("babel"));
    #[cfg(feature = "rip")]
    let (rip_queries, rip_query_route) =
        query::broker::<rip::RipQuery>(QUERY_QUEUE, query::Unrouted::protocol("rip"));
    #[cfg(feature = "rip")]
    let (ripng_queries, ripng_query_route) =
        query::broker::<rip::RipQuery>(QUERY_QUEUE, query::Unrouted::protocol("ripng"));
    #[cfg(feature = "vrrp")]
    let (vrrp_queries, vrrp_query_route) = vrrp::query_broker(QUERY_QUEUE);
    // SPB (`show spb …`, `monitor spb`): supervised like the IGPs, so both the
    // queries and the forwarding-feed subscriptions go through brokers that reach
    // the generation running now.
    #[cfg(feature = "spb")]
    let (spb_queries, spb_query_route) =
        query::broker::<spb::SpbQuery>(QUERY_QUEUE, query::Unrouted::protocol("spb"));
    #[cfg(feature = "spb")]
    let (spb_subscribe, spb_subscribe_route) = spb::subscribe_broker(QUERY_QUEUE);
    #[cfg(not(feature = "spb"))]
    if cfg.spb.as_ref().is_some_and(|s| s.enabled) {
        warn!("[spb] is enabled but this wren was built without the `spb` feature; ignoring it");
    }
    #[cfg(feature = "vrrp")]
    let vrrp_enabled = !cfg.vrrp.is_empty();
    // PIM-SM (`show pim …`) query channel, and the IGMP→PIM membership feed. Both
    // exist only when PIM is enabled in `[multicast.pim]`.
    #[cfg(feature = "pim")]
    let pim_enabled = cfg
        .multicast
        .as_ref()
        .filter(|m| m.enabled)
        .and_then(|m| m.pim.as_ref())
        .map(|p| p.enabled)
        .unwrap_or(false);
    #[cfg(feature = "pim")]
    let (pim_queries_tx, pim_queries_rx) = mpsc::channel(QUERY_QUEUE);
    #[cfg(feature = "pim")]
    let mut pim_queries_rx = Some(pim_queries_rx);
    #[cfg(feature = "pim")]
    let (pim_membership_tx, pim_membership_rx) =
        mpsc::channel::<igmp::MembershipUpdate>(QUERY_QUEUE);
    #[cfg(feature = "pim")]
    let mut pim_membership_rx = Some(pim_membership_rx);
    {
        let socket = args.socket.clone();
        let channels = control::Channels {
            reload: reload_requests_tx.clone(),
            reload_status: reload_progress.clone(),
            router: queries_tx.clone(),
            subscribe: subscribe_tx.clone(),
            evpn_subscribe: bgp_enabled.then(|| evpn_subscribe_tx.clone()),
            flowspec_subscribe: bgp_enabled.then(|| flowspec_subscribe_tx.clone()),
            vpn_subscribe: bgp_enabled.then(|| vpn_subscribe_tx.clone()),
            bgp: bgp_enabled.then(|| bgp_queries_tx.clone()),
            bfd: Some(bfd_queries.clone()),
            #[cfg(feature = "ospf")]
            ospf: Some(ospf_queries.clone()),
            #[cfg(feature = "ospf3")]
            ospf3: Some(ospf3_queries.clone()),
            #[cfg(feature = "isis")]
            isis: Some(isis_queries.clone()),
            #[cfg(feature = "babel")]
            babel: Some(babel_queries.clone()),
            #[cfg(feature = "rip")]
            rip: Some(rip_queries.clone()),
            #[cfg(feature = "rip")]
            ripng: Some(ripng_queries.clone()),
            #[cfg(feature = "vrrp")]
            vrrp: Some(vrrp_queries.clone()),
            #[cfg(feature = "pim")]
            pim: pim_enabled.then(|| pim_queries_tx.clone()),
            #[cfg(feature = "spb")]
            spb: Some(spb_queries.clone()),
            #[cfg(feature = "spb")]
            spb_subscribe: Some(spb_subscribe.clone()),
        };
        tokio::spawn(async move {
            if let Err(e) = control::serve(socket, channels).await {
                warn!(error = %e, "control socket disabled");
            }
        });
    }

    // Before any engine reads the addresses of its interfaces.
    #[cfg(feature = "vrrp")]
    connected::set_virtual_addresses(managed_addresses(&cfg));

    // Spawn the VRRP engine if any virtual router is configured.
    #[cfg(feature = "vrrp")]
    if vrrp_enabled {
        match build_vrrp_instances(&cfg) {
            Ok(instances) => {
                let (qrx, qroute) = query::open(&vrrp_query_route, QUERY_QUEUE);
                let shutdown = supervisor.mark_started("vrrp", vrrp_sig(&cfg), vec![qroute]);
                let ha = cfg.ha.clone();
                proto_handles.push(tokio::spawn(async move {
                    let result = if let Some(ha) = ha {
                        vrrp::run_ha(instances, ha, qrx, shutdown).await
                    } else {
                        vrrp::run(instances, qrx, shutdown).await
                    };
                    if let Err(e) = result {
                        error!(error = format_args!("{e:#}"), "VRRP engine stopped");
                    }
                }));
            }
            Err(e) => error!(error = %e, "VRRP not started"),
        }
    }

    // Spawn the RIP engine if it is configured.
    #[cfg(feature = "rip")]
    if let Some(ripcfg) = cfg.rip.as_ref().filter(|r| r.enabled) {
        if backend == Backend::Memory {
            warn!("RIP is enabled but the backend is in-memory — learned routes will not be installed in the kernel");
        }
        // The VRF this RIP instance runs in (its routes go into that VRF's table).
        let rip_table = match &ripcfg.vrf {
            Some(name) => cfg
                .vrf_table(name)
                .with_context(|| format!("rip references unknown vrf {name:?}"))?,
            None => wren_core::RT_TABLE_MAIN,
        };
        // Wire redistribution: the router pushes best-path routes of the configured
        // source protocols (through the optional `[export] rip` filter) for RIP to
        // advertise to its neighbours.
        let rip_export = cfg.export.as_ref().and_then(|e| e.rip.as_deref());
        let (redist_rx, mut parked) = open_redist(&redist_registry, "rip", |tx| {
            build_redist_target(
                Protocol::Rip,
                &ripcfg.redistribute,
                rip_export,
                &by_name,
                rip_table,
                tx,
            )
        });
        let redistribute_metric = ripcfg.redistribute_metric.unwrap_or(1);
        let interfaces = ripcfg.interfaces.clone();
        let ripcfg_bfd = ripcfg.bfd;
        let tx = updates_tx.clone();
        let (qrx, qroute) = query::open(&rip_query_route, QUERY_QUEUE);
        parked.push(qroute);
        // BFD (RFC 5880) plumbing: the engine registration channel, RIP's own notify
        // sender (included in each registration), and the down channel the engine
        // reports failures on. Inert unless `[rip] bfd` is set.
        let breg = bfd_register_tx.clone();
        let (bnotify, bdrx) = bfd_generation(&bfd_launcher, &cfg, ripcfg_bfd);
        let sd = supervisor.mark_started("rip", rip_sig(&cfg), parked);
        proto_handles.push(tokio::spawn(async move {
            if let Err(e) = rip::run(
                interfaces,
                rip_table,
                tx,
                redist_rx,
                redistribute_metric,
                qrx,
                ripcfg_bfd,
                breg,
                bnotify,
                bdrx,
                sd,
            )
            .await
            {
                error!(error = %e, "RIP engine stopped");
            }
        }));
    }

    // Spawn the RIPng (IPv6) engine if it is configured.
    #[cfg(feature = "rip")]
    if let Some(ripngcfg) = cfg.ripng.as_ref().filter(|r| r.enabled) {
        if backend == Backend::Memory {
            warn!("RIPng is enabled but the backend is in-memory — learned routes will not be installed in the kernel");
        }
        // Wire redistribution: the router pushes best-path routes of the configured
        // source protocols (through the optional `[export] ripng` filter) for RIPng
        // to advertise to its neighbours. Only IPv6 routes are carried.
        let ripng_export = cfg.export.as_ref().and_then(|e| e.ripng.as_deref());
        let (redist_rx, mut parked) = open_redist(&redist_registry, "ripng", |tx| {
            build_redist_target(
                Protocol::Rip,
                &ripngcfg.redistribute,
                ripng_export,
                &by_name,
                wren_core::RT_TABLE_MAIN,
                tx,
            )
        });
        let redistribute_metric = ripngcfg.redistribute_metric.unwrap_or(1);
        let interfaces = ripngcfg.interfaces.clone();
        let tx = updates_tx.clone();
        let (qrx, qroute) = query::open(&ripng_query_route, QUERY_QUEUE);
        parked.push(qroute);
        let sd = supervisor.mark_started("ripng", ripng_sig(&cfg), parked);
        proto_handles.push(tokio::spawn(async move {
            if let Err(e) =
                ripng::run(interfaces, tx, redist_rx, redistribute_metric, qrx, sd).await
            {
                error!(error = %e, "RIPng engine stopped");
            }
        }));
    }

    // Spawn the OSPFv2 engine if it is configured.
    #[cfg(feature = "ospf")]
    if let Some(ospfcfg) = cfg.ospf.as_ref().filter(|o| o.enabled) {
        match build_ospf_config(&cfg, ospfcfg) {
            Ok(run_cfg) => {
                if backend == Backend::Memory {
                    warn!("OSPF is enabled but the backend is in-memory — learned routes will not be installed in the kernel");
                }
                // Wire redistribution: the router pushes best-path routes of the
                // configured source protocols (through the optional `[export] ospf`
                // filter) for OSPF to originate as AS-external (type-5) LSAs.
                let ospf_export = cfg.export.as_ref().and_then(|e| e.ospf.as_deref());
                let (redist_rx, mut parked) = open_redist(&redist_registry, "ospf", |tx| {
                    build_redist_target(
                        Protocol::Ospf,
                        &ospfcfg.redistribute,
                        ospf_export,
                        &by_name,
                        run_cfg.vrf_table,
                        tx,
                    )
                });
                let tx = updates_tx.clone();
                let (qrx, qroute) = query::open(&ospf_query_route, QUERY_QUEUE);
                parked.push(qroute);
                // BFD (RFC 5880) plumbing: the engine registration channel, OSPF's own
                // notify sender (included in each registration), and the down channel
                // the engine reports failures on. Inert unless `[ospf] bfd` is set.
                let breg = bfd_register_tx.clone();
                let (bnotify, bdrx) = bfd_generation(&bfd_launcher, &cfg, ospfcfg.bfd);
                let sd = supervisor.mark_started("ospf", ospf_sig(&cfg), parked);
                proto_handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        ospf::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, sd).await
                    {
                        error!(error = %e, "OSPF engine stopped");
                    }
                }));
            }
            Err(e) => error!(error = %e, "OSPF not started"),
        }
    }

    // Spawn the OSPFv3 (IPv6) engine if it is configured.
    #[cfg(feature = "ospf3")]
    if let Some(ospf3cfg) = cfg.ospf3.as_ref().filter(|o| o.enabled) {
        match build_ospf3_config(&cfg, ospf3cfg) {
            Ok(run_cfg) => {
                if backend == Backend::Memory {
                    warn!("OSPFv3 is enabled but the backend is in-memory — learned routes will not be installed in the kernel");
                }
                // Wire redistribution: `redistribute_static` makes OSPFv3 follow the
                // router's best static routes, so a reload that adds or removes one
                // is advertised or withdrawn without restarting the engine.
                let (redist_rx, mut parked) = open_redist(&redist_registry, "ospf3", |tx| {
                    Ok(ospf3_redist_target(ospf3cfg, tx))
                });
                let tx = updates_tx.clone();
                let (qrx, qroute) = query::open(&ospf3_query_route, QUERY_QUEUE);
                parked.push(qroute);
                // BFD (RFC 5880) plumbing: the engine registration channel, OSPFv3's
                // own notify channel, and the down channel the engine reports failures
                // on. Inert unless `[ospf3] bfd` is set.
                let breg = bfd_register_tx.clone();
                let (bnotify, bdrx) = bfd_generation(&bfd_launcher, &cfg, ospf3cfg.bfd);
                let sd = supervisor.mark_started("ospf3", ospf3_sig(&cfg), parked);
                proto_handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        ospf3::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, sd).await
                    {
                        error!(error = %e, "OSPFv3 engine stopped");
                    }
                }));
            }
            Err(e) => error!(error = %e, "OSPFv3 not started"),
        }
    }

    // Spawn the BGP-4 engine if it is configured.
    if let Some(bgpcfg) = cfg.bgp.as_ref().filter(|b| b.enabled) {
        match build_bgp_config(&cfg, bgpcfg, &by_name) {
            Ok(run_cfg) => {
                if backend == Backend::Memory {
                    warn!("BGP is enabled but the backend is in-memory — learned routes will not be installed in the kernel");
                }
                // Wire redistribution: the router pushes best-path routes of the
                // configured source protocols (through the optional `[export] bgp`
                // filter) down this channel for BGP to originate.
                let (redist_tx, redist_rx) = mpsc::channel(REDIST_QUEUE);
                let bgp_export = cfg.export.as_ref().and_then(|e| e.bgp.as_deref());
                match build_redist_target(
                    Protocol::Bgp,
                    &bgpcfg.redistribute,
                    bgp_export,
                    &by_name,
                    run_cfg.vrf_table,
                    redist_tx,
                ) {
                    Ok(Some(target)) => {
                        info!(sources = target.sources.len(), "BGP redistribution active");
                        redist_registry.send_modify(|targets| {
                            targets.insert("bgp", target);
                        });
                    }
                    Ok(None) => {}
                    Err(e) => error!(error = %e, "BGP redistribution not configured"),
                }
                // VPNv4 export (RFC 4364): one table-scoped redistribution target per
                // exporting VRF, merged into one table-tagged stream for the engine.
                let (vpn_redist_tx, vpn_redist_rx) = mpsc::channel(REDIST_QUEUE);
                register_vpn_export_targets(
                    &cfg,
                    &run_cfg.vpn,
                    &by_name,
                    &redist_registry,
                    &vpn_redist_tx,
                );
                drop(vpn_redist_tx);
                // Spawn the RTR client if a validating cache is configured; it feeds
                // ROAs into the BGP engine over `rtr_tx`.
                if let Some(rtrcfg) = bgpcfg.rtr.as_ref() {
                    match rtrcfg.server.parse::<std::net::SocketAddr>() {
                        Ok(server) => {
                            let rtr_run = rtr::RtrConfig {
                                server,
                                refresh: rtrcfg.refresh,
                            };
                            let roas_tx = rtr_tx.clone();
                            info!(%server, "RTR client starting");
                            tokio::spawn(async move { rtr::run(rtr_run, roas_tx).await });
                        }
                        Err(e) => {
                            error!(server = %rtrcfg.server, error = %e, "RTR server must be host:port; RTR disabled")
                        }
                    }
                }
                // Spawn the BMP client if a monitoring station is configured; the BGP
                // engine streams Peer Up / Route Monitoring / Peer Down to it. The
                // engine gets a sender only when BMP is on, so it produces no events
                // otherwise.
                let bmp_for_engine = if let Some(bmpcfg) = bgpcfg.bmp.as_ref() {
                    match bmpcfg.station.parse::<std::net::SocketAddr>() {
                        Ok(station) => {
                            let sys_name = bmpcfg
                                .sys_name
                                .clone()
                                .unwrap_or_else(|| run_cfg.router_id.to_string());
                            let sys_descr = bmpcfg
                                .sys_descr
                                .clone()
                                .unwrap_or_else(|| "wren".to_string());
                            let (feed, link, source) =
                                bmp_channel.take().expect("bmp channel taken once");
                            info!(%station, "BMP client starting");
                            tokio::spawn(async move {
                                bmp::run(
                                    bmp::BmpConfig {
                                        station,
                                        sys_name,
                                        sys_descr,
                                    },
                                    source,
                                )
                                .await
                            });
                            Some((feed, link))
                        }
                        Err(e) => {
                            error!(station = %bmpcfg.station, error = %e, "BMP station must be host:port; BMP disabled");
                            None
                        }
                    }
                } else {
                    None
                };
                let tx = updates_tx.clone();
                let qrx = bgp_queries_rx.take().expect("bgp queries rx taken once");
                let rrx = rtr_rx.take().expect("rtr rx taken once");
                let bfd_link = bfd::BgpLink {
                    down: bfd_down_rx.take().expect("bfd down rx taken once"),
                    register: bfd_register_tx.clone(),
                    launcher: bfd_launcher.clone(),
                };
                let esrx = evpn_subscribe_rx
                    .take()
                    .expect("evpn subscribe rx taken once");
                let fsrx = flowspec_subscribe_rx
                    .take()
                    .expect("flowspec subscribe rx taken once");
                let vpn_io = bgp_vpn::VpnChannels {
                    redist: vpn_redist_rx,
                    subscribes: vpn_subscribe_rx
                        .take()
                        .expect("vpn subscribe rx taken once"),
                };
                let sd = shutdown_tx.subscribe();
                let rcrx = bgp_reload_rx.take().expect("bgp reload rx taken once");
                proto_handles.push(tokio::spawn(async move {
                    if let Err(e) = bgp::run(
                        run_cfg,
                        tx,
                        qrx,
                        redist_rx,
                        rrx,
                        bmp_for_engine,
                        bfd_link,
                        esrx,
                        fsrx,
                        sd,
                        rcrx,
                        vpn_io,
                    )
                    .await
                    {
                        error!(error = %e, "BGP engine stopped");
                    }
                }));
                // Register each `bfd = true` neighbour with the BFD engine (RFC 5880).
                // When BFD reports the peer down, the engine notifies `bfd_down_tx`,
                // which the BGP engine reads to tear the session down.
                let (register, notify) = (bfd_register_tx.clone(), bfd_down_tx.clone());
                bgp_bfd_sessions =
                    Some(bfd_bgp::BgpSessions::start(&cfg, bgpcfg, register, notify).await);
            }
            Err(e) => error!(error = %e, "BGP not started"),
        }
    }

    // Spawn the Babel engine if it is configured.
    #[cfg(feature = "babel")]
    if let Some(babelcfg) = cfg.babel.as_ref().filter(|b| b.enabled) {
        match build_babel_config(&cfg, babelcfg) {
            Ok(run_cfg) => {
                if backend == Backend::Memory {
                    warn!("Babel is enabled but the backend is in-memory — learned routes will not be installed in the kernel");
                }
                // Wire redistribution: the router pushes best-path routes of the
                // configured source protocols (through the optional `[export] babel`
                // filter) for Babel to originate to its neighbours.
                let babel_export = cfg.export.as_ref().and_then(|e| e.babel.as_deref());
                let (redist_rx, mut parked) = open_redist(&redist_registry, "babel", |tx| {
                    build_redist_target(
                        Protocol::Babel,
                        &babelcfg.redistribute,
                        babel_export,
                        &by_name,
                        run_cfg.vrf_table,
                        tx,
                    )
                });
                let tx = updates_tx.clone();
                let (qrx, qroute) = query::open(&babel_query_route, QUERY_QUEUE);
                parked.push(qroute);
                // BFD (RFC 5880) plumbing: the engine registration channel, Babel's own
                // notify sender (included in each registration), and the down channel
                // the engine reports failures on. Inert unless `[babel] bfd` is set.
                let breg = bfd_register_tx.clone();
                let (bnotify, bdrx) = bfd_generation(&bfd_launcher, &cfg, babelcfg.bfd);
                let sd = supervisor.mark_started("babel", babel_sig(&cfg), parked);
                proto_handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        babel::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, sd).await
                    {
                        error!(error = %e, "Babel engine stopped");
                    }
                }));
            }
            Err(e) => error!(error = %e, "Babel not started"),
        }
    }

    // Spawn the IGMP querier / proxy (RFC 3376 / RFC 4605) if it is configured. It
    // owns its own membership state and touches neither the RIB nor the FIB (the
    // multicast forwarding cache is a separate kernel table), so it needs none of
    // the router/redistribution plumbing — just a shutdown handle.
    #[cfg(feature = "igmp")]
    if let Some(mccfg) = cfg.multicast.as_ref().filter(|m| m.enabled) {
        match build_querier_config(mccfg) {
            #[cfg_attr(not(feature = "pim"), allow(unused_mut))]
            Ok(mut run_cfg) => {
                // When PIM-SM is enabled, the IGMP querier feeds membership changes to
                // the PIM runner so it can build the multicast trees.
                #[cfg(feature = "pim")]
                if pim_enabled {
                    run_cfg.pim_feed = Some(pim_membership_tx.clone());
                }
                // IGMP (IPv4) — on by default; MLD (IPv6) — off by default. Both run
                // the same querier over their address family on the same interfaces.
                if mccfg.igmp.unwrap_or(true) {
                    let sd = shutdown_tx.subscribe();
                    let run_cfg = run_cfg.clone();
                    proto_handles.push(tokio::spawn(async move {
                        if let Err(e) = igmp::run(run_cfg, sd).await {
                            error!(error = %e, "IGMP querier stopped");
                        }
                    }));
                }
                if mccfg.mld.unwrap_or(false) {
                    let sd = shutdown_tx.subscribe();
                    proto_handles.push(tokio::spawn(async move {
                        if let Err(e) = mld::run(run_cfg, sd).await {
                            error!(error = %e, "MLD querier stopped");
                        }
                    }));
                }
            }
            Err(e) => error!(error = %e, "IGMP/MLD not started"),
        }
    }

    // Spawn the PIM-SM router (RFC 7761, static RP) if `[multicast.pim]` is enabled.
    // It consumes the IGMP membership feed wired above and programs the kernel
    // multicast forwarding cache directly (not the RIB/FIB).
    #[cfg(feature = "pim")]
    if pim_enabled {
        if let Some(mccfg) = cfg.multicast.as_ref().filter(|m| m.enabled) {
            match build_pim_config(mccfg) {
                Ok(run_cfg) => {
                    let sd = shutdown_tx.subscribe();
                    let mrx = pim_membership_rx
                        .take()
                        .expect("pim membership rx taken once");
                    let qrx = pim_queries_rx.take().expect("pim queries rx taken once");
                    proto_handles.push(tokio::spawn(async move {
                        if let Err(e) = pim::run(run_cfg, mrx, qrx, sd).await {
                            error!(error = %e, "PIM-SM router stopped");
                        }
                    }));
                }
                Err(e) => error!(error = %e, "PIM-SM not started"),
            }
        }
    }

    // Spawn the IS-IS engine if it is configured.
    #[cfg(feature = "isis")]
    if let Some(isiscfg) = cfg.isis.as_ref().filter(|i| i.enabled) {
        match build_isis_config(&cfg, isiscfg) {
            Ok(run_cfg) => {
                if backend == Backend::Memory {
                    warn!("IS-IS is enabled but the backend is in-memory — learned routes will not be installed in the kernel");
                }
                // Wire redistribution: the router pushes best-path routes of the
                // configured source protocols (through the optional `[export] isis`
                // filter) for IS-IS to advertise as reachability in its own LSP.
                let isis_export = cfg.export.as_ref().and_then(|e| e.isis.as_deref());
                let (redist_rx, mut parked) = open_redist(&redist_registry, "isis", |tx| {
                    build_redist_target(
                        Protocol::Isis,
                        &isiscfg.redistribute,
                        isis_export,
                        &by_name,
                        run_cfg.vrf_table,
                        tx,
                    )
                });
                let tx = updates_tx.clone();
                let (qrx, qroute) = query::open(&isis_query_route, QUERY_QUEUE);
                parked.push(qroute);
                // BFD (RFC 5880) plumbing: the engine registration channel, IS-IS's
                // own notify channel, and the down channel the engine reports failures
                // on. Inert unless `[isis] bfd` is set.
                let breg = bfd_register_tx.clone();
                let (bnotify, bdrx) = bfd_generation(&bfd_launcher, &cfg, isiscfg.bfd);
                let sd = supervisor.mark_started("isis", isis_sig(&cfg), parked);
                proto_handles.push(tokio::spawn(async move {
                    if let Err(e) =
                        isis::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, sd).await
                    {
                        error!(error = %e, "IS-IS engine stopped");
                    }
                }));
            }
            Err(e) => error!(error = %e, "IS-IS not started"),
        }
    }

    // Spawn the SPB engine (IEEE 802.1aq) if `[spb]` is enabled. Its own IS-IS
    // instance on the NNI ports; it installs nothing (no RIB routes, no kernel
    // state) and only feeds `show spb` and `monitor spb`.
    #[cfg(feature = "spb")]
    match cfg.spb_settings() {
        Ok(Some(settings)) => {
            let (qrx, qroute) = query::open(&spb_query_route, QUERY_QUEUE);
            let (srx, sroute) = spb::open_subscribe(&spb_subscribe_route, QUERY_QUEUE);
            let sd = supervisor.mark_started("spb", spb_sig(&cfg), vec![qroute, sroute]);
            proto_handles.push(tokio::spawn(async move {
                if let Err(e) = spb::run(settings, qrx, srx, sd).await {
                    error!(error = format_args!("{e:#}"), "SPB engine stopped");
                }
            }));
        }
        Ok(None) => {}
        Err(e) => error!(error = %e, "SPB not started"),
    }

    // Register each dynamic protocol's hot-reload behaviour with the supervisor: how to
    // read its reload signature and how to (re)spawn its engine task from a freshly-read
    // config. A protocol that is *off* at startup is registered too, so a later SIGHUP
    // can start it. A supervisor-spawned generation runs with fresh internal channels;
    // it routes `show <proto>` to itself through its protocol's query broker, registers
    // its `redistribute` target with the router (both withdrawn when it stops) and
    // registers its BFD peers with a down channel of its own (`bfd_generation`).
    #[cfg(feature = "ospf")]
    {
        let updates_tx = updates_tx.clone();
        let query_route = ospf_query_route.clone();
        let registry = redist_registry.clone();
        let breg = bfd_register_tx.clone();
        let bfd = bfd_launcher.clone();
        supervisor.register(
            "ospf",
            Box::new(ospf_sig),
            Box::new(move |cfg, stop| {
                let ospfcfg = cfg.ospf.as_ref().filter(|o| o.enabled)?;
                let run_cfg = match build_ospf_config(cfg, ospfcfg) {
                    Ok(c) => c,
                    Err(e) => {
                        error!(error = %e, "OSPF hot-reload config invalid; not started");
                        return None;
                    }
                };
                let by_name = reload_filters(cfg, "ospf")?;
                let export = cfg.export.as_ref().and_then(|e| e.ospf.as_deref());
                let (redist_rx, mut parked) = open_redist(&registry, "ospf", |tx| {
                    build_redist_target(
                        Protocol::Ospf,
                        &ospfcfg.redistribute,
                        export,
                        &by_name,
                        run_cfg.vrf_table,
                        tx,
                    )
                });
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                parked.push(qroute);
                let (bnotify, bdrx) = bfd_generation(&bfd, cfg, ospfcfg.bfd);
                let tx = updates_tx.clone();
                let breg = breg.clone();
                let join = tokio::spawn(async move {
                    if let Err(e) =
                        ospf::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, stop).await
                    {
                        error!(error = %e, "OSPF engine stopped");
                    }
                });
                Some(reload::SpawnOut { join, parked })
            }),
        );
    }
    #[cfg(feature = "ospf3")]
    {
        let updates_tx = updates_tx.clone();
        let query_route = ospf3_query_route.clone();
        let registry = redist_registry.clone();
        let breg = bfd_register_tx.clone();
        let bfd = bfd_launcher.clone();
        supervisor.register(
            "ospf3",
            Box::new(ospf3_sig),
            Box::new(move |cfg, stop| {
                let ospf3cfg = cfg.ospf3.as_ref().filter(|o| o.enabled)?;
                let run_cfg = match build_ospf3_config(cfg, ospf3cfg) {
                    Ok(c) => c,
                    Err(e) => {
                        error!(error = %e, "OSPFv3 hot-reload config invalid; not started");
                        return None;
                    }
                };
                let (redist_rx, mut parked) = open_redist(&registry, "ospf3", |tx| {
                    Ok(ospf3_redist_target(ospf3cfg, tx))
                });
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                parked.push(qroute);
                let (bnotify, bdrx) = bfd_generation(&bfd, cfg, ospf3cfg.bfd);
                let tx = updates_tx.clone();
                let breg = breg.clone();
                let join = tokio::spawn(async move {
                    if let Err(e) =
                        ospf3::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, stop).await
                    {
                        error!(error = %e, "OSPFv3 engine stopped");
                    }
                });
                Some(reload::SpawnOut { join, parked })
            }),
        );
    }
    #[cfg(feature = "rip")]
    {
        let updates_tx = updates_tx.clone();
        let query_route = rip_query_route.clone();
        let registry = redist_registry.clone();
        let breg = bfd_register_tx.clone();
        let bfd = bfd_launcher.clone();
        supervisor.register(
            "rip",
            Box::new(rip_sig),
            Box::new(move |cfg, stop| {
                let ripcfg = cfg.rip.as_ref().filter(|r| r.enabled)?;
                let rip_table = match &ripcfg.vrf {
                    Some(name) => match cfg.vrf_table(name) {
                        Some(t) => t,
                        None => {
                            error!(vrf = %name, "RIP hot-reload references unknown vrf; not started");
                            return None;
                        }
                    },
                    None => wren_core::RT_TABLE_MAIN,
                };
                let interfaces = ripcfg.interfaces.clone();
                let ripcfg_bfd = ripcfg.bfd;
                let metric = ripcfg.redistribute_metric.unwrap_or(1);
                let by_name = reload_filters(cfg, "rip")?;
                let export = cfg.export.as_ref().and_then(|e| e.rip.as_deref());
                let (redist_rx, mut parked) = open_redist(&registry, "rip", |tx| {
                    build_redist_target(Protocol::Rip, &ripcfg.redistribute, export, &by_name, rip_table, tx)
                });
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                parked.push(qroute);
                let (bnotify, bdrx) = bfd_generation(&bfd, cfg, ripcfg_bfd);
                let tx = updates_tx.clone();
                let breg = breg.clone();
                let join = tokio::spawn(async move {
                    if let Err(e) = rip::run(
                        interfaces, rip_table, tx, redist_rx, metric, qrx, ripcfg_bfd, breg,
                        bnotify, bdrx, stop,
                    )
                    .await
                    {
                        error!(error = %e, "RIP engine stopped");
                    }
                });
                Some(reload::SpawnOut { join, parked })
            }),
        );
    }
    #[cfg(feature = "rip")]
    {
        let updates_tx = updates_tx.clone();
        let query_route = ripng_query_route.clone();
        let registry = redist_registry.clone();
        supervisor.register(
            "ripng",
            Box::new(ripng_sig),
            Box::new(move |cfg, stop| {
                let ripngcfg = cfg.ripng.as_ref().filter(|r| r.enabled)?;
                let interfaces = ripngcfg.interfaces.clone();
                let metric = ripngcfg.redistribute_metric.unwrap_or(1);
                let by_name = reload_filters(cfg, "ripng")?;
                let export = cfg.export.as_ref().and_then(|e| e.ripng.as_deref());
                let (redist_rx, mut parked) = open_redist(&registry, "ripng", |tx| {
                    build_redist_target(
                        Protocol::Rip,
                        &ripngcfg.redistribute,
                        export,
                        &by_name,
                        wren_core::RT_TABLE_MAIN,
                        tx,
                    )
                });
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                parked.push(qroute);
                let tx = updates_tx.clone();
                let join = tokio::spawn(async move {
                    if let Err(e) = ripng::run(interfaces, tx, redist_rx, metric, qrx, stop).await {
                        error!(error = %e, "RIPng engine stopped");
                    }
                });
                Some(reload::SpawnOut { join, parked })
            }),
        );
    }
    #[cfg(feature = "babel")]
    {
        let updates_tx = updates_tx.clone();
        let query_route = babel_query_route.clone();
        let registry = redist_registry.clone();
        let breg = bfd_register_tx.clone();
        let bfd = bfd_launcher.clone();
        supervisor.register(
            "babel",
            Box::new(babel_sig),
            Box::new(move |cfg, stop| {
                let babelcfg = cfg.babel.as_ref().filter(|b| b.enabled)?;
                let run_cfg = match build_babel_config(cfg, babelcfg) {
                    Ok(c) => c,
                    Err(e) => {
                        error!(error = %e, "Babel hot-reload config invalid; not started");
                        return None;
                    }
                };
                let by_name = reload_filters(cfg, "babel")?;
                let export = cfg.export.as_ref().and_then(|e| e.babel.as_deref());
                let (redist_rx, mut parked) = open_redist(&registry, "babel", |tx| {
                    build_redist_target(
                        Protocol::Babel,
                        &babelcfg.redistribute,
                        export,
                        &by_name,
                        run_cfg.vrf_table,
                        tx,
                    )
                });
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                parked.push(qroute);
                let (bnotify, bdrx) = bfd_generation(&bfd, cfg, babelcfg.bfd);
                let tx = updates_tx.clone();
                let breg = breg.clone();
                let join = tokio::spawn(async move {
                    if let Err(e) =
                        babel::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, stop).await
                    {
                        error!(error = %e, "Babel engine stopped");
                    }
                });
                Some(reload::SpawnOut { join, parked })
            }),
        );
    }
    #[cfg(feature = "isis")]
    {
        let updates_tx = updates_tx.clone();
        let query_route = isis_query_route.clone();
        let registry = redist_registry.clone();
        let breg = bfd_register_tx.clone();
        let bfd = bfd_launcher.clone();
        supervisor.register(
            "isis",
            Box::new(isis_sig),
            Box::new(move |cfg, stop| {
                let isiscfg = cfg.isis.as_ref().filter(|i| i.enabled)?;
                let run_cfg = match build_isis_config(cfg, isiscfg) {
                    Ok(c) => c,
                    Err(e) => {
                        error!(error = %e, "IS-IS hot-reload config invalid; not started");
                        return None;
                    }
                };
                let by_name = reload_filters(cfg, "isis")?;
                let export = cfg.export.as_ref().and_then(|e| e.isis.as_deref());
                let (redist_rx, mut parked) = open_redist(&registry, "isis", |tx| {
                    build_redist_target(
                        Protocol::Isis,
                        &isiscfg.redistribute,
                        export,
                        &by_name,
                        run_cfg.vrf_table,
                        tx,
                    )
                });
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                parked.push(qroute);
                let (bnotify, bdrx) = bfd_generation(&bfd, cfg, isiscfg.bfd);
                let tx = updates_tx.clone();
                let breg = breg.clone();
                let join = tokio::spawn(async move {
                    if let Err(e) =
                        isis::run(run_cfg, tx, redist_rx, qrx, breg, bnotify, bdrx, stop).await
                    {
                        error!(error = %e, "IS-IS engine stopped");
                    }
                });
                Some(reload::SpawnOut { join, parked })
            }),
        );
    }
    #[cfg(feature = "vrrp")]
    {
        let query_route = vrrp_query_route.clone();
        supervisor.register(
            "vrrp",
            Box::new(vrrp_sig),
            Box::new(move |cfg, stop| {
                if cfg.vrrp.is_empty() {
                    return None;
                }
                let instances = match build_vrrp_instances(cfg) {
                    Ok(i) => i,
                    Err(e) => {
                        error!(error = %e, "VRRP hot-reload config invalid; not started");
                        return None;
                    }
                };
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                let ha = cfg.ha.clone();
                let join = tokio::spawn(async move {
                    let result = if let Some(ha) = ha {
                        vrrp::run_ha(instances, ha, qrx, stop).await
                    } else {
                        vrrp::run(instances, qrx, stop).await
                    };
                    if let Err(e) = result {
                        error!(error = format_args!("{e:#}"), "VRRP engine stopped");
                    }
                });
                Some(reload::SpawnOut {
                    join,
                    parked: vec![qroute],
                })
            }),
        );
    }

    #[cfg(feature = "spb")]
    {
        let query_route = spb_query_route.clone();
        let subscribe_route = spb_subscribe_route.clone();
        supervisor.register(
            "spb",
            Box::new(spb_sig),
            Box::new(move |cfg, stop| {
                let settings = match cfg.spb_settings() {
                    Ok(Some(s)) => s,
                    Ok(None) => return None,
                    Err(e) => {
                        error!(error = %e, "SPB hot-reload config invalid; not started");
                        return None;
                    }
                };
                let (qrx, qroute) = query::open(&query_route, QUERY_QUEUE);
                let (srx, sroute) = spb::open_subscribe(&subscribe_route, QUERY_QUEUE);
                let join = tokio::spawn(async move {
                    if let Err(e) = spb::run(settings, qrx, srx, stop).await {
                        error!(error = format_args!("{e:#}"), "SPB engine stopped");
                    }
                });
                Some(reload::SpawnOut {
                    join,
                    parked: vec![qroute, sroute],
                })
            }),
        );
    }

    // SIGHUP: re-read the whole configuration and hot-apply the delta without a daemon
    // restart. Static routes and route filters reconcile live in the router; BGP
    // neighbours (add/remove) reconcile live in the BGP engine; the dynamic protocol
    // engines (OSPF/OSPFv3, RIP/RIPng, Babel, IS-IS, VRRP) are started/stopped/restarted
    // by the `supervisor`. A reload that fails to parse (or names a bad filter) is logged
    // and ignored so the running configuration is kept rather than a broken one applied.
    let mut reloads = reload_queue::ReloadQueue::new(
        args.config.clone(),
        ReloadBaseline::new(&cfg, &imports, &vrf_imports),
        reload_tx,
        reload_status.clone(),
    );
    // What the BGP engine works with: the baseline the next reload compares with. The
    // engine is spawned only if BGP is enabled at startup.
    let bgp_started = cfg.bgp.as_ref().filter(|b| b.enabled);
    let bgp_peers = bgp_started.and_then(|b| build_bgp_config(&cfg, b, &by_name).ok());
    let mut bgp_running =
        bgp_reload::Running::new(&cfg, &bgp_peers.map(|b| b.peers).unwrap_or_default());
    // SIGTERM is what an init system (systemd `stop`, a container runtime) sends to
    // ask for shutdown — Ctrl-C only delivers SIGINT. Without this, a `systemctl
    // stop wren` hard-kills the process and NONE of the graceful-shutdown work runs
    // (protocol goodbyes, and VRRP relinquishing mastership + releasing its VIP), so
    // a backup only takes over on the master-down timeout.
    let mut term = listen(SignalKind::terminate(), "SIGTERM");
    let mut int = listen(SignalKind::interrupt(), "SIGINT");

    info!("wren is running; send SIGINT (Ctrl-C) or SIGTERM to stop");
    // The router loop runs for the whole process. Pin it so the reload/shutdown `select!`
    // below can be re-entered on every SIGHUP without ever restarting it.
    let router_fut = router::run(
        &mut rib,
        &fib,
        updates_rx,
        &imports,
        fib_export.as_ref(),
        redist_targets,
        &vrfs,
        queries_rx,
        subscribe_rx,
        startup,
        reload_rx,
        reload_status.clone(),
        &vrf_exports,
        kernel_events,
    );
    tokio::pin!(router_fut);
    loop {
        tokio::select! {
            // In this order: a shutdown comes before a reload, and a reload that waits for
            // the end of a routing pass before the next pass.
            biased;
            // SIGTERM (systemd `stop`) or SIGINT (Ctrl-C).
            _ = async {
                tokio::select! {
                    _ = received(&mut term) => {}
                    _ = received(&mut int) => {}
                }
            } => {
                info!("shutting down; notifying peers");
                // Tell every wired engine to send its protocol goodbye, then give them a
                // bounded grace window to flush it before the process exits (M10). Routes
                // are deliberately left installed in the FIB so traffic keeps flowing
                // across a restart.
                let _ = shutdown_tx.send(true);
                let deadline = tokio::time::Instant::now()
                    + std::time::Duration::from_secs(GRACEFUL_SHUTDOWN_SECS);
                for handle in std::mem::take(&mut proto_handles) {
                    if tokio::time::timeout_at(deadline, handle).await.is_err() {
                        warn!("graceful-shutdown grace period elapsed; exiting anyway");
                        break;
                    }
                }
                // Await any engines the supervisor (re)started on a SIGHUP within the
                // same window — their goodbye rides the same shutdown signal via the
                // per-engine stop relay.
                supervisor.join_all(deadline).await;
                if let Some(join) = bfd_launcher.take_join() {
                    let _ = tokio::time::timeout_at(deadline, join).await;
                }
                break;
            }
            Ok(()) = reload_progress.changed() => {
                if let Some(reloaded) = reloads.on_progress() {
                    if let Some(sessions) = &mut bgp_bfd_sessions {
                        let bfd = reloaded.cfg.bfd.as_ref();
                        let start = || bfd_launcher.ensure_running(|| bfd_engine_config(bfd));
                        sessions.reload(&reloaded.cfg, start).await;
                    }
                    apply_protocol_reload(reloaded, &bgp_reload_tx, &mut bgp_running, &mut supervisor);
                }
            }
            _ = received(&mut hup) => reloads.on_hangup(),
            Some(reply) = reload_requests_rx.recv() => {
                // A timed-out admission which was never accepted cannot mutate.
                if !reply.is_closed() {
                    let _ = reply.send(reloads.on_request());
                }
            }
            _ = &mut router_fut => {
                warn!("router loop ended (all protocol senders dropped)");
                break;
            }
        }
    }
    Ok(())
}

/// Catch a signal from now on. One that arrives before it is asked for is kept.
fn listen(kind: SignalKind, name: &str) -> Option<Signal> {
    signal(kind)
        .inspect_err(
            |e| warn!(error = %e, "cannot install the {name} handler; it keeps its default effect"),
        )
        .ok()
}

/// Wait for the next signal; for ever if it cannot be caught.
async fn received(signal: &mut Option<Signal>) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending().await,
    }
}

/// Resolve the textual `[ospf]` config into the runner's [`ospf::OspfConfig`],
/// parsing the Router ID (required) and area and applying the defaults.
#[cfg(feature = "ospf")]
fn build_ospf_config(
    cfg: &wren_config::Config,
    ospf: &wren_config::Ospf,
) -> Result<ospf::OspfConfig> {
    let router_id: Ipv4Addr = cfg
        .router_id
        .as_deref()
        .context("OSPF needs a top-level `router-id`")?
        .parse()
        .context("router-id must be an IPv4 dotted quad")?;
    let default_area: Ipv4Addr = match ospf.area.as_deref() {
        Some(a) => a
            .parse()
            .context("ospf area must be a dotted quad, e.g. \"0.0.0.0\"")?,
        None => Ipv4Addr::UNSPECIFIED, // the backbone, 0.0.0.0
    };
    let iface_type = match ospf.network_type.as_deref() {
        None | Some("broadcast") => wren_ospf::interface::InterfaceType::Broadcast,
        Some("point-to-point") | Some("p2p") => wren_ospf::interface::InterfaceType::PointToPoint,
        Some(other) => {
            anyhow::bail!(
                "ospf network-type {other:?} (expected \"broadcast\" or \"point-to-point\")"
            )
        }
    };
    // Interfaces named in `interfaces` are in the default area; per-interface
    // `[[ospf.interface]]` entries carry their own area.
    let mut interfaces: Vec<ospf::OspfIfaceCfg> = ospf
        .interfaces
        .iter()
        .map(|name| {
            Ok(ospf::OspfIfaceCfg {
                name: name.clone(),
                area: default_area,
            })
        })
        .collect::<Result<_>>()?;
    for ic in &ospf.interface {
        let area: Ipv4Addr = match ic.area.as_deref() {
            Some(a) => a
                .parse()
                .context("ospf interface area must be a dotted quad")?,
            None => default_area,
        };
        interfaces.push(ospf::OspfIfaceCfg {
            name: ic.name.clone(),
            area,
        });
    }
    let vrf_table = match &ospf.vrf {
        Some(name) => cfg
            .vrf_table(name)
            .with_context(|| format!("ospf references unknown vrf {name:?}"))?,
        None => wren_core::RT_TABLE_MAIN,
    };
    // Redistribute the static routes of its table as AS-external destinations.
    let redistribute = if ospf.redistribute_static {
        let metric = ospf.redistribute_metric.unwrap_or(20);
        cfg.static_routes()
            .context("resolving static routes for OSPF redistribution")?
            .into_iter()
            .filter(|r| r.table == vrf_table)
            .map(|r| ospf::RedistRoute {
                prefix: r.prefix,
                metric,
                next_hop: ospf::next_hop(&r),
            })
            .collect()
    } else {
        Vec::new()
    };
    // Parse a list of area ids (dotted quads) into a set.
    let parse_areas = |list: &[String],
                       what: &str|
     -> Result<std::collections::HashSet<Ipv4Addr>> {
        list.iter()
            .map(|a| {
                a.parse()
                    .with_context(|| format!("ospf {what} must be a dotted quad, e.g. \"1.0.0.0\""))
            })
            .collect()
    };
    // Stub areas (RFC 2328 §3.6), plus the totally-stubby ("no-summary") subset,
    // which are stubs that additionally suppress inter-area summaries.
    let totally_stubby_areas = parse_areas(&ospf.totally_stubby_areas, "totally-stubby-area")?;
    let mut stub_areas = parse_areas(&ospf.stub_areas, "stub-area")?;
    stub_areas.extend(totally_stubby_areas.iter().copied()); // a totally-stubby area is a stub
    if stub_areas.contains(&Ipv4Addr::UNSPECIFIED) {
        anyhow::bail!("the backbone area 0.0.0.0 cannot be a stub area (RFC 2328 §3.6)");
    }
    // NSSA areas (RFC 3101) plus the totally-NSSA subset, and mutually exclusive
    // with stubs.
    let totally_nssa_areas = parse_areas(&ospf.totally_nssa_areas, "totally-nssa-area")?;
    // Plain NSSAs into which the ABR also injects a type-7 default (RFC 3101 §2.3),
    // keeping their summaries — distinct from the no-summary totally-NSSA set.
    let nssa_default_areas = parse_areas(&ospf.nssa_default_areas, "nssa-default-area")?;
    let mut nssa_areas = parse_areas(&ospf.nssa_areas, "nssa-area")?;
    nssa_areas.extend(totally_nssa_areas.iter().copied()); // a totally-NSSA area is an NSSA
    nssa_areas.extend(nssa_default_areas.iter().copied()); // a default-injecting area is an NSSA
    if nssa_areas.contains(&Ipv4Addr::UNSPECIFIED) {
        anyhow::bail!("the backbone area 0.0.0.0 cannot be an NSSA area (RFC 3101)");
    }
    if let Some(a) = nssa_areas.intersection(&stub_areas).next() {
        anyhow::bail!("area {a} cannot be both a stub and an NSSA area");
    }
    let auth = build_ospf_auth(ospf)?;
    Ok(ospf::OspfConfig {
        router_id,
        iface_type,
        priority: ospf.router_priority.unwrap_or(1),
        cost: ospf.cost.unwrap_or(10),
        hello_interval: ospf
            .hello_interval
            .unwrap_or(wren_ospf::DEFAULT_HELLO_INTERVAL),
        dead_interval: ospf
            .dead_interval
            .unwrap_or(wren_ospf::DEFAULT_DEAD_INTERVAL),
        interfaces,
        passive_interfaces: ospf.passive_interfaces.iter().cloned().collect(),
        redistribute,
        redistribute_metric: ospf.redistribute_metric.unwrap_or(20),
        stub_areas,
        stub_default_cost: ospf.stub_default_cost.unwrap_or(1),
        nssa_areas,
        totally_stubby_areas,
        totally_nssa_areas,
        nssa_default_areas,
        auth,
        auth_replay_protection: ospf.auth_replay_protection.unwrap_or(true),
        mtu_ignore: ospf.mtu_ignore,
        secondary_subnets: ospf.secondary_subnets,
        graceful_restart: ospf.graceful_restart,
        grace_period: ospf.graceful_restart_period.unwrap_or(120),
        bfd: ospf.bfd,
        vrf_table,
    })
}

/// Build the OSPF packet authentication (RFC 2328 §D) from the `[ospf]` `auth-*`
/// fields: `"none"` (the default), `"text"` for a simple cleartext password (≤ 8
/// bytes), or `"md5"` for keyed-MD5 (key ≤ 16 bytes, key id defaulting to 1).
#[cfg(feature = "ospf")]
fn build_ospf_auth(ospf: &wren_config::Ospf) -> Result<wren_ospf::packet::Auth> {
    use wren_ospf::packet::Auth;
    match ospf.auth_type.as_deref() {
        None | Some("none") => Ok(Auth::Null),
        Some("text") => {
            let key = ospf
                .auth_key
                .as_deref()
                .filter(|k| !k.is_empty())
                .context("ospf auth-type \"text\" requires a non-empty auth-key")?;
            if key.len() > 8 {
                anyhow::bail!(
                    "ospf simple-password auth-key must be at most 8 bytes (RFC 2328 §D)"
                );
            }
            Ok(Auth::Simple(key.as_bytes().to_vec()))
        }
        Some("md5") => {
            let key = ospf
                .auth_key
                .as_deref()
                .filter(|k| !k.is_empty())
                .context("ospf auth-type \"md5\" requires a non-empty auth-key")?;
            if key.len() > 16 {
                anyhow::bail!("ospf md5 auth-key must be at most 16 bytes (RFC 2328 §D)");
            }
            Ok(Auth::Md5 {
                key_id: ospf.auth_key_id.unwrap_or(1),
                key: key.as_bytes().to_vec(),
                seq: 0,
            })
        }
        // Not the value: it may be the key, written into the wrong option. The same below.
        Some(_) => anyhow::bail!("unknown ospf auth-type (want none, text or md5)"),
    }
}

/// Resolve the textual `[ospf3]` config into the runner's [`ospf3::Ospf3Config`],
/// parsing the Router ID (required, still a 32-bit id over IPv6), the area and the
/// Instance ID, and redistributing only the IPv6 statics.
#[cfg(feature = "ospf3")]
fn build_ospf3_config(
    cfg: &wren_config::Config,
    ospf3: &wren_config::Ospf3,
) -> Result<ospf3::Ospf3Config> {
    let router_id: Ipv4Addr = cfg
        .router_id
        .as_deref()
        .context("OSPFv3 needs a top-level `router-id`")?
        .parse()
        .context("router-id must be an IPv4 dotted quad")?;
    let default_area: Ipv4Addr = match ospf3.area.as_deref() {
        Some(a) => a
            .parse()
            .context("ospf3 area must be a dotted quad, e.g. \"0.0.0.0\"")?,
        None => Ipv4Addr::UNSPECIFIED, // the backbone, 0.0.0.0
    };
    let iface_type = match ospf3.network_type.as_deref() {
        None | Some("broadcast") => wren_ospfv3::interface::InterfaceType::Broadcast,
        Some("point-to-point") | Some("p2p") => wren_ospfv3::interface::InterfaceType::PointToPoint,
        Some(other) => {
            anyhow::bail!(
                "ospf3 network-type {other:?} (expected \"broadcast\" or \"point-to-point\")"
            )
        }
    };
    let mut interfaces: Vec<ospf3::Ospf3IfaceCfg> = ospf3
        .interfaces
        .iter()
        .map(|name| ospf3::Ospf3IfaceCfg {
            name: name.clone(),
            area: default_area,
        })
        .collect();
    for ic in &ospf3.interface {
        let area: Ipv4Addr = match ic.area.as_deref() {
            Some(a) => a
                .parse()
                .context("ospf3 interface area must be a dotted quad")?,
            None => default_area,
        };
        interfaces.push(ospf3::Ospf3IfaceCfg {
            name: ic.name.clone(),
            area,
        });
    }
    // Redistribute the static routes of the main table, where OSPFv3 always runs; the
    // runner keeps only the IPv6.
    let redistribute_metric = ospf3.redistribute_metric.unwrap_or(20);
    let redistribute = if ospf3.redistribute_static {
        let metric = redistribute_metric;
        cfg.static_routes()
            .context("resolving static routes for OSPFv3 redistribution")?
            .into_iter()
            .filter(|r| r.table == wren_core::RT_TABLE_MAIN)
            .map(|r| ospf3::RedistRoute {
                prefix: r.prefix,
                metric,
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok(ospf3::Ospf3Config {
        router_id,
        iface_type,
        priority: ospf3.router_priority.unwrap_or(1),
        cost: ospf3.cost.unwrap_or(10),
        hello_interval: wren_ospfv3::DEFAULT_HELLO_INTERVAL,
        dead_interval: wren_ospfv3::DEFAULT_DEAD_INTERVAL,
        instance_id: ospf3.instance_id.unwrap_or(0),
        interfaces,
        redistribute,
        redistribute_metric,
        bfd: ospf3.bfd,
        auth: build_ospf3_auth(ospf3)?,
        auth_replay_protection: ospf3.auth_replay_protection.unwrap_or(true),
        mtu_ignore: ospf3.mtu_ignore,
    })
}

/// Resolve the `[ospf3]` authentication config into the runner's RFC 7166
/// [`Auth`](wren_ospfv3::packet::Auth): `"none"` (or unset) sends plain packets,
/// `"hmac-sha256"` appends and verifies an HMAC-SHA-256 Authentication Trailer.
#[cfg(feature = "ospf3")]
fn build_ospf3_auth(ospf3: &wren_config::Ospf3) -> Result<wren_ospfv3::packet::Auth> {
    use wren_ospfv3::packet::Auth;
    match ospf3.auth_type.as_deref() {
        None | Some("none") => Ok(Auth::None),
        Some("hmac-sha256") => {
            let key = ospf3
                .auth_key
                .as_deref()
                .filter(|k| !k.is_empty())
                .context("ospf3 auth-type \"hmac-sha256\" requires a non-empty auth-key")?;
            Ok(Auth::Hmac {
                sa_id: ospf3.auth_sa_id.unwrap_or(1),
                key: key.as_bytes().to_vec(),
                seq: 0,
            })
        }
        Some(_) => anyhow::bail!("unknown ospf3 auth-type (want none or hmac-sha256)"),
    }
}

/// Resolve the textual `[bgp]` config into the runner's [`bgp::BgpConfig`],
/// parsing the local AS (required), the Router ID (from `[bgp]` or the top-level),
/// the peers and the originated networks.
/// Parse a BGP neighbour address: an IPv4 or IPv6 address, optionally with an IPv6
/// link-local interface scope (`fe80::1%eth0`). Returns the address and, for a scoped
/// link-local, the interface's name (the connector needs it to dial `fe80::/10`). The
/// interface need not exist yet.
fn parse_neighbor_addr(s: &str) -> Result<(std::net::IpAddr, Option<String>)> {
    let (addr_part, scope) = match s.split_once('%') {
        Some((a, ifname)) => (a, Some(ifname)),
        None => (s, None),
    };
    let addr: std::net::IpAddr = addr_part
        .parse()
        .with_context(|| format!("bgp neighbor address {s:?} must be an IP address"))?;
    if let Some(ifname) = scope.filter(|name| !waiting::is_interface_name(name)) {
        anyhow::bail!("bgp neighbor interface {ifname:?} is not a valid name (for address {s:?})");
    }
    Ok((addr, scope.map(str::to_string)))
}

/// Parse a BGP Role name (RFC 9234 §4) into a [`wren_bgp::capability::BgpRole`]. The
/// accepted names mirror the capability values: `provider`, `customer`, `peer`,
/// `rs-server` (Route Server) and `rs-client` (Route Server client).
fn parse_bgp_role(s: &str) -> Result<wren_bgp::capability::BgpRole> {
    use wren_bgp::capability::BgpRole;
    Ok(match s {
        "provider" => BgpRole::Provider,
        "customer" => BgpRole::Customer,
        "peer" => BgpRole::Peer,
        "rs-server" | "rs_server" => BgpRole::RouteServer,
        "rs-client" | "rs_client" => BgpRole::RouteServerClient,
        other => anyhow::bail!(
            "unknown role {other:?} (expected provider, customer, peer, rs-server or rs-client)"
        ),
    })
}

/// Resolve the `[bfd]` section into the BFD engine's configuration (logged as the
/// engine starts), which [`validate_bfd`] has admitted.
fn bfd_engine_config(bfd: Option<&wren_config::Bfd>) -> bfd::BfdConfig {
    let session = bfd_session_config(bfd);
    let auth = bfd_auth_config(bfd).expect("an admitted BFD key");
    let echo = bfd_echo_config(bfd);
    let multihop = bfd_multihop_config(bfd);
    info!(
        auth = auth.is_some(),
        echo = echo.is_some(),
        "BFD engine starting"
    );
    bfd::BfdConfig {
        session,
        multihop,
        auth,
        echo,
    }
}

/// The BFD wiring of a starting protocol engine generation: a down channel of its own,
/// whose sender goes into every registration the generation makes, so BFD reports a
/// peer's failure to *this* generation and retires the subscription when it ends. A
/// generation that enables BFD also starts the BFD engine if no protocol needed it
/// before (BFD enabled by a reload).
#[cfg(any(
    feature = "ospf",
    feature = "ospf3",
    feature = "rip",
    feature = "babel",
    feature = "isis"
))]
fn bfd_generation(
    launcher: &bfd::Launcher,
    cfg: &wren_config::Config,
    enabled: bool,
) -> (
    mpsc::Sender<bfd_path::Target>,
    mpsc::Receiver<bfd_path::Target>,
) {
    if enabled {
        launcher.ensure_running(|| bfd_engine_config(cfg.bfd.as_ref()));
    }
    mpsc::channel(QUERY_QUEUE)
}

/// Resolve the shared BFD (RFC 5880) session timing from the `[bfd]` block: the
/// `min-tx` / `min-rx` intervals (milliseconds, default 300) and `detect-mult`
/// (default 3), converted to the microsecond units the session FSM uses. Every single-hop
/// session — across protocols — shares this timing.
fn bfd_session_config(bfd: Option<&wren_config::Bfd>) -> wren_bfd::SessionConfig {
    let min_tx = bfd.and_then(|b| b.min_tx).unwrap_or(300);
    let min_rx = bfd.and_then(|b| b.min_rx).unwrap_or(300);
    bfd_timing(min_tx, min_rx, bfd.and_then(|b| b.detect_mult))
}

/// Resolve the timing of multihop sessions (RFC 5883) from `[bfd.multihop]`: 1000 ms and a
/// `detect-mult` of 3 by default, to outlast the time an IGP needs to go around a failure.
fn bfd_multihop_config(bfd: Option<&wren_config::Bfd>) -> wren_bfd::SessionConfig {
    let multihop = bfd.map(|b| b.multihop.clone()).unwrap_or_default();
    let min_tx = multihop.min_tx.unwrap_or(1000);
    let min_rx = multihop.min_rx.unwrap_or(1000);
    bfd_timing(min_tx, min_rx, multihop.detect_mult)
}

/// Session timing from intervals in milliseconds, in the units the session FSM uses.
fn bfd_timing(min_tx_ms: u32, min_rx_ms: u32, detect_mult: Option<u8>) -> wren_bfd::SessionConfig {
    wren_bfd::SessionConfig {
        desired_min_tx_us: min_tx_ms.max(1).saturating_mul(1000),
        required_min_rx_us: min_rx_ms.max(1).saturating_mul(1000),
        detect_mult: detect_mult.unwrap_or(3).max(1),
    }
}

/// Resolve the BFD Echo timing (RFC 5880 §6.4) from the `[bfd]` block: `echo = true`
/// enables it, `echo-interval` (ms, default 100) sets the transmit interval, and the
/// shared `detect-mult` sets the Echo detection multiplier. `None` when Echo is off.
fn bfd_echo_config(bfd: Option<&wren_config::Bfd>) -> Option<bfd::EchoParams> {
    let b = bfd?;
    if !b.echo {
        return None;
    }
    let interval_ms = b.echo_interval.unwrap_or(100).max(1);
    let detect_mult = b.detect_mult.unwrap_or(3).max(1);
    Some(bfd::EchoParams {
        interval_us: (interval_ms as u64).saturating_mul(1000),
        detect_mult,
    })
}

/// Resolve the shared BFD authentication (RFC 5880 §6.7) from the `[bfd]` block:
/// `auth-type` selects the algorithm and `auth-key` is the shared secret (`auth-key-id`
/// the wire key id, default 1). Returns `None` when `auth-type` is unset (no
/// authentication), or an error when it is set without a key or names an unknown type.
/// Run a route through a VRF route-map: `None` if the route is in the default VRF or
/// the VRF has no such route-map; otherwise the filter's verdict (rewritten route on
/// accept, dropped on reject). Returns `Some(route)` to keep it, `None` to drop it.
fn vrf_routemap(
    maps: &std::collections::HashMap<u32, Filter>,
    route: wren_core::Route,
) -> Option<wren_core::Route> {
    match maps.get(&route.table) {
        Some(filter) => match filter.apply(&route) {
            Decision::Accept(r) => Some(r),
            Decision::Reject => None,
        },
        None => Some(route),
    }
}

/// Admit configured statics through the same import boundary as protocol updates.
/// Startup and reload must share this path: an import-policy change can withdraw
/// a static even when the configured prefix and next hop did not change. Apply
/// each transformation once, before the route enters the RIB or reload baseline.
fn admit_static_routes(
    routes: Vec<wren_core::Route>,
    imports: &router::ImportFilters,
    vrf_imports: &std::collections::HashMap<u32, Filter>,
) -> Vec<wren_core::Route> {
    routes
        .into_iter()
        .filter_map(|route| vrf_routemap(vrf_imports, route))
        .filter_map(|route| match router::apply_import(imports, route) {
            Decision::Accept(route) => Some(route),
            Decision::Reject => None,
        })
        .collect()
}

// --- Reload signatures (hot-reload) -----------------------------------------------
//
// Each dynamic protocol's [`reload::Sig`] covers the engine's *effective* settings: its
// whole configuration section (rendered through `Debug`, so a knob added to the section
// later is covered without touching this code) plus the shared top-level inputs its
// resolver reads — the router-id, the VRF table, the `[export]` filter definition, the
// static routes it bakes in. Any change to those restarts the engine; an edit that none
// of them sees (another protocol, a BGP neighbour, an unrelated filter) never bounces it.

/// The top-level inputs one dynamic protocol engine is built from, besides its own
/// configuration section.
#[cfg(any(
    feature = "ospf",
    feature = "ospf3",
    feature = "rip",
    feature = "babel",
    feature = "isis"
))]
#[derive(Default)]
struct SharedInputs<'a> {
    /// The engine reads the top-level `router-id`.
    router_id: bool,
    /// The VRF the engine runs in, resolved to its kernel table.
    vrf: Option<&'a str>,
    /// The `[export]` filter guarding what the router redistributes into the engine.
    export: Option<&'a str>,
    /// The engine bakes the static prefixes of its own table into its state.
    statics: bool,
    /// Keys the section holds: its `Debug` hides them, so they are added on
    /// their own and a new key restarts the engine.
    keys: Vec<Option<&'a str>>,
}

/// Build a protocol's reload signature from its section and the shared inputs it reads.
#[cfg(any(
    feature = "ospf",
    feature = "ospf3",
    feature = "rip",
    feature = "babel",
    feature = "isis"
))]
fn engine_sig<T: std::fmt::Debug>(
    cfg: &wren_config::Config,
    enabled: bool,
    section: &T,
    shared: SharedInputs<'_>,
) -> reload::Sig {
    let mut settings = vec![format!("section={section:?}")];
    if shared.router_id {
        settings.push(format!("router-id={:?}", cfg.router_id));
    }
    if let Some(vrf) = shared.vrf {
        settings.push(format!("vrf={vrf:?}:{:?}", cfg.vrf_table(vrf)));
    }
    if let Some(name) = shared.export {
        let def = cfg.filters.iter().find(|f| f.name == name);
        settings.push(format!("export={name:?}:{def:?}"));
    }
    if shared.statics {
        let own = cfg
            .statics
            .iter()
            .filter(|s| s.vrf.as_deref() == shared.vrf);
        let prefixes: Vec<&str> = own.map(|s| s.prefix.as_str()).collect();
        settings.push(format!("statics={prefixes:?}"));
    }
    if !shared.keys.is_empty() {
        settings.push(format!("keys={:?}", shared.keys));
    }
    reload::Sig::new(enabled, settings)
}

/// The signature of a protocol absent from the configuration.
#[cfg(any(
    feature = "ospf",
    feature = "ospf3",
    feature = "rip",
    feature = "babel",
    feature = "isis"
))]
fn absent_sig() -> reload::Sig {
    reload::Sig::new(false, Vec::<String>::new())
}

/// The `[export]` filter name configured for one protocol, if any.
#[cfg(any(feature = "ospf", feature = "rip", feature = "babel", feature = "isis"))]
fn export_name(
    cfg: &wren_config::Config,
    pick: impl Fn(&wren_config::Export) -> Option<&String>,
) -> Option<&str> {
    cfg.export.as_ref().and_then(pick).map(String::as_str)
}

#[cfg(feature = "ospf")]
fn ospf_sig(cfg: &wren_config::Config) -> reload::Sig {
    let Some(o) = cfg.ospf.as_ref() else {
        return absent_sig();
    };
    let shared = SharedInputs {
        router_id: true,
        vrf: o.vrf.as_deref(),
        export: export_name(cfg, |e| e.ospf.as_ref()),
        statics: o.redistribute_static,
        ..SharedInputs::default()
    };
    engine_sig(cfg, o.enabled, o, shared)
}

#[cfg(feature = "ospf3")]
fn ospf3_sig(cfg: &wren_config::Config) -> reload::Sig {
    let Some(o) = cfg.ospf3.as_ref() else {
        return absent_sig();
    };
    // `redistribute-static` is not a baked-in input here: OSPFv3 follows the router's
    // static routes live through its redistribution target, without a restart.
    let shared = SharedInputs {
        router_id: true,
        ..SharedInputs::default()
    };
    engine_sig(cfg, o.enabled, o, shared)
}

#[cfg(feature = "rip")]
fn rip_sig(cfg: &wren_config::Config) -> reload::Sig {
    let Some(r) = cfg.rip.as_ref() else {
        return absent_sig();
    };
    let shared = SharedInputs {
        vrf: r.vrf.as_deref(),
        export: export_name(cfg, |e| e.rip.as_ref()),
        ..SharedInputs::default()
    };
    engine_sig(cfg, r.enabled, r, shared)
}

#[cfg(feature = "rip")]
fn ripng_sig(cfg: &wren_config::Config) -> reload::Sig {
    let Some(r) = cfg.ripng.as_ref() else {
        return absent_sig();
    };
    let shared = SharedInputs {
        export: export_name(cfg, |e| e.ripng.as_ref()),
        ..SharedInputs::default()
    };
    engine_sig(cfg, r.enabled, r, shared)
}

#[cfg(feature = "babel")]
fn babel_sig(cfg: &wren_config::Config) -> reload::Sig {
    let Some(b) = cfg.babel.as_ref() else {
        return absent_sig();
    };
    let shared = SharedInputs {
        router_id: b.router_id.is_none(),
        vrf: b.vrf.as_deref(),
        export: export_name(cfg, |e| e.babel.as_ref()),
        ..SharedInputs::default()
    };
    engine_sig(cfg, b.enabled, b, shared)
}

#[cfg(feature = "isis")]
fn isis_sig(cfg: &wren_config::Config) -> reload::Sig {
    let Some(i) = cfg.isis.as_ref() else {
        return absent_sig();
    };
    let shared = SharedInputs {
        router_id: i.system_id.is_none(),
        vrf: i.vrf.as_deref(),
        export: export_name(cfg, |e| e.isis.as_ref()),
        keys: vec![i.password.as_deref(), i.auth_key.as_deref()],
        ..SharedInputs::default()
    };
    engine_sig(cfg, i.enabled, i, shared)
}

/// The SPB engine's reload signature: its whole `[spb]` section (it reads
/// nothing else). The section's `Debug` hides the key, so the key is added on
/// its own: a new key restarts the engine. A signature never prints its
/// settings.
#[cfg(feature = "spb")]
fn spb_sig(cfg: &wren_config::Config) -> reload::Sig {
    let enabled = cfg.spb.as_ref().is_some_and(|s| s.enabled);
    let key = cfg.spb.as_ref().and_then(|s| s.auth_key.as_deref());
    reload::Sig::new(
        enabled,
        [
            format!("section={:?}", cfg.spb),
            format!("auth-key={key:?}"),
        ],
    )
}

#[cfg(feature = "vrrp")]
fn vrrp_sig(cfg: &wren_config::Config) -> reload::Sig {
    // VRRP has no single `enabled` flag: it runs when any `[[vrrp]]` instance is
    // defined. Each instance keys the signature by `interface/vrid` so adding or
    // removing an instance restarts the engine.
    reload::Sig::new(
        !cfg.vrrp.is_empty(),
        cfg.vrrp.iter().map(|v| format!("{v:?}")).chain(
            cfg.ha
                .as_ref()
                .map(|ha| ha.signature().expect("serializable HA configuration")),
        ),
    )
}

/// The parts of a re-read configuration a SIGHUP hot-reload hands the running daemon:
/// the resolved static routes (for the router) and, when BGP is enabled, the resolved
/// neighbour set (for the BGP engine's neighbour delta).
struct ReloadedConfig {
    /// The freshly-parsed configuration, handed to the protocol supervisor so it can
    /// diff each dynamic engine's signature and start/stop/restart the ones that changed.
    cfg: wren_config::Config,
    /// Static routes, each already run through its VRF and global import filters
    /// — the same baseline the router holds, so it can diff and apply only the delta.
    statics: Vec<wren_core::Route>,
    /// The recompiled per-protocol import filters (for the router's live filter swap).
    imports: router::ImportFilters,
    /// The recompiled FIB export filter, or `None` (for the router's live filter swap).
    fib_export: Option<Filter>,
    /// The configured BGP peers, or `None` when BGP is disabled/absent (the reload then
    /// carries no neighbour delta).
    bgp_peers: Option<Vec<bgp::BgpPeerCfg>>,
    vrf_imports: std::collections::HashMap<u32, Filter>,
    vrf_exports: std::collections::HashMap<u32, Filter>,
}

/// Re-read the configuration file for a SIGHUP hot-reload: resolve its static routes
/// (applying VRF and global import filters exactly as startup does, so the result is the
/// same baseline the router already holds) and, when BGP is enabled, build its neighbour
/// set. Returns both, or an error — a missing/unparsable file, bad TOML, or an unknown
/// filter — so the caller can keep the running configuration rather than apply a broken
/// one. Only neighbour add/remove is acted on by the caller; the rest of the BGP config
/// is not live-reconfigured.
fn reload_config(path: &std::path::Path) -> Result<ReloadedConfig> {
    let cfg =
        wren_config::Config::load(path).with_context(|| format!("reading {}", path.display()))?;
    let by_name = compile_named_filters(&cfg).context("compiling filters")?;
    let imports = resolve_import_filters(&cfg, &by_name).context("resolving import filters")?;
    let fib_export = resolve_fib_export(&cfg, &by_name).context("resolving export filters")?;
    let (vrf_imports, vrf_exports) =
        build_vrf_routemaps(&cfg, &by_name).context("resolving vrf route-maps")?;
    validate_protocol_sections(&cfg, &by_name).context("resolving protocol sections")?;
    let statics = admit_static_routes(
        cfg.static_routes().context("resolving static routes")?,
        &imports,
        &vrf_imports,
    );
    let bgp_peers = match cfg.bgp.as_ref().filter(|b| b.enabled) {
        Some(b) => Some(
            build_bgp_config(&cfg, b, &by_name)
                .context("resolving bgp neighbours")?
                .peers,
        ),
        None => None,
    };
    Ok(ReloadedConfig {
        cfg,
        statics,
        imports,
        fib_export,
        bgp_peers,
        vrf_imports,
        vrf_exports,
    })
}

/// Resolve every enabled supervised protocol exactly as its engine generation will be
/// started from it, so a reload whose protocol settings cannot take effect is rejected
/// at admission — before the supervisor stops the running generation — instead of
/// leaving that protocol stopped.
fn validate_protocol_sections(
    cfg: &wren_config::Config,
    by_name: &std::collections::HashMap<String, Filter>,
) -> Result<()> {
    // Resolve a `redistribute` list and its `[export]` filter as the engine will.
    let redist = |protocol: Protocol, sources: &[String], export: Option<&String>| {
        let (tx, _rx) = mpsc::channel(1);
        build_redist_target(
            protocol,
            sources,
            export.map(String::as_str),
            by_name,
            wren_core::RT_TABLE_MAIN,
            tx,
        )
        .map(|_| ())
    };
    let export = cfg.export.clone().unwrap_or_default();
    validate_bfd(cfg)?;
    #[cfg(feature = "ospf")]
    if let Some(o) = cfg.ospf.as_ref().filter(|o| o.enabled) {
        build_ospf_config(cfg, o)?;
        redist(Protocol::Ospf, &o.redistribute, export.ospf.as_ref())?;
    }
    #[cfg(feature = "ospf3")]
    if let Some(o) = cfg.ospf3.as_ref().filter(|o| o.enabled) {
        build_ospf3_config(cfg, o)?;
    }
    #[cfg(feature = "rip")]
    if let Some(r) = cfg.rip.as_ref().filter(|r| r.enabled) {
        if let Some(name) = &r.vrf {
            cfg.vrf_table(name)
                .with_context(|| format!("rip references unknown vrf {name:?}"))?;
        }
        redist(Protocol::Rip, &r.redistribute, export.rip.as_ref())?;
    }
    #[cfg(feature = "rip")]
    if let Some(r) = cfg.ripng.as_ref().filter(|r| r.enabled) {
        redist(Protocol::Rip, &r.redistribute, export.ripng.as_ref())?;
    }
    #[cfg(feature = "babel")]
    if let Some(b) = cfg.babel.as_ref().filter(|b| b.enabled) {
        build_babel_config(cfg, b)?;
        redist(Protocol::Babel, &b.redistribute, export.babel.as_ref())?;
    }
    #[cfg(feature = "isis")]
    if let Some(i) = cfg.isis.as_ref().filter(|i| i.enabled) {
        build_isis_config(cfg, i)?;
        redist(Protocol::Isis, &i.redistribute, export.isis.as_ref())?;
    }
    #[cfg(feature = "vrrp")]
    if !cfg.vrrp.is_empty() {
        build_vrrp_instances(cfg)?;
    }
    // A build without any of the IGPs above uses neither helper.
    let _ = (&redist, &export);
    Ok(())
}

/// Inputs whose already-admitted dynamic candidates cannot safely be replayed.
struct ReloadBaseline {
    dynamic_imports: router::ImportFilters,
    vrf_imports: std::collections::HashMap<u32, Filter>,
    vrfs: Vec<(String, u32, Option<String>, Vec<String>)>,
}

impl ReloadBaseline {
    fn new(
        cfg: &wren_config::Config,
        imports: &router::ImportFilters,
        vrf_imports: &std::collections::HashMap<u32, Filter>,
    ) -> Self {
        let mut vrfs: Vec<_> = cfg
            .vrfs
            .iter()
            .map(|vrf| {
                let mut interfaces = vrf.interfaces.clone();
                interfaces.sort();
                (vrf.name.clone(), vrf.table, vrf.rd.clone(), interfaces)
            })
            .collect();
        vrfs.sort();
        Self {
            dynamic_imports: imports
                .iter()
                .filter(|(protocol, _)| **protocol != Protocol::Static)
                .map(|(protocol, filter)| (*protocol, filter.clone()))
                .collect(),
            vrf_imports: vrf_imports.clone(),
            vrfs,
        }
    }

    fn admits(&self, next: &ReloadedConfig) -> bool {
        let next = Self::new(&next.cfg, &next.imports, &next.vrf_imports);
        let previous: std::collections::BTreeMap<_, _> = self
            .dynamic_imports
            .iter()
            .map(|(protocol, filter)| (protocol.name(), filter))
            .collect();
        let candidate: std::collections::BTreeMap<_, _> = next
            .dynamic_imports
            .iter()
            .map(|(protocol, filter)| (protocol.name(), filter))
            .collect();
        reload::diff_keyed(&previous, &candidate).is_empty()
            && self.vrf_imports == next.vrf_imports
            && self.vrfs == next.vrfs
    }
}

/// A refused configuration as `wren check` and the start print it. stderr is the journal
/// under systemd, which must not hold a key; only a terminal gets the line a TOML error quotes.
fn for_stderr(error: anyhow::Error) -> anyhow::Error {
    quote_line(error, std::io::stderr().is_terminal())
}

fn quote_line(error: anyhow::Error, on_terminal: bool) -> anyhow::Error {
    match error.downcast_ref() {
        Some(wren_config::ConfigError::Toml { quoted, .. }) if on_terminal => {
            anyhow::anyhow!("parsing config: {}", quoted.expose()).context(error.to_string())
        }
        _ => error,
    }
}

/// Admission never waits for the router, which is polled by this same task.
fn begin_reload(
    config_path: &std::path::Path,
    baseline: &ReloadBaseline,
    reload_tx: &mpsc::Sender<router::RouterReload>,
    status: &tokio::sync::watch::Sender<router::ReloadStatus>,
) -> (router::ReloadStatus, Option<(u64, ReloadedConfig)>) {
    let mut receipt = status.borrow().clone();
    let reject = |mut receipt: router::ReloadStatus, detail: &str| {
        receipt.state = "rejected";
        receipt.detail = Some(detail.into());
        (receipt, None)
    };
    if receipt.in_flight {
        return reject(
            receipt,
            "routing reconciliation busy; generation unchanged; retry later",
        );
    }
    let reloaded = match reload_config(config_path) {
        Ok(config) => config,
        Err(e) => {
            warn!(
                error = format_args!("{e:#}"),
                "reload rejected before mutation: invalid configuration"
            );
            return reject(
                receipt,
                "invalid configuration; running generation unchanged",
            );
        }
    };
    if !baseline.admits(&reloaded) {
        warn!("reload rejected before mutation: dynamic import or VRF binding change requires restart");
        return reject(
            receipt,
            "dynamic import or VRF binding changes require restart; no mutation",
        );
    }
    let Some(generation) = receipt.generation.checked_add(1) else {
        return reject(receipt, "generation counter exhausted; restart required");
    };
    let transaction = router::RouterReload {
        generation,
        statics: reloaded.statics.clone(),
        imports: reloaded.imports.clone(),
        fib_export: reloaded.fib_export.clone(),
        vrf_exports: reloaded.vrf_exports.clone(),
    };
    if reload_tx.try_send(transaction).is_err() {
        return reject(
            receipt,
            "routing queue unavailable; running generation unchanged",
        );
    }
    receipt.generation = generation;
    receipt.state = "pending";
    receipt.pending_prefixes = reloaded.statics.len();
    receipt.detail = None;
    receipt.in_flight = true;
    status.send_replace(receipt.clone());
    info!(
        generation,
        "routing generation admitted; convergence pending"
    );
    (receipt, Some((generation, reloaded)))
}

/// Existing protocol reload consumers run only after routing reconciliation.
/// Their adjacency convergence is deliberately outside the routing receipt.
fn apply_protocol_reload(
    reloaded: ReloadedConfig,
    bgp_reload_tx: &mpsc::Sender<bgp::BgpReconfig>,
    bgp_running: &mut bgp_reload::Running,
    supervisor: &mut reload::Supervisor,
) {
    // BGP: hand the neighbours that come and go to the engine, and name every other
    // change, which the engine does not take over.
    let peers = reloaded.bgp_peers.unwrap_or_default();
    let changes = bgp_running.changes(&reloaded.cfg, &peers);
    if !changes.needs_restart.is_empty() {
        warn!(
            changed = changes.needs_restart.join(", "),
            "BGP keeps its old settings: the change takes effect when wren is restarted"
        );
    }
    let bgp::BgpReconfig { add, remove } = &changes.neighbors;
    if !add.is_empty() || !remove.is_empty() {
        if bgp_reload_tx.try_send(changes.neighbors.clone()).is_err() {
            warn!("BGP engine gone; neighbour hot-reload skipped");
        } else {
            info!(
                added = add.len(),
                removed = remove.len(),
                "BGP neighbours hot-reloaded"
            );
            bgp_running.follow(changes);
        }
    }
    // Dynamic protocol engines (OSPF/OSPFv3, RIP/RIPng, Babel, IS-IS, VRRP): start,
    // stop, or restart just the ones whose enable flag or effective settings changed.
    #[cfg(feature = "vrrp")]
    connected::set_virtual_addresses(managed_addresses(&reloaded.cfg));
    supervisor.apply(&reloaded.cfg);
}

/// Resolve each VRF's `import` / `export` route-maps to compiled filters, keyed by the
/// VRF's kernel table (so they can be looked up by a route's table). An unknown filter
/// name fails startup.
fn build_vrf_routemaps(
    cfg: &wren_config::Config,
    by_name: &std::collections::HashMap<String, Filter>,
) -> Result<(
    std::collections::HashMap<u32, Filter>,
    std::collections::HashMap<u32, Filter>,
)> {
    let mut imports = std::collections::HashMap::new();
    let mut exports = std::collections::HashMap::new();
    for v in &cfg.vrfs {
        if let Some(name) = &v.import {
            imports.insert(v.table, named_filter(by_name, name, "vrf import")?);
        }
        if let Some(name) = &v.export {
            exports.insert(v.table, named_filter(by_name, name, "vrf export")?);
        }
    }
    Ok((imports, exports))
}

/// Resolve the configured VRFs into the router's [`router::VrfInfo`] view, validating
/// each Route Distinguisher and rejecting a duplicate table id.
fn build_vrf_infos(cfg: &wren_config::Config) -> Result<Vec<router::VrfInfo>> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(cfg.vrfs.len());
    for v in &cfg.vrfs {
        if !seen.insert(v.table) {
            anyhow::bail!(
                "vrf {:?}: table {} is used by more than one vrf",
                v.name,
                v.table
            );
        }
        let rd = match &v.rd {
            Some(s) => Some(
                RouteDistinguisher::parse(s)
                    .with_context(|| {
                        format!("vrf {:?}: invalid route distinguisher {s:?}", v.name)
                    })?
                    .to_string(),
            ),
            None => None,
        };
        out.push(router::VrfInfo {
            name: v.name.clone(),
            table: v.table,
            rd,
        });
    }
    Ok(out)
}

fn bfd_auth_config(bfd: Option<&wren_config::Bfd>) -> Result<Option<wren_bfd::AuthConfig>> {
    let Some(bfd) = bfd else { return Ok(None) };
    resolve_bfd_auth(
        "",
        bfd.auth_type.as_deref(),
        bfd.auth_key_id,
        bfd.auth_key.as_deref(),
    )
}

/// Refuse a BFD key that is not usable as configured, in `[bfd]` or on a neighbour: the
/// sessions would run without authentication, or with another key. A multihop timing of zero
/// is none either.
fn validate_bfd(cfg: &wren_config::Config) -> Result<()> {
    if let Some(timing) = cfg.bfd.as_ref().map(|b| &b.multihop) {
        let detect_mult = timing.detect_mult.map(u32::from);
        for (name, value) in [
            ("min-tx", timing.min_tx),
            ("min-rx", timing.min_rx),
            ("detect-mult", detect_mult),
        ] {
            anyhow::ensure!(value != Some(0), "[bfd.multihop] {name} must be at least 1");
        }
    }
    bfd_auth_config(cfg.bfd.as_ref()).context("resolving [bfd]")?;
    for n in cfg.bgp.iter().flat_map(|b| &b.neighbor) {
        neighbor_bfd_auth(n)?;
    }
    Ok(())
}

/// The BFD key of a BGP neighbour, `None` to use the one of `[bfd]`.
fn neighbor_bfd_auth(n: &wren_config::BgpNeighbor) -> Result<Option<wren_bfd::AuthConfig>> {
    resolve_bfd_auth(
        "bfd-",
        n.bfd_auth_type.as_deref(),
        n.bfd_auth_key_id,
        n.bfd_auth_key.as_deref(),
    )
    .with_context(|| format!("resolving the BFD key of bgp neighbor {}", n.address))
}

/// Resolve a BFD authentication block from its three fields, shared by the global
/// `[bfd]` key and any per-neighbour override (so different sessions can use different
/// keys). No type and no key → no authentication; one without the other, or an unknown
/// type, is an error. `prefix` is what the names of the options start with there.
fn resolve_bfd_auth(
    prefix: &str,
    auth_type: Option<&str>,
    key_id: Option<u8>,
    key: Option<&str>,
) -> Result<Option<wren_bfd::AuthConfig>> {
    let Some(ty) = auth_type else {
        if key.is_some() || key_id.is_some() {
            anyhow::bail!(
                "{prefix}auth-key or {prefix}auth-key-id is set but {prefix}auth-type is missing"
            );
        }
        return Ok(None);
    };
    let auth_type = match ty {
        "simple" => wren_bfd::AuthType::SimplePassword,
        "keyed-md5" => wren_bfd::AuthType::KeyedMd5,
        "meticulous-md5" => wren_bfd::AuthType::MeticulousKeyedMd5,
        "keyed-sha1" => wren_bfd::AuthType::KeyedSha1,
        "meticulous-sha1" => wren_bfd::AuthType::MeticulousKeyedSha1,
        _ => anyhow::bail!(
            "unknown {prefix}auth-type (expected one of simple, keyed-md5, meticulous-md5, keyed-sha1, meticulous-sha1)"
        ),
    };
    let key =
        key.with_context(|| format!("{prefix}auth-type is set but {prefix}auth-key is missing"))?;
    if key.is_empty() {
        anyhow::bail!("{prefix}auth-key must not be empty");
    }
    // The Simple Password section caps the key at 16 octets (RFC 5880 §4.2).
    if matches!(auth_type, wren_bfd::AuthType::SimplePassword) && key.len() > 16 {
        anyhow::bail!(
            "{prefix}auth-key must be at most 16 bytes with {prefix}auth-type \"simple\""
        );
    }
    Ok(Some(wren_bfd::AuthConfig {
        auth_type,
        key_id: key_id.unwrap_or(1),
        secret: key.as_bytes().to_vec(),
    }))
}

fn build_bgp_config(
    cfg: &wren_config::Config,
    bgp: &wren_config::Bgp,
    by_name: &std::collections::HashMap<String, Filter>,
) -> Result<bgp::BgpConfig> {
    if bgp.local_as == 0 {
        anyhow::bail!("bgp needs a non-zero `local-as`");
    }
    let router_id: Ipv4Addr = bgp
        .router_id
        .as_deref()
        .or(cfg.router_id.as_deref())
        .context("BGP needs a `router-id` (in [bgp] or top-level)")?
        .parse()
        .context("bgp router-id must be an IPv4 dotted quad")?;
    let hold_time = bgp.hold_time.unwrap_or(wren_bgp::DEFAULT_HOLD_TIME);

    let mut peers = Vec::with_capacity(bgp.neighbor.len());
    for n in &bgp.neighbor {
        // The transport address: IPv4, or IPv6 for an unnumbered/RFC 5549 session. An
        // IPv6 link-local may carry an interface scope (`fe80::1%eth0`) to dial it on.
        let (addr, scope) = parse_neighbor_addr(&n.address)?;
        // TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925) apply to both IPv4 and IPv6 transport
        // (A8-rest): the key is installed on the session socket with the peer's own
        // address family, so it flows through for any neighbour regardless of family.
        let (password, ao_key) = (n.password.clone(), n.ao_key.clone());
        if let Some(pw) = &password {
            if pw.is_empty() || pw.len() > 80 {
                anyhow::bail!(
                    "bgp neighbor {addr} password must be 1..=80 bytes (TCP-MD5, RFC 2385)"
                );
            }
        }
        if let Some(key) = &ao_key {
            if key.is_empty() || key.len() > 80 {
                anyhow::bail!("bgp neighbor {addr} ao-key must be 1..=80 bytes (TCP-AO, RFC 5925)");
            }
        }
        if password.is_some() && ao_key.is_some() {
            anyhow::bail!(
                "bgp neighbor {addr} cannot use both password (TCP-MD5) and ao-key (TCP-AO)"
            );
        }
        let import = match &n.import {
            Some(name) => Some(named_filter(by_name, name, "bgp neighbor import")?),
            None => None,
        };
        let export = match &n.export {
            Some(name) => Some(named_filter(by_name, name, "bgp neighbor export")?),
            None => None,
        };
        // BGP Role (RFC 9234 §4): the local speaker's role toward this neighbour.
        let role = match n.role.as_deref() {
            Some(s) => {
                Some(parse_bgp_role(s).with_context(|| format!("bgp neighbor {addr} role {s:?}"))?)
            }
            None => None,
        };
        // ebgp-multihop (raised session TTL) and ttl-security (GTSM) drive the TTL in
        // opposite directions, so a neighbour may configure at most one (RFC 5082).
        if n.ttl_security.is_some() && n.ebgp_multihop.is_some() {
            anyhow::bail!(
                "bgp neighbor {addr} cannot set both ttl-security (GTSM) and ebgp-multihop"
            );
        }
        if let Some(ttl) = n.ebgp_multihop {
            if ttl == 0 {
                anyhow::bail!("bgp neighbor {addr} ebgp-multihop must be 1..=255");
            }
        }
        // update-source: bind the dialled connection to this local address. Its family
        // must match the neighbour's transport address (a v4 neighbour needs a v4 source).
        let update_source = match &n.update_source {
            Some(s) => {
                let src: std::net::IpAddr = s.parse().with_context(|| {
                    format!("bgp neighbor {addr} update-source {s:?} must be an IP address")
                })?;
                if src.is_ipv4() != addr.is_ipv4() {
                    anyhow::bail!(
                        "bgp neighbor {addr} update-source {s:?} address family must match the neighbour's"
                    );
                }
                Some(src)
            }
            None => None,
        };
        bfd_bgp::path_options(bgp, n, addr)?;
        // local-as: a full per-session AS override. It must be non-zero; keeping it equal
        // to the global local-as is harmless (the session behaves as an ordinary one).
        if let Some(0) = n.local_as {
            anyhow::bail!("bgp neighbor {addr} local-as must be non-zero");
        }
        peers.push(bgp::BgpPeerCfg {
            addr,
            scope,
            remote_as: n.remote_as,
            passive: n.passive,
            rr_client: n.route_reflector_client,
            ttl_security: n.ttl_security,
            password,
            ao_key,
            ao_key_id: n.ao_key_id.unwrap_or(100),
            max_prefix: n.max_prefix.filter(|&m| m > 0),
            default_originate: n.default_originate,
            add_path: n.add_path,
            ext_nexthop: n.extended_nexthop,
            evpn: n.evpn,
            flowspec: n.flowspec,
            srpolicy: n.srpolicy,
            link_state: n.link_state,
            vpnv4: n.vpnv4,
            import,
            export,
            // RFC 8212 default-deny, settled here into one answer per peer: the
            // neighbour's `require-policy` if it has an opinion, else the global
            // `[bgp] ebgp-require-policy`, else the RFC's own default of enforced.
            require_policy: bgp::effective_require_policy(
                bgp.ebgp_require_policy,
                n.require_policy,
            ),
            role,
            local_as: n.local_as,
            update_source,
            ebgp_multihop: n.ebgp_multihop,
            description: n.description.clone(),
            shutdown: n.shutdown,
            hold_time: n.hold_time,
        });
    }

    let mut originate = Vec::with_capacity(bgp.network.len());
    for net in &bgp.network {
        originate.push(
            net.parse()
                .with_context(|| format!("bgp network {net:?} must be addr/len"))?,
        );
    }

    // Address aggregates (RFC 4271 §9.2.2.2): each `[[bgp.aggregate]]` prefix is
    // advertised as a summary whenever a more-specific originated route contributes.
    let mut aggregates = Vec::with_capacity(bgp.aggregate.len());
    for agg in &bgp.aggregate {
        let prefix: wren_core::Prefix = agg
            .prefix
            .parse()
            .with_context(|| format!("bgp aggregate {:?} must be addr/len", agg.prefix))?;
        if prefix.len() >= prefix.max_len() {
            anyhow::bail!(
                "bgp aggregate {:?} is a host route and can never have a more-specific contributor",
                agg.prefix
            );
        }
        aggregates.push(bgp::Aggregate {
            prefix,
            summary_only: agg.summary_only,
        });
    }

    // Static RPKI ROAs (RFC 6811): the Validated ROA Payloads received-route origins
    // are checked against. `max-length` defaults to the prefix's own length.
    let mut roas = Vec::with_capacity(bgp.roa.len());
    for r in &bgp.roa {
        let prefix: wren_core::Prefix = r
            .prefix
            .parse()
            .with_context(|| format!("bgp roa {:?} must be addr/len", r.prefix))?;
        let max_length = r.max_length.unwrap_or(prefix.len());
        if max_length < prefix.len() || max_length > prefix.max_len() {
            anyhow::bail!(
                "bgp roa {:?} max-length {} must be between the prefix length {} and {}",
                r.prefix,
                max_length,
                prefix.len(),
                prefix.max_len()
            );
        }
        roas.push(wren_bgp::rpki::Roa {
            prefix,
            max_length,
            origin_as: r.origin_as,
        });
    }

    let next_hop6 = match bgp.next_hop6.as_deref() {
        Some(s) => Some(
            s.parse::<std::net::Ipv6Addr>()
                .with_context(|| format!("bgp next-hop6 {s:?} must be an IPv6 address"))?,
        ),
        None => None,
    };

    // The route-reflector CLUSTER_ID defaults to the BGP router-id (RFC 4456).
    let cluster_id: Ipv4Addr = match bgp.cluster_id.as_deref() {
        Some(s) => s
            .parse()
            .with_context(|| format!("bgp cluster-id {s:?} must be an IPv4 dotted quad"))?,
        None => router_id,
    };

    let mut communities = Vec::with_capacity(bgp.community.len());
    for c in &bgp.community {
        communities.push(wren_bgp::community::parse_community(c).with_context(|| {
            format!("bgp community {c:?} must be asn:value or a well-known name")
        })?);
    }
    let large_communities =
        parse_large_communities(&bgp.large_community).context("bgp large-community")?;
    let ext_communities = parse_ext_communities(&bgp.ext_community).context("bgp ext-community")?;

    // Confederation (RFC 5065): the Confederation Identifier presented externally,
    // and the Member-AS numbers of the other sub-ASes (confed-eBGP peers).
    if bgp.confederation_id.is_some() && bgp.confederation_members.is_empty() {
        warn!("bgp `confederation-id` set but `confederation-members` is empty; every differing remote-as is treated as a true external peer");
    }

    let (vrf_table, vrf_device) = match &bgp.vrf {
        Some(name) => (
            cfg.vrf_table(name)
                .with_context(|| format!("bgp references unknown vrf {name:?}"))?,
            Some(name.clone()),
        ),
        None => (wren_core::RT_TABLE_MAIN, None),
    };
    // EVPN (RFC 7432): resolve the VTEP identity and each instance's RD / RTs / static
    // MACs. Absent when `[bgp.evpn]` is not configured.
    let evpn = match &bgp.evpn {
        Some(e) => Some(build_evpn_config(e, bgp.local_as, router_id)?),
        None => None,
    };
    if evpn.is_some() && !bgp.neighbor.iter().any(|n| n.evpn) {
        warn!("bgp `[bgp.evpn]` is configured but no neighbor has `evpn = true`; no peer will carry EVPN");
    }
    // FlowSpec (RFC 8955): resolve each `[[bgp.flowspec.rule]]` into a flow spec plus
    // its action. Absent when `[bgp.flowspec]` is not configured.
    let flowspec = match &bgp.flowspec {
        Some(f) => Some(build_flowspec_config(f)?),
        None => None,
    };
    if flowspec.is_some() && !bgp.neighbor.iter().any(|n| n.flowspec) {
        warn!("bgp `[bgp.flowspec]` is configured but no neighbor has `flowspec = true`; no peer will carry FlowSpec");
    }
    // SR Policy (RFC 9256, SAFI 73): resolve each `[[bgp.srpolicy]]` into an NLRI plus
    // its Tunnel Encapsulation contents.
    let mut srpolicy_originate = Vec::with_capacity(bgp.srpolicy.len());
    for p in &bgp.srpolicy {
        srpolicy_originate.push(build_srpolicy(p)?);
    }
    if !srpolicy_originate.is_empty() && !bgp.neighbor.iter().any(|n| n.srpolicy) {
        warn!("bgp `[[bgp.srpolicy]]` is configured but no neighbor has `srpolicy = true`; no peer will carry SR Policy");
    }
    // BGP-LS (RFC 7752, SAFI 71): resolve each static `[[bgp.link-state]]` object into
    // its Link-State NLRI plus BGP-LS attribute.
    let mut link_state_originate = Vec::with_capacity(bgp.link_state.len());
    for o in &bgp.link_state {
        link_state_originate.push(build_link_state(o)?);
    }
    if !link_state_originate.is_empty() && !bgp.neighbor.iter().any(|n| n.link_state) {
        warn!("bgp `[[bgp.link-state]]` is configured but no neighbor has `link-state = true`; no peer will carry BGP-LS");
    }
    // BGP/MPLS L3VPN (RFC 4364): the VRFs' RD / Route Targets / labels.
    let vpn = build_vpn(cfg)?;
    if !vpn.vrfs.is_empty() && !bgp.neighbor.iter().any(|n| n.vpnv4) {
        warn!("vrfs are configured for VPNv4 but no bgp neighbor has `vpnv4 = true`; no peer will carry VPN routes");
    }
    Ok(bgp::BgpConfig {
        local_as: bgp.local_as,
        router_id,
        hold_time,
        fast_external_failover: bgp.fast_external_failover,
        peers,
        originate,
        next_hop6,
        cluster_id,
        communities,
        large_communities,
        ext_communities,
        confederation_id: bgp.confederation_id,
        confederation_members: bgp.confederation_members.clone(),
        max_paths: bgp.multipath.unwrap_or(1).max(1),
        aggregates,
        roas,
        rpki_reject_invalid: bgp.rpki_reject_invalid,
        vrf_table,
        vrf_device,
        evpn,
        flowspec,
        srpolicy_originate,
        link_state_originate,
        vpn,
    })
}

/// Resolve the VRFs' VPNv4 settings ([`bgp_vpn::build_vpn_config`]) and check each
/// `vpn-export` source protocol here too, so `wren check` refuses a bad one rather
/// than the running engine merely logging it.
fn build_vpn(cfg: &wren_config::Config) -> Result<bgp_vpn::VpnConfig> {
    for v in &cfg.vrfs {
        for name in &v.vpn_export {
            match protocol_from_name(name) {
                None => anyhow::bail!(
                    "vrf {:?}: vpn-export {name:?} is not a known protocol",
                    v.name
                ),
                Some(Protocol::Bgp) => anyhow::bail!(
                    "vrf {:?}: vpn-export cannot name bgp (BGP routes in a VRF are not re-exported to VPNv4)",
                    v.name
                ),
                Some(_) => {}
            }
        }
    }
    bgp_vpn::build_vpn_config(&cfg.vrfs)
}

/// Register one redistribution target per VRF that exports to VPNv4, each scoped to
/// the VRF's table, and forward what the router sends each of them into `merged`,
/// tagged with that table. A target the router cannot build (it should not: the
/// sources were validated with the BGP config) is logged and skipped.
fn register_vpn_export_targets(
    cfg: &wren_config::Config,
    vpn: &bgp_vpn::VpnConfig,
    by_name: &std::collections::HashMap<String, Filter>,
    registry: &tokio::sync::watch::Sender<router::RedistTargets>,
    merged: &mpsc::Sender<(u32, router::Redistribution)>,
) {
    for vrf in vpn.vrfs.iter().filter(|v| v.exports()) {
        let Some(def) = cfg.vrfs.iter().find(|d| d.name == vrf.name) else {
            continue;
        };
        let (tx, mut rx) = mpsc::channel(REDIST_QUEUE);
        let target =
            match build_redist_target(Protocol::Bgp, &def.vpn_export, None, by_name, vrf.table, tx)
            {
                Ok(Some(target)) => target,
                Ok(None) => continue,
                Err(e) => {
                    error!(vrf = %vrf.name, error = %e, "VPNv4 export not configured");
                    continue;
                }
            };
        // Registered once, for the life of the process (BGP is not restarted on
        // SIGHUP), so the key may be leaked.
        let key: &'static str = Box::leak(format!("bgp-vpn:{}", vrf.name).into_boxed_str());
        info!(vrf = %vrf.name, label = ?vrf.label, sources = target.sources.len(), "VPNv4 export active");
        registry.send_modify(|targets| {
            targets.insert(key, target);
        });
        let (table, merged) = (vrf.table, merged.clone());
        tokio::spawn(async move {
            while let Some(r) = rx.recv().await {
                if merged.send((table, r)).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// Resolve one `[[bgp.srpolicy]]` into an SR Policy NLRI plus its Tunnel
/// Encapsulation contents (RFC 9256). A segment / binding-SID that parses as an
/// IPv6 address is an SRv6 SID; a bare integer is an MPLS label.
fn build_srpolicy(
    p: &wren_config::BgpSrPolicy,
) -> Result<(
    wren_bgp::sr_policy::SrPolicyNlri,
    wren_bgp::sr_policy::SrPolicyEncoding,
)> {
    use wren_bgp::sr_policy::{BindingSid, Segment, SegmentList, SrPolicyEncoding, SrPolicyNlri};
    let endpoint: std::net::IpAddr = p.endpoint.parse().with_context(|| {
        format!(
            "bgp srpolicy endpoint {:?} must be an IP address",
            p.endpoint
        )
    })?;
    let nlri = SrPolicyNlri {
        color: p.color,
        endpoint,
        distinguisher: p.distinguisher.unwrap_or(1),
    };
    let binding_sid = match &p.binding_sid {
        Some(s) => parse_sid_or_label(s)
            .with_context(|| format!("bgp srpolicy binding-sid {s:?}"))
            .map(|seg| match seg {
                Segment::Srv6Sid { sid, .. } => BindingSid::Srv6Sid(sid),
                Segment::MplsLabel(l) => BindingSid::MplsLabel(l),
            })?,
        None => BindingSid::None,
    };
    let mut segments = Vec::with_capacity(p.segment_list.len());
    for s in &p.segment_list {
        segments
            .push(parse_sid_or_label(s).with_context(|| format!("bgp srpolicy segment {s:?}"))?);
    }
    let encoding = SrPolicyEncoding {
        preference: p.preference,
        binding_sid,
        priority: p.priority,
        policy_name: p.name.clone(),
        segment_lists: if segments.is_empty() {
            vec![]
        } else {
            vec![SegmentList {
                weight: p.weight,
                segments,
            }]
        },
    };
    Ok((nlri, encoding))
}

/// Parse an SR Policy segment / binding SID: an IPv6 address is an SRv6 SID; a bare
/// integer is an MPLS label (RFC 9256).
fn parse_sid_or_label(s: &str) -> Result<wren_bgp::sr_policy::Segment> {
    use wren_bgp::sr_policy::Segment;
    if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        return Ok(Segment::Srv6Sid {
            sid: v6.octets(),
            behavior: None,
            structure: None,
        });
    }
    if let Ok(label) = s.parse::<u32>() {
        return Ok(Segment::MplsLabel(label));
    }
    anyhow::bail!("{s:?} is neither an IPv6 SRv6 SID nor an MPLS label")
}

/// Resolve one static `[[bgp.link-state]]` object into a BGP-LS NLRI plus its
/// attribute (RFC 7752): a Node, Link or Prefix with the given descriptors and
/// attributes. Node identity uses the OSPF 4-octet IGP Router-ID.
fn build_link_state(
    o: &wren_config::BgpLinkState,
) -> Result<(
    wren_bgp::link_state::LinkStateNlri,
    wren_bgp::link_state::BgpLsAttribute,
)> {
    use wren_bgp::link_state::{
        BgpLsAttribute, LinkStateNlri, LsObjectKind, LsTlv, ATTR_ADMIN_GROUP, ATTR_IGP_METRIC,
        ATTR_NODE_NAME, SUBTLV_AUTONOMOUS_SYSTEM, SUBTLV_IGP_ROUTER_ID, TLV_IP_REACHABILITY,
        TLV_LOCAL_NODE_DESCRIPTORS, TLV_REMOTE_NODE_DESCRIPTORS,
    };
    // The IGP the object is attributed to (RFC 7752 §3.2 Protocol-IDs).
    let protocol = match o.protocol.as_deref().unwrap_or("ospf") {
        "isis-l1" => 1,
        "isis-l2" => 2,
        "ospf" | "ospfv2" => 3,
        "direct" => 4,
        "static" => 5,
        "ospfv3" => 6,
        other => anyhow::bail!("bgp link-state protocol {other:?} is unknown"),
    };
    let router_id: Ipv4Addr = o.router_id.parse().with_context(|| {
        format!(
            "bgp link-state router-id {:?} must be a dotted quad",
            o.router_id
        )
    })?;
    // Build a Node Descriptors TLV (256 local / 257 remote) from an IGP Router-ID and
    // optional AS.
    let node_descriptors = |rid: Ipv4Addr, as_num: Option<u32>, typ: u16| -> LsTlv {
        let mut sub = Vec::new();
        if let Some(asn) = as_num {
            LsTlv {
                typ: SUBTLV_AUTONOMOUS_SYSTEM,
                value: asn.to_be_bytes().to_vec(),
            }
            .encode(&mut sub);
        }
        LsTlv {
            typ: SUBTLV_IGP_ROUTER_ID,
            value: rid.octets().to_vec(),
        }
        .encode(&mut sub);
        LsTlv { typ, value: sub }
    };

    let mut descriptors = vec![node_descriptors(
        router_id,
        o.autonomous_system,
        TLV_LOCAL_NODE_DESCRIPTORS,
    )];
    let kind = match o.kind.as_str() {
        "node" => LsObjectKind::Node,
        "link" => {
            let remote: Ipv4Addr = o
                .remote_router_id
                .as_deref()
                .context("bgp link-state link needs a `remote-router-id`")?
                .parse()
                .context("bgp link-state remote-router-id must be a dotted quad")?;
            descriptors.push(node_descriptors(remote, None, TLV_REMOTE_NODE_DESCRIPTORS));
            // Link descriptors: IPv4 interface (259) / neighbor (260) addresses.
            if let Some(a) = &o.local_interface {
                let ip: Ipv4Addr = a.parse().context("bgp link-state local-interface")?;
                descriptors.push(LsTlv {
                    typ: 259,
                    value: ip.octets().to_vec(),
                });
            }
            if let Some(a) = &o.remote_interface {
                let ip: Ipv4Addr = a.parse().context("bgp link-state remote-interface")?;
                descriptors.push(LsTlv {
                    typ: 260,
                    value: ip.octets().to_vec(),
                });
            }
            LsObjectKind::Link
        }
        "prefix" | "ipv4-prefix" => {
            let p: wren_core::Prefix = o
                .prefix
                .as_deref()
                .context("bgp link-state prefix needs a `prefix`")?
                .parse()
                .context("bgp link-state prefix must be addr/len")?;
            // IP Reachability (265): prefix-length then the significant prefix octets.
            let octet_len = p.len().div_ceil(8) as usize;
            let bytes: Vec<u8> = match p.addr() {
                std::net::IpAddr::V4(a) => a.octets()[..octet_len].to_vec(),
                std::net::IpAddr::V6(a) => a.octets()[..octet_len].to_vec(),
            };
            let mut value = vec![p.len()];
            value.extend_from_slice(&bytes);
            descriptors.push(LsTlv {
                typ: TLV_IP_REACHABILITY,
                value,
            });
            if p.addr().is_ipv6() {
                LsObjectKind::Ipv6Prefix
            } else {
                LsObjectKind::Ipv4Prefix
            }
        }
        other => anyhow::bail!("bgp link-state type {other:?} must be node, link or prefix"),
    };

    // The attribute TLVs relevant to the object.
    let mut tlvs = Vec::new();
    if let Some(name) = &o.name {
        tlvs.push(LsTlv {
            typ: ATTR_NODE_NAME,
            value: name.as_bytes().to_vec(),
        });
    }
    if let Some(m) = o.igp_metric {
        // 3-octet IGP metric (RFC 7752 §3.3.2.3).
        tlvs.push(LsTlv {
            typ: ATTR_IGP_METRIC,
            value: m.to_be_bytes()[1..4].to_vec(),
        });
    }
    if let Some(ag) = o.admin_group {
        tlvs.push(LsTlv {
            typ: ATTR_ADMIN_GROUP,
            value: ag.to_be_bytes().to_vec(),
        });
    }

    let nlri = LinkStateNlri {
        kind,
        protocol,
        identifier: 0,
        descriptors,
    };
    Ok((nlri, BgpLsAttribute::new(tlvs)))
}

/// Resolve `[bgp.evpn]` into a [`bgp::EvpnConfig`]: parse the VTEP IP, and for each
/// instance the Route Distinguisher (defaulting to `router-id:evi`), the import and
/// export Route Targets (defaulting both to the auto-derived `rt:<local-as>:<vni>`
/// when neither is set, RFC 7432 §7.10.1), and the static MACs to advertise.
fn build_evpn_config(
    e: &wren_config::BgpEvpn,
    local_as: u32,
    router_id: Ipv4Addr,
) -> Result<bgp::EvpnConfig> {
    let vtep_ip: IpAddr = e
        .vtep_ip
        .parse()
        .with_context(|| format!("bgp evpn vtep-ip {:?} must be an IP address", e.vtep_ip))?;
    // The auto-derived Route Target is a 2-octet-AS community, so an AS above 65535
    // cannot be represented — warn where a default RT would be relied on.
    if local_as > u16::MAX as u32
        && e.instance
            .iter()
            .any(|i| i.rt_import.is_empty() && i.rt_export.is_empty())
    {
        warn!(
            "bgp local-as {local_as} exceeds 65535; the auto-derived 2-octet EVPN Route Target truncates it — set explicit rt-import/rt-export"
        );
    }
    let mut instances = Vec::with_capacity(e.instance.len());
    for inst in &e.instance {
        let rd = match &inst.rd {
            Some(s) => parse_rd(s).with_context(|| {
                format!(
                    "bgp evpn instance {} rd {s:?} must be ip:value or asn:value",
                    inst.evi
                )
            })?,
            None => wren_bgp::evpn::Rd::from_ip(router_id, inst.evi),
        };
        let mut rt_import = Vec::with_capacity(inst.rt_import.len());
        for s in &inst.rt_import {
            rt_import.push(
                wren_bgp::ext_community::parse_ext_community(s).with_context(|| {
                    format!(
                        "bgp evpn instance {} rt-import {s:?} must be rt:asn:value",
                        inst.evi
                    )
                })?,
            );
        }
        let mut rt_export = Vec::with_capacity(inst.rt_export.len());
        for s in &inst.rt_export {
            rt_export.push(
                wren_bgp::ext_community::parse_ext_community(s).with_context(|| {
                    format!(
                        "bgp evpn instance {} rt-export {s:?} must be rt:asn:value",
                        inst.evi
                    )
                })?,
            );
        }
        // Default BOTH directions to the auto-derived rt:<local-as>:<vni> only when
        // neither was set (RFC 7432 §7.10.1).
        if rt_import.is_empty() && rt_export.is_empty() {
            let auto = wren_bgp::evpn_rib::auto_route_target(local_as as u16, inst.vni);
            rt_import.push(auto);
            rt_export.push(auto);
        }
        let mut macs = Vec::with_capacity(inst.advertise_mac.len());
        for s in &inst.advertise_mac {
            macs.push(
                parse_mac_ip(s)
                    .with_context(|| format!("bgp evpn instance {} advertise-mac", inst.evi))?,
            );
        }
        instances.push(bgp::EvpnInstanceCfg {
            evi: inst.evi,
            vni: inst.vni,
            rd,
            rt_import,
            rt_export,
            macs,
        });
    }
    // The tenant IP-VRFs (RFC 9136). Same RD/RT resolution as an instance, but keyed
    // on the L3 VNI — an IP-VRF's Route Targets are its own, so the auto-derived
    // fallback must use `l3-vni`, never an instance's L2 VNI.
    let mut ip_vrfs = Vec::with_capacity(e.ip_vrf.len());
    for v in &e.ip_vrf {
        let rd = match &v.rd {
            Some(s) => parse_rd(s).with_context(|| {
                format!(
                    "bgp evpn ip-vrf {} rd {s:?} must be ip:value or asn:value",
                    v.name
                )
            })?,
            // An EVI derives its RD from the 16-bit `evi`; an IP-VRF has no such
            // field, so the L3 VNI supplies the assigned number — truncated to the
            // 2 octets the type-1 RD allows, which is why an explicit `rd` is the
            // right answer for a VNI above 65535.
            None => wren_bgp::evpn::Rd::from_ip(router_id, v.l3_vni as u16),
        };
        let mut rt_import = Vec::with_capacity(v.rt_import.len());
        for s in &v.rt_import {
            rt_import.push(
                wren_bgp::ext_community::parse_ext_community(s)
                    .with_context(|| format!("bgp evpn ip-vrf {} rt-import {s:?}", v.name))?,
            );
        }
        let mut rt_export = Vec::with_capacity(v.rt_export.len());
        for s in &v.rt_export {
            rt_export.push(
                wren_bgp::ext_community::parse_ext_community(s)
                    .with_context(|| format!("bgp evpn ip-vrf {} rt-export {s:?}", v.name))?,
            );
        }
        if rt_import.is_empty() && rt_export.is_empty() {
            let auto = wren_bgp::evpn_rib::auto_route_target(local_as as u16, v.l3_vni);
            rt_import.push(auto);
            rt_export.push(auto);
        }
        let mut prefixes = Vec::with_capacity(v.advertise_prefix.len());
        for p in &v.advertise_prefix {
            prefixes.push(p.parse().with_context(|| {
                format!(
                    "bgp evpn ip-vrf {} advertise-prefix {p:?} must be addr/len",
                    v.name
                )
            })?);
        }
        let router_mac = match &v.router_mac {
            Some(s) => Some(
                parse_mac(s).with_context(|| format!("bgp evpn ip-vrf {} router-mac", v.name))?,
            ),
            // RFC 9136 §4.4.1 requires the Router's MAC "if the route is associated
            // with an Ethernet NVO tunnel" — a VXLAN receiver has no other source
            // for the inner destination MAC and would blackhole every routed packet,
            // so refuse to advertise rather than advertise a hole. Under SRv6 the
            // End.DT4/DT6 SID decapsulates straight to an IP lookup, and there is no
            // inner Ethernet header to address.
            None if !v.advertise_prefix.is_empty() && e.srv6_locator.is_none() => anyhow::bail!(
                "bgp evpn ip-vrf {}: advertise-prefix needs router-mac \
                 (a VXLAN peer cannot route toward us without it)",
                v.name
            ),
            None => None,
        };
        ip_vrfs.push(bgp::IpVrfCfg {
            name: v.name.clone(),
            l3_vni: v.l3_vni,
            rd,
            rt_import,
            rt_export,
            prefixes,
            router_mac,
        });
    }

    // Optional SRv6 locator (RFC 9252): "addr/len", byte-aligned, length 8..=96.
    let srv6_locator = match &e.srv6_locator {
        None => None,
        Some(s) => {
            let (addr_s, len_s) = s
                .split_once('/')
                .with_context(|| format!("bgp evpn srv6-locator {s:?} must be addr/len"))?;
            let addr: std::net::Ipv6Addr = addr_s.parse().with_context(|| {
                format!("bgp evpn srv6-locator {s:?} address must be an IPv6 address")
            })?;
            let len: u8 = len_s
                .parse()
                .with_context(|| format!("bgp evpn srv6-locator {s:?} length must be a number"))?;
            if len % 8 != 0 || !(8..=96).contains(&len) {
                anyhow::bail!(
                    "bgp evpn srv6-locator {s:?}: must be a byte-aligned IPv6 prefix with length 8..=96"
                );
            }
            Some((addr, len))
        }
    };
    // Multihomed Ethernet Segments (RFC 7432 §8), checked against the instances.
    let segments = bgp::resolve_segments(&e.segment, &instances)?;
    Ok(bgp::EvpnConfig {
        vtep_ip,
        srv6_locator,
        instances,
        ip_vrfs,
        segments,
        // The type-1 RD of the Ethernet Segment and per-ES A-D routes (RFC 7432
        // §8.1.1, §8.2.1): this PE's router ID and a value no EVI derives its own RD
        // from unless it is configured with `evi = 0`.
        es_rd: wren_bgp::evpn::Rd::from_ip(router_id, 0),
    })
}

/// Resolve `[bgp.flowspec]` into a [`bgp::FlowSpecConfig`]: for each rule, assemble
/// the match components (dest/source prefix, protocol, ports) into a FlowSpec NLRI
/// and parse its traffic-filtering action (RFC 8955 §4 + §7). A rule with no match
/// component is rejected — it would match all traffic. IPv4 (AFI 1) only for now.
fn build_flowspec_config(f: &wren_config::BgpFlowSpec) -> Result<bgp::FlowSpecConfig> {
    use wren_bgp::flowspec::{Component, FlowSpec};
    use wren_bgp::flowspec_rib::FlowSpecNlri;

    let mut rules = Vec::with_capacity(f.rule.len());
    for (i, r) in f.rule.iter().enumerate() {
        let mut components = Vec::new();
        if let Some(d) = &r.dest {
            let p: wren_core::Prefix = d
                .parse()
                .with_context(|| format!("bgp flowspec rule {i} dest {d:?} must be addr/len"))?;
            if !p.is_ipv4() {
                anyhow::bail!(
                    "bgp flowspec rule {i} dest {d:?}: only IPv4 flow rules are supported"
                );
            }
            components.push(Component::DestPrefix(p));
        }
        if let Some(s) = &r.source {
            let p: wren_core::Prefix = s
                .parse()
                .with_context(|| format!("bgp flowspec rule {i} source {s:?} must be addr/len"))?;
            if !p.is_ipv4() {
                anyhow::bail!(
                    "bgp flowspec rule {i} source {s:?}: only IPv4 flow rules are supported"
                );
            }
            components.push(Component::SrcPrefix(p));
        }
        if !r.protocol.is_empty() {
            components.push(Component::IpProto(flowspec_num_ops(&r.protocol)));
        }
        if !r.port.is_empty() {
            components.push(Component::Port(flowspec_num_ops(&r.port)));
        }
        if !r.dest_port.is_empty() {
            components.push(Component::DestPort(flowspec_num_ops(&r.dest_port)));
        }
        if !r.source_port.is_empty() {
            components.push(Component::SrcPort(flowspec_num_ops(&r.source_port)));
        }
        if components.is_empty() {
            anyhow::bail!(
                "bgp flowspec rule {i} has no match component; it would match all traffic"
            );
        }
        let action = parse_flowspec_action(r.action.as_deref())
            .with_context(|| format!("bgp flowspec rule {i} action"))?;
        rules.push(bgp::FlowSpecRuleCfg {
            nlri: FlowSpecNlri::v4(FlowSpec { components }),
            action,
        });
    }
    Ok(bgp::FlowSpecConfig { rules })
}

/// A list of port/protocol values as OR-joined `= value` FlowSpec numeric ops.
fn flowspec_num_ops(values: &[u16]) -> Vec<wren_bgp::flowspec::NumOp> {
    values
        .iter()
        .map(|&v| wren_bgp::flowspec::NumOp::eq(v as u64))
        .collect()
}

/// Parse a FlowSpec action string (RFC 8955 §7): `"discard"` / `"drop"`,
/// `"rate-limit:<bytes-per-second>"` (a float; `0` is discard) or `"mark:<dscp>"`.
/// `None` defaults to discard.
fn parse_flowspec_action(s: Option<&str>) -> Result<wren_bgp::flowspec::Action> {
    use wren_bgp::flowspec::Action;
    let s = s.unwrap_or("discard").trim();
    if s.eq_ignore_ascii_case("discard") || s.eq_ignore_ascii_case("drop") {
        return Ok(Action::DISCARD);
    }
    if let Some(rate) = s.strip_prefix("rate-limit:") {
        let bytes: f32 = rate
            .trim()
            .parse()
            .with_context(|| format!("rate-limit rate {rate:?} must be a number (bytes/s)"))?;
        return Ok(Action::RateLimit(bytes));
    }
    if let Some(dscp) = s.strip_prefix("mark:") {
        let d: u8 = dscp
            .trim()
            .parse()
            .with_context(|| format!("mark dscp {dscp:?} must be a number 0..=63"))?;
        if d > 63 {
            anyhow::bail!("mark dscp {d} must be 0..=63");
        }
        return Ok(Action::Marking(d));
    }
    anyhow::bail!("unknown action {s:?}; expected discard | rate-limit:<bytes/s> | mark:<dscp>")
}

/// Parse an EVPN Route Distinguisher: `ip:value` (a type-1 `router-id:value` RD) or
/// `asn:value` (a type-0 2-octet-AS RD), per RFC 4364 §4.2.
fn parse_rd(s: &str) -> Result<wren_bgp::evpn::Rd> {
    let (admin, value) = s
        .split_once(':')
        .context("expected ip:value or asn:value")?;
    if let Ok(ip) = admin.parse::<Ipv4Addr>() {
        let v: u16 = value
            .parse()
            .context("rd value must be a 16-bit number for an ip:value rd")?;
        return Ok(wren_bgp::evpn::Rd::from_ip(ip, v));
    }
    let asn: u16 = admin
        .parse()
        .context("rd admin must be an IPv4 address or a 16-bit AS")?;
    let v: u32 = value
        .parse()
        .context("rd value must be a 32-bit number for an asn:value rd")?;
    Ok(wren_bgp::evpn::Rd::from_as2(asn, v))
}

/// Parse an EVPN `advertise-mac` entry: `aa:bb:cc:dd:ee:ff` or
/// `aa:bb:cc:dd:ee:ff/10.0.0.5` (the optional IP feeds remote ARP/ND suppression).
fn parse_mac_ip(s: &str) -> Result<([u8; 6], Option<IpAddr>)> {
    let (mac_str, ip) = match s.split_once('/') {
        Some((m, i)) => (
            m,
            Some(
                i.parse::<IpAddr>()
                    .with_context(|| format!("mac ip {i:?} must be an IP address"))?,
            ),
        ),
        None => (s, None),
    };
    Ok((parse_mac(mac_str)?, ip))
}

/// Parse a bare MAC address, `aa:bb:cc:dd:ee:ff`.
fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        anyhow::bail!("mac {s:?} must be six colon-separated hex octets");
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16)
            .with_context(|| format!("mac octet {p:?} must be a hex byte"))?;
    }
    Ok(mac)
}

/// Build a protocol's redistribution target from its `redistribute` list (the RIB
/// source protocols whose routes it re-originates) and an optional export filter.
/// Returns `None` when no source protocols are configured. The consuming protocol
/// is rejected from its own source set so it never redistributes its own routes
/// (a loop). `table` is the one the protocol runs in; it hears of no other.
fn build_redist_target(
    protocol: Protocol,
    redistribute: &[String],
    export_filter: Option<&str>,
    by_name: &std::collections::HashMap<String, Filter>,
    table: u32,
    tx: mpsc::Sender<router::Redistribution>,
) -> Result<Option<router::RedistTarget>> {
    let mut sources = HashSet::new();
    for name in redistribute {
        let source = protocol_from_name(name).with_context(|| {
            format!(
                "{} redistribute {name:?} is not a known protocol",
                protocol.name()
            )
        })?;
        if source == protocol {
            anyhow::bail!("{} cannot redistribute its own routes", protocol.name());
        }
        sources.insert(source);
    }
    if sources.is_empty() {
        return Ok(None);
    }
    let filter = match export_filter {
        Some(name) => Some(named_filter(by_name, name, "export")?),
        None => None,
    };
    Ok(Some(router::RedistTarget {
        protocol,
        sources,
        filter,
        table,
        tx,
    }))
}

/// Open the redistribution channel of a starting engine generation and, when `target`
/// builds a redistribution target on it, register that with the router under `key`.
/// Returns the engine's receiving end and what to park with the generation: the sender
/// end (so the channel stays open) and the registration guard, which removes the target
/// from the router again when the generation is stopped.
#[cfg(any(
    feature = "ospf",
    feature = "ospf3",
    feature = "rip",
    feature = "babel",
    feature = "isis"
))]
fn open_redist(
    registry: &tokio::sync::watch::Sender<router::RedistTargets>,
    key: &'static str,
    target: impl FnOnce(mpsc::Sender<router::Redistribution>) -> Result<Option<router::RedistTarget>>,
) -> (mpsc::Receiver<router::Redistribution>, Vec<reload::Parked>) {
    let (tx, rx) = mpsc::channel(REDIST_QUEUE);
    let mut parked: Vec<reload::Parked> = vec![Box::new(tx.clone())];
    match target(tx) {
        Ok(Some(target)) => {
            info!(
                protocol = key,
                sources = target.sources.len(),
                "redistribution active"
            );
            parked.push(reload::publish_keyed(registry, key, target));
        }
        Ok(None) => {}
        Err(e) => error!(protocol = key, error = %e, "redistribution not configured"),
    }
    (rx, parked)
}

/// OSPFv3's redistribution target: `redistribute-static` makes it follow the router's
/// best static routes, so a reload that adds or removes one is advertised or withdrawn
/// without restarting the engine.
#[cfg(feature = "ospf3")]
fn ospf3_redist_target(
    ospf3: &wren_config::Ospf3,
    tx: mpsc::Sender<router::Redistribution>,
) -> Option<router::RedistTarget> {
    ospf3.redistribute_static.then(|| router::RedistTarget {
        protocol: Protocol::Ospf,
        sources: HashSet::from([Protocol::Static]),
        filter: None,
        table: wren_core::RT_TABLE_MAIN,
        tx,
    })
}

/// The named filters of a configuration a reload starts `protocol`'s engine from, or
/// `None` (logged) when they do not compile.
#[cfg(any(feature = "ospf", feature = "rip", feature = "babel", feature = "isis"))]
fn reload_filters(
    cfg: &wren_config::Config,
    protocol: &str,
) -> Option<std::collections::HashMap<String, Filter>> {
    match compile_named_filters(cfg) {
        Ok(by_name) => Some(by_name),
        Err(e) => {
            error!(protocol, error = %e, "hot-reload filters invalid; not started");
            None
        }
    }
}

/// Resolve the `[multicast]` config into the IGMP runner's [`igmp::QuerierConfig`],
/// sorting the interfaces by role (querier / proxy upstream / proxy downstream).
/// RFC 4605 allows a single upstream interface, so more than one is rejected.
#[cfg(feature = "igmp")]
fn build_querier_config(mc: &wren_config::Multicast) -> Result<igmp::QuerierConfig> {
    use wren_config::MulticastRole;
    let mut querier_interfaces = Vec::new();
    let mut downstream = Vec::new();
    let mut upstream = None;
    for i in &mc.interfaces {
        match i.role {
            MulticastRole::Querier => querier_interfaces.push(i.name.clone()),
            MulticastRole::Downstream => downstream.push(i.name.clone()),
            MulticastRole::Upstream => {
                if upstream.replace(i.name.clone()).is_some() {
                    anyhow::bail!("multicast: only one upstream interface is supported (RFC 4605)");
                }
            }
        }
    }
    if querier_interfaces.is_empty() && downstream.is_empty() && upstream.is_none() {
        anyhow::bail!("[multicast] is enabled but no interfaces are configured");
    }
    Ok(igmp::QuerierConfig {
        querier_interfaces,
        upstream,
        downstream,
        robustness: mc.robustness.unwrap_or(2),
        query_interval: std::time::Duration::from_secs(mc.query_interval.unwrap_or(125) as u64),
        query_response_interval: std::time::Duration::from_secs(
            mc.query_response_interval.unwrap_or(10) as u64,
        ),
        igmp_version: mc.igmp_version.unwrap_or(3),
        // Wired by the caller when PIM-SM is enabled (see the multicast spawn block).
        pim_feed: None,
    })
}

/// Resolve the `[multicast.pim]` config into the PIM-SM runner's [`pim::PimConfig`].
/// The RP address is required; the interfaces default to every multicast interface if
/// none are listed explicitly.
#[cfg(feature = "pim")]
fn build_pim_config(mc: &wren_config::Multicast) -> Result<pim::PimConfig> {
    let p = mc
        .pim
        .as_ref()
        .filter(|p| p.enabled)
        .ok_or_else(|| anyhow::anyhow!("[multicast.pim] not enabled"))?;
    let rp = p
        .rp_address
        .ok_or_else(|| anyhow::anyhow!("[multicast.pim] requires rp-address (static RP)"))?;
    let interfaces = if p.interfaces.is_empty() {
        mc.interfaces.iter().map(|i| i.name.clone()).collect()
    } else {
        p.interfaces.clone()
    };
    if interfaces.is_empty() {
        anyhow::bail!("[multicast.pim] has no interfaces");
    }
    Ok(pim::PimConfig {
        interfaces,
        rp,
        hello_interval: std::time::Duration::from_secs(
            p.hello_interval
                .unwrap_or(wren_pim::DEFAULT_HELLO_PERIOD_SECS) as u64,
        ),
    })
}

/// Resolve the textual `[babel]` config into the runner's [`babel::BabelConfig`],
/// deriving the 8-octet Router-ID from `[babel]` or the top-level `router-id` and
/// parsing the originated networks.
#[cfg(feature = "babel")]
fn build_babel_config(
    cfg: &wren_config::Config,
    babel: &wren_config::Babel,
) -> Result<babel::BabelConfig> {
    let router_id_v4: Ipv4Addr = babel
        .router_id
        .as_deref()
        .or(cfg.router_id.as_deref())
        .context("Babel needs a `router-id` (in [babel] or top-level)")?
        .parse()
        .context("babel router-id must be an IPv4 dotted quad")?;

    let mut originate = Vec::with_capacity(babel.network.len());
    for net in &babel.network {
        originate.push(
            net.parse()
                .with_context(|| format!("babel network {net:?} must be addr/len"))?,
        );
    }

    let vrf_table = match &babel.vrf {
        Some(name) => cfg
            .vrf_table(name)
            .with_context(|| format!("babel references unknown vrf {name:?}"))?,
        None => wren_core::RT_TABLE_MAIN,
    };
    let limit = |key: &str, value: Option<u32>, default: usize| match value {
        Some(0) => anyhow::bail!("babel {key} must be at least 1"),
        Some(n) => Ok(n as usize),
        None => Ok(default),
    };
    let defaults = wren_babel::Limits::default();
    let limits = wren_babel::Limits {
        neighbours: limit("max-neighbors", babel.max_neighbors, defaults.neighbours)?,
        routes: limit("max-routes", babel.max_routes, defaults.routes)?,
        routes_per_neighbour: limit(
            "max-routes-per-neighbor",
            babel.max_routes_per_neighbor,
            defaults.routes_per_neighbour,
        )?,
    };
    let mut interfaces = babel.interfaces.clone();
    let mut rxcosts = std::collections::BTreeMap::new();
    let mut names = std::collections::BTreeSet::new();
    for entry in &babel.interface {
        let name = &entry.name;
        if !names.insert(name) {
            anyhow::bail!("babel interface {name:?} has more than one [[babel.interface]] entry");
        }
        if !interfaces.contains(name) {
            interfaces.push(name.clone());
        }
        match entry.rxcost {
            Some(0 | wren_babel::METRIC_INFINITY) => {
                anyhow::bail!("babel rxcost of interface {name:?} must be 1 to 65534")
            }
            Some(rxcost) => _ = rxcosts.insert(name.clone(), rxcost),
            None => {}
        }
    }
    Ok(babel::BabelConfig {
        limits,
        router_id: babel::router_id_from_ipv4(router_id_v4),
        interfaces,
        rxcosts,
        originate,
        redistribute_metric: babel.redistribute_metric.unwrap_or(0),
        bfd: babel.bfd,
        vrf_table,
    })
}

/// Compile every `[[filter]]` definition into a [`wren_filter::Filter`], keyed by
/// name. An empty name or an unparsable pattern/action is a hard error.
fn compile_named_filters(
    cfg: &wren_config::Config,
) -> Result<std::collections::HashMap<String, Filter>> {
    let mut by_name = std::collections::HashMap::new();
    for def in &cfg.filters {
        if def.name.is_empty() {
            anyhow::bail!("a [[filter]] is missing its `name`");
        }
        let filter = compile_filter(def).with_context(|| format!("filter {:?}", def.name))?;
        by_name.insert(def.name.clone(), filter);
    }
    Ok(by_name)
}

/// Look up a named filter, erroring if it is not defined.
fn named_filter(
    by_name: &std::collections::HashMap<String, Filter>,
    name: &str,
    context: &str,
) -> Result<Filter> {
    by_name
        .get(name)
        .cloned()
        .with_context(|| format!("{context} references unknown filter {name:?}"))
}

/// Resolve the `[import]` table into the router's per-protocol import filters.
fn resolve_import_filters(
    cfg: &wren_config::Config,
    by_name: &std::collections::HashMap<String, Filter>,
) -> Result<router::ImportFilters> {
    let mut imports = router::ImportFilters::new();
    for (proto_name, filter_name) in &cfg.import {
        let protocol = protocol_from_name(proto_name)
            .with_context(|| format!("import key {proto_name:?} is not a known protocol"))?;
        let filter = named_filter(by_name, filter_name, "import")?;
        imports.insert(protocol, filter);
    }
    Ok(imports)
}

/// Resolve the `[export]` table into the FIB export filter (RIB → kernel), if any.
fn resolve_fib_export(
    cfg: &wren_config::Config,
    by_name: &std::collections::HashMap<String, Filter>,
) -> Result<Option<Filter>> {
    let Some(export) = cfg.export.as_ref() else {
        return Ok(None);
    };
    match export.kernel.as_deref() {
        Some(name) => Ok(Some(named_filter(by_name, name, "export.kernel")?)),
        None => Ok(None),
    }
}

/// Parse a list of community strings (`asn:value` or a well-known name) into
/// their 32-bit values, for a filter rule's `set-community`/`add-community`.
fn parse_communities(list: &[String]) -> Result<Vec<u32>> {
    list.iter()
        .map(|c| {
            wren_bgp::community::parse_community(c)
                .with_context(|| format!("community {c:?} must be asn:value or a well-known name"))
        })
        .collect()
}

/// Parse a list of large-community strings (`global:local1:local2`, RFC 8092) into
/// their triples, for `[bgp] large-community` or a filter's `*-large-community`.
fn parse_large_communities(list: &[String]) -> Result<Vec<(u32, u32, u32)>> {
    list.iter()
        .map(|c| {
            wren_bgp::large_community::parse_large_community(c)
                .with_context(|| format!("large community {c:?} must be global:local1:local2"))
        })
        .collect()
}

/// Parse a list of extended-community strings (`rt:asn:n`, `ro:asn:n`,
/// `rt:ipv4:n`, …; RFC 4360) into their raw 8-octet values, for
/// `[bgp] ext-community` or a filter's `*-ext-community`.
fn parse_ext_communities(list: &[String]) -> Result<Vec<[u8; 8]>> {
    list.iter()
        .map(|c| {
            wren_bgp::ext_community::parse_ext_community(c).with_context(|| {
                format!("ext community {c:?} must be rt:/ro: asn:n, an IPv4 form, or 0x<16 hex>")
            })
        })
        .collect()
}

/// Compile one [`wren_config::FilterDef`] into a [`wren_filter::Filter`].
fn compile_filter(def: &wren_config::FilterDef) -> Result<Filter> {
    let default = match def.default.as_deref() {
        None => Action::Accept,
        Some(s) => parse_action(s).map_err(|e| anyhow::anyhow!("default {e}"))?,
    };
    let mut rules = Vec::with_capacity(def.rule.len());
    for r in &def.rule {
        let prefix = if r.prefix.is_empty() {
            None
        } else {
            let mut patterns = Vec::with_capacity(r.prefix.len());
            for p in &r.prefix {
                patterns.push(
                    p.parse()
                        .map_err(|e| anyhow::anyhow!("prefix {p:?}: {e}"))?,
                );
            }
            Some(PrefixList(patterns))
        };
        let protocol = match &r.protocol {
            None => None,
            Some(name) => Some(
                protocol_from_name(name)
                    .with_context(|| format!("rule protocol {name:?} is unknown"))?,
            ),
        };
        let matcher = Match {
            prefix,
            protocol,
            metric_le: r.metric_le,
            metric_ge: r.metric_ge,
        };
        let set_communities = match &r.set_community {
            None => None,
            Some(list) => Some(parse_communities(list)?),
        };
        let add_communities = parse_communities(&r.add_community)?;
        let set_large_communities = match &r.set_large_community {
            None => None,
            Some(list) => Some(parse_large_communities(list)?),
        };
        let add_large_communities = parse_large_communities(&r.add_large_community)?;
        let set_ext_communities = match &r.set_ext_community {
            None => None,
            Some(list) => Some(parse_ext_communities(list)?),
        };
        let add_ext_communities = parse_ext_communities(&r.add_ext_community)?;
        // Refused here rather than at the first route that matches: a next hop
        // that is not an address is a typo, and finding out when traffic
        // silently keeps its old path is the expensive way to learn it.
        let set_next_hop = match &r.set_next_hop {
            None => None,
            Some(a) => Some(
                a.parse()
                    .map_err(|_| anyhow::anyhow!("set-next-hop {a:?} is not an IP address"))?,
            ),
        };
        let modify = Modify {
            set_metric: r.set_metric,
            set_next_hop,
            add_metric: r.add_metric,
            set_preference: r.set_preference,
            set_communities,
            add_communities,
            set_large_communities,
            add_large_communities,
            set_ext_communities,
            add_ext_communities,
        };
        let action = parse_action(&r.action).map_err(|e| anyhow::anyhow!("rule action {e}"))?;
        rules.push(Rule {
            matcher,
            modify,
            action,
        });
    }
    Ok(Filter { rules, default })
}

/// Map a protocol name (as in [`wren_core::Protocol::name`]) to the protocol.
fn protocol_from_name(name: &str) -> Option<Protocol> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "connected" => Protocol::Connected,
        "static" => Protocol::Static,
        "kernel" => Protocol::Kernel,
        "rip" => Protocol::Rip,
        "ospf" => Protocol::Ospf,
        "isis" => Protocol::Isis,
        "babel" => Protocol::Babel,
        "bgp" => Protocol::Bgp,
        _ => return None,
    })
}

/// Resolve the textual `[isis]` config into the runner's [`isis::IsisConfig`]:
/// the System ID (explicit or derived from the Router ID), the area, the level and
/// the interfaces with their network type.
#[cfg(feature = "isis")]
fn build_isis_config(
    cfg: &wren_config::Config,
    isis: &wren_config::Isis,
) -> Result<isis::IsisConfig> {
    let system_id = match isis.system_id.as_deref() {
        Some(s) => isis::parse_system_id(s)?,
        None => {
            let rid: Ipv4Addr = cfg
                .router_id
                .as_deref()
                .context("IS-IS needs a `system-id` (in [isis]) or a top-level `router-id`")?
                .parse()
                .context("router-id must be an IPv4 dotted quad")?;
            isis::system_id_from_router_id(rid)
        }
    };
    let area = match isis.area.as_deref() {
        Some(a) => isis::parse_area(a)?,
        None => isis::parse_area("49.0000").expect("default area is valid"),
    };
    let level = match isis.level.as_deref() {
        None | Some("l1l2") | Some("L1L2") => wren_isis::IsLevel::L1L2,
        Some("l1") | Some("L1") => wren_isis::IsLevel::L1,
        Some("l2") | Some("L2") => wren_isis::IsLevel::L2,
        Some(other) => anyhow::bail!("isis level {other:?} (expected \"l1\", \"l2\" or \"l1l2\")"),
    };
    let iface_type = match isis.network_type.as_deref() {
        None | Some("broadcast") => isis::IfaceType::Broadcast,
        Some("point-to-point") | Some("p2p") => isis::IfaceType::PointToPoint,
        Some(other) => anyhow::bail!(
            "isis network-type {other:?} (expected \"broadcast\" or \"point-to-point\")"
        ),
    };
    let interfaces = isis
        .interfaces
        .iter()
        .map(|name| isis::IsisIfaceCfg {
            name: name.clone(),
            iface_type,
        })
        .collect();

    let metric = isis.metric.unwrap_or(10);
    let vrf_table = match &isis.vrf {
        Some(name) => cfg
            .vrf_table(name)
            .with_context(|| format!("isis references unknown vrf {name:?}"))?,
        None => wren_core::RT_TABLE_MAIN,
    };
    Ok(isis::IsisConfig {
        system_id,
        area,
        level,
        priority: isis.priority.unwrap_or(64),
        metric,
        redistribute_metric: isis.redistribute_metric.unwrap_or(metric),
        hello_interval: isis.hello_interval.unwrap_or(10),
        holding_multiplier: 3,
        interfaces,
        leak_l2_to_l1: isis.l2_to_l1_leaking,
        bfd: isis.bfd,
        vrf_table,
        auth: build_isis_auth(isis)?,
    })
}

/// Resolve the `[isis]` authentication config into the runner's [`IsisAuth`]:
/// `"text"` is the cleartext password of ISO 10589 §9.8, `"hmac-sha256"` the
/// Generic Cryptographic Authentication of RFC 5310, which signs the encoded PDU
/// instead of putting the secret on the wire. The older `password` key stays valid
/// as a shorthand for `auth-type = "text"`.
#[cfg(feature = "isis")]
fn build_isis_auth(isis: &wren_config::Isis) -> Result<Option<wren_isis::auth::IsisAuth>> {
    use wren_isis::auth::IsisAuth;
    let key = |ty: &str| -> Result<Vec<u8>> {
        let key = isis
            .auth_key
            .as_deref()
            .or(isis.password.as_deref())
            .filter(|k| !k.is_empty())
            .with_context(|| format!("isis auth-type {ty:?} requires a non-empty auth-key"))?;
        Ok(key.as_bytes().to_vec())
    };
    match isis.auth_type.as_deref() {
        // Unset falls back to the older `password` key, so existing configs keep
        // working unchanged.
        None => Ok(isis
            .password
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(|p| IsisAuth::Cleartext(p.as_bytes().to_vec()))),
        Some("none") => Ok(None),
        Some("text") => Ok(Some(IsisAuth::Cleartext(key("text")?))),
        Some("hmac-md5") => Ok(Some(IsisAuth::HmacMd5 {
            key: key("hmac-md5")?,
        })),
        Some("hmac-sha256") => Ok(Some(IsisAuth::HmacSha256 {
            key: key("hmac-sha256")?,
            key_id: isis.auth_key_id.unwrap_or(1),
        })),
        Some(_) => {
            anyhow::bail!("unknown isis auth-type (want none, text, hmac-md5 or hmac-sha256)")
        }
    }
}

/// Resolve the `[[vrrp]]` definitions into the VRRP runner's instance configs,
/// parsing the virtual addresses and validating the VRID, priority and interval.
#[cfg(feature = "vrrp")]
fn build_vrrp_instances(cfg: &wren_config::Config) -> Result<Vec<vrrp::InstanceConfig>> {
    let mut out = Vec::new();
    for def in &cfg.vrrp {
        if def.vrid == 0 {
            anyhow::bail!("vrrp on {:?}: vrid must be 1–255", def.interface);
        }
        if def.priority == 0 {
            anyhow::bail!("vrrp vrid {}: priority must be 1–255", def.vrid);
        }
        if def.virtual_addresses.is_empty() {
            anyhow::bail!(
                "vrrp vrid {}: at least one virtual-address is required",
                def.vrid
            );
        }
        let mut addresses = Vec::new();
        for a in &def.virtual_addresses {
            let ip: std::net::IpAddr = a.parse().with_context(|| {
                format!(
                    "vrrp vrid {}: virtual-address {a:?} is not an IP address",
                    def.vrid
                )
            })?;
            addresses.push(ip);
        }
        // Every virtual address of one router must be of the same family.
        let ipv6 = addresses[0].is_ipv6();
        if addresses.iter().any(|a| a.is_ipv6() != ipv6) {
            anyhow::bail!(
                "vrrp vrid {}: virtual-addresses mix IPv4 and IPv6",
                def.vrid
            );
        }
        let prefix_len = def.prefix_length.unwrap_or(if ipv6 { 64 } else { 24 });
        // Round the interval to centiseconds, clamped to the 12-bit wire field.
        let advert_int_cs = (def.advert_interval_ms / 10).clamp(1, 0x0fff) as u16;
        // Where the address lives, defaulting to the link the election runs on.
        let address_interface = def
            .address_interface
            .clone()
            .unwrap_or_else(|| def.interface.clone());
        out.push(vrrp::InstanceConfig {
            interface: def.interface.clone(),
            address_interface,
            vrid: def.vrid,
            priority: def.priority,
            advert_int_cs,
            preempt: def.preempt,
            addresses,
            prefix_len,
            track_interfaces: def.track_interfaces.clone(),
            priority_decrement: def.priority_decrement,
        });
    }
    Ok(out)
}

/// The addresses VRRP moves between routers, with the interfaces they are put on. The
/// one of an address owner (priority 255) is its own and stays with it (RFC 5798 §1.3).
#[cfg(feature = "vrrp")]
fn managed_addresses(cfg: &wren_config::Config) -> Vec<(String, std::net::IpAddr)> {
    // An invalid section is reported where the engine is started; it moves nothing.
    build_vrrp_instances(cfg)
        .unwrap_or_default()
        .iter()
        .filter(|i| i.priority != u8::MAX)
        .flat_map(|i| {
            i.addresses
                .iter()
                .map(|addr| (i.address_interface.clone(), *addr))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "vrrp")]
    #[test]
    fn vrrp_manages_every_virtual_address_but_that_of_its_owner() {
        let cfg = wren_config::Config::from_toml(
            r#"
            [[vrrp]]
            interface = "eth0"
            vrid = 1
            virtual-address = ["10.0.0.100", "10.0.0.101"]
            [[vrrp]]
            interface = "eth0"
            address-interface = "eth1"
            vrid = 2
            virtual-address = ["2001:db8::100"]
            [[vrrp]]
            interface = "eth0"
            vrid = 3
            priority = 255
            virtual-address = ["10.0.0.1"]
            "#,
        )
        .expect("valid config");
        let managed = managed_addresses(&cfg);
        let shown: Vec<String> = managed.iter().map(|(n, a)| format!("{n} {a}")).collect();
        assert_eq!(
            shown,
            ["eth0 10.0.0.100", "eth0 10.0.0.101", "eth1 2001:db8::100"]
        );
    }

    #[cfg(feature = "babel")]
    #[test]
    fn babel_runs_on_the_listed_interfaces_and_those_with_an_entry() {
        let build = |entries: &str| {
            let toml = format!(
                "router-id = \"10.0.0.1\"\n[babel]\nenabled = true\n\
                 interfaces = [\"eth0\", \"eth1\"]\n{entries}"
            );
            let cfg = wren_config::Config::from_toml(&toml).unwrap();
            build_babel_config(&cfg, cfg.babel.as_ref().unwrap())
        };
        let entry =
            |name: &str, rest: &str| format!("[[babel.interface]]\nname = {name:?}\n{rest}\n");

        let built = build(&(entry("eth1", "rxcost = 96") + &entry("eth2", ""))).unwrap();
        assert_eq!(built.interfaces, ["eth0", "eth1", "eth2"]);
        assert_eq!(
            built.rxcosts,
            std::collections::BTreeMap::from([("eth1".to_string(), 96)])
        );

        for cost in [1, 65534] {
            assert!(build(&entry("eth1", &format!("rxcost = {cost}"))).is_ok());
        }
        for cost in [0, 65535] {
            let error = build(&entry("eth1", &format!("rxcost = {cost}")))
                .err()
                .unwrap();
            assert!(error.to_string().contains("rxcost"), "{error}");
        }
        let twice = entry("eth1", "rxcost = 96") + &entry("eth1", "rxcost = 200");
        assert!(build(&twice).is_err());
    }

    #[cfg(feature = "babel")]
    #[test]
    fn babel_limits_have_defaults_and_cannot_be_zero() {
        let limits = |keys: &str| {
            let toml = format!("router-id = \"10.0.0.1\"\n[babel]\nenabled = true\n{keys}");
            let cfg = wren_config::Config::from_toml(&toml).unwrap();
            build_babel_config(&cfg, cfg.babel.as_ref().unwrap()).map(|c| c.limits)
        };
        let defaults = wren_babel::Limits::default();
        assert_eq!(limits("").unwrap(), defaults);
        let set = wren_babel::Limits {
            routes_per_neighbour: 7,
            ..defaults
        };
        assert_eq!(limits("max-routes-per-neighbor = 7").unwrap(), set);
        for key in ["max-neighbors", "max-routes", "max-routes-per-neighbor"] {
            let error = limits(&format!("{key} = 0")).unwrap_err().to_string();
            assert!(error.contains(key), "{error}");
        }
    }

    #[cfg(feature = "isis")]
    #[test]
    fn a_new_isis_key_restarts_isis_and_the_section_never_shows_it() {
        let cfg = |key: &str| {
            wren_config::Config::from_toml(&format!(
                "[isis]\nenabled = true\nsystem-id = \"0000.0000.0001\"\n\
                 auth-type = \"hmac-sha256\"\nauth-key = \"{key}\"\n\
                 password = \"old-{key}\"\n"
            ))
            .expect("valid toml")
        };
        let (a, b) = (cfg("first-key"), cfg("second-key"));
        assert!(
            isis_sig(&a) != isis_sig(&b),
            "a key change must restart IS-IS"
        );
        assert!(isis_sig(&a) == isis_sig(&cfg("first-key")));
        let shown = format!("{:?} {:?}", a.isis, isis_sig(&a));
        assert!(!shown.contains("first-key"), "{shown}");
    }

    #[cfg(feature = "spb")]
    #[test]
    fn a_new_spb_key_restarts_spb_and_the_section_never_shows_it() {
        let cfg = |key: &str| {
            wren_config::Config::from_toml(&format!(
                "[spb]\nenabled = true\nsystem-id = \"0200.5e00.0001\"\n\
                 auth-type = \"hmac-sha256\"\nauth-key = \"{key}\"\n\
                 [[spb.interface]]\nname = \"eth1\"\n\
                 [[spb.bvid]]\nvid = 4051\nmode = \"spbm\"\nect = 1\n"
            ))
            .expect("valid toml")
        };
        let (a, b) = (cfg("first-key"), cfg("second-key"));
        assert!(spb_sig(&a) != spb_sig(&b), "a key change must restart SPB");
        assert!(spb_sig(&a) == spb_sig(&cfg("first-key")));
        let shown = format!("{:?} {:?}", a.spb, spb_sig(&a));
        assert!(!shown.contains("first-key"), "{shown}");
    }

    #[tokio::test]
    async fn busy_reload_rejects_before_reading_candidate_or_queueing_a_new_generation() {
        let baseline = ReloadBaseline::new(
            &wren_config::Config::default(),
            &router::ImportFilters::new(),
            &std::collections::HashMap::new(),
        );
        let mut current = router::ReloadStatus::startup();
        current.generation = 7;
        current.state = "pending";
        current.in_flight = true;
        let (status, _) = tokio::sync::watch::channel(current.clone());
        let (tx, mut rx) = mpsc::channel(1);
        let (reply, accepted) = begin_reload(
            std::path::Path::new("/not/a/config"),
            &baseline,
            &tx,
            &status,
        );
        assert_eq!(reply.generation, 7);
        assert_eq!(reply.state, "rejected");
        assert!(reply.detail.unwrap().contains("busy"));
        assert!(accepted.is_none() && rx.try_recv().is_err());
        assert_eq!(*status.borrow(), current);
    }

    #[test]
    fn reload_admission_requires_restart_for_dynamic_import_and_structural_vrf_changes() {
        let cfg = wren_config::Config::default();
        let baseline = ReloadBaseline::new(
            &cfg,
            &router::ImportFilters::new(),
            &std::collections::HashMap::new(),
        );
        let mut candidate = ReloadedConfig {
            cfg,
            statics: vec![],
            imports: Default::default(),
            fib_export: None,
            bgp_peers: None,
            vrf_imports: Default::default(),
            vrf_exports: Default::default(),
        };
        assert!(baseline.admits(&candidate));
        candidate
            .imports
            .insert(Protocol::Static, Filter::reject_all());
        candidate.fib_export = Some(Filter::reject_all());
        candidate.vrf_exports.insert(100, Filter::reject_all());
        assert!(
            baseline.admits(&candidate),
            "static admission/export changes are replayable"
        );
        candidate
            .imports
            .insert(Protocol::Bgp, Filter::reject_all());
        assert!(!baseline.admits(&candidate));
        candidate.imports.remove(&Protocol::Bgp);
        candidate.vrf_imports.insert(100, Filter::reject_all());
        assert!(!baseline.admits(&candidate));
        candidate.vrf_imports.clear();
        candidate.cfg.vrfs.push(wren_config::VrfDef {
            name: "blue".into(),
            table: 100,
            rd: None,
            interfaces: vec!["eth1".into()],
            import: None,
            export: None,
            ..Default::default()
        });
        assert!(!baseline.admits(&candidate));
    }

    #[tokio::test]
    async fn real_slow_fib_attempt_blocks_new_restrictive_admission_until_first_round_finishes() {
        use wren_core::{Fib, FibChange, FibError, MemoryFib, NextHop, Route};
        struct HeldInstall {
            inner: MemoryFib,
            entered: Option<tokio::sync::oneshot::Sender<()>>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl Fib for HeldInstall {
            fn apply(&mut self, change: &FibChange) -> std::result::Result<(), FibError> {
                if let Some(entered) = self.entered.take() {
                    let _ = entered.send(());
                    self.release
                        .recv_timeout(std::time::Duration::from_secs(2))
                        .map_err(|_| FibError::new("test release deadline exceeded"))?;
                }
                self.inner.apply(change)
            }
            fn owned_routes(&mut self) -> std::result::Result<Vec<Route>, FibError> {
                self.inner.owned_routes()
            }
            fn remove_owned(&mut self, route: &Route) -> std::result::Result<(), FibError> {
                self.inner.remove_owned(route)
            }
        }
        let (entered, wait_entered) = tokio::sync::oneshot::channel();
        let (release, wait_release) = std::sync::mpsc::channel();
        let fib = crate::fib::spawn(Box::new(HeldInstall {
            inner: MemoryFib::default(),
            entered: Some(entered),
            release: wait_release,
        }));
        let (updates, updates_rx) = mpsc::channel(1);
        let (_queries, queries_rx) = mpsc::channel(1);
        let (_subscribe, subscribe_rx) = mpsc::channel(1);
        let (reloads, reload_rx) = mpsc::channel(1);
        let (status, mut progress) = tokio::sync::watch::channel(router::ReloadStatus::startup());
        let baseline = ReloadBaseline::new(
            &wren_config::Config::default(),
            &Default::default(),
            &Default::default(),
        );
        let router = async {
            router::run(
                &mut wren_core::Rib::new(),
                &fib,
                updates_rx,
                &Default::default(),
                None,
                tokio::sync::watch::channel(router::RedistTargets::new()).1,
                &[],
                queries_rx,
                subscribe_rx,
                Default::default(),
                reload_rx,
                status.clone(),
                &Default::default(),
                mpsc::channel(1).1,
            )
            .await;
        };
        let driver = async {
            let route = Route::new(
                "198.51.100.0/24".parse().unwrap(),
                Protocol::Static,
                vec![NextHop::via("192.0.2.1".parse().unwrap())],
                10,
            );
            reloads
                .try_send(router::RouterReload {
                    generation: 1,
                    statics: vec![route.clone()],
                    imports: Default::default(),
                    fib_export: None,
                    vrf_exports: Default::default(),
                })
                .unwrap();
            status.send_modify(|value| {
                value.generation = 1;
                value.state = "pending";
                value.in_flight = true;
            });
            wait_entered.await.unwrap();
            // /dev/null is a valid empty configuration: accepting it would
            // withdraw the old route, not fail parsing. No arbitrary path comes
            // from the wire; this test supplies the daemon-owned config path.
            let (rejected, accepted) = begin_reload(
                std::path::Path::new("/dev/null"),
                &baseline,
                &reloads,
                &status,
            );
            assert_eq!(rejected.state, "rejected");
            assert_eq!(rejected.generation, 1);
            assert!(rejected.detail.unwrap().contains("busy") && accepted.is_none());
            release.send(()).unwrap();
            progress
                .wait_for(|value| value.generation == 1 && value.state == "converged")
                .await
                .unwrap();
            assert_eq!(fib.owned_routes().await.unwrap(), vec![route]);
            let (admitted, accepted) = begin_reload(
                std::path::Path::new("/dev/null"),
                &baseline,
                &reloads,
                &status,
            );
            assert_eq!(admitted.generation, 2);
            assert!(accepted.is_some());
            progress
                .wait_for(|value| value.generation == 2 && value.state == "converged")
                .await
                .unwrap();
            assert!(fib.owned_routes().await.unwrap().is_empty());
            drop(updates);
        };
        tokio::time::timeout(std::time::Duration::from_secs(4), async {
            tokio::join!(router, driver);
        })
        .await
        .unwrap();
    }
    use std::net::Ipv6Addr;

    #[test]
    fn static_admission_applies_vrf_then_global_import_exactly_once() {
        let route = wren_core::Route::new(
            "198.51.100.1/32".parse().unwrap(),
            Protocol::Static,
            vec![],
            1,
        )
        .with_table(100);
        let vrf = Filter {
            rules: vec![Rule {
                matcher: Match::default(),
                modify: Modify {
                    add_metric: Some(10),
                    ..Default::default()
                },
                action: Action::Accept,
            }],
            default: Action::Reject,
        };
        let global = Filter {
            rules: vec![Rule {
                matcher: Match {
                    metric_le: Some(11),
                    metric_ge: Some(11),
                    ..Default::default()
                },
                modify: Modify {
                    add_metric: Some(100),
                    ..Default::default()
                },
                action: Action::Accept,
            }],
            default: Action::Reject,
        };
        let vrfs = std::collections::HashMap::from([(100, vrf.clone())]);
        let imports = router::ImportFilters::from([(Protocol::Static, global)]);
        let admitted = admit_static_routes(vec![route.clone()], &imports, &vrfs);
        assert_eq!(admitted.len(), 1);
        assert_eq!(admitted[0].metric, 111);
        // No VRF transformation means the global condition must reject it.
        assert!(admit_static_routes(vec![route.clone()], &imports, &Default::default()).is_empty());
        // A rejecting VRF must not be bypassed by a global accept policy.
        let reject = Filter {
            rules: vec![],
            default: Action::Reject,
        };
        assert!(admit_static_routes(
            vec![route.clone()],
            &Default::default(),
            &std::collections::HashMap::from([(100, reject)]),
        )
        .is_empty());
        assert_eq!(
            admit_static_routes(
                vec![route.clone()],
                &Default::default(),
                &Default::default()
            ),
            vec![route]
        );
    }

    /// A supervisor managing one engine through its real reload signature, with a
    /// respawn that only counts the generations it starts.
    #[cfg(all(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "babel",
        feature = "isis"
    ))]
    fn counting_engine(
        name: &'static str,
        sig_of: reload::SigOf,
    ) -> (
        reload::Supervisor,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (global, _) = tokio::sync::watch::channel(false);
        let mut supervisor = reload::Supervisor::new(global);
        let spawned = std::sync::Arc::new(AtomicUsize::new(0));
        let count = spawned.clone();
        supervisor.register(
            name,
            sig_of,
            Box::new(move |_, mut stop| {
                count.fetch_add(1, Ordering::SeqCst);
                Some(reload::SpawnOut {
                    join: tokio::spawn(async move {
                        let _ = stop.wait_for(|stopped| *stopped).await;
                    }),
                    parked: Vec::new(),
                })
            }),
        );
        (supervisor, spawned)
    }

    /// Issue #36: a reload whose only change is a protocol setting (priority, cost,
    /// metric, an export filter's rules) restarts that engine so the new setting takes
    /// effect, while an edit the engine does not read leaves it running untouched.
    #[cfg(all(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "babel",
        feature = "isis"
    ))]
    #[tokio::test]
    async fn settings_only_change_restarts_the_engine_but_unrelated_edits_do_not() {
        use std::sync::atomic::Ordering;
        let unrelated = r#"
[[static]]
prefix = "10.9.0.0/24"
via = "192.0.2.9"

[[filter]]
name = "unused"
default = "reject"
"#;
        let rip_export = |default: &str| {
            format!(
                "[export]\nrip = \"rip-out\"\n\n[[filter]]\nname = \"rip-out\"\ndefault = \"{default}\"\n\n[rip]\nenabled = true\ninterfaces = [\"veth0\"]\nredistribute = [\"static\"]\n"
            )
        };
        let cases: Vec<(&'static str, reload::SigOf, String, String)> = vec![
            (
                "ospf",
                Box::new(ospf_sig),
                "router-id = \"192.0.2.1\"\n[ospf]\nenabled = true\ninterfaces = [\"veth0\"]\nrouter-priority = 1\n".into(),
                "router-id = \"192.0.2.1\"\n[ospf]\nenabled = true\ninterfaces = [\"veth0\"]\nrouter-priority = 7\n".into(),
            ),
            (
                "ospf3",
                Box::new(ospf3_sig),
                "router-id = \"192.0.2.1\"\n[ospf3]\nenabled = true\ninterfaces = [\"veth0\"]\ncost = 10\n".into(),
                "router-id = \"192.0.2.1\"\n[ospf3]\nenabled = true\ninterfaces = [\"veth0\"]\ncost = 40\n".into(),
            ),
            (
                "rip",
                Box::new(rip_sig),
                "[rip]\nenabled = true\ninterfaces = [\"veth0\"]\nredistribute-metric = 1\n".into(),
                "[rip]\nenabled = true\ninterfaces = [\"veth0\"]\nredistribute-metric = 5\n".into(),
            ),
            ("rip", Box::new(rip_sig), rip_export("accept"), rip_export("reject")),
            (
                "ripng",
                Box::new(ripng_sig),
                "[ripng]\nenabled = true\ninterfaces = [\"veth0\"]\nredistribute-metric = 1\n".into(),
                "[ripng]\nenabled = true\ninterfaces = [\"veth0\"]\nredistribute-metric = 3\n".into(),
            ),
            (
                "babel",
                Box::new(babel_sig),
                "router-id = \"192.0.2.1\"\n[babel]\nenabled = true\ninterfaces = [\"veth0\"]\nredistribute-metric = 256\n".into(),
                "router-id = \"192.0.2.1\"\n[babel]\nenabled = true\ninterfaces = [\"veth0\"]\nredistribute-metric = 512\n".into(),
            ),
            (
                "isis",
                Box::new(isis_sig),
                "router-id = \"192.0.2.1\"\n[isis]\nenabled = true\ninterfaces = [\"veth0\"]\nmetric = 10\n".into(),
                "router-id = \"192.0.2.1\"\n[isis]\nenabled = true\ninterfaces = [\"veth0\"]\nmetric = 20\n".into(),
            ),
        ];
        for (name, sig_of, before, after) in cases {
            let parse = |toml: &str| wren_config::Config::from_toml(toml).expect("valid toml");
            let (mut supervisor, spawned) = counting_engine(name, sig_of);
            supervisor.apply(&parse(&before));
            assert_eq!(spawned.load(Ordering::SeqCst), 1, "{name}: started");
            supervisor.apply(&parse(&after));
            assert_eq!(
                spawned.load(Ordering::SeqCst),
                2,
                "{name}: a settings-only change must restart the engine"
            );
            supervisor.apply(&parse(&format!("{after}{unrelated}")));
            assert_eq!(
                spawned.load(Ordering::SeqCst),
                2,
                "{name}: an edit the engine does not read must not bounce it"
            );
        }
    }

    /// Issue #36: a protocol setting that cannot take effect rejects the reload at
    /// admission, before the running generation is stopped.
    #[cfg(feature = "ospf")]
    #[test]
    fn an_unresolvable_protocol_setting_is_rejected_before_anything_stops() {
        let check = |network_type: &str| {
            let cfg = wren_config::Config::from_toml(&format!(
                "router-id = \"192.0.2.1\"\n[ospf]\nenabled = true\ninterfaces = [\"veth0\"]\nnetwork-type = \"{network_type}\"\n"
            ))
            .expect("valid toml");
            validate_protocol_sections(&cfg, &std::collections::HashMap::new())
        };
        assert!(check("point-to-point").is_ok());
        assert!(check("token-ring").is_err());
    }

    /// A BFD key that cannot be used refuses the configuration, at the start as well: the
    /// sessions would run without the protection it asks for.
    #[test]
    fn an_unusable_bfd_key_is_refused() {
        let check = |bfd: &str, neighbor: &str| {
            let cfg = wren_config::Config::from_toml(&format!(
                "[bfd]\n{bfd}\n[bgp]\nenabled = true\nlocal-as = 65001\n[[bgp.neighbor]]\naddress = \"192.0.2.2\"\nremote-as = 65002\nbfd = true\n{neighbor}\n"
            ))
            .expect("valid toml");
            let error = validate_bfd(&cfg).err().map(|e| format!("{e:#}"));
            let reload = validate_protocol_sections(&cfg, &std::collections::HashMap::new());
            assert_eq!(reload.err().map(|e| format!("{e:#}")), error);
            error
        };
        for (fields, admitted) in [
            ("", true),
            ("auth-type = \"keyed-sha1\"\nauth-key = \"k\"", true),
            (
                "auth-type = \"keyed-sha1\"\nauth-key-id = 9\nauth-key = \"k\"",
                true,
            ),
            ("auth-type = \"keyed-sha\"\nauth-key = \"k\"", false),
            ("auth-type = \"keyed-sha1\"", false),
            ("auth-type = \"keyed-sha1\"\nauth-key = \"\"", false),
            ("auth-key = \"k\"", false),
            ("auth-key-id = 9", false),
        ] {
            // The error names the options as they are written there.
            let error = check(fields, "");
            assert_eq!(error.is_none(), admitted, "[bfd] {fields}");
            assert!(error.is_none_or(|e| e.contains("auth-") && !e.contains("bfd-auth-")));
            let own = fields.replace("auth-", "bfd-auth-");
            let error = check("", &own);
            assert_eq!(error.is_none(), admitted, "neighbor {own}");
            assert!(error.is_none_or(|e| !e.replace("bfd-auth-", "").contains("auth-")));
        }
    }

    #[test]
    fn a_multihop_bfd_timing_of_zero_is_refused() {
        let check = |timing: &str| {
            let toml = format!("[bfd.multihop]\n{timing}\n");
            let cfg = wren_config::Config::from_toml(&toml).expect("valid toml");
            validate_bfd(&cfg).map_err(|e| e.to_string())
        };
        for name in ["min-tx", "min-rx", "detect-mult"] {
            assert_eq!(check(&format!("{name} = 1")), Ok(()));
            let error = check(&format!("{name} = 0")).unwrap_err();
            assert!(
                error.contains(&format!("[bfd.multihop] {name} ")),
                "{error}"
            );
        }
    }

    /// Why a configuration is refused reaches the journal: from a reload, from the start and
    /// from `wren check` in a unit. It must not repeat what may be a key. A TOML error quotes
    /// its line, on a terminal only.
    #[test]
    fn the_reason_of_a_refused_configuration_holds_no_key() {
        const KEY: &str = "5550123";
        let path = std::env::temp_dir().join(format!("wren-reason-{}.toml", std::process::id()));
        let refused = |toml: &str| {
            std::fs::write(&path, toml).unwrap();
            let error = reload_config(&path).err().expect("refused");
            std::fs::remove_file(&path).unwrap();
            error
        };
        for line in [
            "auth-key = 5550123",
            "auth-key = \"5550123",
            "auth-key = \"5550123\" x",
            "auth-key = [\"5550123\"]",
            "auth-kye = \"5550123\"",
            "5550123 = \"\"",
        ] {
            let toml = format!("[bfd]\nauth-type = \"keyed-sha1\"\n{line}\n");
            let logged = format!("{:#}", refused(&toml));
            assert!(
                logged.contains("line 3") && !logged.contains('\n'),
                "{logged}"
            );
            // `main` returns the error, which prints it with `Debug`.
            let error = quote_line(refused(&toml), false);
            let printed = format!(
                "{error:?} {:?}",
                error.downcast_ref::<wren_config::ConfigError>()
            );
            for text in [&logged, &printed] {
                assert!(!text.contains(KEY) && text.contains("line 3"), "{text}");
            }
            let shown = format!("{:?}", quote_line(refused(&toml), true));
            assert!(
                shown.contains(line) && shown.contains("wren-reason-"),
                "{shown}"
            );
        }
        // A key in the place of the type: the error names what is allowed, not what is there.
        let sections = [
            "[bfd]\nauth-type",
            "[bgp]\nlocal-as = 65001\n[[bgp.neighbor]]\naddress = \"192.0.2.2\"\nremote-as = 65002\nbfd-auth-type",
            #[cfg(feature = "ospf")]
            "[ospf]\nenabled = true\nauth-type",
            #[cfg(feature = "ospf3")]
            "[ospf3]\nenabled = true\nauth-type",
            #[cfg(feature = "isis")]
            "[isis]\nenabled = true\nsystem-id = \"0000.0000.0001\"\narea = \"49.0001\"\nauth-type",
            #[cfg(feature = "spb")]
            "[spb]\nenabled = true\nsystem-id = \"0000.0000.0001\"\nauth-type",
        ];
        for section in sections {
            let toml = format!("router-id = \"192.0.2.1\"\n{section} = \"{KEY}\"\n");
            let error = quote_line(refused(&toml), true);
            for text in [format!("{error:#}"), format!("{error:?}")] {
                assert!(
                    !text.contains(KEY) && text.contains("auth-type ("),
                    "{text}"
                );
            }
        }
    }

    /// Issue #34: redistribution follows the engine generation that is running. A
    /// generation the reload supervisor starts is registered with the router and seeded
    /// with the routes already in the RIB; later best-path changes reach it; a stopped
    /// generation is unregistered and hears nothing more.
    #[cfg(any(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "babel",
        feature = "isis"
    ))]
    #[tokio::test]
    async fn redistribution_follows_the_running_generation() {
        use router::{Redistribution, RouteUpdate};
        use std::time::Duration;
        let static_route = |prefix: &str| {
            wren_core::Route::new(
                prefix.parse().unwrap(),
                Protocol::Static,
                vec![wren_core::NextHop::via("192.0.2.1".parse().unwrap())],
                0,
            )
        };
        let (registry, targets) = tokio::sync::watch::channel(router::RedistTargets::new());
        let (seen_tx, mut seen) = mpsc::unbounded_channel::<(String, Redistribution)>();
        let (global, _) = tokio::sync::watch::channel(false);
        let mut supervisor = reload::Supervisor::new(global);
        // A test engine redistributing static routes; each generation reports what it
        // is sent, tagged with the router-id it was started from.
        supervisor.register(
            "test",
            Box::new(|cfg| reload::Sig::new(cfg.router_id.is_some(), cfg.router_id.clone())),
            Box::new(move |cfg, mut stop| {
                let id = cfg.router_id.clone()?;
                let (mut redist, parked) = open_redist(&registry, "test", |tx| {
                    Ok(Some(router::RedistTarget {
                        protocol: Protocol::Ospf,
                        sources: HashSet::from([Protocol::Static]),
                        filter: None,
                        table: wren_core::RT_TABLE_MAIN,
                        tx,
                    }))
                });
                let seen_tx = seen_tx.clone();
                let join = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            message = redist.recv() => match message {
                                Some(message) => { let _ = seen_tx.send((id.clone(), message)); }
                                None => break,
                            },
                            _ = stop.wait_for(|stopped| *stopped) => break,
                        }
                    }
                });
                Some(reload::SpawnOut { join, parked })
            }),
        );
        let generation = |id: &str| wren_config::Config {
            router_id: Some(id.into()),
            ..Default::default()
        };
        let (utx, urx) = mpsc::channel(16);
        let (_qtx, qrx) = mpsc::channel(4);
        let (_stx, srx) = mpsc::channel(4);
        let (_rtx, rrx) = mpsc::channel(4);
        let (status, _status_rx) = tokio::sync::watch::channel(router::ReloadStatus::startup());
        let router = async move {
            let mut rib = Rib::new();
            rib.update(static_route("10.0.0.0/24"));
            let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
            let imports = router::ImportFilters::new();
            router::run(
                &mut rib,
                &fib,
                urx,
                &imports,
                None,
                targets,
                &[],
                qrx,
                srx,
                router::StartupRoutes::default(),
                rrx,
                status,
                &std::collections::HashMap::new(),
                mpsc::channel(1).1,
            )
            .await;
        };
        let driver = async move {
            // The next redistribution any generation reports: (generation, prefix).
            async fn next(
                seen: &mut mpsc::UnboundedReceiver<(String, Redistribution)>,
            ) -> (String, String) {
                let (id, message) = tokio::time::timeout(Duration::from_secs(1), seen.recv())
                    .await
                    .expect("a redistribution arrives")
                    .unwrap();
                match message {
                    Redistribution::Announce(route) => (id, route.prefix.to_string()),
                    Redistribution::Withdraw(prefix) => {
                        panic!("{id}: unexpected withdraw {prefix}")
                    }
                }
            }
            supervisor.apply(&generation("192.0.2.1"));
            assert_eq!(
                next(&mut seen).await,
                ("192.0.2.1".into(), "10.0.0.0/24".into())
            );
            // A reload restarts the engine: the new generation is seeded with the
            // route already in the RIB, and a new best route reaches it.
            supervisor.apply(&generation("192.0.2.2"));
            assert_eq!(
                next(&mut seen).await,
                ("192.0.2.2".into(), "10.0.0.0/24".into())
            );
            utx.send(RouteUpdate::Announce(static_route("10.1.0.0/24")))
                .await
                .unwrap();
            assert_eq!(
                next(&mut seen).await,
                ("192.0.2.2".into(), "10.1.0.0/24".into())
            );
            // Stopped: unregistered, so a change while stopped reaches nobody; the
            // generation a later reload starts gets it through its seed.
            supervisor.apply(&wren_config::Config::default());
            utx.send(RouteUpdate::Announce(static_route("10.2.0.0/24")))
                .await
                .unwrap();
            supervisor.apply(&generation("192.0.2.3"));
            let mut seeded = Vec::new();
            while seeded.len() < 3 {
                let (id, prefix) = next(&mut seen).await;
                assert_eq!(id, "192.0.2.3", "only the running generation is fed");
                seeded.push(prefix);
            }
            seeded.sort();
            assert_eq!(seeded, ["10.0.0.0/24", "10.1.0.0/24", "10.2.0.0/24"]);
            drop(utx);
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(router, driver);
        })
        .await
        .expect("router and driver finish");
    }

    /// `redistribute-static` reads the static routes at the start: those of the table
    /// the instance runs in, also when a prefix exists in both.
    #[test]
    #[cfg(all(feature = "ospf", feature = "ospf3"))]
    fn ospf_redistributes_the_static_routes_of_its_own_table() {
        let config = |vrf: &str| {
            let route = |prefix: &str, vrf: &str| {
                format!("[[static]]\nprefix = \"{prefix}\"\nblackhole = true\n{vrf}\n")
            };
            let blue = "vrf = \"blue\"";
            let toml = [
                "router-id = \"10.0.0.1\"\n[[vrf]]\nname = \"blue\"\ntable = 100\n".into(),
                route("10.1.0.0/24", ""),
                route("10.2.0.0/24", blue),
                route("2001:db8:1::/64", ""),
                route("2001:db8:2::/64", blue),
                format!("[ospf]\nenabled = true\nredistribute-static = true\n{vrf}\n"),
                "[ospf3]\nenabled = true\nredistribute-static = true\n".into(),
            ]
            .concat();
            wren_config::Config::from_toml(&toml).unwrap()
        };
        for (vrf, expected) in [
            ("", ["10.1.0.0/24", "2001:db8:1::/64"]),
            ("vrf = \"blue\"", ["10.2.0.0/24", "2001:db8:2::/64"]),
        ] {
            let cfg = config(vrf);
            let ospf = build_ospf_config(&cfg, cfg.ospf.as_ref().unwrap()).unwrap();
            let prefixes: Vec<_> = ospf
                .redistribute
                .iter()
                .map(|r| r.prefix.to_string())
                .collect();
            assert_eq!(prefixes, expected, "OSPFv2 with {vrf:?}");
            // OSPFv3 has no `vrf` setting: it runs in the main table.
            let ospf3 = build_ospf3_config(&cfg, cfg.ospf3.as_ref().unwrap()).unwrap();
            let prefixes: Vec<_> = ospf3
                .redistribute
                .iter()
                .map(|r| r.prefix.to_string())
                .collect();
            assert_eq!(
                prefixes,
                ["10.1.0.0/24", "2001:db8:1::/64"],
                "OSPFv3 with {vrf:?}"
            );
        }
    }

    /// Only the static routes the instance takes in start it again.
    #[test]
    #[cfg(feature = "ospf")]
    fn a_static_route_of_another_table_does_not_restart_ospf() {
        let sig = |vrf: &str, statics: &str| {
            let toml = format!(
                "router-id = \"10.0.0.1\"\n[[vrf]]\nname = \"blue\"\ntable = 100\n\
                 [ospf]\nenabled = true\nredistribute-static = true\n{vrf}\n{statics}"
            );
            ospf_sig(&wren_config::Config::from_toml(&toml).unwrap())
        };
        let main = "[[static]]\nprefix = \"10.1.0.0/24\"\nblackhole = true\n";
        let blue = "[[static]]\nprefix = \"10.2.0.0/24\"\nblackhole = true\nvrf = \"blue\"\n";
        let in_blue = "vrf = \"blue\"";
        assert!(sig("", "") == sig("", blue));
        assert!(sig("", "") != sig("", main));
        assert!(sig(in_blue, "") == sig(in_blue, main));
        assert!(sig(in_blue, "") != sig(in_blue, blue));
    }

    /// Resolve a `[bgp]` block from TOML through [`build_bgp_config`] with no named
    /// filters, returning the resolved config (or the resolution error).
    fn resolve_bgp(toml: &str) -> Result<bgp::BgpConfig> {
        let cfg = wren_config::Config::from_toml(toml).expect("valid toml");
        let bgp = cfg.bgp.clone().expect("bgp present");
        let by_name = std::collections::HashMap::new();
        build_bgp_config(&cfg, &bgp, &by_name)
    }

    #[test]
    fn bgp_neighbor_session_options_resolve() {
        let resolved = resolve_bgp(
            r#"
            router-id = "10.0.0.1"
            [bgp]
            enabled = true
            local-as = 65001
            [[bgp.neighbor]]
            address = "10.0.0.2"
            remote-as = 65002
            local-as = 65099
            update-source = "10.0.0.9"
            ebgp-multihop = 5
            description = "transit"
            shutdown = true
            hold-time = 30
            "#,
        )
        .expect("resolves");
        let p = &resolved.peers[0];
        assert_eq!(p.local_as, Some(65099));
        assert_eq!(
            p.update_source,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)))
        );
        assert_eq!(p.ebgp_multihop, Some(5));
        assert_eq!(p.description.as_deref(), Some("transit"));
        assert!(p.shutdown);
        assert_eq!(p.hold_time, Some(30));
    }

    #[test]
    fn bgp_ttl_security_and_ebgp_multihop_are_mutually_exclusive() {
        // Configuring GTSM and multihop on one neighbour is rejected (RFC 5082 practice).
        let err = resolve_bgp(
            r#"
            router-id = "10.0.0.1"
            [bgp]
            enabled = true
            local-as = 65001
            [[bgp.neighbor]]
            address = "10.0.0.2"
            remote-as = 65002
            ttl-security = 1
            ebgp-multihop = 4
            "#,
        )
        .err()
        .expect("must reject both");
        assert!(err.to_string().contains("ttl-security"));
        assert!(err.to_string().contains("ebgp-multihop"));
    }

    #[test]
    fn bgp_update_source_family_must_match_neighbor() {
        // An IPv6 update-source on an IPv4 neighbour is a configuration error.
        let err = resolve_bgp(
            r#"
            router-id = "10.0.0.1"
            [bgp]
            enabled = true
            local-as = 65001
            [[bgp.neighbor]]
            address = "10.0.0.2"
            remote-as = 65002
            update-source = "2001:db8::9"
            "#,
        )
        .err()
        .expect("family mismatch rejected");
        assert!(err.to_string().contains("address family"));
    }

    #[test]
    fn bgp_local_as_must_be_non_zero() {
        let err = resolve_bgp(
            r#"
            router-id = "10.0.0.1"
            [bgp]
            enabled = true
            local-as = 65001
            [[bgp.neighbor]]
            address = "10.0.0.2"
            remote-as = 65002
            local-as = 0
            "#,
        )
        .err()
        .expect("zero local-as rejected");
        assert!(err.to_string().contains("local-as"));
    }

    #[test]
    fn parse_mac_ip_without_ip() {
        let (mac, ip) = parse_mac_ip("02:00:5e:10:00:01").unwrap();
        assert_eq!(mac, [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]);
        assert_eq!(ip, None);
    }

    #[test]
    fn parse_mac_ip_with_v4_and_v6() {
        let (mac, ip) = parse_mac_ip("aa:bb:cc:dd:ee:ff/10.0.0.5").unwrap();
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));

        let (_, ip6) = parse_mac_ip("aa:bb:cc:dd:ee:ff/2001:db8::5").unwrap();
        assert_eq!(
            ip6,
            Some(IpAddr::V6("2001:db8::5".parse::<Ipv6Addr>().unwrap()))
        );
    }

    /// A tenant IP-VRF resolves to its own RD and Route Targets keyed on the **L3**
    /// VNI — never an instance's L2 VNI, which would make two different contexts
    /// import each other's routes.
    #[test]
    fn ip_vrf_defaults_rd_and_rt_from_the_l3_vni() {
        let cfg = wren_config::BgpEvpn {
            vtep_ip: "10.0.0.1".into(),
            ip_vrf: vec![wren_config::BgpEvpnIpVrf {
                name: "tenant-a".into(),
                l3_vni: 50100,
                ..Default::default()
            }],
            ..Default::default()
        };
        let out = build_evpn_config(&cfg, 65001, "10.0.0.1".parse().unwrap()).unwrap();
        let vrf = &out.ip_vrfs[0];
        assert_eq!(
            vrf.rt_import,
            vec![wren_bgp::evpn_rib::auto_route_target(65001, 50100)]
        );
        assert_eq!(vrf.rt_export, vrf.rt_import);
        assert_eq!(
            vrf.rd,
            wren_bgp::evpn::Rd::from_ip("10.0.0.1".parse().unwrap(), 50100)
        );
        assert!(vrf.prefixes.is_empty());
        assert_eq!(vrf.router_mac, None);
    }

    /// RFC 9136 §4.4.1 requires the Router's MAC on a type-5 route carried over an
    /// Ethernet NVO tunnel. Advertising a subnet over VXLAN without one produces a
    /// route no receiver can forward on, so resolution refuses it rather than
    /// letting the blackhole reach the wire.
    #[test]
    fn vxlan_ip_vrf_refuses_to_advertise_without_a_router_mac() {
        let mut cfg = wren_config::BgpEvpn {
            vtep_ip: "10.0.0.1".into(),
            ip_vrf: vec![wren_config::BgpEvpnIpVrf {
                name: "tenant-a".into(),
                l3_vni: 50100,
                advertise_prefix: vec!["10.20.0.0/24".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let Err(err) = build_evpn_config(&cfg, 65001, "10.0.0.1".parse().unwrap()) else {
            panic!("advertising over VXLAN without a router-mac must be rejected");
        };
        assert!(err.to_string().contains("router-mac"), "{err}");

        // With the MAC it resolves.
        cfg.ip_vrf[0].router_mac = Some("02:aa:bb:cc:dd:ee".into());
        let out = build_evpn_config(&cfg, 65001, "10.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(
            out.ip_vrfs[0].router_mac,
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
        );
        assert_eq!(
            out.ip_vrfs[0].prefixes,
            vec!["10.20.0.0/24".parse::<wren_core::Prefix>().unwrap()]
        );

        // An SRv6 locator lifts the requirement: End.DT4/DT6 decapsulates to an IP
        // lookup, with no inner Ethernet header to address.
        cfg.ip_vrf[0].router_mac = None;
        cfg.srv6_locator = Some("fc00:0:1::/48".into());
        assert!(build_evpn_config(&cfg, 65001, "10.0.0.1".parse().unwrap()).is_ok());
    }

    #[test]
    fn parse_mac_ip_rejects_malformed() {
        assert!(parse_mac_ip("02:00:5e:10:00").is_err()); // too few octets
        assert!(parse_mac_ip("02:00:5e:10:00:01:02").is_err()); // too many octets
        assert!(parse_mac_ip("zz:00:5e:10:00:01").is_err()); // non-hex octet
        assert!(parse_mac_ip("02:00:5e:10:00:01/not-an-ip").is_err()); // bad ip
    }

    #[test]
    fn parse_rd_ip_and_asn_forms() {
        // ip:value → type-1 RD.
        let rd = parse_rd("192.0.2.1:100").unwrap();
        assert_eq!(rd.to_string(), "192.0.2.1:100");
        // asn:value → type-0 RD.
        let rd = parse_rd("65001:10100").unwrap();
        assert_eq!(rd.to_string(), "65001:10100");
    }

    #[test]
    fn parse_rd_rejects_malformed() {
        assert!(parse_rd("no-colon").is_err());
        assert!(parse_rd("192.0.2.1:99999999").is_err()); // value too big for ip:value
        assert!(parse_rd("70000:10").is_err()); // admin not a 16-bit AS or ip
    }
}
