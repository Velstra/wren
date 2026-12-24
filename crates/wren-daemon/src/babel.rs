//! # The Babel socket runner (RFC 8966)
//!
//! The async driver of the pure [`wren_babel`] library. The protocol itself, with all
//! its tables and timers, is in [`wren_babel::speaker`]; this module gives it what it
//! cannot have on its own:
//!
//! * one UDP socket per interface bound to `[::]:6696` and joined to the Babel
//!   multicast group `ff02::1:6`;
//! * the clock, and the addresses of the interfaces;
//! * our own networks and the routes redistributed from the RIB;
//! * the way to the RIB for the routes it selects, pinned to the interface of the
//!   neighbour (a link-local gateway is only installable with one);
//! * the BFD sessions to its neighbours.

use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::raw::c_void;
use std::os::unix::io::FromRawFd;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use std::fmt::Write as _;

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use wren_babel::speaker::Origin;
use wren_babel::{
    Limit, Limits, NeighbourId, NeighbourTable, Output, Speaker, METRIC_INFINITY, MULTICAST, PORT,
};
use wren_core::{NextHop, Prefix, Protocol, Route};

use crate::connected::{self, IfaceAddrs};
use crate::ended::connected_source;
use crate::links::Housekeeping;
use crate::router::{Redistribution, RouteUpdate};
use crate::sockopt::{setsockopt_int, setsockopt_struct};
use crate::waiting::{with_link_local, Receiver, Waiting};

/// Look at the interfaces and their addresses this often, and whenever a link changes.
const HOUSEKEEPING: Duration = Duration::from_secs(1);

/// Receive buffer. A neighbour may fill its link's MTU (RFC 8966 §4), and a datagram
/// that does not fit the buffer is cut and lost, so take the largest there is.
const RECV_BUF: usize = 65535;
/// Wait this long after a failed receive before the next one.
const RECV_RETRY: Duration = Duration::from_secs(1);

/// The sequence number our routes are originated with (§3.2.2). It outlives the engine,
/// which is restarted when its configuration changes: with an older number than before
/// our routes would be unfeasible for our neighbours.
static SEQNO: AtomicU16 = AtomicU16::new(1);

/// Resolved Babel configuration for the runner.
pub struct BabelConfig {
    /// Our 8-octet Router-ID (originator of our own routes).
    pub router_id: [u8; 8],
    /// The interfaces Babel runs on.
    pub interfaces: Vec<String>,
    /// What it costs to receive on the interfaces that have a cost of their own.
    /// `[[babel.interface]] rxcost`.
    pub rxcosts: BTreeMap<String, u16>,
    /// Networks to originate beyond the directly-connected ones.
    pub originate: Vec<Prefix>,
    /// The metric advertised for routes redistributed from the RIB (the metric
    /// "at the source"). 0 means "as good as a directly-originated network".
    pub redistribute_metric: u16,
    /// Run BFD (RFC 5880) to each neighbour and forget it at once when BFD reports
    /// the path failed, rather than waiting for the Hello-timeout. `[babel] bfd`.
    pub bfd: bool,
    /// The VRF (kernel routing table) this Babel instance installs into. Every route
    /// it produces — its connected reachability and selected routes, both address
    /// families — is stamped with this table, so a Babel instance bound to a VRF
    /// (`[babel] vrf = "…"`) keeps its routes in the VRF's table instead of the main
    /// table. Defaults to [`wren_core::RT_TABLE_MAIN`] for the default VRF.
    pub vrf_table: u32,
    /// How many neighbours and routes to keep. `[babel] max-neighbors`, `max-routes` and
    /// `max-routes-per-neighbor`.
    pub limits: Limits,
}

/// One Babel-speaking interface.
struct Iface {
    name: String,
    ifindex: u32,
    sock: Arc<UdpSocket>,
    receiver: Receiver,
    /// Whether its link-local address could be used once: duplicate address detection is over.
    can_send: bool,
    /// Whether the last packet could not be sent.
    is_failing: AtomicBool,
}

/// A datagram received on one interface.
struct Datagram {
    ifindex: u32,
    src: SocketAddrV6,
    data: Vec<u8>,
}

/// The way to the RIB.
struct RibSink {
    updates: mpsc::Sender<RouteUpdate>,
    vrf_table: u32,
}

/// A `show babel …` query, answered by the Babel task itself out of the state it
/// owns (its neighbour table with the Hello/IHU link costs).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BabelQuery {
    /// The neighbours and their link costs.
    Neighbors,
    /// The selected routes (the Babel RIB).
    Routes,
}

/// A control-socket query plus the channel to answer it on.
pub type BabelQueryRequest = crate::query::QueryRequest<BabelQuery>;

/// One neighbour, snapshotted for the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BabelNeighborInfo {
    /// The neighbour's address (its link-local on the shared link).
    pub addr: IpAddr,
    /// Our receive cost, which the neighbour uses for the way to us (§3.4.3).
    pub rxcost: u16,
    /// The link cost we use towards the neighbour: the receive cost it told us.
    pub cost: u16,
}

/// Render the Babel neighbours, one per line (à la `show babel neighbour`).
pub fn render_babel_neighbors(neighbors: &[BabelNeighborInfo]) -> String {
    if neighbors.is_empty() {
        return "no babel neighbours\n".to_string();
    }
    let mut out = String::new();
    for n in neighbors {
        let cost = if n.cost == METRIC_INFINITY {
            "inf".to_string()
        } else {
            n.cost.to_string()
        };
        let _ = writeln!(out, "{} rxcost {} cost {}", n.addr, n.rxcost, cost);
    }
    out
}

/// Render the Babel selected routes, one per line (à la `show babel route`).
pub fn render_babel_routes(routes: &[(Prefix, IpAddr, u16)]) -> String {
    if routes.is_empty() {
        return "no babel routes\n".to_string();
    }
    let mut out = String::new();
    for (prefix, next_hop, metric) in routes {
        let m = if *metric == METRIC_INFINITY {
            "inf".to_string()
        } else {
            metric.to_string()
        };
        let _ = writeln!(out, "{prefix} via {next_hop} metric {m}");
    }
    out
}

/// Snapshot every neighbour and its link costs, for `show babel neighbors`.
fn neighbor_infos(neighbours: &NeighbourTable) -> Vec<BabelNeighborInfo> {
    let mut infos: Vec<_> = neighbours
        .ids()
        .map(|id| BabelNeighborInfo {
            addr: id.addr.into(),
            rxcost: neighbours.rxcost(&id),
            cost: neighbours.cost(&id),
        })
        .collect();
    infos.sort_by_key(|n| n.addr);
    infos
}

/// Run Babel on `cfg.interfaces`, forwarding learned/lost routes to `updates`.
///
/// `redist` carries RIB best-path routes the central router pushes for
/// redistribution; Babel originates each (under our Router-ID, at
/// `cfg.redistribute_metric`) and retracts it (metric infinity) when its best
/// path goes away. Babel is dual-stack, so both IPv4 and IPv6 routes are carried.
#[allow(clippy::too_many_arguments)] // engine entry point: config + every I/O channel, incl. BFD and shutdown
pub async fn run(
    cfg: BabelConfig,
    updates: mpsc::Sender<RouteUpdate>,
    mut redist: mpsc::Receiver<Redistribution>,
    mut queries: mpsc::Receiver<BabelQueryRequest>,
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    mut bfd_down: mpsc::Receiver<crate::bfd_path::Target>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    // Also if there are none at all.
    if cfg
        .interfaces
        .iter()
        .all(|name| connected::is_loopback(name))
    {
        warn!("Babel is enabled but no interface with neighbours is configured — nothing to do");
        return Ok(());
    }

    let (pkt_tx, mut pkt_rx) = mpsc::channel::<Datagram>(256);
    let mut interfaces = Interfaces::new(&cfg, pkt_tx);

    let start = Instant::now();
    let now = || start.elapsed().as_millis() as u64;
    let mut speaker = Speaker::new(
        cfg.router_id,
        SEQNO.load(Ordering::Relaxed),
        cfg.limits,
        now(),
    );
    for prefix in &cfg.originate {
        info!(%prefix, "Babel originating configured network");
        speaker.originate(*prefix, Origin::Local, 0, now());
    }
    let rib = RibSink {
        updates,
        vrf_table: cfg.vrf_table,
    };

    // The first tick, which is immediate, starts on the interfaces that are there.
    let housekeeping = tokio::time::interval(HOUSEKEEPING);
    let mut housekeeping = Housekeeping::new(housekeeping, &cfg.interfaces);

    // The neighbours we currently run a BFD session to, keyed by address and the
    // interface index that scopes their link-local. Empty when BFD is off.
    let mut bfd_registered: HashSet<(IpAddr, u32)> = HashSet::new();
    let mut bfd_seen = None;

    loop {
        carry_out(&mut speaker, &interfaces.open, &rib, now()).await;
        SEQNO.store(speaker.seqno(), Ordering::Relaxed);
        if cfg.bfd {
            let neighbours = speaker.neighbours();
            if bfd_seen.replace(neighbours.two_way_changes()) != Some(neighbours.two_way_changes())
            {
                let table = cfg.vrf_table;
                reconcile_bfd(
                    &mut bfd_registered,
                    neighbours,
                    table,
                    &bfd_register,
                    &bfd_notify,
                )
                .await;
            }
        }
        let wakeup = start + Duration::from_millis(speaker.next_wakeup());
        tokio::select! {
            // Graceful shutdown (M10): retract every route we have advertised, so that
            // our neighbours do not wait for them to expire, then exit.
            _ = shutdown.changed() => {
                info!("Babel shutting down; retracting and withdrawing routes");
                speaker.goodbye(now());
                carry_out(&mut speaker, &interfaces.open, &rib, now()).await;
                return Ok(());
            }
            Some(dg) = pkt_rx.recv() => {
                if !is_babel_source(&dg.src) {
                    debug!(src = %dg.src, "ignoring a datagram that is not from a Babel neighbour");
                } else if let Err(e) = speaker.receive(dg.ifindex, *dg.src.ip(), &dg.data, now()) {
                    debug!(error = %e, src = %dg.src, "ignoring malformed Babel datagram");
                }
            }
            // BFD (RFC 5880) reported a neighbour's forwarding path down: forget it
            // now and flush its routes, rather than waiting for missed Hellos.
            Some(down) = bfd_down.recv() => on_bfd_down(&mut speaker, down, now()),
            _ = tokio::time::sleep_until(wakeup.into()) => speaker.tick(now()),
            _ = housekeeping.tick() => interfaces.follow(&mut speaker, &rib, now()).await,
            Some(r) = redist.recv() => match r {
                Redistribution::Announce(route) => {
                    let metric = cfg.redistribute_metric;
                    speaker.originate(route.prefix, Origin::Redistributed, metric, now());
                }
                Redistribution::Withdraw(prefix) => {
                    speaker.stop_originating(prefix, Origin::Redistributed, now());
                }
            },
            Some(req) = queries.recv() => {
                let answer = match req.query {
                    BabelQuery::Neighbors => render_babel_neighbors(&neighbor_infos(speaker.neighbours())),
                    BabelQuery::Routes => {
                        let routes = speaker.selected_routes();
                        let routes: Vec<_> = routes.map(|(p, s)| (p, s.next_hop, s.metric)).collect();
                        render_babel_routes(&routes)
                    }
                };
                let _ = req.respond.send(answer);
            }
        }
    }
}

/// The configured interfaces: those in use, and those that cannot be used yet.
struct Interfaces<'a> {
    cfg: &'a BabelConfig,
    open: Vec<Iface>,
    /// They have no neighbours; their addresses are advertised all the same.
    loopbacks: Vec<String>,
    waiting: Waiting<()>,
    /// The networks they attach us to, each with its interface.
    networks: BTreeMap<Prefix, String>,
    /// Whether the router was told which ones there are, and so which are left from the
    /// engine before this one.
    is_told: bool,
    pkt_tx: mpsc::Sender<Datagram>,
}

impl<'a> Interfaces<'a> {
    fn new(cfg: &'a BabelConfig, pkt_tx: mpsc::Sender<Datagram>) -> Self {
        let mut waiting = Waiting::new("Babel");
        for name in &cfg.interfaces {
            waiting.add(name, ());
        }
        Interfaces {
            cfg,
            open: Vec::new(),
            loopbacks: Vec::new(),
            waiting,
            networks: BTreeMap::new(),
            is_told: false,
            pkt_tx,
        }
    }

    /// Let go of the interfaces that are gone or down, start on those that can be used now,
    /// and follow the addresses.
    async fn follow(&mut self, speaker: &mut Speaker, rib: &RibSink, now: u64) {
        self.let_go(speaker, rib, now).await;
        self.start(speaker);
        let addrs = match IfaceAddrs::read() {
            Ok(addrs) => addrs,
            Err(e) => {
                debug!(error = %e, "reading the interface addresses; keeping what we know");
                return;
            }
        };
        let usable = match self.open.iter().all(|i| i.can_send) {
            true => HashSet::new(),
            false => with_link_local(),
        };
        for iface in &mut self.open {
            iface.can_send |= usable.contains(&iface.name);
            let (link_local, ipv4) = own_addresses(addrs.of(&iface.name));
            let link_local = link_local.filter(|_| iface.can_send);
            speaker.set_interface(iface.ifindex, link_local, ipv4, now);
        }
        let names = self.open.iter().map(|i| &i.name).chain(&self.loopbacks);
        let mut networks = BTreeMap::new();
        for net in addrs.attached(names) {
            networks.entry(net.prefix).or_insert(net.ifname);
        }
        for update in self.replace_networks(networks, speaker, now) {
            let _ = rib.updates.send(update).await; // router gone → daemon is shutting down
        }
    }

    async fn let_go(&mut self, speaker: &mut Speaker, rib: &RibSink, now: u64) {
        let is_lost = |i: &&Iface| i.receiver.is_lost("Babel", &i.name, i.ifindex);
        let lost = self.open.iter().filter(is_lost).map(|i| i.ifindex);
        let lost: Vec<u32> = lost.collect();
        if lost.is_empty() {
            return;
        }
        for ifindex in &lost {
            speaker.remove_interface(*ifindex, now);
        }
        // While the interfaces are still here: the log names those of the lost neighbours.
        carry_out(speaker, &self.open, rib, now).await;
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.open)
            .into_iter()
            .partition(|i| lost.contains(&i.ifindex));
        self.open = kept;
        for iface in gone {
            self.waiting.add(iface.name, ());
        }
    }

    fn start(&mut self, speaker: &mut Speaker) {
        let opened = self.waiting.poll(|name, ()| {
            if connected::is_loopback(name) {
                return Ok(None);
            }
            let (ifindex, sock) = open_babel_socket(name)?;
            Ok(Some((ifindex, Arc::new(UdpSocket::from_std(sock)?))))
        });
        for (name, (), opened) in opened {
            let Some((ifindex, sock)) = opened else {
                self.loopbacks.push(name);
                continue;
            };
            info!(interface = %name, ifindex, "Babel listening on [ff02::1:6]:6696");
            // Before the first packet, which the speaker sends once it knows the addresses.
            if let Some(rxcost) = self.cfg.rxcosts.get(&name) {
                speaker.set_rxcost(ifindex, *rxcost);
            }
            let receiver = tokio::spawn(receive(sock.clone(), ifindex, self.pkt_tx.clone()));
            self.open.push(Iface {
                name,
                ifindex,
                sock,
                receiver: Receiver::new(receiver),
                can_send: false,
                is_failing: AtomicBool::new(false),
            });
        }
    }

    /// Originate the networks we are attached to now, and no longer those we were. Returns
    /// the changes for the RIB, which tracks them as connected but lets the kernel own them.
    fn replace_networks(
        &mut self,
        networks: BTreeMap<Prefix, String>,
        speaker: &mut Speaker,
        now: u64,
    ) -> Vec<RouteUpdate> {
        let mut updates = Vec::new();
        let source = connected_source("babel");
        for (prefix, ifname) in &self.networks {
            if networks.contains_key(prefix) {
                continue;
            }
            info!(%prefix, interface = %ifname, "Babel no longer originating connected network");
            // A configured network is originated whether we are attached to it or not.
            if !self.cfg.originate.contains(prefix) {
                speaker.stop_originating(*prefix, Origin::Local, now);
            }
            updates.push(RouteUpdate::Withdraw {
                table: self.cfg.vrf_table,
                prefix: *prefix,
                protocol: Protocol::Connected,
                source,
            });
        }
        for (prefix, ifname) in &networks {
            if self.networks.get(prefix) == Some(ifname) {
                continue;
            }
            info!(%prefix, interface = %ifname, "Babel originating connected network");
            speaker.originate(*prefix, Origin::Local, 0, now);
            let nexthops = vec![NextHop::dev(ifname.clone())];
            let route = Route::new(*prefix, Protocol::Connected, nexthops, 0);
            let route = route.with_table(self.cfg.vrf_table).with_source(source);
            updates.push(RouteUpdate::Announce(route));
        }
        if !self.is_told {
            self.is_told = true;
            updates.push(RouteUpdate::Attached {
                engine: "babel",
                table: self.cfg.vrf_table,
                networks: networks.keys().copied().collect(),
            });
        }
        self.networks = networks;
        updates
    }
}

/// The first IPv6 link-local and the first IPv4 address among those of an interface.
fn own_addresses(addrs: &[connected::IfaceAddr]) -> (Option<Ipv6Addr>, Option<Ipv4Addr>) {
    let link_local = addrs.iter().find_map(|a| match a.addr {
        IpAddr::V6(addr) if a.is_link_local() => Some(addr),
        _ => None,
    });
    let ipv4 = addrs.iter().find_map(|a| match a.addr {
        IpAddr::V4(addr) => Some(addr),
        IpAddr::V6(_) => None,
    });
    (link_local, ipv4)
}

/// Whether a datagram may be a Babel packet: from a link-local address and the Babel
/// port (RFC 8966 §4). Anything else could have been forwarded to us.
fn is_babel_source(src: &SocketAddrV6) -> bool {
    src.ip().is_unicast_link_local() && src.port() == PORT
}

/// Forget the neighbour that BFD lost: the one with that address on the interface of the
/// session.
fn on_bfd_down(speaker: &mut Speaker, down: crate::bfd_path::Target, now: u64) {
    let is_lost = |n: &NeighbourId| down.is_neighbour(n.addr.into(), n.iface);
    let lost: Vec<_> = speaker.neighbours().ids().filter(is_lost).collect();
    for neighbour in lost {
        info!(neighbour = %neighbour.addr, ifindex = neighbour.iface, "Babel neighbour's path is down (BFD)");
        speaker.forget(neighbour, now);
    }
}

/// Do what the speaker wants done.
async fn carry_out(speaker: &mut Speaker, ifaces: &[Iface], rib: &RibSink, now: u64) {
    for output in speaker.take_outputs() {
        match output {
            Output::Send { iface, to, data } => {
                if let Some(i) = ifaces.iter().find(|i| i.ifindex == iface) {
                    // One neighbour that cannot be reached says nothing about the others.
                    if !send_raw(i, to, &data).await && to.is_none() {
                        speaker.send_failed(iface, now);
                    }
                }
            }
            Output::Install {
                prefix,
                next_hop,
                iface,
                metric,
            } => {
                let Some(i) = ifaces.iter().find(|i| i.ifindex == iface) else {
                    continue;
                };
                let route =
                    babel_route(prefix, next_hop, metric, &i.name).with_table(rib.vrf_table);
                let _ = rib.updates.send(RouteUpdate::Announce(route)).await;
            }
            Output::Unreachable(prefix) => {
                let route = Route::hold_down(prefix, Protocol::Babel).with_table(rib.vrf_table);
                let _ = rib.updates.send(RouteUpdate::Announce(route)).await;
            }
            Output::Withdraw(prefix) => {
                let withdraw = RouteUpdate::Withdraw {
                    table: rib.vrf_table,
                    prefix,
                    protocol: Protocol::Babel,
                    source: 0,
                };
                let _ = rib.updates.send(withdraw).await;
            }
            Output::LimitReached(limit) => {
                let key = match limit {
                    Limit::Neighbours => "max-neighbors",
                    Limit::Routes => "max-routes",
                    Limit::RoutesPerNeighbour => "max-routes-per-neighbor",
                };
                warn!("Babel reached its {key}; ignoring what goes beyond it");
            }
            Output::Link {
                neighbour,
                up,
                withheld,
            } => {
                let name = ifaces
                    .iter()
                    .find(|i| i.ifindex == neighbour.iface)
                    .map_or("?", |i| i.name.as_str());
                let state = if up { "up" } else { "lost" };
                info!(neighbour = %neighbour.addr, interface = name, "Babel neighbour {state}");
                if withheld > 0 {
                    warn!("{withheld} more Babel neighbours came or went before that");
                }
            }
        }
    }
}

/// Receive on one interface and pass the datagrams on.
async fn receive(sock: Arc<UdpSocket>, ifindex: u32, pkt_tx: mpsc::Sender<Datagram>) {
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, SocketAddr::V6(src))) => {
                let dg = Datagram {
                    ifindex,
                    src,
                    data: buf[..n].to_vec(),
                };
                if pkt_tx.send(dg).await.is_err() {
                    break;
                }
            }
            Ok((_, SocketAddr::V4(_))) => {} // an AF_INET6 socket; shouldn't happen
            Err(e) => {
                // An error of the interface, for one, passes. Do not go deaf.
                warn!(ifindex, error = %e, "Babel receive failed");
                tokio::time::sleep(RECV_RETRY).await;
            }
        }
    }
}

/// Keep the BFD (RFC 5880) registrations in step with the current neighbour set:
/// register a session as a neighbour appears, deregister it as the neighbour goes
/// away. Each session is keyed by the
/// neighbour's link-local address *and* the interface index that scopes it. The BFD
/// engine reports a session going down on `bfd_notify`, which the run loop turns
/// into an immediate forget + route flush.
async fn reconcile_bfd(
    registered: &mut HashSet<(IpAddr, u32)>,
    neighbours: &NeighbourTable,
    table: u32,
    bfd_register: &mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: &mpsc::Sender<crate::bfd_path::Target>,
) {
    let active: HashSet<(IpAddr, u32)> = neighbours
        .two_way()
        .map(|n| (IpAddr::V6(n.addr), n.iface))
        .collect();
    for (addr, scope) in active.difference(registered).copied().collect::<Vec<_>>() {
        let _ = bfd_register
            .send(crate::bfd::BfdCommand::Register {
                peer: addr,
                scope_id: scope,
                table,
                path: crate::bfd_path::PathOptions::SINGLE_HOP,
                consumer: crate::bfd::BfdConsumer::Babel,
                notify: bfd_notify.clone(),
                auth: None, // Babel uses the global [bfd] key
            })
            .await;
    }
    for (addr, scope) in registered.difference(&active).copied().collect::<Vec<_>>() {
        let _ = bfd_register
            .send(crate::bfd::BfdCommand::Deregister {
                peer: addr,
                scope_id: scope,
                table,
                local: None,
                consumer: crate::bfd::BfdConsumer::Babel,
            })
            .await;
    }
    *registered = active;
}

/// Build a Babel route. The gateway is pinned to `ifname`: a link-local one means
/// nothing without its interface, and an IPv4 one is on that link as well.
fn babel_route(prefix: Prefix, next_hop: IpAddr, metric: u16, ifname: &str) -> Route {
    let nexthops = vec![NextHop::via_dev(next_hop, ifname)];
    Route::new(prefix, Protocol::Babel, nexthops, metric.into())
}

/// Send a Babel packet on `iface` to a neighbour, or to `ff02::1:6`. Returns whether that
/// worked, and warns when it stops working.
async fn send_raw(iface: &Iface, to: Option<Ipv6Addr>, data: &[u8]) -> bool {
    let to = to.unwrap_or(MULTICAST);
    let dst = SocketAddr::V6(SocketAddrV6::new(to, PORT, 0, iface.ifindex));
    let result = iface.sock.send_to(data, dst).await;
    let was_failing = iface.is_failing.swap(result.is_err(), Ordering::Relaxed);
    match &result {
        Err(e) if was_failing => {
            debug!(interface = %iface.name, error = %e, "sending Babel packet")
        }
        Err(e) => warn!(interface = %iface.name, error = %e, "sending Babel packet"),
        Ok(_) => {}
    }
    result.is_ok()
}

/// Open a non-blocking IPv6 UDP socket for Babel on `ifname`: reuse-port +
/// bind-to-device on `[::]:6696`, joined to and sending out via `ff02::1:6` on that
/// interface. Returns its index and the socket. Mirrors [`crate::ripng`]'s socket
/// setup (Babel uses a hop limit of 1, as it is a single-hop-per-link protocol).
fn open_babel_socket(ifname: &str) -> Result<(u32, std::net::UdpSocket)> {
    let cname = CString::new(ifname).context("interface name has an interior NUL")?;
    // SAFETY: `cname` is a valid NUL-terminated string for the call's duration.
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        anyhow::bail!("interface {ifname:?} not found");
    }

    // SAFETY: a plain socket(2); the fd is checked before use.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_INET6, SOCK_DGRAM)");
    }
    // SAFETY: `fd` was just returned by socket() and owned by nobody else; wrapping
    // it ensures it is closed on any early return.
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };

    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;

    // SAFETY: `ifname` bytes + length describe a valid optval buffer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            ifname.as_ptr() as *const c_void,
            ifname.len() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SO_BINDTODEVICE {ifname:?} (needs CAP_NET_RAW)"));
    }

    // bind [::]:6696
    // SAFETY: a zeroed sockaddr_in6 with family/port set is a valid bind addr
    // (sin6_addr stays :: = in6addr_any).
    let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_port = PORT.to_be();
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("bind [::]:6696");
    }

    // Join ff02::1:6 on this interface, and send our multicast out of it.
    // SAFETY: ipv6_mreq is a plain POD; we fill both fields.
    let mut mreq: libc::ipv6_mreq = unsafe { mem::zeroed() };
    mreq.ipv6mr_multiaddr.s6_addr = MULTICAST.octets();
    mreq.ipv6mr_interface = ifindex;
    setsockopt_struct(fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &mreq)
        .context("IPV6_ADD_MEMBERSHIP ff02::1:6")?;
    setsockopt_int(
        fd,
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_IF,
        ifindex as i32,
    )?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 1)?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 1)?;

    Ok((ifindex, sock))
}

/// Derive an 8-octet Babel Router-ID from a dotted-quad router id: the IPv4 in the
/// low four octets (high four zero), giving a stable, unique-per-router value.
pub fn router_id_from_ipv4(v4: Ipv4Addr) -> [u8; 8] {
    let o = v4.octets();
    [0, 0, 0, 0, o[0], o[1], o[2], o[3]]
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_babel::{Packet, Tlv};

    #[test]
    fn router_id_packs_ipv4_into_low_octets() {
        let id = router_id_from_ipv4("10.0.0.1".parse().unwrap());
        assert_eq!(id, [0, 0, 0, 0, 10, 0, 0, 1]);
    }

    #[test]
    fn gateways_of_both_families_are_pinned_to_the_interface() {
        for (prefix, gateway) in [
            ("2001:db8::/32", "fe80::1"),
            ("10.0.0.0/24", "192.0.2.1"),
            ("10.0.0.0/24", "fe80::1"),
        ] {
            let gateway: IpAddr = gateway.parse().unwrap();
            let route = babel_route(prefix.parse().unwrap(), gateway, 96, "eth1");
            assert_eq!(route.nexthops, vec![NextHop::via_dev(gateway, "eth1")]);
            assert_eq!(route.protocol, Protocol::Babel);
            assert_eq!(route.metric, 96);
        }
    }

    /// RFC 8966 §4: a packet that is not from a link-local address and the Babel port
    /// is ignored.
    #[test]
    fn only_link_local_sources_on_the_babel_port_are_neighbours() {
        let from = |ip: &str, port| SocketAddrV6::new(ip.parse().unwrap(), port, 0, 3);
        assert!(is_babel_source(&from("fe80::1", PORT)));
        assert!(!is_babel_source(&from("fe80::1", 40000)));
        assert!(!is_babel_source(&from("2001:db8::1", PORT)));
    }

    fn config(originate: &[&str]) -> BabelConfig {
        BabelConfig {
            router_id: [1; 8],
            interfaces: vec!["wren-absent0".into()],
            rxcosts: BTreeMap::new(),
            originate: originate.iter().map(|p| p.parse().unwrap()).collect(),
            redistribute_metric: 0,
            bfd: false,
            vrf_table: 100,
            limits: Limits::default(),
        }
    }

    #[test]
    fn an_interface_sends_from_its_first_addresses() {
        let addrs = [
            "2001:db8::1",
            "192.0.2.1",
            "fe80::1",
            "fe80::2",
            "192.0.2.2",
        ];
        let addrs = addrs.map(|addr| connected::IfaceAddr {
            addr: addr.parse().unwrap(),
            len: 24,
            other_end: None,
            loopback: false,
        });
        let link_local = Some("fe80::1".parse().unwrap());
        let ipv4 = Some(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(own_addresses(&addrs), (link_local, ipv4));
        assert_eq!(own_addresses(&[]), (None, None));
    }

    /// Our own networks come and go with their interfaces, for the neighbours and in the
    /// RIB. What is configured stays, and a network on two links moves to the other one.
    #[test]
    fn own_networks_follow_the_interfaces() {
        let cfg = config(&["10.3.0.0/24"]);
        let mut interfaces = Interfaces::new(&cfg, mpsc::channel(1).0);
        let mut speaker = Speaker::new([1; 8], 1, Limits::default(), 0);
        speaker.originate(cfg.originate[0], Origin::Local, 0, 0);
        let prefix = |p: &str| p.parse::<Prefix>().unwrap();
        let mut replace = |networks: &[(&str, &str)]| {
            let networks = networks.iter().map(|(p, i)| (prefix(p), i.to_string()));
            let updates = interfaces.replace_networks(networks.collect(), &mut speaker, 0);
            let updates = updates.into_iter().map(|update| {
                if let RouteUpdate::Announce(r) = update {
                    assert_eq!((r.protocol, r.table), (Protocol::Connected, 100));
                    format!("+{} {}", r.prefix, r.nexthops[0].iface.as_ref().unwrap())
                } else if let RouteUpdate::Withdraw { prefix, table, .. } = update {
                    assert_eq!(table, 100);
                    format!("-{prefix}")
                } else if let RouteUpdate::Attached {
                    table, networks, ..
                } = update
                {
                    assert_eq!(table, 100);
                    format!("={}", networks.len())
                } else {
                    panic!("unexpected {update:?}")
                }
            });
            let updates = updates.collect::<Vec<_>>().join(" ");
            let originated = ["10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"];
            (updates, originated.map(|p| speaker.originates(prefix(p))))
        };

        let all = [
            ("10.1.0.0/24", "eth0"),
            ("10.2.0.0/24", "eth0"),
            ("10.3.0.0/24", "eth0"),
        ];
        // The first time it says that these are all.
        let added = "+10.1.0.0/24 eth0 +10.2.0.0/24 eth0 +10.3.0.0/24 eth0 =3";
        assert_eq!(replace(&all), (added.into(), [true, true, true]));
        assert_eq!(replace(&all), (String::new(), [true, true, true]));
        let changes = "-10.1.0.0/24 -10.3.0.0/24 +10.2.0.0/24 eth1";
        let moved = replace(&[("10.2.0.0/24", "eth1")]);
        assert_eq!(moved, (changes.into(), [false, true, true]));
        assert_eq!(replace(&[]), ("-10.2.0.0/24".into(), [false, false, true]));
    }

    /// A missing interface neither ends the engine nor keeps it from answering, and it
    /// still ends when it is told to.
    #[tokio::test]
    async fn the_engine_waits_for_a_missing_interface() {
        let (updates, _routes) = mpsc::channel(8);
        let (_redist, redist) = mpsc::channel(1);
        let (ask, queries) = mpsc::channel(1);
        let (register, _commands) = mpsc::channel(1);
        let (notify, downs) = mpsc::channel(1);
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let engine = tokio::spawn(run(
            config(&[]),
            updates,
            redist,
            queries,
            register,
            notify,
            downs,
            shutdown,
        ));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (respond, answer) = tokio::sync::oneshot::channel();
        let query = BabelQueryRequest {
            query: BabelQuery::Neighbors,
            respond,
        };
        assert!(ask.send(query).await.is_ok(), "the engine has ended");
        assert_eq!(answer.await.unwrap(), "no babel neighbours\n");
        stop.send_replace(true);
        engine.await.unwrap().unwrap();
    }

    /// The engine hears of it when a packet was not sent, so an interface that cannot send
    /// yet does not use up the retractions it starts with.
    #[tokio::test]
    async fn the_engine_learns_that_nothing_could_be_sent() {
        const NO_SUCH_INTERFACE: u32 = i32::MAX as u32;
        let sock = UdpSocket::bind("[::]:0").await.unwrap();
        let ifaces = [Iface {
            name: "gone0".into(),
            ifindex: NO_SUCH_INTERFACE,
            sock: Arc::new(sock),
            receiver: Receiver::new(tokio::spawn(async {})),
            can_send: true,
            is_failing: AtomicBool::new(false),
        }];
        let (updates, _rx) = mpsc::channel(8);
        let rib = RibSink {
            updates,
            vrf_table: 254,
        };
        let mut speaker = Speaker::new([1; 8], 1, Limits::default(), 0);
        let link_local = Some("fe80::1".parse().unwrap());
        speaker.set_interface(NO_SUCH_INTERFACE, link_local, None, 0);
        speaker.originate("2001:db8::/32".parse().unwrap(), Origin::Local, 0, 0);
        let mut now = 0;
        while now < 10_000 {
            now = now.max(speaker.next_wakeup());
            speaker.tick(now);
            carry_out(&mut speaker, &ifaces, &rib, now).await;
        }
        assert!(ifaces[0].is_failing.load(Ordering::Relaxed));

        // Still no routes: the next packets are the three retractions.
        let mut packets = Vec::new();
        while packets.len() < 4 {
            speaker.tick(speaker.next_wakeup());
            for output in speaker.take_outputs() {
                let Output::Send { data, .. } = output else {
                    continue;
                };
                let body = Packet::decode(&data).unwrap().body;
                let is = |f: fn(&Tlv) -> bool| body.iter().any(f);
                if is(|t| matches!(t, Tlv::RetractAll { .. })) {
                    packets.push("retraction");
                } else if is(|t| matches!(t, Tlv::Update { .. })) {
                    packets.push("routes");
                }
            }
        }
        assert_eq!(packets[packets.len() - 1], "routes");
        assert!(
            packets[..3].iter().all(|p| *p == "retraction"),
            "{packets:?}"
        );
    }

    /// Two links can have a neighbour with the same link-local address. BFD says which of
    /// them it lost.
    #[test]
    fn bfd_loses_the_neighbour_on_its_own_interface_only() {
        let addr: Ipv6Addr = "fe80::2".parse().unwrap();
        for failed in [3, 4] {
            let mut speaker = Speaker::new([1; 8], 1, Limits::default(), 0);
            for iface in [3, 4] {
                speaker.set_interface(iface, Some("fe80::1".parse().unwrap()), None, 0);
                // Magic, version, length; a Hello with sequence number 1 every 4 s.
                let hello = [42, 2, 0, 8, 4, 6, 0, 0, 0, 1, 1, 0x90];
                speaker.receive(iface, addr, &hello, 0).unwrap();
            }
            let down = crate::bfd_path::Target {
                peer: addr.into(),
                scope: failed,
                table: wren_core::RT_TABLE_MAIN,
            };
            on_bfd_down(&mut speaker, down, 0);
            let left: Vec<_> = speaker.neighbours().ids().map(|n| n.iface).collect();
            assert_eq!(left, [7 - failed]);
        }
    }
}
