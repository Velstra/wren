//! # The control socket — operational `show` commands
//!
//! A small Unix-domain socket the daemon listens on so an operator can ask a
//! running `wren` about its state (`wren show routes`, à la BIRD's `birdc` or
//! FRR's `vtysh`). The protocol is deliberately trivial: the client writes one
//! command line, the server writes back the rendered text answer and closes.
//!
//! The server never touches the RIB directly — it forwards each parsed query to
//! the task that owns the state and waits for the rendered answer on a oneshot:
//! `show routes` goes to the [central router loop](crate::router), `show bgp` to
//! the [BGP task](crate::bgp). Best-path selection, FIB programming and `show` all
//! stay single-threaded on the one task that owns each RIB.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{info, warn};

#[cfg(feature = "babel")]
use crate::babel::{BabelQuery, BabelQueryRequest};
use crate::bfd::{BfdQuery, BfdQueryRequest};
use crate::bgp::{
    BgpQuery, BgpQueryRequest, EvpnEvent, EvpnSubscribe, FlowSpecEvent, FlowSpecSubscribe,
};
#[cfg(feature = "isis")]
use crate::isis::{IsisQuery, IsisQueryRequest};
use crate::monitor::Feed;
#[cfg(feature = "ospf")]
use crate::ospf::{OspfQuery, OspfQueryRequest};
#[cfg(feature = "ospf3")]
use crate::ospf3::{Ospf3Query, Ospf3QueryRequest};
#[cfg(feature = "pim")]
use crate::pim::{PimQuery, PimQueryRequest};
use crate::query::OwnedQuery;
#[cfg(feature = "rip")]
use crate::rip::{RipQuery, RipQueryRequest};
use crate::router::{Query, QueryRequest, RouteEvent, RouteSubscribe};
#[cfg(feature = "spb")]
use crate::spb::{SpbQueryRequest, SpbSubscribe};
#[cfg(feature = "vrrp")]
use crate::vrrp::VrrpQueryRequest;

/// The query channels the control socket forwards to. Every per-protocol channel
/// is `None` when that protocol is not configured, so `show <proto>` can report
/// that instead of hanging.
#[derive(Clone)]
pub struct Channels {
    /// Reload admission is owned by main, independently of router FIB progress.
    pub reload: mpsc::Sender<oneshot::Sender<crate::router::ReloadStatus>>,
    pub reload_status: watch::Receiver<crate::router::ReloadStatus>,
    /// To the central router loop (`show routes`).
    pub router: mpsc::Sender<QueryRequest>,
    /// To the central router loop to open a route-export stream (`monitor
    /// routes`). Always present — the router always runs.
    pub subscribe: mpsc::Sender<RouteSubscribe>,
    /// To the BGP task to open an EVPN monitor stream (`monitor evpn`), if BGP is
    /// running. This is the EVPN↔fabric bridge feed the fabric controller consumes.
    pub evpn_subscribe: Option<mpsc::Sender<EvpnSubscribe>>,
    /// To the BGP task to open a FlowSpec monitor stream (`monitor flowspec`),
    /// if BGP is running — the mitigation feed a forwarding datapath consumes.
    pub flowspec_subscribe: Option<mpsc::Sender<FlowSpecSubscribe>>,
    /// To the BGP task to open a VPNv4 monitor stream (`monitor vpnv4`), if BGP is
    /// running — the label bindings and VRF imports an MPLS dataplane consumes.
    pub vpn_subscribe: Option<mpsc::Sender<crate::bgp_vpn::VpnSubscribe>>,
    /// To the BGP task (`show bgp`), if BGP is running.
    pub bgp: Option<mpsc::Sender<BgpQueryRequest>>,
    /// To the BFD task (`show bfd`), if any BFD session is configured.
    pub bfd: Option<mpsc::Sender<BfdQueryRequest>>,
    /// To the OSPF task (`show ospf`), if OSPF is running.
    #[cfg(feature = "ospf")]
    pub ospf: Option<mpsc::Sender<OspfQueryRequest>>,
    /// To the OSPFv3 task (`show ospf3`), if OSPFv3 is running.
    #[cfg(feature = "ospf3")]
    pub ospf3: Option<mpsc::Sender<Ospf3QueryRequest>>,
    /// To the IS-IS task (`show isis`), if IS-IS is running.
    #[cfg(feature = "isis")]
    pub isis: Option<mpsc::Sender<IsisQueryRequest>>,
    /// To the Babel task (`show babel`), if Babel is running.
    #[cfg(feature = "babel")]
    pub babel: Option<mpsc::Sender<BabelQueryRequest>>,
    /// To the RIP task (`show rip`), if RIPv2 is running.
    #[cfg(feature = "rip")]
    pub rip: Option<mpsc::Sender<RipQueryRequest>>,
    /// To the RIPng task (`show ripng`), if RIPng is running.
    #[cfg(feature = "rip")]
    pub ripng: Option<mpsc::Sender<RipQueryRequest>>,
    /// To the VRRP task (`show vrrp`), if any virtual router is configured.
    #[cfg(feature = "vrrp")]
    pub vrrp: Option<mpsc::Sender<VrrpQueryRequest>>,
    /// To the PIM-SM task (`show pim`), if PIM is running.
    #[cfg(feature = "pim")]
    pub pim: Option<mpsc::Sender<PimQueryRequest>>,
    /// To the SPB engine (`show spb`), through the broker that answers "not
    /// enabled" while SPB is stopped.
    #[cfg(feature = "spb")]
    pub spb: Option<mpsc::Sender<SpbQueryRequest>>,
    /// To the SPB engine to open a forwarding feed (`monitor spb`): the SPBM /
    /// SPBV FDB a data plane programs.
    #[cfg(feature = "spb")]
    pub spb_subscribe: Option<mpsc::Sender<SpbSubscribe>>,
}

/// Serve the control socket at `path`, forwarding queries to the owning tasks.
///
/// Recreates the socket (removing a stale one from a previous run) and accepts
/// connections until cancelled. Binding failures (e.g. an unwritable `/run`)
/// propagate to the caller, which logs them and leaves the daemon running without
/// a control socket.
pub async fn serve(path: PathBuf, channels: Channels) -> Result<()> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    // A leftover socket file from a previous run would make bind fail with EADDRINUSE.
    let _ = std::fs::remove_file(&path);
    let listener =
        UnixListener::bind(&path).with_context(|| format!("binding control socket {path:?}"))?;
    // Restrict the socket to owner (root) rather than relying on the inherited
    // umask: the control protocol accepts actions (e.g. `bgp refresh <peer>`),
    // not just read-only `show`, so an unprivileged local user must not be able
    // to connect.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("securing control socket {path:?}"))?;
    }
    info!(socket = ?path, "control socket listening");

    loop {
        let (stream, _) = listener
            .accept()
            .await
            .context("accepting control client")?;
        let channels = channels.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, channels).await {
                warn!(error = %e, "control connection");
            }
        });
    }
}

/// Read one command line, answer it, and close the connection.
async fn handle_conn(stream: UnixStream, channels: Channels) -> Result<()> {
    let mut reader = BufReader::new(stream);
    // Read one command line, but cap it: an unterminated line would otherwise
    // let a client grow this connection's buffer without bound. Uses the
    // BufReader's fill_buf/consume so the reader stays intact for the long-lived
    // subscribe path (which only writes afterwards).
    const MAX_COMMAND_LEN: usize = 4096;
    let mut line_buf: Vec<u8> = Vec::new();
    loop {
        let chunk = reader.fill_buf().await.context("reading command")?;
        if chunk.is_empty() {
            break; // EOF before newline
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            line_buf.extend_from_slice(&chunk[..pos]);
            reader.consume(pos + 1);
            break;
        }
        let taken = chunk.len();
        line_buf.extend_from_slice(chunk);
        reader.consume(taken);
        if line_buf.len() > MAX_COMMAND_LEN {
            anyhow::bail!("control command exceeds {MAX_COMMAND_LEN} bytes");
        }
    }
    let line = String::from_utf8_lossy(&line_buf);
    let line = line.trim();

    if line == "show reload" || line == "reload" {
        let response = if line == "show reload" {
            channels.reload_status.borrow().render()
        } else {
            reload_response(&channels.reload, channels.reload_status.clone()).await
        };
        reader.get_mut().write_all(response.as_bytes()).await?;
        return Ok(());
    }

    // A subscribe command opens a long-lived export stream rather than a one-shot
    // query/response, so handle it before the per-protocol parsers. `monitor evpn`
    // is checked first (its object distinguishes it from `monitor routes`).
    if is_evpn_subscribe_command(line) {
        return stream_evpn(reader, &channels.evpn_subscribe).await;
    }
    if is_flowspec_subscribe_command(line) {
        return stream_flowspec(reader, &channels.flowspec_subscribe).await;
    }
    if is_vpnv4_subscribe_command(line) {
        return stream_vpnv4(reader, &channels.vpn_subscribe).await;
    }
    #[cfg(feature = "spb")]
    if is_spb_subscribe_command(line) {
        return stream_spb(reader, &channels.spb_subscribe).await;
    }
    if is_subscribe_command(line) {
        return stream_routes(reader, &channels.subscribe).await;
    }

    // Dispatch the command to the first protocol that recognises it. Each disabled
    // protocol's arm is compiled out with its feature, so the unknown-command fallback
    // simply takes over. BGP and `show routes` are always present.
    let mut response: Option<String> = None;
    // `show metrics` is the one command that aggregates across tasks: it concatenates
    // the router's RIB metrics with the BGP task's session metrics into one Prometheus
    // exposition. Each task owns distinct metric families, so the families never
    // collide. Handled before the per-protocol parsers (none of which match it).
    if is_metrics_command(line) {
        let mut out = ask(&channels.router, Query::Metrics, "router").await;
        if let Some(bgp) = &channels.bgp {
            out.push_str(&ask(bgp, BgpQuery::Metrics, "bgp").await);
        }
        if let Some(bfd) = &channels.bfd {
            let metrics = ask(bfd, BfdQuery::Metrics, "bfd").await;
            // Not the message that BFD is not enabled.
            if metrics.starts_with("# HELP") {
                out.push_str(&metrics);
            }
        }
        response = Some(out);
    }
    if response.is_none() {
        if let Some(query) = parse_bgp_query(line) {
            response = Some(ask_opt(&channels.bgp, query, "bgp").await);
        }
    }
    if response.is_none() {
        if let Some(query) = parse_bfd_query(line) {
            response = Some(ask_opt(&channels.bfd, query, "bfd").await);
        }
    }
    #[cfg(feature = "ospf3")]
    if response.is_none() {
        if let Some(query) = parse_ospf3_query(line) {
            response = Some(ask_opt(&channels.ospf3, query, "ospf3").await);
        }
    }
    #[cfg(feature = "ospf")]
    if response.is_none() {
        if let Some(query) = parse_ospf_query(line) {
            response = Some(ask_opt(&channels.ospf, query, "ospf").await);
        }
    }
    #[cfg(feature = "isis")]
    if response.is_none() {
        if let Some(query) = parse_isis_query(line) {
            response = Some(ask_opt(&channels.isis, query, "isis").await);
        }
    }
    #[cfg(feature = "babel")]
    if response.is_none() {
        if let Some(query) = parse_babel_query(line) {
            response = Some(ask_opt(&channels.babel, query, "babel").await);
        }
    }
    #[cfg(feature = "rip")]
    if response.is_none() {
        if let Some(query) = parse_rip_query(line, "ripng") {
            response = Some(ask_opt(&channels.ripng, query, "ripng").await);
        } else if let Some(query) = parse_rip_query(line, "rip") {
            response = Some(ask_opt(&channels.rip, query, "rip").await);
        }
    }
    #[cfg(feature = "vrrp")]
    if response.is_none() {
        if let Some(query) = crate::vrrp::parse_vrrp_query(line) {
            response = Some(ask_opt(&channels.vrrp, query, "vrrp").await);
        }
    }
    #[cfg(feature = "pim")]
    if response.is_none() {
        if let Some(query) = parse_pim_query(line) {
            response = Some(ask_opt(&channels.pim, query, "pim").await);
        }
    }
    #[cfg(feature = "spb")]
    if response.is_none() {
        if let Some(query) = crate::spb::parse_spb_query(line) {
            response = Some(ask_opt(&channels.spb, query, "spb").await);
        }
    }
    if response.is_none() {
        if let Some(query) = parse_query(line) {
            response = Some(ask(&channels.router, query, "router").await);
        }
    }
    let response = response.unwrap_or_else(|| {
        format!(
            "error: unknown command {line:?}\n\
             usage: show routes [protocol] | show bgp [routes|paths|neighbors|roa|evpn [es]|flowspec|sr-policy|link-state|vpnv4 [vrf]] | \
             show evpn | bgp refresh <peer> | evpn advertise|withdraw <vni> <mac> [ip] [interface <if>] | \
             show ospf [neighbors|interfaces|database] | show ospf3 [neighbors|interfaces] | \
             show isis [neighbors|interfaces|database] | show babel [neighbors|routes] | \
             show bfd | show rip | show ripng | show vrrp | show pim [neighbors|mroute] | show vrf | \
             show spb [adjacency|fdb [unicast|multicast|spbv]|path <system-id> [ect <n>]|database] | \
             show metrics | monitor routes | monitor evpn | monitor flowspec | monitor vpnv4 | monitor spb\n"
        )
    });

    reader
        .get_mut()
        .write_all(response.as_bytes())
        .await
        .context("writing response")?;
    Ok(())
}

/// Forward a query to the task that owns the state and await its rendered answer.
/// One generic body for every protocol: build the request, send it, await the
/// oneshot, and fall back to an `unavailable` message if the task is gone.
async fn ask<R: OwnedQuery>(queries: &mpsc::Sender<R>, query: R::Query, name: &str) -> String {
    let (tx, rx) = oneshot::channel();
    if queries.send(R::build(query, tx)).await.is_err() {
        return format!("error: {name} unavailable\n");
    }
    rx.await
        .unwrap_or_else(|_| format!("error: {name} unavailable\n"))
}

/// Like [`ask`], for a protocol whose task may not be running: reply that it is
/// not enabled rather than hanging on a channel that was never created.
async fn ask_opt<R: OwnedQuery>(
    queries: &Option<mpsc::Sender<R>>,
    query: R::Query,
    name: &str,
) -> String {
    match queries {
        Some(q) => ask(q, query, name).await,
        None => format!("{name} is not enabled\n"),
    }
}

/// Whether `line` is the `show metrics` command (or the bare `metrics`). This is
/// the one command answered by aggregating several tasks rather than a single typed
/// query, so it is recognised here instead of in a per-protocol parser.
pub fn is_metrics_command(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    match tokens.next() {
        Some("metrics") => tokens.next().is_none(),
        Some("show") => tokens.next() == Some("metrics") && tokens.next().is_none(),
        _ => false,
    }
}

/// Whether `line` opens a route-export subscription. The verb is `monitor` (à la
/// `ip monitor route`) or `subscribe`; the object is `routes`/`route`. This stream
/// is the FPM-style feed an external forwarding plane consumes, so it is
/// recognised before the one-shot `show` parsers.
pub fn is_subscribe_command(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    match tokens.next() {
        Some("monitor") | Some("subscribe") => {
            matches!(tokens.next(), Some("routes") | Some("route")) && tokens.next().is_none()
        }
        _ => false,
    }
}

/// Whether `line` opens a VPNv4 monitor subscription (`monitor vpnv4`): the VRF
/// label bindings and imported VPN routes an MPLS dataplane would program.
pub fn is_vpnv4_subscribe_command(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    match tokens.next() {
        Some("monitor") | Some("subscribe") => {
            tokens.next() == Some("vpnv4") && tokens.next().is_none()
        }
        _ => false,
    }
}

/// Whether `line` opens a FlowSpec monitor subscription (`monitor flowspec`).
/// The mitigation counterpart of [`is_evpn_subscribe_command`]: the feed a
/// forwarding datapath consumes to enforce the rules this speaker selected.
pub fn is_flowspec_subscribe_command(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    match tokens.next() {
        Some("monitor") | Some("subscribe") => {
            tokens.next() == Some("flowspec") && tokens.next().is_none()
        }
        _ => false,
    }
}

/// Whether `line` opens the SPB forwarding feed (`monitor spb`): the SPBM and
/// SPBV FDB, snapshot then changes, that the fabric data plane programs.
#[cfg(feature = "spb")]
pub fn is_spb_subscribe_command(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    match tokens.next() {
        Some("monitor") | Some("subscribe") => {
            tokens.next() == Some("spb") && tokens.next().is_none()
        }
        _ => false,
    }
}

/// Whether `line` opens an EVPN monitor subscription (`monitor evpn`). Same verb
/// as [`is_subscribe_command`] (`monitor`/`subscribe`) but the object is `evpn`;
/// this is the FPM-style EVPN feed the Velstra fabric controller consumes to
/// program its overlay maps (the EVPN↔fabric bridge).
pub fn is_evpn_subscribe_command(line: &str) -> bool {
    let mut tokens = line.split_whitespace();
    match tokens.next() {
        Some("monitor") | Some("subscribe") => {
            tokens.next() == Some("evpn") && tokens.next().is_none()
        }
        _ => false,
    }
}

/// Render one [`RouteEvent`] as a single line of the route-export stream:
///
/// ```text
/// + <prefix> table <t> [via <gw>] [dev <dev>] … proto <p> metric <m>   (update)
/// - <prefix> table <t>                                                 (withdraw)
/// % end-of-dump                                                        (snapshot done)
/// ```
///
/// The format is line-based and stable so an external forwarding plane (the
/// Velstra eBPF datapath) can parse it; `table` is always printed so the VRF is
/// unambiguous, and each next-hop carries its gateway and/or egress interface.
fn format_route_event(event: &RouteEvent) -> String {
    let mut out = String::new();
    match event {
        RouteEvent::Update(route) => {
            let _ = write!(out, "+ {} table {}", route.prefix, route.table);
            for nh in &route.nexthops {
                if let Some(gw) = nh.gateway {
                    let _ = write!(out, " via {gw}");
                }
                if let Some(dev) = &nh.iface {
                    let _ = write!(out, " dev {dev}");
                }
            }
            let _ = writeln!(
                out,
                " proto {} metric {}",
                route.protocol.name(),
                route.metric
            );
        }
        RouteEvent::Withdraw { table, prefix } => {
            let _ = writeln!(out, "- {prefix} table {table}");
        }
        RouteEvent::EndOfDump => out.push_str("% end-of-dump\n"),
    }
    out
}

/// Render one [`EvpnEvent`] as a single line of the EVPN monitor stream:
///
/// ```text
/// + evpn vni <vni> mac <mac> [ip <ip>] vtep <vtep> [srv6 <sid>]  (remote MAC learn/change)
/// - evpn vni <vni> mac <mac>                          (remote MAC withdraw)
/// + evpn vni <vni> flood <vtep> [srv6 <sid>]          (BUM flood VTEP add)
/// - evpn vni <vni> flood <vtep>                       (BUM flood VTEP remove)
/// + evpn l3vni <vni> prefix <p> vtep <v> [router-mac <m>] [gw <g>] [srv6 <sid>]
///                                                     (remote subnet learn/change)
/// - evpn l3vni <vni> prefix <p>                       (remote subnet withdraw)
/// + evpn es <esi> local name <n> mode <m> vnis <v,..> [interfaces <i,..>]
///                                                     (local segment, snapshot only)
/// + evpn es <esi> peer <ip>                           (split-horizon peer joined)
/// - evpn es <esi> peer <ip>                           (split-horizon peer left)
/// + evpn df <esi> vni <vni> pe <ip> role df|non-df    (DF election result)
/// + evpn ad <esi> pe <ip> mode <m> label <l>          (PE reaches the segment)
/// - evpn ad <esi> pe <ip>                             (mass withdrawal)
/// + evpn alias <esi> vni <vni> vteps <ip,..> mode <m> (aliasing / backup set)
/// - evpn alias <esi> vni <vni>                        (no PE reaches it)
/// + evpn mac-es vni <vni> mac <mac> esi <esi>         (MAC sits behind a segment)
/// - evpn mac-es vni <vni> mac <mac>                   (binding gone)
/// % end-of-dump                                       (snapshot done)
/// ```
///
/// The multihoming lines (RFC 7432 §8) put a new keyword right after `evpn`, so a
/// consumer that only knows the `vni`/`l3vni` lines skips them. For a MAC behind a
/// segment the `vni … mac` line's `vtep` is where to forward it after aliasing and
/// mass withdrawal (the advertiser while its per-ES route stands, otherwise the
/// lowest PE left in the alias set), and the MAC is withdrawn when no PE reaches
/// the segment — so an old consumer still converges.
///
/// Line-based and stable so the fabric controller can parse it into overlay-map
/// updates. The MAC is lower-case colon-hex; `vni` names the EVI's L2 VNI.
///
/// The prefix lines use the distinct keyword `l3vni`, not `vni`, precisely so a
/// consumer written against the earlier format keeps working: it matches on the
/// keyword after the verb, so an unrecognised line is skipped rather than mistaken
/// for a bridging update on some VNI it serves. Extensions here stay append-only
/// for that reason.
pub(crate) fn format_evpn_event(event: &EvpnEvent) -> String {
    let mut out = String::new();
    match event {
        EvpnEvent::MacUpdate {
            vni,
            mac,
            ip,
            vtep,
            srv6_sid,
        } => {
            let _ = write!(out, "+ evpn vni {vni} mac {}", fmt_mac(mac));
            if let Some(ip) = ip {
                let _ = write!(out, " ip {ip}");
            }
            let _ = write!(out, " vtep {vtep}");
            if let Some(sid) = srv6_sid {
                let _ = write!(out, " srv6 {}", wren_bgp::srv6::sid_to_string(sid));
            }
            out.push('\n');
        }
        EvpnEvent::MacWithdraw { vni, mac } => {
            let _ = writeln!(out, "- evpn vni {vni} mac {}", fmt_mac(mac));
        }
        EvpnEvent::FloodUpdate {
            vni,
            vtep,
            srv6_sid,
        } => {
            let _ = write!(out, "+ evpn vni {vni} flood {vtep}");
            // The End.DT2M SID, when the peer runs SRv6. Without it a consumer on
            // an SRv6 fabric has a flood *peer* and no flood *target*: the VTEP
            // address identifies the advertiser but is not something an SRv6
            // datapath can encapsulate toward, so BUM traffic simply stops.
            if let Some(sid) = srv6_sid {
                let _ = write!(out, " srv6 {}", wren_bgp::srv6::sid_to_string(sid));
            }
            out.push('\n');
        }
        EvpnEvent::FloodWithdraw { vni, vtep } => {
            let _ = writeln!(out, "- evpn vni {vni} flood {vtep}");
        }
        EvpnEvent::PrefixUpdate {
            l3_vni,
            prefix,
            vtep,
            router_mac,
            gw,
            srv6_sid,
        } => {
            let _ = write!(out, "+ evpn l3vni {l3_vni} prefix {prefix} vtep {vtep}");
            if let Some(mac) = router_mac {
                let _ = write!(out, " router-mac {}", fmt_mac(mac));
            }
            if let Some(gw) = gw {
                let _ = write!(out, " gw {gw}");
            }
            if let Some(sid) = srv6_sid {
                let _ = write!(out, " srv6 {}", wren_bgp::srv6::sid_to_string(sid));
            }
            out.push('\n');
        }
        EvpnEvent::PrefixWithdraw { l3_vni, prefix } => {
            let _ = writeln!(out, "- evpn l3vni {l3_vni} prefix {prefix}");
        }
        EvpnEvent::EsLocal {
            esi,
            name,
            single_active,
            vnis,
            interfaces,
        } => {
            let _ = write!(
                out,
                "+ evpn es {esi} local name {name} mode {} vnis {}",
                fmt_mode(*single_active),
                vnis.iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            if !interfaces.is_empty() {
                let _ = write!(out, " interfaces {}", interfaces.join(","));
            }
            out.push('\n');
        }
        EvpnEvent::EsPeerUpdate { esi, pe } => {
            let _ = writeln!(out, "+ evpn es {esi} peer {pe}");
        }
        EvpnEvent::EsPeerWithdraw { esi, pe } => {
            let _ = writeln!(out, "- evpn es {esi} peer {pe}");
        }
        EvpnEvent::DfUpdate {
            esi,
            vni,
            df,
            local,
        } => {
            let role = if *local { "df" } else { "non-df" };
            let _ = writeln!(out, "+ evpn df {esi} vni {vni} pe {df} role {role}");
        }
        EvpnEvent::AdUpdate {
            esi,
            pe,
            single_active,
            label,
        } => {
            let _ = writeln!(
                out,
                "+ evpn ad {esi} pe {pe} mode {} label {label}",
                fmt_mode(*single_active)
            );
        }
        EvpnEvent::AdWithdraw { esi, pe } => {
            let _ = writeln!(out, "- evpn ad {esi} pe {pe}");
        }
        EvpnEvent::AliasUpdate {
            vni,
            esi,
            vteps,
            single_active,
        } => {
            let _ = writeln!(
                out,
                "+ evpn alias {esi} vni {vni} vteps {} mode {}",
                vteps
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(","),
                fmt_mode(*single_active)
            );
        }
        EvpnEvent::AliasWithdraw { vni, esi } => {
            let _ = writeln!(out, "- evpn alias {esi} vni {vni}");
        }
        EvpnEvent::MacEsUpdate { vni, mac, esi } => {
            let _ = writeln!(
                out,
                "+ evpn mac-es vni {vni} mac {} esi {esi}",
                fmt_mac(mac)
            );
        }
        EvpnEvent::MacEsWithdraw { vni, mac } => {
            let _ = writeln!(out, "- evpn mac-es vni {vni} mac {}", fmt_mac(mac));
        }
        EvpnEvent::EndOfDump => out.push_str("% end-of-dump\n"),
    }
    out
}

/// A segment's redundancy mode as `monitor evpn` writes it.
fn fmt_mode(single_active: bool) -> &'static str {
    if single_active {
        "single-active"
    } else {
        "all-active"
    }
}

/// Format a MAC address as lower-case colon-hex (`aa:bb:cc:dd:ee:ff`).
fn fmt_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parse one control command line into a [`Query`]. Returns `None` for anything
/// not understood, so the caller can reply with usage.
pub fn parse_query(line: &str) -> Option<Query> {
    let mut tokens = line.split_whitespace();
    match tokens.next()? {
        "show" => match tokens.next()? {
            "routes" | "route" => {
                let protocol = match tokens.next() {
                    Some(name) => Some(crate::protocol_from_name(name)?),
                    None => None,
                };
                // A trailing extra token is a malformed command.
                if tokens.next().is_some() {
                    return None;
                }
                Some(Query::Routes { protocol })
            }
            "vrf" | "vrfs" => {
                if tokens.next().is_some() {
                    return None;
                }
                Some(Query::Vrfs)
            }
            _ => None,
        },
        _ => None,
    }
}

/// Parse a BGP command into a [`BgpQuery`]. Two forms are accepted: the read-only
/// `show bgp [routes|neighbors]` (a bare `show bgp` defaults to the routes view),
/// and the action `bgp refresh <peer>` which sends that peer a ROUTE-REFRESH
/// (RFC 2918). Returns `None` for anything else (so the caller can fall through to
/// the other parsers).
pub fn parse_bgp_query(line: &str) -> Option<BgpQuery> {
    let mut tokens = line.split_whitespace();
    match tokens.next()? {
        "show" => match tokens.next()? {
            "bgp" => {
                let query = match tokens.next() {
                    None | Some("routes") | Some("route") => BgpQuery::Routes,
                    Some("paths") | Some("path") => BgpQuery::Paths,
                    Some("neighbors") | Some("neighbours") | Some("summary") => BgpQuery::Neighbors,
                    Some("roa") | Some("roas") => BgpQuery::Roa,
                    // `show bgp evpn [es]`: the EVPN table, or the multihomed
                    // Ethernet Segments (RFC 7432 §8).
                    Some("evpn") => match tokens.next() {
                        None => BgpQuery::Evpn,
                        Some("es") | Some("segment") | Some("segments") => BgpQuery::EvpnEs,
                        Some(_) => return None,
                    },
                    Some("flowspec") => BgpQuery::FlowSpec,
                    Some("sr-policy") | Some("srpolicy") => BgpQuery::SrPolicy,
                    Some("link-state") | Some("linkstate") | Some("ls") => BgpQuery::LinkState,
                    // `show bgp vpnv4 [vrf]`: the VPN-IPv4 table, or the per-VRF view.
                    Some("vpnv4") => match tokens.next() {
                        None => BgpQuery::Vpnv4,
                        Some("vrf") | Some("vrfs") => BgpQuery::Vpnv4Vrfs,
                        Some(_) => return None,
                    },
                    Some(_) => return None,
                };
                // A trailing extra token is a malformed command.
                if tokens.next().is_some() {
                    return None;
                }
                Some(query)
            }
            // `show evpn`: the per-EVI MAC-VRF views (RFC 7432 §9).
            "evpn" => {
                if tokens.next().is_some() {
                    return None;
                }
                Some(BgpQuery::EvpnVnis)
            }
            // `show sr-policy`: the selected SR Policies (RFC 9256, SAFI 73).
            "sr-policy" | "srpolicy" => {
                if tokens.next().is_some() {
                    return None;
                }
                Some(BgpQuery::SrPolicy)
            }
            _ => None,
        },
        // `bgp refresh <addr>`: the address is required and must parse, then the
        // command takes no more tokens.
        "bgp" => {
            if tokens.next()? != "refresh" {
                return None;
            }
            let addr = tokens.next()?.parse().ok()?;
            if tokens.next().is_some() {
                return None;
            }
            Some(BgpQuery::Refresh(addr))
        }
        // `evpn advertise|withdraw <vni> <mac> [ip] [interface <if>]`: dynamically
        // originate or withdraw a type-2 MAC/IP route at runtime — the write-side
        // counterpart to the `monitor evpn` read feed. `<vni>` is the L2 VNI, `<mac>`
        // is colon-hex, the optional `<ip>` is a host address for ARP/ND suppression,
        // and `interface` names where the MAC was learned (a segment interface gives
        // the route the segment's ESI).
        "evpn" => {
            let withdraw = match tokens.next()? {
                "advertise" => false,
                "withdraw" => true,
                _ => return None,
            };
            let vni: u32 = tokens.next()?.parse().ok()?;
            let mac = parse_mac(tokens.next()?)?;
            // `[ip] [interface <name>]`, in that order.
            let mut ip = None;
            let mut interface = None;
            let mut next = tokens.next();
            if let Some(s) = next.filter(|s| *s != "interface") {
                ip = Some(s.parse::<std::net::IpAddr>().ok()?);
                next = tokens.next();
            }
            if next == Some("interface") {
                interface = Some(tokens.next()?.to_string());
                next = tokens.next();
            }
            if next.is_some() {
                return None;
            }
            Some(BgpQuery::EvpnAdvertise {
                vni,
                mac,
                ip,
                interface,
                withdraw,
            })
        }
        _ => None,
    }
}

/// Parse a MAC address in `aa:bb:cc:dd:ee:ff` form into its six octets. Returns
/// `None` unless it is exactly six colon-separated hexadecimal bytes.
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

/// Parse a `show pim [neighbors|mroute]` command into a [`PimQuery`]. A bare `show
/// pim` defaults to the neighbours view. Returns `None` for anything else (so the
/// caller can fall through to the other query parsers).
#[cfg(feature = "pim")]
pub fn parse_pim_query(line: &str) -> Option<PimQuery> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != "pim" {
        return None;
    }
    let query = match tokens.next() {
        None | Some("neighbors") | Some("neighbours") => PimQuery::Neighbors,
        Some("mroute") | Some("mroutes") | Some("tree") => PimQuery::Mroute,
        Some(_) => return None,
    };
    // A trailing extra token is a malformed command.
    if tokens.next().is_some() {
        return None;
    }
    Some(query)
}

/// Parse a `show bfd` command into a [`BfdQuery`]. BFD keeps only session state,
/// so the sole view is the session table; a bare `show bfd` (or `show bfd
/// sessions`) is it. Returns `None` for anything else (so the caller can fall
/// through to the other parsers).
pub fn parse_bfd_query(line: &str) -> Option<BfdQuery> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != "bfd" {
        return None;
    }
    let query = match tokens.next() {
        None | Some("sessions") | Some("session") | Some("neighbors") | Some("neighbours") => {
            BfdQuery::Sessions
        }
        Some(_) => return None,
    };
    // A trailing extra token is a malformed command.
    if tokens.next().is_some() {
        return None;
    }
    Some(query)
}

/// Parse a `show ospf [neighbors|interfaces]` command into an [`OspfQuery`]. A
/// bare `show ospf` defaults to the neighbours view. Returns `None` for anything
/// else (so the caller can fall through to the other query parsers).
#[cfg(feature = "ospf")]
pub fn parse_ospf_query(line: &str) -> Option<OspfQuery> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != "ospf" {
        return None;
    }
    let query = match tokens.next() {
        None | Some("neighbors") | Some("neighbours") => OspfQuery::Neighbors,
        Some("interfaces") | Some("interface") | Some("iface") => OspfQuery::Interfaces,
        Some("database") | Some("db") | Some("lsdb") => OspfQuery::Database,
        Some(_) => return None,
    };
    // A trailing extra token is a malformed command.
    if tokens.next().is_some() {
        return None;
    }
    Some(query)
}

/// Parse a `show ospf3 [neighbors|interfaces]` command into an [`Ospf3Query`]. A
/// bare `show ospf3` defaults to the neighbours view. Returns `None` for anything
/// else (so the caller can fall through; note the keyword is the exact token
/// `ospf3`, so `show ospf` is not matched here).
#[cfg(feature = "ospf3")]
pub fn parse_ospf3_query(line: &str) -> Option<Ospf3Query> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != "ospf3" {
        return None;
    }
    let query = match tokens.next() {
        None | Some("neighbors") | Some("neighbours") => Ospf3Query::Neighbors,
        Some("interfaces") | Some("interface") | Some("iface") => Ospf3Query::Interfaces,
        Some(_) => return None,
    };
    // A trailing extra token is a malformed command.
    if tokens.next().is_some() {
        return None;
    }
    Some(query)
}

/// Parse a `show isis [neighbors|interfaces|database]` command into an
/// [`IsisQuery`]. A bare `show isis` defaults to the adjacencies view. Returns
/// `None` for anything else (so the caller can fall through to the other parsers).
#[cfg(feature = "isis")]
pub fn parse_isis_query(line: &str) -> Option<IsisQuery> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != "isis" {
        return None;
    }
    let query = match tokens.next() {
        None | Some("neighbors") | Some("neighbours") | Some("adjacencies") => IsisQuery::Neighbors,
        Some("interfaces") | Some("interface") | Some("iface") => IsisQuery::Interfaces,
        Some("database") | Some("db") | Some("lsdb") => IsisQuery::Database,
        Some(_) => return None,
    };
    // A trailing extra token is a malformed command.
    if tokens.next().is_some() {
        return None;
    }
    Some(query)
}

/// Parse a `show babel [neighbors|routes]` command into a [`BabelQuery`]. A bare
/// `show babel` defaults to the neighbours view. Returns `None` for anything else.
#[cfg(feature = "babel")]
pub fn parse_babel_query(line: &str) -> Option<BabelQuery> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != "babel" {
        return None;
    }
    let query = match tokens.next() {
        None | Some("neighbors") | Some("neighbours") => BabelQuery::Neighbors,
        Some("routes") | Some("route") => BabelQuery::Routes,
        Some(_) => return None,
    };
    // A trailing extra token is a malformed command.
    if tokens.next().is_some() {
        return None;
    }
    Some(query)
}

/// Parse a `show rip` / `show ripng` command into a [`RipQuery`], matching the
/// given `keyword` (`"rip"` or `"ripng"`). RIP keeps no adjacency state, so the
/// only view is its routing table; a bare `show rip` (or `show rip routes`) is the
/// table. Returns `None` for anything else (so the caller can fall through).
#[cfg(feature = "rip")]
pub fn parse_rip_query(line: &str, keyword: &str) -> Option<RipQuery> {
    let mut tokens = line.split_whitespace();
    if tokens.next()? != "show" || tokens.next()? != keyword {
        return None;
    }
    let query = match tokens.next() {
        None | Some("routes") | Some("route") => RipQuery::Routes,
        Some(_) => return None,
    };
    // A trailing extra token is a malformed command.
    if tokens.next().is_some() {
        return None;
    }
    Some(query)
}

/// Connect to a running daemon's control socket, send `command`, print the reply.
/// Used by the `wren show …` client subcommand.
pub async fn run_client(path: &Path, command: &str) -> Result<()> {
    let mut stream = UnixStream::connect(path).await.with_context(|| {
        format!("connecting to control socket {path:?} (is wren running with --socket {path:?}?)")
    })?;
    stream.write_all(command.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.shutdown().await?; // EOF on the write half so the server can finish

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .context("reading response")?;
    print!("{response}");
    Ok(())
}

/// How long `wren reload` waits for an engine it has started to fail. Most of what stops
/// one, such as a socket or a file, does so at once.
const SETTLE: Duration = Duration::from_millis(300);

async fn reload_response(
    requests: &mpsc::Sender<oneshot::Sender<crate::router::ReloadStatus>>,
    mut status: watch::Receiver<crate::router::ReloadStatus>,
) -> String {
    let (reply, accepted) = oneshot::channel();
    if requests.try_send(reply).is_err() {
        let mut rejected = status.borrow().clone();
        rejected.state = "rejected";
        rejected.detail = Some("reload admission unavailable; running generation unchanged".into());
        return rejected.render();
    }
    let admitted = match tokio::time::timeout(Duration::from_secs(5), accepted).await {
        Ok(Ok(admitted)) => admitted,
        _ => {
            let mut pending = status.borrow().clone();
            pending.state = "pending";
            pending.detail = Some("admission outcome unknown; inspect show reload".into());
            return pending.render();
        }
    };
    if admitted.state == "rejected" {
        return admitted.render();
    }
    let generation = admitted.generation;
    let completion = async {
        let mut done = None;
        loop {
            let ours = status.borrow_and_update().of(generation);
            let Some(ours) = ours.filter(|ours| done.is_none() || ours.is_done()) else {
                return done.unwrap_or_else(|| {
                    let mut superseded = admitted.clone();
                    superseded.state = "superseded";
                    superseded.detail = Some("a newer routing generation was admitted".into());
                    superseded
                });
            };
            let settled = ours.started_at.map(|started| started + SETTLE);
            let left = settled.filter(|settled| *settled > Instant::now());
            match left {
                _ if !ours.is_done() => {
                    if status.changed().await.is_err() {
                        return ours;
                    }
                }
                None => return ours,
                Some(settled) => {
                    done = Some(ours.clone());
                    tokio::select! {
                        () = tokio::time::sleep_until(settled) => {}
                        changed = status.changed() => if changed.is_err() {
                            return ours;
                        }
                    }
                }
            }
        }
    };
    match tokio::time::timeout(Duration::from_secs(30), completion).await {
        Ok(result) => result.render(),
        Err(_) => {
            // The latest view of this generation, so the receipt names the
            // routes still refused rather than repeating the admission.
            let mut pending = status.borrow().of(generation).unwrap_or(admitted);
            pending.state = "pending";
            pending.detail = Some("completion timeout; generation continues asynchronously".into());
            pending.render()
        }
    }
}

/// Why a reload is refused while routes are compared with the kernel or written to it.
/// Nothing has happened, and the same request succeeds a moment later.
pub const RELOAD_BUSY: &str = "routing reconciliation busy; generation unchanged; retry later";

/// How long `wren reload` goes on asking a busy daemon. The last request may take another
/// 40 seconds, and systemd ends a reload after 90.
const BUSY_LIMIT: Duration = Duration::from_secs(20);
const BUSY_PAUSE: Duration = Duration::from_millis(50);

/// `wren reload`: ask until the daemon takes the request, and print its last answer.
pub async fn run_reload_client(path: &Path) -> Result<()> {
    let give_up = Instant::now() + BUSY_LIMIT;
    let mut response = request_reload(path).await?;
    while is_busy(&response) && Instant::now() < give_up {
        tokio::time::sleep(BUSY_PAUSE).await;
        response = request_reload(path).await?;
    }
    print!("{response}");
    anyhow::ensure!(
        receipt_reports_completion(&response),
        "routing reload did not report convergence; inspect wren show reload"
    );
    Ok(())
}

fn is_busy(receipt: &str) -> bool {
    let detail = receipt
        .lines()
        .find_map(|line| line.strip_prefix("detail "));
    detail == Some(RELOAD_BUSY)
}

/// A bounded request/receipt, not cancellation of a queued routing transaction.
async fn request_reload(path: &Path) -> Result<String> {
    tokio::time::timeout(Duration::from_secs(40), async {
        let mut stream = UnixStream::connect(path).await?;
        stream.write_all(b"reload\n").await?;
        stream.shutdown().await?;
        let mut response = String::new();
        stream.take(4097).read_to_string(&mut response).await?;
        anyhow::ensure!(response.len() <= 4096, "reload receipt too large");
        Ok::<_, anyhow::Error>(response)
    })
    .await
    .context("reload response timeout; outcome unknown; inspect wren show reload")?
}

/// Whether a reload receipt reports a finished generation: `converged`, or
/// `degraded` (configuration applied; only learned routes were refused by the
/// kernel, named on `failed-route` lines and retried in the background, or an engine
/// stopped with an error, named in `detail`).
fn receipt_reports_completion(receipt: &str) -> bool {
    receipt
        .lines()
        .any(|line| line == "state converged" || line == "state degraded")
}

/// Serve a route-export subscription: register with the router, then stream each
/// [`RouteEvent`] to the client as a line until the channel ends or the client
/// disconnects. A closed peer is noticed even when the routing stream is quiet.
async fn stream_routes(
    mut reader: BufReader<UnixStream>,
    subscribe: &mpsc::Sender<RouteSubscribe>,
) -> Result<()> {
    // Bounded: the router drops this subscriber if the buffer fills (a client
    // that stops reading), which bounds the memory it can cost the router.
    let (tx, mut rx) = mpsc::channel(crate::router::SUBSCRIBER_CAP);
    if subscribe.send(RouteSubscribe { events: tx }).await.is_err() {
        reader
            .get_mut()
            .write_all(b"error: router unavailable\n")
            .await
            .ok();
        return Ok(());
    }
    let stream = reader.get_mut();
    stream_monitor(stream, &mut rx, format_route_event).await
}

/// Render one FlowSpec monitor event as its wire line.
///
/// ```text
/// + flowspec action <a>[,<a>…] match <flow specification>
/// - flowspec match <flow specification>
/// % end-of-dump
/// ```
///
/// The fields before `match` are **keyword/value pairs** and the flow
/// specification — itself keyword/value pairs, and variable in length — is
/// always last. A consumer therefore reads pairs until it sees `match`, and
/// takes everything after it as the specification; a field added later slots in
/// before `match` without breaking that parse.
///
/// Actions are compact single tokens (`discard`, `rate-limit:<bytes-per-second>`,
/// `mark:<dscp>`) rather than the human-readable rendering, so no action ever
/// contains a space. `action none` means the rule carried no recognised action
/// community — deliberately explicit rather than silently implying `discard`,
/// which would turn a malformed advertisement into a blackhole.
fn format_flowspec_event(event: &FlowSpecEvent) -> String {
    match event {
        FlowSpecEvent::RuleUpdate { nlri, actions } => {
            let rendered: Vec<String> = actions.iter().map(flowspec_action_token).collect();
            let action = if rendered.is_empty() {
                "none".to_string()
            } else {
                rendered.join(",")
            };
            format!("+ flowspec action {action} match {nlri}\n")
        }
        FlowSpecEvent::RuleWithdraw { nlri } => format!("- flowspec match {nlri}\n"),
        FlowSpecEvent::EndOfDump => "% end-of-dump\n".to_string(),
    }
}

/// One traffic-filtering action as a space-free wire token.
fn flowspec_action_token(action: &wren_bgp::flowspec::Action) -> String {
    use wren_bgp::flowspec::Action;
    match action {
        // RFC 8955 §7.1: a traffic-rate of zero *is* the discard action.
        Action::RateLimit(r) if *r == 0.0 => "discard".to_string(),
        Action::RateLimit(r) => format!("rate-limit:{r}"),
        Action::Marking(d) => format!("mark:{d}"),
    }
}

/// Serve a FlowSpec monitor subscription (`wren monitor flowspec`): register with
/// the BGP task, then stream each event to the client as a line. The mirror of
/// [`stream_evpn`]; full client closure is noticed even without another event.
async fn stream_flowspec(
    mut reader: BufReader<UnixStream>,
    subscribe: &Option<mpsc::Sender<FlowSpecSubscribe>>,
) -> Result<()> {
    let Some(subscribe) = subscribe else {
        reader
            .get_mut()
            .write_all(b"bgp is not enabled\n")
            .await
            .ok();
        return Ok(());
    };
    let (tx, mut rx) = mpsc::channel(crate::bgp::FLOWSPEC_SUBSCRIBER_CAP);
    if subscribe
        .send(FlowSpecSubscribe { events: tx })
        .await
        .is_err()
    {
        reader
            .get_mut()
            .write_all(b"error: bgp unavailable\n")
            .await
            .ok();
        return Ok(());
    }
    let stream = reader.get_mut();
    stream_monitor(stream, &mut rx, format_flowspec_event).await
}

/// Serve a VPNv4 monitor subscription (`wren monitor vpnv4`): register with the
/// BGP task, then stream each event as a line ([`crate::bgp_vpn::format_vpn_event`]).
async fn stream_vpnv4(
    mut reader: BufReader<UnixStream>,
    subscribe: &Option<mpsc::Sender<crate::bgp_vpn::VpnSubscribe>>,
) -> Result<()> {
    let Some(subscribe) = subscribe else {
        reader
            .get_mut()
            .write_all(b"bgp is not enabled\n")
            .await
            .ok();
        return Ok(());
    };
    let (tx, mut rx) = mpsc::channel(crate::bgp_vpn::VPN_SUBSCRIBER_CAP);
    if subscribe
        .send(crate::bgp_vpn::VpnSubscribe { events: tx })
        .await
        .is_err()
    {
        reader
            .get_mut()
            .write_all(b"error: bgp unavailable\n")
            .await
            .ok();
        return Ok(());
    }
    let stream = reader.get_mut();
    stream_monitor(stream, &mut rx, crate::bgp_vpn::format_vpn_event).await
}

/// Serve an EVPN monitor subscription (`wren monitor evpn`): register with the BGP
/// task, then stream each [`EvpnEvent`] to the client as a line until the channel
/// ends or the client disconnects. If BGP is not running there is nothing to
/// subscribe to, so report that instead of hanging. Long-lived, like
/// [`stream_routes`]; full client closure releases the subscription while idle.
async fn stream_evpn(
    mut reader: BufReader<UnixStream>,
    subscribe: &Option<mpsc::Sender<EvpnSubscribe>>,
) -> Result<()> {
    let Some(subscribe) = subscribe else {
        reader
            .get_mut()
            .write_all(b"evpn is not enabled\n")
            .await
            .ok();
        return Ok(());
    };
    // Bounded: the BGP task drops this subscriber if the buffer fills (a client
    // that stops reading), which bounds the memory it can cost the task.
    let (tx, mut rx) = mpsc::channel(crate::bgp::EVPN_SUBSCRIBER_CAP);
    if subscribe.send(EvpnSubscribe { events: tx }).await.is_err() {
        reader
            .get_mut()
            .write_all(b"error: bgp unavailable\n")
            .await
            .ok();
        return Ok(());
    }
    let stream = reader.get_mut();
    stream_monitor(stream, &mut rx, format_evpn_event).await
}

/// Serve an SPB forwarding feed (`wren monitor spb`): register with the SPB
/// engine through its broker, then stream each [`crate::spb::SpbEvent`] as a
/// line ([`crate::spb::format_spb_event`]). A subscription while SPB is
/// stopped gets one `error: spb is not enabled` line.
#[cfg(feature = "spb")]
async fn stream_spb(
    mut reader: BufReader<UnixStream>,
    subscribe: &Option<mpsc::Sender<SpbSubscribe>>,
) -> Result<()> {
    let Some(subscribe) = subscribe else {
        reader
            .get_mut()
            .write_all(b"spb is not enabled\n")
            .await
            .ok();
        return Ok(());
    };
    let (tx, mut rx) = mpsc::channel(crate::spb::SPB_CLIENT_CAP);
    if subscribe.send(SpbSubscribe { events: tx }).await.is_err() {
        reader
            .get_mut()
            .write_all(b"error: spb unavailable\n")
            .await
            .ok();
        return Ok(());
    }
    let stream = reader.get_mut();
    stream_monitor(stream, &mut rx, crate::spb::format_spb_event).await
}

/// Check full closure/errors, not POLLRDHUP: a monitor may legitimately close
/// only its request half and keep consuming the response stream.
fn fd_is_closed(fd: std::os::fd::RawFd) -> std::io::Result<bool> {
    let mut descriptor = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    // SAFETY: descriptor is a live one-element pollfd buffer, timeout zero
    // never blocks, and poll does not take ownership of the borrowed fd.
    if unsafe { libc::poll(&mut descriptor, 1, 0) } < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(error);
    }
    if descriptor.revents & libc::POLLNVAL != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "monitor output descriptor is invalid",
        ));
    }
    Ok(descriptor.revents & (libc::POLLERR | libc::POLLHUP) != 0)
}

/// Write a monitor stream to its client, one line per event. A subscriber that fell
/// behind gets a last `error: monitor fell behind; reconnect` line before the stream
/// closes, so its consumer knows the stream is incomplete rather than merely over.
async fn stream_monitor<E>(
    stream: &mut UnixStream,
    events: &mut mpsc::Receiver<Feed<E>>,
    render: impl Fn(&E) -> String,
) -> Result<()> {
    use std::os::fd::AsRawFd;
    let mut closure = tokio::time::interval(std::time::Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = closure.tick() => if fd_is_closed(stream.as_raw_fd())? { break; },
            item = events.recv() => {
                let (line, last) = match item {
                    None => break,
                    Some(Feed::Event(event)) => (render(&event), false),
                    Some(Feed::FellBehind) => (format!("error: {}\n", crate::monitor::FELL_BEHIND), true),
                };
                if !matches!(tokio::time::timeout(std::time::Duration::from_secs(5), stream.write_all(line.as_bytes())).await, Ok(Ok(()))) { break; }
                if last { break; }
            }
        }
    }
    Ok(())
}

/// Connect to a running daemon, open a route-export stream (`wren monitor
/// routes`), and print each event line as it arrives until the daemon closes the
/// stream or the client is interrupted. Each line is flushed immediately so the
/// feed is usable live (and survives a `timeout`/SIGTERM in tests, which would
/// otherwise lose block-buffered output). A stream the daemon ends with an
/// `error: …` line (e.g. the monitor fell behind) is an error: the reason goes to
/// stderr and the command exits non-zero.
pub async fn run_monitor_client(path: &Path, command: &str) -> Result<()> {
    let stream = UnixStream::connect(path).await.with_context(|| {
        format!("connecting to control socket {path:?} (is wren running with --socket {path:?}?)")
    })?;
    let (read_half, mut write_half) = stream.into_split();
    write_half.write_all(command.as_bytes()).await?;
    write_half.write_all(b"\n").await?;

    let mut out = std::io::stdout();
    relay_monitor_output(read_half, &mut out).await
}

async fn relay_monitor_output<R, W>(reader: R, out: &mut W) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: std::io::Write + std::os::fd::AsRawFd,
{
    let mut lines = BufReader::new(reader).lines();
    let mut closure = tokio::time::interval(std::time::Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = closure.tick() => if fd_is_closed(out.as_raw_fd())? { return Ok(()); },
            line = lines.next_line() => {
                let Some(line) = line.context("reading route-export stream")? else { return Ok(()); };
                if let Some(reason) = line.strip_prefix("error: ") {
                    // The daemon ends the stream after an error; whatever it still
                    // sends (e.g. usage) belongs to the error, not the event feed.
                    let mut message = reason.to_string();
                    while let Some(more) = lines.next_line().await.context("reading route-export stream")? {
                        message.push('\n');
                        message.push_str(&more);
                    }
                    anyhow::bail!(message);
                }
                if let Err(error) = writeln!(out, "{line}").and_then(|()| out.flush()) {
                    if error.kind() == std::io::ErrorKind::BrokenPipe { return Ok(()); }
                    return Err(error).context("writing route-export output");
                }
            }
        }
    }
}

#[cfg(test)]
mod monitor_output_tests {
    use super::*;
    use std::io::{BufRead, Write};
    use std::os::fd::{AsRawFd, FromRawFd};

    #[tokio::test]
    async fn one_line_pipe_consumer_releases_a_quiet_monitor_without_another_event() {
        let mut fds = [-1; 2];
        // SAFETY: pipe initializes two descriptors which are immediately and
        // uniquely owned by Files; neither descriptor escapes those owners.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let mut writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let consumer = std::thread::spawn(move || {
            let mut line = String::new();
            std::io::BufReader::new(reader)
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, "% end-of-dump\n");
        });
        let (client, mut daemon) = UnixStream::pair().unwrap();
        daemon.write_all(b"% end-of-dump\n").await.unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            relay_monitor_output(client, &mut writer),
        )
        .await
        .unwrap()
        .unwrap();
        consumer.join().unwrap();
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), daemon.read(&mut byte))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn output_errors_other_than_broken_pipe_propagate() {
        struct Failing(std::fs::File);
        impl AsRawFd for Failing {
            fn as_raw_fd(&self) -> std::os::fd::RawFd {
                self.0.as_raw_fd()
            }
        }
        impl Write for Failing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected output failure",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (client, mut daemon) = UnixStream::pair().unwrap();
        daemon.write_all(b"event\n").await.unwrap();
        let mut output = Failing(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/null")
                .unwrap(),
        );
        let error = relay_monitor_output(client, &mut output).await.unwrap_err();
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn server_releases_a_quiet_subscription_on_full_client_close() {
        let (mut server, client) = UnixStream::pair().unwrap();
        let (sender, mut events) = mpsc::channel::<Feed<RouteEvent>>(1);
        drop(client);
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream_monitor(&mut server, &mut events, format_route_event),
        )
        .await
        .unwrap()
        .unwrap();
        drop(events);
        assert!(sender.is_closed());
    }

    #[tokio::test]
    async fn request_half_close_does_not_close_a_live_monitor_subscription() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let (sender, mut events) = mpsc::channel::<Feed<RouteEvent>>(1);
        client.shutdown().await.unwrap();
        let task = tokio::spawn(async move {
            stream_monitor(&mut server, &mut events, format_route_event).await
        });
        sender
            .send(Feed::Event(RouteEvent::EndOfDump))
            .await
            .unwrap();
        let mut line = String::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            BufReader::new(&mut client).read_line(&mut line),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(line, "% end-of-dump\n");
        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_monitor_that_fell_behind_is_told_why_and_closed() {
        let (mut server, client) = UnixStream::pair().unwrap();
        let (sender, mut events) = mpsc::channel::<Feed<RouteEvent>>(4);
        sender
            .send(Feed::Event(RouteEvent::EndOfDump))
            .await
            .unwrap();
        sender.send(Feed::FellBehind).await.unwrap();
        // The stream ends at the reason even though the router side is still open.
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            stream_monitor(&mut server, &mut events, format_route_event),
        )
        .await
        .unwrap()
        .unwrap();
        drop(server);
        let mut lines = BufReader::new(client).lines();
        assert_eq!(
            lines.next_line().await.unwrap().as_deref(),
            Some("% end-of-dump")
        );
        assert_eq!(
            lines.next_line().await.unwrap().as_deref(),
            Some("error: monitor fell behind; reconnect")
        );
        assert_eq!(lines.next_line().await.unwrap(), None);
        drop(sender);
    }

    #[tokio::test]
    async fn the_monitor_command_fails_with_the_reason_the_daemon_gives() {
        let mut fds = [-1; 2];
        // SAFETY: pipe initializes two descriptors which are immediately and
        // uniquely owned by Files; neither descriptor escapes those owners.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
        let mut writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
        let (client, mut daemon) = UnixStream::pair().unwrap();
        daemon
            .write_all(b"% end-of-dump\nerror: monitor fell behind; reconnect\n")
            .await
            .unwrap();
        drop(daemon);
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            relay_monitor_output(client, &mut writer),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.to_string(), "monitor fell behind; reconnect");
        // The events before it were printed; the error line itself was not.
        drop(writer);
        let mut printed = String::new();
        std::io::Read::read_to_string(&mut std::io::BufReader::new(reader), &mut printed).unwrap();
        assert_eq!(printed, "% end-of-dump\n");
    }
}

#[cfg(test)]
mod flowspec_monitor_tests {
    use super::*;
    use std::net::IpAddr;
    use wren_bgp::flowspec::{Action, Component, FlowSpec, NumOp};
    use wren_bgp::flowspec_rib::FlowSpecNlri;

    fn rule() -> FlowSpecNlri {
        let mut spec = FlowSpec {
            components: Vec::new(),
        };
        spec.components.push(Component::DestPrefix(
            "10.0.0.0/24".parse::<wren_core::Prefix>().unwrap(),
        ));
        spec.components.push(Component::IpProto(vec![NumOp::eq(6)]));
        FlowSpecNlri::v4(spec)
    }

    /// The flow specification is variable in length, so it has to come last and
    /// every field before it has to be a keyword/value pair — otherwise a
    /// consumer cannot tell where the match begins.
    #[test]
    fn the_match_is_last_and_the_prefix_is_keyword_value() {
        let line = format_flowspec_event(&FlowSpecEvent::RuleUpdate {
            nlri: rule(),
            actions: vec![Action::DISCARD],
        });
        let line = line.trim_end();
        let (head, tail) = line.split_once(" match ").expect("a match section");
        assert_eq!(head, "+ flowspec action discard");
        assert!(tail.contains("dst 10.0.0.0/24"), "{tail}");
        assert!(tail.contains("proto"), "{tail}");

        let withdraw = format_flowspec_event(&FlowSpecEvent::RuleWithdraw { nlri: rule() });
        assert!(withdraw.starts_with("- flowspec match "), "{withdraw}");
        assert_eq!(
            format_flowspec_event(&FlowSpecEvent::EndOfDump),
            "% end-of-dump\n"
        );
    }

    /// Every action must be a single space-free token: the match section is
    /// whitespace-delimited, so an action containing a space would make the line
    /// unparseable. (The human-readable rendering — "rate-limit 5000 bytes/s" —
    /// is deliberately *not* what goes on the wire.)
    #[test]
    fn actions_are_space_free_tokens() {
        for action in [
            Action::DISCARD,
            Action::RateLimit(12500.0),
            Action::Marking(46),
        ] {
            let token = flowspec_action_token(&action);
            assert!(!token.contains(' '), "action token {token:?} has a space");
        }
        assert_eq!(flowspec_action_token(&Action::DISCARD), "discard");
        assert_eq!(flowspec_action_token(&Action::Marking(46)), "mark:46");

        // Several actions on one rule join with a comma, still space-free.
        let line = format_flowspec_event(&FlowSpecEvent::RuleUpdate {
            nlri: rule(),
            actions: vec![Action::RateLimit(12500.0), Action::Marking(46)],
        });
        let head = line.split(" match ").next().unwrap().to_string();
        assert_eq!(head, "+ flowspec action rate-limit:12500,mark:46");
    }

    /// A rule advertised without a recognised action community is still in the
    /// RIB. Saying so explicitly beats implying "discard" — that would turn a
    /// malformed advertisement into a blackhole.
    #[test]
    fn an_action_less_rule_says_none_rather_than_implying_discard() {
        let line = format_flowspec_event(&FlowSpecEvent::RuleUpdate {
            nlri: rule(),
            actions: Vec::new(),
        });
        assert!(line.starts_with("+ flowspec action none match "), "{line}");
        assert!(!line.contains("discard"), "{line}");
    }

    /// An IPv6 rule must be distinguishable from a v4 one on the wire, or a
    /// consumer would program a v6 match into a v4 table.
    #[test]
    fn ipv6_rules_are_tagged() {
        let mut spec = FlowSpec {
            components: Vec::new(),
        };
        spec.components.push(Component::DestPrefix(
            "2001:db8::/32".parse::<wren_core::Prefix>().unwrap(),
        ));
        let nlri = FlowSpecNlri {
            afi: wren_bgp::AFI_IPV6,
            spec,
        };
        let line = format_flowspec_event(&FlowSpecEvent::RuleUpdate {
            nlri,
            actions: vec![Action::DISCARD],
        });
        assert!(line.contains("match [ipv6] "), "{line}");
        let _ = IpAddr::from([0u8; 4]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A daemon that gives `answers` in turn, the last one again and again. Returns the
    /// result of the client and how often it asked.
    async fn reload_against(name: &str, answers: Vec<String>) -> (Result<()>, usize) {
        let path = std::env::temp_dir().join(format!("wren-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let requests = std::cell::Cell::new(0);
        let serve = async {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = String::new();
                stream.read_to_string(&mut request).await.unwrap();
                assert_eq!(request, "reload\n");
                let answer = &answers[requests.get().min(answers.len() - 1)];
                stream.write_all(answer.as_bytes()).await.unwrap();
                requests.set(requests.get() + 1);
            }
        };
        let result = tokio::select! {
            result = run_reload_client(&path) => result,
            () = serve => unreachable!(),
        };
        std::fs::remove_file(&path).unwrap();
        (result, requests.get())
    }

    fn refusal(detail: &str) -> String {
        let mut status = crate::router::ReloadStatus::startup();
        status.state = "rejected";
        status.detail = Some(detail.into());
        status.render()
    }

    #[tokio::test]
    async fn the_reload_client_asks_a_busy_daemon_again() {
        let converged = crate::router::ReloadStatus::startup().render();
        let answers = vec![refusal(RELOAD_BUSY), refusal(RELOAD_BUSY), converged];
        let (result, requests) = reload_against("busy", answers).await;
        result.unwrap();
        assert_eq!(requests, 3);
    }

    #[tokio::test]
    async fn the_reload_client_does_not_repeat_what_was_refused_for_good() {
        let detail = "invalid configuration; running generation unchanged";
        let (result, requests) = reload_against("refused", vec![refusal(detail)]).await;
        assert!(result.is_err());
        assert_eq!(requests, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_reload_client_gives_up_on_a_daemon_that_stays_busy() {
        let start = Instant::now();
        let (result, _) = reload_against("stays-busy", vec![refusal(RELOAD_BUSY)]).await;
        assert!(result.is_err());
        let took = start.elapsed();
        assert!(
            took >= BUSY_LIMIT && took < BUSY_LIMIT + Duration::from_secs(1),
            "{took:?}"
        );
    }

    /// The client accepts what ends a reload — `converged`, or `degraded` with
    /// the refused learned routes listed — and nothing that is still open or
    /// refused outright.
    #[test]
    fn the_reload_client_accepts_converged_and_degraded_receipts_only() {
        let mut status = crate::router::ReloadStatus::startup();
        assert!(receipt_reports_completion(&status.render()));
        status.state = "degraded";
        status.failed_routes = vec![crate::router::FailedRoute {
            table: 254,
            prefix: "2001:db8::/64".parse().unwrap(),
            protocol: wren_core::Protocol::Ospf,
        }];
        let degraded = status.render();
        assert!(degraded.contains("failed-route 254 2001:db8::/64 ospf\n"));
        assert!(receipt_reports_completion(&degraded));
        for open in ["pending", "rejected", "superseded"] {
            status.state = open;
            assert!(!receipt_reports_completion(&status.render()), "{open}");
        }
        // A detail line that merely mentions a state is not the state line.
        assert!(!receipt_reports_completion(
            "state pending\ndetail state converged\n"
        ));
    }

    /// A generation that settles as `degraded` ends the waiting client at once
    /// with the refused routes in its receipt, rather than after the timeout.
    #[tokio::test]
    async fn a_degraded_generation_completes_the_reload_receipt() {
        let (requests, mut incoming) = mpsc::channel(1);
        let (status, receiver) = watch::channel(crate::router::ReloadStatus::startup());
        let client = tokio::spawn(async move { reload_response(&requests, receiver).await });
        let reply = incoming.recv().await.unwrap();
        let mut admitted = crate::router::ReloadStatus::startup();
        admitted.generation = 1;
        admitted.state = "pending";
        admitted.in_flight = true;
        status.send_replace(admitted.clone());
        reply.send(admitted).unwrap();
        status.send_modify(|value| {
            value.state = "degraded";
            value.in_flight = false;
            value.followed = 1;
            value.failed_routes = vec![crate::router::FailedRoute {
                table: 254,
                prefix: "2001:db8::/64".parse().unwrap(),
                protocol: wren_core::Protocol::Ospf,
            }];
        });
        let receipt = tokio::time::timeout(std::time::Duration::from_secs(1), client)
            .await
            .unwrap()
            .unwrap();
        assert!(receipt.contains("state degraded\n"), "{receipt}");
        assert!(receipt.contains("failed-route 254 2001:db8::/64 ospf\n"));
        assert!(receipt_reports_completion(&receipt));
    }

    #[tokio::test]
    async fn reload_receipt_waits_for_actual_generation_completion_and_reports_supersession() {
        for supersede in [false, true] {
            let (requests, mut incoming) = mpsc::channel(1);
            let (status, receiver) = watch::channel(crate::router::ReloadStatus::startup());
            let client = tokio::spawn(async move { reload_response(&requests, receiver).await });
            let reply = incoming.recv().await.unwrap();
            let mut admitted = crate::router::ReloadStatus::startup();
            admitted.generation = 1;
            admitted.state = "pending";
            admitted.in_flight = true;
            status.send_replace(admitted.clone());
            reply.send(admitted).unwrap();
            tokio::task::yield_now().await;
            assert!(
                !client.is_finished(),
                "enqueue is not successful convergence"
            );
            status.send_modify(|value| {
                if supersede {
                    value.generation = 2;
                } else {
                    value.state = "converged";
                    value.in_flight = false;
                    value.followed = 1;
                }
            });
            let receipt = tokio::time::timeout(std::time::Duration::from_secs(1), client)
                .await
                .unwrap()
                .unwrap();
            assert!(receipt.contains("generation 1\n"));
            assert!(receipt.contains(if supersede {
                "state superseded\n"
            } else {
                "state converged\n"
            }));
        }
    }

    /// A client whose generation 1 was just admitted, while VRRP is down.
    async fn waiting_client() -> (
        watch::Sender<crate::router::ReloadStatus>,
        tokio::task::JoinHandle<String>,
    ) {
        let (requests, mut incoming) = mpsc::channel(1);
        let (status, receiver) = watch::channel(crate::router::ReloadStatus::startup());
        let client = tokio::spawn(async move { reload_response(&requests, receiver).await });
        let reply = incoming.recv().await.unwrap();
        status.send_modify(|status| {
            status.failed_engines.insert("vrrp", "read-only".into());
            status.admit(1, 0);
        });
        reply.send(status.borrow().clone()).unwrap();
        (status, client)
    }

    /// The router has adopted the generation, but the engines did not follow it yet: what is
    /// down now may be what this reload starts.
    #[tokio::test(start_paused = true)]
    async fn a_receipt_tells_how_the_engines_are_after_the_reload() {
        for (fails_after, state) in [(None, "converged"), (Some(SETTLE / 2), "degraded")] {
            let (status, client) = waiting_client().await;
            status.send_modify(|status| {
                status.state = "converged";
                status.in_flight = false;
            });
            tokio::time::sleep(SETTLE * 3).await;
            assert!(!client.is_finished(), "the engines did not follow");

            let started = Instant::now();
            status.send_modify(|status| {
                status.failed_engines.clear();
                status.followed = 1;
                status.started_at = Some(started);
            });
            if let Some(after) = fails_after {
                tokio::time::sleep(after).await;
                assert!(!client.is_finished(), "it may still fail");
                status.send_modify(|status| {
                    status
                        .failed_engines
                        .insert("vrrp", "still read-only".into());
                });
            }
            let receipt = client.await.unwrap();
            assert!(
                receipt.contains(&format!("generation 1\nstate {state}\n")),
                "{receipt}"
            );
            assert_eq!(receipt.contains("still read-only"), fails_after.is_some());
            assert!(started.elapsed() <= SETTLE * 2);
        }
    }

    /// The next generation can be admitted before the client has looked, or while it waits
    /// for the engines to settle.
    #[tokio::test(start_paused = true)]
    async fn a_reload_that_is_done_is_not_superseded() {
        for looks_in_between in [false, true] {
            let (status, client) = waiting_client().await;
            status.send_modify(|status| {
                status.failed_engines.clear();
                (status.state, status.in_flight) = ("converged", false);
                status.followed = 1;
                status.started_at = Some(Instant::now());
            });
            if looks_in_between {
                tokio::time::sleep(SETTLE / 4).await;
            }
            status.send_modify(|status| status.admit(2, 0));
            if looks_in_between {
                tokio::time::sleep(SETTLE / 4).await;
                status.send_modify(|status| status.admit(3, 0));
            }
            let receipt = client.await.unwrap();
            assert!(
                receipt.contains("generation 1\nstate converged\n"),
                "{receipt}"
            );
        }
    }

    #[tokio::test]
    async fn rejected_reload_receipt_preserves_running_generation() {
        let (requests, incoming) = mpsc::channel(1);
        let (_status, receiver) = watch::channel(crate::router::ReloadStatus::startup());
        drop(incoming);
        let receipt = reload_response(&requests, receiver).await;
        assert!(receipt.contains("generation 0\nstate rejected\n"));
    }

    #[tokio::test]
    async fn reload_admission_queue_saturation_is_bounded_and_never_reports_success() {
        let (requests, mut incoming) = mpsc::channel(1);
        let (_status, receiver) = watch::channel(crate::router::ReloadStatus::startup());
        let first_requests = requests.clone();
        let first_receiver = receiver.clone();
        let first =
            tokio::spawn(async move { reload_response(&first_requests, first_receiver).await });
        while requests.capacity() != 0 {
            tokio::task::yield_now().await;
        }
        let mut overflow = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let requests = requests.clone();
            let receiver = receiver.clone();
            overflow.spawn(async move { reload_response(&requests, receiver).await });
        }
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while let Some(result) = overflow.join_next().await {
                assert!(result.unwrap().contains("state rejected\n"));
            }
        })
        .await
        .unwrap();
        assert!(!first.is_finished());
        incoming
            .recv()
            .await
            .unwrap()
            .send(crate::router::ReloadStatus::startup())
            .unwrap();
        assert!(first.await.unwrap().contains("state converged\n"));
    }

    #[tokio::test]
    async fn admitted_caller_cancellation_does_not_cancel_actual_router_transaction() {
        use crate::router::{ReloadStatus, RouterReload};
        let (requests, mut incoming) = mpsc::channel(1);
        let (status, receiver) = watch::channel(ReloadStatus::startup());
        let mut progress = receiver.clone();
        let client = tokio::spawn(async move { reload_response(&requests, receiver).await });
        let acceptance = incoming.recv().await.unwrap();
        let fib = crate::fib::spawn(Box::new(wren_core::MemoryFib::default()));
        let route = wren_core::Route::new(
            "198.51.100.0/24".parse().unwrap(),
            wren_core::Protocol::Static,
            vec![wren_core::NextHop::via("192.0.2.1".parse().unwrap())],
            10,
        );
        let (updates, updates_rx) = mpsc::channel(1);
        let (_queries, queries_rx) = mpsc::channel(1);
        let (_subscribe, subscribe_rx) = mpsc::channel(1);
        let (reloads, reload_rx) = mpsc::channel(1);
        let mut admitted = ReloadStatus::startup();
        admitted.generation = 1;
        admitted.state = "pending";
        admitted.in_flight = true;
        reloads
            .try_send(RouterReload {
                generation: 1,
                statics: vec![route.clone()],
                imports: Default::default(),
                fib_export: None,
                vrf_exports: Default::default(),
            })
            .unwrap();
        status.send_replace(admitted.clone());
        acceptance.send(admitted).unwrap();
        tokio::task::yield_now().await;
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        let router = async {
            crate::router::run(
                &mut wren_core::Rib::new(),
                &fib,
                updates_rx,
                &Default::default(),
                None,
                tokio::sync::watch::channel(crate::router::RedistTargets::new()).1,
                &[],
                queries_rx,
                subscribe_rx,
                Default::default(),
                reload_rx,
                status,
                &Default::default(),
                mpsc::channel(1).1,
            )
            .await;
        };
        let driver = async {
            progress
                .wait_for(|value| value.generation == 1 && value.state == "converged")
                .await
                .unwrap();
            assert_eq!(fib.owned_routes().await.unwrap(), vec![route]);
            drop(updates);
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(router, driver);
        })
        .await
        .unwrap();
    }
    use wren_core::Protocol;

    #[test]
    fn parse_query_understands_show_routes() {
        assert!(matches!(
            parse_query("show routes"),
            Some(Query::Routes { protocol: None })
        ));
        assert!(matches!(
            parse_query("show route ospf"),
            Some(Query::Routes {
                protocol: Some(Protocol::Ospf)
            })
        ));
    }

    #[test]
    fn recognises_the_metrics_command() {
        assert!(is_metrics_command("show metrics"));
        assert!(is_metrics_command("metrics"));
        // Not a metrics command.
        assert!(!is_metrics_command("show routes"));
        assert!(!is_metrics_command("show metrics extra"));
        assert!(!is_metrics_command("metrics bgp"));
        assert!(!is_metrics_command(""));
        // And it does not collide with the other parsers.
        assert!(parse_query("show metrics").is_none());
        assert!(parse_bgp_query("show metrics").is_none());
    }

    #[test]
    fn parse_query_rejects_garbage_and_unknown_protocols() {
        assert!(parse_query("").is_none());
        assert!(parse_query("show").is_none());
        assert!(parse_query("show neighbors").is_none());
        assert!(parse_query("show routes nonsense").is_none());
        assert!(parse_query("show routes ospf extra").is_none());
    }

    #[test]
    fn parse_bgp_query_understands_show_bgp() {
        assert_eq!(parse_bgp_query("show bgp"), Some(BgpQuery::Routes));
        assert_eq!(parse_bgp_query("show bgp routes"), Some(BgpQuery::Routes));
        assert_eq!(
            parse_bgp_query("show bgp neighbors"),
            Some(BgpQuery::Neighbors)
        );
        assert_eq!(
            parse_bgp_query("show bgp summary"),
            Some(BgpQuery::Neighbors)
        );
        assert_eq!(parse_bgp_query("show bgp paths"), Some(BgpQuery::Paths));
        assert_eq!(parse_bgp_query("show bgp path"), Some(BgpQuery::Paths));
        assert_eq!(parse_bgp_query("show bgp roa"), Some(BgpQuery::Roa));
        assert_eq!(parse_bgp_query("show bgp roas"), Some(BgpQuery::Roa));
        assert_eq!(parse_bgp_query("show bgp evpn"), Some(BgpQuery::Evpn));
        assert_eq!(
            parse_bgp_query("show bgp flowspec"),
            Some(BgpQuery::FlowSpec)
        );
        assert_eq!(
            parse_bgp_query("show bgp sr-policy"),
            Some(BgpQuery::SrPolicy)
        );
        assert_eq!(parse_bgp_query("show sr-policy"), Some(BgpQuery::SrPolicy));
        assert_eq!(
            parse_bgp_query("show bgp link-state"),
            Some(BgpQuery::LinkState)
        );
        assert_eq!(parse_bgp_query("show evpn"), Some(BgpQuery::EvpnVnis));
        assert_eq!(parse_bgp_query("show bgp vpnv4"), Some(BgpQuery::Vpnv4));
        assert_eq!(
            parse_bgp_query("show bgp vpnv4 vrf"),
            Some(BgpQuery::Vpnv4Vrfs)
        );
        assert!(parse_bgp_query("show bgp vpnv4 nonsense").is_none());
        assert!(parse_bgp_query("show bgp vpnv4 vrf extra").is_none());
    }

    #[test]
    fn parse_bgp_query_rejects_others() {
        assert!(parse_bgp_query("show routes").is_none()); // router query, not bgp
        assert!(parse_bgp_query("show bgp nonsense").is_none());
        assert!(parse_bgp_query("show bgp routes extra").is_none());
        assert!(parse_bgp_query("show evpn extra").is_none());
        assert!(parse_bgp_query("").is_none());
    }

    #[test]
    fn parse_bgp_query_understands_refresh() {
        use std::net::{IpAddr, Ipv4Addr};
        assert_eq!(
            parse_bgp_query("bgp refresh 10.0.0.2"),
            Some(BgpQuery::Refresh(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))))
        );
        // An IPv6 (unnumbered) peer address parses too.
        assert_eq!(
            parse_bgp_query("bgp refresh 2001:db8::1"),
            Some(BgpQuery::Refresh("2001:db8::1".parse().unwrap()))
        );
        // A missing, malformed or extra-token address is rejected.
        assert!(parse_bgp_query("bgp refresh").is_none());
        assert!(parse_bgp_query("bgp refresh nonsense").is_none());
        assert!(parse_bgp_query("bgp refresh 10.0.0.2 extra").is_none());
        assert!(parse_bgp_query("bgp nonsense").is_none());
    }

    #[test]
    fn parse_bgp_query_understands_evpn_advertise() {
        // Happy path with an IPv4 host IP.
        assert_eq!(
            parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff 10.0.0.5"),
            Some(BgpQuery::EvpnAdvertise {
                vni: 100,
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                ip: Some("10.0.0.5".parse().unwrap()),
                interface: None,
                withdraw: false,
            })
        );
        // Happy path with an IPv6 host IP.
        assert_eq!(
            parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff 2001:db8::5"),
            Some(BgpQuery::EvpnAdvertise {
                vni: 100,
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                ip: Some("2001:db8::5".parse().unwrap()),
                interface: None,
                withdraw: false,
            })
        );
        // No IP: MAC-only type-2 route.
        assert_eq!(
            parse_bgp_query("evpn advertise 42 02:00:5e:10:00:01"),
            Some(BgpQuery::EvpnAdvertise {
                vni: 42,
                mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
                ip: None,
                interface: None,
                withdraw: false,
            })
        );
        // Withdraw sets the flag.
        assert_eq!(
            parse_bgp_query("evpn withdraw 100 aa:bb:cc:dd:ee:ff"),
            Some(BgpQuery::EvpnAdvertise {
                vni: 100,
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                ip: None,
                interface: None,
                withdraw: true,
            })
        );
        // A MAC learned on a segment interface, with and without an IP.
        let on_bond = |ip: Option<&str>| BgpQuery::EvpnAdvertise {
            vni: 100,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            ip: ip.map(|i| i.parse().unwrap()),
            interface: Some("bond0".into()),
            withdraw: false,
        };
        assert_eq!(
            parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff interface bond0"),
            Some(on_bond(None))
        );
        assert_eq!(
            parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff 10.0.0.5 interface bond0"),
            Some(on_bond(Some("10.0.0.5")))
        );
    }

    #[test]
    fn parse_bgp_query_understands_show_bgp_evpn_es() {
        assert_eq!(parse_bgp_query("show bgp evpn es"), Some(BgpQuery::EvpnEs));
        assert_eq!(
            parse_bgp_query("show bgp evpn segments"),
            Some(BgpQuery::EvpnEs)
        );
        assert!(parse_bgp_query("show bgp evpn es extra").is_none());
        assert!(parse_bgp_query("show bgp evpn nonsense").is_none());
    }

    #[test]
    fn parse_bgp_query_rejects_malformed_evpn_advertise() {
        // `interface` needs a name and comes after the IP.
        assert!(parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff interface").is_none());
        assert!(
            parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff interface bond0 10.0.0.5")
                .is_none()
        );
        assert!(parse_bgp_query("evpn advertise").is_none()); // missing vni + mac
        assert!(parse_bgp_query("evpn advertise 100").is_none()); // missing mac
        assert!(parse_bgp_query("evpn advertise notanum aa:bb:cc:dd:ee:ff").is_none()); // bad vni
        assert!(parse_bgp_query("evpn advertise 100 zz:bb:cc:dd:ee:ff").is_none()); // bad mac
        assert!(parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee").is_none()); // short mac
        assert!(parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff bad-ip").is_none()); // bad ip
        assert!(parse_bgp_query("evpn advertise 100 aa:bb:cc:dd:ee:ff 10.0.0.5 x").is_none()); // extra
        assert!(parse_bgp_query("evpn frobnicate 100 aa:bb:cc:dd:ee:ff").is_none());
        // bad verb
    }

    #[test]
    fn parse_bfd_query_understands_show_bfd() {
        assert_eq!(parse_bfd_query("show bfd"), Some(BfdQuery::Sessions));
        assert_eq!(
            parse_bfd_query("show bfd sessions"),
            Some(BfdQuery::Sessions)
        );
        assert_eq!(
            parse_bfd_query("show bfd neighbors"),
            Some(BfdQuery::Sessions)
        );
        // Not a bfd command / malformed.
        assert!(parse_bfd_query("show bgp").is_none());
        assert!(parse_bfd_query("show bfd nonsense").is_none());
        assert!(parse_bfd_query("show bfd sessions extra").is_none());
        assert!(parse_bfd_query("").is_none());
    }

    #[cfg(feature = "ospf")]
    #[test]
    fn parse_ospf_query_understands_show_ospf() {
        assert_eq!(parse_ospf_query("show ospf"), Some(OspfQuery::Neighbors));
        assert_eq!(
            parse_ospf_query("show ospf neighbors"),
            Some(OspfQuery::Neighbors)
        );
        assert_eq!(
            parse_ospf_query("show ospf interfaces"),
            Some(OspfQuery::Interfaces)
        );
        assert_eq!(
            parse_ospf_query("show ospf iface"),
            Some(OspfQuery::Interfaces)
        );
        assert_eq!(
            parse_ospf_query("show ospf database"),
            Some(OspfQuery::Database)
        );
        assert_eq!(parse_ospf_query("show ospf db"), Some(OspfQuery::Database));
        assert_eq!(
            parse_ospf_query("show ospf lsdb"),
            Some(OspfQuery::Database)
        );
    }

    #[cfg(feature = "ospf")]
    #[test]
    fn parse_ospf_query_rejects_others() {
        assert!(parse_ospf_query("show bgp").is_none()); // bgp query, not ospf
        assert!(parse_ospf_query("show ospf nonsense").is_none());
        assert!(parse_ospf_query("show ospf neighbors extra").is_none());
        assert!(parse_ospf_query("").is_none());
    }

    #[cfg(feature = "ospf3")]
    #[test]
    fn parse_ospf3_query_understands_show_ospf3() {
        assert_eq!(parse_ospf3_query("show ospf3"), Some(Ospf3Query::Neighbors));
        assert_eq!(
            parse_ospf3_query("show ospf3 neighbors"),
            Some(Ospf3Query::Neighbors)
        );
        assert_eq!(
            parse_ospf3_query("show ospf3 interfaces"),
            Some(Ospf3Query::Interfaces)
        );
        assert_eq!(
            parse_ospf3_query("show ospf3 iface"),
            Some(Ospf3Query::Interfaces)
        );
    }

    #[cfg(all(feature = "ospf", feature = "ospf3"))]
    #[test]
    fn parse_ospf3_and_ospf_stay_distinct() {
        // Exact-token keywords: `show ospf3` is not an `ospf` query and vice-versa,
        // so the dispatcher can try both without collision.
        assert!(parse_ospf3_query("show ospf").is_none());
        assert!(parse_ospf_query("show ospf3").is_none());
        assert!(parse_ospf3_query("show ospf3 nonsense").is_none());
        assert!(parse_ospf3_query("show ospf3 neighbors extra").is_none());
        assert!(parse_ospf3_query("").is_none());
    }

    #[cfg(feature = "isis")]
    #[test]
    fn parse_isis_query_understands_show_isis() {
        assert_eq!(parse_isis_query("show isis"), Some(IsisQuery::Neighbors));
        assert_eq!(
            parse_isis_query("show isis neighbors"),
            Some(IsisQuery::Neighbors)
        );
        assert_eq!(
            parse_isis_query("show isis adjacencies"),
            Some(IsisQuery::Neighbors)
        );
        assert_eq!(
            parse_isis_query("show isis interfaces"),
            Some(IsisQuery::Interfaces)
        );
        for alias in ["database", "db", "lsdb"] {
            assert_eq!(
                parse_isis_query(&format!("show isis {alias}")),
                Some(IsisQuery::Database)
            );
        }
    }

    #[cfg(feature = "isis")]
    #[test]
    fn parse_isis_query_rejects_others() {
        assert!(parse_isis_query("show ospf").is_none()); // ospf query, not isis
        assert!(parse_isis_query("show isis nonsense").is_none());
        assert!(parse_isis_query("show isis neighbors extra").is_none());
        assert!(parse_isis_query("").is_none());
    }

    #[cfg(feature = "babel")]
    #[test]
    fn parse_babel_query_understands_show_babel() {
        assert_eq!(parse_babel_query("show babel"), Some(BabelQuery::Neighbors));
        assert_eq!(
            parse_babel_query("show babel neighbors"),
            Some(BabelQuery::Neighbors)
        );
        assert_eq!(
            parse_babel_query("show babel neighbours"),
            Some(BabelQuery::Neighbors)
        );
        assert_eq!(
            parse_babel_query("show babel routes"),
            Some(BabelQuery::Routes)
        );
    }

    #[cfg(feature = "babel")]
    #[test]
    fn parse_babel_query_rejects_others() {
        assert!(parse_babel_query("show isis").is_none()); // isis query, not babel
        assert!(parse_babel_query("show babel nonsense").is_none());
        assert!(parse_babel_query("show babel neighbors extra").is_none());
        assert!(parse_babel_query("").is_none());
    }

    #[cfg(feature = "rip")]
    #[test]
    fn parse_rip_query_understands_show_rip_and_ripng() {
        assert_eq!(parse_rip_query("show rip", "rip"), Some(RipQuery::Routes));
        assert_eq!(
            parse_rip_query("show rip routes", "rip"),
            Some(RipQuery::Routes)
        );
        assert_eq!(
            parse_rip_query("show ripng", "ripng"),
            Some(RipQuery::Routes)
        );
        assert_eq!(
            parse_rip_query("show ripng route", "ripng"),
            Some(RipQuery::Routes)
        );
    }

    #[cfg(feature = "rip")]
    #[test]
    fn parse_rip_query_keeps_rip_and_ripng_distinct() {
        // The keyword match is exact, so `show ripng` is not a `rip` query and
        // vice-versa — this is what lets the dispatcher try both without collision.
        assert!(parse_rip_query("show ripng", "rip").is_none());
        assert!(parse_rip_query("show rip", "ripng").is_none());
        assert!(parse_rip_query("show bgp", "rip").is_none());
        assert!(parse_rip_query("show rip nonsense", "rip").is_none());
        assert!(parse_rip_query("show rip routes extra", "rip").is_none());
        assert!(parse_rip_query("", "rip").is_none());
    }

    #[test]
    fn is_subscribe_command_matches_monitor_and_subscribe() {
        assert!(is_subscribe_command("monitor routes"));
        assert!(is_subscribe_command("monitor route"));
        assert!(is_subscribe_command("subscribe routes"));
        // Not a subscribe command / malformed.
        assert!(!is_subscribe_command("monitor"));
        assert!(!is_subscribe_command("monitor routes extra"));
        assert!(!is_subscribe_command("show routes"));
        assert!(!is_subscribe_command(""));
    }

    #[test]
    fn format_route_event_renders_update_withdraw_and_end_of_dump() {
        use wren_core::{NextHop, Route};
        let route = Route::new(
            "10.0.0.0/24".parse().unwrap(),
            Protocol::Ospf,
            vec![NextHop::via_dev("192.0.2.1".parse().unwrap(), "eth0")],
            20,
        );
        // table 254 is RT_TABLE_MAIN, always printed for unambiguous VRF parsing.
        assert_eq!(
            format_route_event(&RouteEvent::Update(route)),
            "+ 10.0.0.0/24 table 254 via 192.0.2.1 dev eth0 proto ospf metric 20\n"
        );
        assert_eq!(
            format_route_event(&RouteEvent::Withdraw {
                table: 254,
                prefix: "10.0.0.0/24".parse().unwrap(),
            }),
            "- 10.0.0.0/24 table 254\n"
        );
        assert_eq!(
            format_route_event(&RouteEvent::EndOfDump),
            "% end-of-dump\n"
        );
    }

    #[cfg(feature = "spb")]
    #[test]
    fn is_spb_subscribe_command_matches_monitor_spb_only() {
        assert!(is_spb_subscribe_command("monitor spb"));
        assert!(is_spb_subscribe_command("subscribe spb"));
        assert!(!is_spb_subscribe_command("monitor spb extra"));
        assert!(!is_spb_subscribe_command("monitor evpn"));
        assert!(!is_spb_subscribe_command("show spb"));
        assert!(!is_evpn_subscribe_command("monitor spb"));
        assert!(!is_subscribe_command("monitor spb"));
    }

    #[test]
    fn is_evpn_subscribe_command_matches_monitor_evpn_only() {
        assert!(is_flowspec_subscribe_command("monitor flowspec"));
        assert!(is_flowspec_subscribe_command("subscribe flowspec"));
        assert!(!is_flowspec_subscribe_command("monitor evpn"));
        assert!(!is_flowspec_subscribe_command("monitor flowspec extra"));
        assert!(!is_flowspec_subscribe_command("show bgp flowspec"));
        assert!(is_vpnv4_subscribe_command("monitor vpnv4"));
        assert!(is_vpnv4_subscribe_command("subscribe vpnv4"));
        assert!(!is_vpnv4_subscribe_command("monitor vpnv4 extra"));
        assert!(!is_vpnv4_subscribe_command("show bgp vpnv4"));

        assert!(is_evpn_subscribe_command("monitor evpn"));
        assert!(is_evpn_subscribe_command("subscribe evpn"));
        // The `routes` object is the other stream, not this one.
        assert!(!is_evpn_subscribe_command("monitor routes"));
        assert!(!is_evpn_subscribe_command("monitor evpn extra"));
        assert!(!is_evpn_subscribe_command("monitor"));
        assert!(!is_evpn_subscribe_command(""));
        // And `monitor evpn` must not be misread as a route subscription.
        assert!(!is_subscribe_command("monitor evpn"));
    }

    /// The multihoming lines, exactly as documented in docs/src/monitoring.md. Each
    /// puts a new keyword after `evpn`, which a consumer written for the `vni` /
    /// `l3vni` lines skips.
    #[test]
    fn format_evpn_event_renders_multihoming_lines() {
        let esi: wren_bgp::evpn::Esi = "03:02:00:5e:00:00:01:00:00:01".parse().unwrap();
        let pe: std::net::IpAddr = "10.0.0.2".parse().unwrap();
        let mac = [0x02, 0x00, 0x5e, 0x00, 0x01, 0x01];
        let cases = [
            (
                EvpnEvent::EsLocal {
                    esi,
                    name: "server-a".into(),
                    single_active: false,
                    vnis: vec![10100, 10101],
                    interfaces: vec!["bond0".into()],
                },
                "+ evpn es 03:02:00:5e:00:00:01:00:00:01 local name server-a mode all-active vnis 10100,10101 interfaces bond0\n",
            ),
            (
                EvpnEvent::EsLocal {
                    esi,
                    name: "s".into(),
                    single_active: true,
                    vnis: vec![10100],
                    interfaces: vec![],
                },
                "+ evpn es 03:02:00:5e:00:00:01:00:00:01 local name s mode single-active vnis 10100\n",
            ),
            (
                EvpnEvent::EsPeerUpdate { esi, pe },
                "+ evpn es 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2\n",
            ),
            (
                EvpnEvent::EsPeerWithdraw { esi, pe },
                "- evpn es 03:02:00:5e:00:00:01:00:00:01 peer 10.0.0.2\n",
            ),
            (
                EvpnEvent::DfUpdate {
                    esi,
                    vni: 10101,
                    df: pe,
                    local: false,
                },
                "+ evpn df 03:02:00:5e:00:00:01:00:00:01 vni 10101 pe 10.0.0.2 role non-df\n",
            ),
            (
                EvpnEvent::AdUpdate {
                    esi,
                    pe,
                    single_active: true,
                    label: 0,
                },
                "+ evpn ad 03:02:00:5e:00:00:01:00:00:01 pe 10.0.0.2 mode single-active label 0\n",
            ),
            (
                EvpnEvent::AdWithdraw { esi, pe },
                "- evpn ad 03:02:00:5e:00:00:01:00:00:01 pe 10.0.0.2\n",
            ),
            (
                EvpnEvent::AliasUpdate {
                    vni: 10100,
                    esi,
                    vteps: vec!["10.0.0.1".parse().unwrap(), pe],
                    single_active: false,
                },
                "+ evpn alias 03:02:00:5e:00:00:01:00:00:01 vni 10100 vteps 10.0.0.1,10.0.0.2 mode all-active\n",
            ),
            (
                EvpnEvent::AliasWithdraw { vni: 10100, esi },
                "- evpn alias 03:02:00:5e:00:00:01:00:00:01 vni 10100\n",
            ),
            (
                EvpnEvent::MacEsUpdate {
                    vni: 10100,
                    mac,
                    esi,
                },
                "+ evpn mac-es vni 10100 mac 02:00:5e:00:01:01 esi 03:02:00:5e:00:00:01:00:00:01\n",
            ),
            (
                EvpnEvent::MacEsWithdraw { vni: 10100, mac },
                "- evpn mac-es vni 10100 mac 02:00:5e:00:01:01\n",
            ),
        ];
        for (event, line) in cases {
            assert_eq!(format_evpn_event(&event), line);
            let tokens: Vec<&str> = line.split_whitespace().collect();
            assert!(!matches!(tokens[2], "vni" | "l3vni"), "{line}");
        }
    }

    #[test]
    fn format_evpn_event_renders_mac_flood_and_end_of_dump() {
        use std::net::IpAddr;
        let mac = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01];
        let vtep: IpAddr = "10.0.0.1".parse().unwrap();
        // MAC with a bound IP (for ARP/ND suppression).
        assert_eq!(
            format_evpn_event(&EvpnEvent::MacUpdate {
                vni: 10100,
                mac,
                ip: Some("10.100.0.1".parse().unwrap()),
                vtep,
                srv6_sid: None,
            }),
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 ip 10.100.0.1 vtep 10.0.0.1\n"
        );
        // MAC without a bound IP.
        assert_eq!(
            format_evpn_event(&EvpnEvent::MacUpdate {
                vni: 10100,
                mac,
                ip: None,
                vtep,
                srv6_sid: None,
            }),
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 vtep 10.0.0.1\n"
        );
        // MAC carried over SRv6: the End.DT2U service SID is appended as `srv6 <sid>`.
        let sid: wren_bgp::srv6::Srv6Sid =
            std::net::Ipv6Addr::new(0xfc00, 0, 1, 0, 0x2774, 0, 0, 0).octets();
        assert_eq!(
            format_evpn_event(&EvpnEvent::MacUpdate {
                vni: 10100,
                mac,
                ip: None,
                vtep,
                srv6_sid: Some(sid),
            }),
            "+ evpn vni 10100 mac 02:00:5e:00:00:01 vtep 10.0.0.1 srv6 fc00:0:1:0:2774::\n"
        );
        assert_eq!(
            format_evpn_event(&EvpnEvent::MacWithdraw { vni: 10100, mac }),
            "- evpn vni 10100 mac 02:00:5e:00:00:01\n"
        );
        assert_eq!(
            format_evpn_event(&EvpnEvent::FloodUpdate {
                vni: 10100,
                vtep,
                srv6_sid: None
            }),
            "+ evpn vni 10100 flood 10.0.0.1\n"
        );
        // The flood line on an SRv6 fabric carries the End.DT2M SID. Without it a
        // consumer knows *who* to flood to and has no address to flood *at*: the
        // VTEP identifies the advertiser, and an SRv6 datapath cannot encapsulate
        // toward it. Note this is a different SID from the End.DT2U one above —
        // discriminator 1 rather than 0 — because one SID means one behaviour.
        let flood_sid: wren_bgp::srv6::Srv6Sid =
            std::net::Ipv6Addr::new(0xfc00, 0, 1, 1, 0x2774, 0, 0, 0).octets();
        assert_eq!(
            format_evpn_event(&EvpnEvent::FloodUpdate {
                vni: 10100,
                vtep,
                srv6_sid: Some(flood_sid),
            }),
            "+ evpn vni 10100 flood 10.0.0.1 srv6 fc00:0:1:1:2774::\n"
        );
        assert_eq!(
            format_evpn_event(&EvpnEvent::FloodWithdraw { vni: 10100, vtep }),
            "- evpn vni 10100 flood 10.0.0.1\n"
        );
        assert_eq!(format_evpn_event(&EvpnEvent::EndOfDump), "% end-of-dump\n");

        // Type-5 (RFC 9136): a routed subnet, keyed by the tenant's L3 VNI. The
        // keyword is `l3vni`, not `vni` — a consumer written against the earlier
        // format must skip the line rather than read it as a bridging update for a
        // VNI it serves, which is why the extension is append-only and re-keyed.
        assert_eq!(
            format_evpn_event(&EvpnEvent::PrefixUpdate {
                l3_vni: 50100,
                prefix: "10.20.0.0/24".parse().unwrap(),
                vtep,
                router_mac: Some([0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]),
                gw: None,
                srv6_sid: None,
            }),
            "+ evpn l3vni 50100 prefix 10.20.0.0/24 vtep 10.0.0.1 router-mac 02:aa:bb:cc:dd:ee\n"
        );
        assert_eq!(
            format_evpn_event(&EvpnEvent::PrefixWithdraw {
                l3_vni: 50100,
                prefix: "10.20.0.0/24".parse().unwrap(),
            }),
            "- evpn l3vni 50100 prefix 10.20.0.0/24\n"
        );
    }
}
