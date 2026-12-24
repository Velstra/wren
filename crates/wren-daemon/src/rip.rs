//! # The RIPv2 socket runner (RFC 2453)
//!
//! This is the async transport and timer driver that turns the pure
//! [`wren_rip::RipTable`] into a live RIP speaker. The protocol *decisions* all
//! live in `wren-rip` (metric arithmetic, split horizon, the timeout/garbage
//! state machine); this module only does the I/O the table can't:
//!
//! * opens one UDP socket **per interface**, bound to `0.0.0.0:520`, joined to
//!   the RIP multicast group `224.0.0.9` and pinned to that interface
//!   (`SO_BINDTODEVICE` + `IP_MULTICAST_IF`), so a datagram's arrival interface is
//!   implicit and split horizon needs no per-packet `IP_PKTINFO` decode;
//! * sends the startup whole-table request (RFC 2453 §3.9.1) out every interface;
//! * feeds received Responses into the table, answers whole-table Requests, and
//!   drives the periodic (30 s) and triggered updates plus the timeout/garbage
//!   ticks;
//! * forwards the table's [`RipEvent`]s to the central router as [`RouteUpdate`]s.
//!
//! The socket options that `tokio`/`std` don't expose are set with `libc`
//! `setsockopt` on the raw fd before the socket is handed to `tokio` — the same
//! minimal-dependency approach as `wren-netlink`.

use std::collections::{BTreeMap, HashSet};
use std::ffi::CString;
use std::fmt::Write as _;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::raw::c_void;
use std::os::unix::io::FromRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::links::Housekeeping;
use crate::sockopt::{setsockopt_int, setsockopt_struct};
use crate::waiting::{Receiver, Waiting};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use wren_core::{NextHop, Prefix, Protocol, Route};
use wren_rip::{
    Command, Entry, Message, RipEvent, RipTable, RouteInfo, MAX_ENTRIES, METRIC_INFINITY, PORT,
    UPDATE_SECS,
};

use crate::connected::{self, ConnectedNet};
use crate::ended::connected_source;
use crate::router::{Redistribution, RouteUpdate};

/// The RIPv2 multicast group (RFC 2453 §3.1): all-RIP-routers.
const RIP_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);
/// How often the timeout/garbage timers are advanced and any pending triggered
/// update is flushed. One second is fine: the table's deadlines are in seconds.
const HOUSEKEEPING_SECS: u64 = 1;
/// Receive buffer; a RIP datagram is at most 4 + 25·20 = 504 octets.
const RECV_BUF: usize = 1500;

/// One RIP-speaking interface: its kernel index and the socket bound to it.
struct Iface {
    name: String,
    ifindex: u32,
    sock: Arc<UdpSocket>,
    receiver: Receiver,
    greeted: Greeted,
}

/// Whether the neighbours on an interface were asked for their tables and got ours.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Greeted {
    No,
    /// Before we had an address on the link, so perhaps in vain.
    Yes,
    Addressed,
}

/// The networks of our interfaces, as last advertised: directly connected ones go out
/// over RIP, and into the RIB (where Protocol::Connected outranks everything; the kernel
/// already owns the matching forwarding entry, so the router won't reinstall it).
/// Shared by RIPv2 and RIPng, each for its own address family.
pub(crate) struct OwnNetworks {
    ipv4: bool,
    vrf_table: u32,
    networks: BTreeMap<Prefix, OwnNetwork>,
    /// Whether the router was told which ones there are, and so which are left from the
    /// engine before this one.
    is_told: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct OwnNetwork {
    /// The interface it is on, and its index, 0 for a loopback.
    ifname: String,
    ifindex: u32,
    /// Whether split horizon keeps it from being sent out on that interface. So it is
    /// for the first network of a link, whose routers are in it themselves. They need not
    /// be in a further one, so that goes out everywhere, like a loopback address.
    held_back: bool,
}

/// The networks `found` on the interfaces `open` (name and index).
fn own_networks(found: Vec<ConnectedNet>, open: &[(String, u32)]) -> BTreeMap<Prefix, OwnNetwork> {
    let mut networks = BTreeMap::new();
    let mut had_first = HashSet::new();
    for net in found {
        let Some((ifname, ifindex)) = open.iter().find(|(name, _)| *name == net.ifname) else {
            continue;
        };
        let held_back = *ifindex != 0 && had_first.insert(*ifindex);
        networks.entry(net.prefix).or_insert_with(|| OwnNetwork {
            ifname: ifname.clone(),
            ifindex: *ifindex,
            held_back,
        });
    }
    networks
}

impl OwnNetworks {
    pub(crate) fn new(ipv4: bool, vrf_table: u32) -> Self {
        OwnNetworks {
            ipv4,
            vrf_table,
            networks: BTreeMap::new(),
            is_told: false,
        }
    }

    fn engine(&self) -> &'static str {
        if self.ipv4 {
            "rip"
        } else {
            "ripng"
        }
    }

    /// Whether interface `ifindex` has a network.
    pub(crate) fn is_on(&self, ifindex: u32) -> bool {
        self.networks.values().any(|n| n.ifindex == ifindex)
    }

    /// Follow the addresses of the interfaces `open` (name and index, 0 for a loopback).
    /// Returns the RIB events for the learned routes that a network of ours replaces.
    pub(crate) async fn refresh(
        &mut self,
        open: &[(String, u32)],
        table: &mut RipTable,
        now: u64,
        updates: &mpsc::Sender<RouteUpdate>,
    ) -> Vec<RipEvent> {
        let names: Vec<String> = open.iter().map(|(name, _)| name.clone()).collect();
        let mut found = match connected::discover(&names) {
            Ok(found) => found,
            Err(e) => {
                debug!(error = %e, "reading the interface addresses; keeping what we know");
                return Vec::new();
            }
        };
        found.retain(|n| n.prefix.is_ipv4() == self.ipv4);
        let (events, changes) = self.replace(own_networks(found, open), table, now);
        for update in changes {
            let _ = updates.send(update).await; // router gone → daemon is shutting down
        }
        events
    }

    /// Take over `networks` as the present ones: what changed goes into `table`, and is
    /// returned for the RIB.
    fn replace(
        &mut self,
        networks: BTreeMap<Prefix, OwnNetwork>,
        table: &mut RipTable,
        now: u64,
    ) -> (Vec<RipEvent>, Vec<RouteUpdate>) {
        let mut events = Vec::new();
        let mut updates = Vec::new();
        let source = connected_source(self.engine());
        for (prefix, own) in &self.networks {
            if !networks.contains_key(prefix) {
                info!(%prefix, interface = %own.ifname, "no longer advertising connected network");
                table.withdraw_connected(prefix, now);
                updates.push(RouteUpdate::Withdraw {
                    table: self.vrf_table,
                    prefix: *prefix,
                    protocol: Protocol::Connected,
                    source,
                });
            }
        }
        for (prefix, own) in &networks {
            if self.networks.get(prefix) == Some(own) {
                continue;
            }
            info!(%prefix, interface = %own.ifname, "advertising connected network");
            // The table never holds back a route on interface 0.
            let held_back_on = if own.held_back { own.ifindex } else { 0 };
            events.extend(table.add_connected(*prefix, held_back_on));
            let nexthops = vec![NextHop::dev(own.ifname.clone())];
            let route = Route::new(*prefix, Protocol::Connected, nexthops, 0);
            let route = route.with_table(self.vrf_table).with_source(source);
            updates.push(RouteUpdate::Announce(route));
        }
        if !self.is_told {
            self.is_told = true;
            updates.push(RouteUpdate::Attached {
                engine: self.engine(),
                table: self.vrf_table,
                networks: networks.keys().copied().collect(),
            });
        }
        self.networks = networks;
        (events, updates)
    }
}

/// A datagram received on one interface, handed to the central task.
struct Packet {
    ifindex: u32,
    src: SocketAddrV4,
    data: Vec<u8>,
}

/// A `show rip` / `show ripng` query, answered by the RIP task itself out of the
/// [`RipTable`] it owns (no shared access, like the other protocols' `show`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RipQuery {
    /// RIP's own routing table (destination, metric, gateway, interface).
    Routes,
}

/// A control-socket query plus the channel to answer it on. Shared by RIPv2 and
/// RIPng — both run the same address-neutral [`RipTable`].
pub type RipQueryRequest = crate::query::QueryRequest<RipQuery>;

/// Render RIP's routing table (à la `show ip rip`), one route per line, resolving
/// each route's interface index to a name via `iface_name`. Shared by RIPv2 and
/// RIPng, so it formats from the address-neutral [`RouteInfo`].
pub fn render_rip_routes(
    routes: &[RouteInfo],
    iface_name: impl Fn(u32) -> Option<String>,
) -> String {
    if routes.is_empty() {
        return "no rip routes\n".to_string();
    }
    let mut out = String::new();
    for r in routes {
        let _ = write!(out, "{}", r.prefix);
        if !r.next_hop.is_unspecified() {
            let _ = write!(out, " via {}", r.next_hop);
        }
        if let Some(name) = iface_name(r.ifindex) {
            let _ = write!(out, " dev {name}");
        }
        if r.metric >= wren_rip::METRIC_INFINITY {
            out.push_str(" metric unreachable");
        } else {
            let _ = write!(out, " metric {}", r.metric);
        }
        if r.connected {
            out.push_str(" (connected)");
        } else if r.redistributed {
            out.push_str(" (redistributed)");
        }
        out.push('\n');
    }
    out
}

/// Run RIP on `interfaces`, forwarding learned/lost routes to `updates`. Runs
/// until `shutdown` fires.
///
/// `redist` carries RIB best-path routes the central router pushes for
/// redistribution; RIP advertises each to its neighbours (at `redistribute_metric`,
/// 1..=15) and poisons it again when its best path goes away.
#[allow(clippy::too_many_arguments)] // engine entry point: config + every I/O channel, incl. BFD and shutdown
pub async fn run(
    interfaces: Vec<String>,
    vrf_table: u32,
    updates: mpsc::Sender<RouteUpdate>,
    mut redist: mpsc::Receiver<Redistribution>,
    redistribute_metric: u32,
    mut queries: mpsc::Receiver<RipQueryRequest>,
    bfd: bool,
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    mut bfd_down: mpsc::Receiver<crate::bfd_path::Target>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    // Also if there are none at all.
    if interfaces.iter().all(|name| connected::is_loopback(name)) {
        warn!("RIP is enabled but no interface with neighbours is configured — nothing to do");
        return Ok(());
    }
    let mut waiting = Waiting::new("RIP");
    for name in &interfaces {
        waiting.add(name, ());
    }
    let mut ifaces: Vec<Iface> = Vec::new();
    // They have no neighbours; their addresses are advertised all the same.
    let mut loopbacks: Vec<String> = Vec::new();

    // One receiver task per interface funnels datagrams into a single channel so
    // the central task below is the sole owner of the RipTable.
    let (pkt_tx, mut pkt_rx) = mpsc::channel::<Packet>(256);

    let mut table = RipTable::new();
    let mut own = OwnNetworks::new(true, vrf_table);

    let start = Instant::now();

    let mut periodic = tokio::time::interval(Duration::from_secs(UPDATE_SECS));
    periodic.set_missed_tick_behavior(MissedTickBehavior::Delay);
    periodic.tick().await; // consume the immediate first tick
                           // The first tick, which is immediate, starts on the interfaces that are there.
    let housekeeping = tokio::time::interval(Duration::from_secs(HOUSEKEEPING_SECS));
    let mut housekeeping = Housekeeping::new(housekeeping, &interfaces);

    // The peers we currently run a BFD session to (the gateways of our learned
    // routes). Kept in step with the table after every change; empty when off.
    let mut bfd_registered: HashSet<Ipv4Addr> = HashSet::new();

    loop {
        tokio::select! {
            // Graceful shutdown (M10): flush a poisoned update (metric 16 =
            // infinity) for every advertised route so neighbours withdraw them
            // now rather than on timeout, then exit.
            _ = shutdown.changed() => {
                info!("RIP shutting down; poisoning advertised routes");
                send_full_update(&table, &ifaces, true).await;
                return Ok(());
            }
            Some(pkt) = pkt_rx.recv() => {
                let now = start.elapsed().as_secs();
                handle_packet(&mut table, vrf_table, &ifaces, &pkt, now, &updates).await;
                flush_triggered(&mut table, &ifaces).await;
                reconcile_bfd(&mut bfd_registered, &table, bfd, vrf_table, &bfd_register, &bfd_notify).await;
            }
            // BFD (RFC 5880) reported a gateway's forwarding path down: expire every
            // route learned through it now, rather than after the 180 s route timeout.
            Some(crate::bfd_path::Target { peer, .. }) = bfd_down.recv() => {
                let now = start.elapsed().as_secs();
                if let IpAddr::V4(v4) = peer {
                    let events = table.expire_via(peer, now);
                    if !events.is_empty() {
                        info!(%v4, count = events.len(), "RIP routes expired (BFD)");
                    }
                    for ev in events {
                        forward_event(ev, vrf_table, &updates).await;
                    }
                }
                flush_triggered(&mut table, &ifaces).await;
                reconcile_bfd(&mut bfd_registered, &table, bfd, vrf_table, &bfd_register, &bfd_notify).await;
            }
            _ = periodic.tick() => {
                let now = start.elapsed().as_secs();
                for ev in table.tick(now) {
                    forward_event(ev, vrf_table, &updates).await;
                }
                send_full_update(&table, &ifaces, false).await;
                table.clear_changed();
                reconcile_bfd(&mut bfd_registered, &table, bfd, vrf_table, &bfd_register, &bfd_notify).await;
            }
            _ = housekeeping.tick() => {
                let now = start.elapsed().as_secs();
                let mut events = table.tick(now);
                let (kept, lost): (Vec<_>, Vec<_>) = ifaces
                    .into_iter()
                    .partition(|i| !i.receiver.is_lost("RIP", &i.name, i.ifindex));
                ifaces = kept;
                if !lost.is_empty() {
                    // Only the best route is kept, so ask the others for theirs.
                    ifaces.iter_mut().for_each(|i| i.greeted = Greeted::No);
                }
                for iface in lost {
                    events.extend(table.expire_interface(iface.ifindex, now));
                    waiting.add(iface.name, ());
                }
                for (name, (), opened) in waiting.poll(|name, ()| {
                    if connected::is_loopback(name) {
                        return Ok(None);
                    }
                    let (ifindex, sock) = open_rip_socket(name)?;
                    Ok(Some((ifindex, Arc::new(UdpSocket::from_std(sock)?))))
                }) {
                    let Some((ifindex, sock)) = opened else {
                        loopbacks.push(name);
                        continue;
                    };
                    info!(interface = %name, ifindex, "RIP listening on 224.0.0.9:520");
                    let receiver = Receiver::new(spawn_receiver(sock.clone(), ifindex, pkt_tx.clone()));
                    ifaces.push(Iface { name, ifindex, sock, receiver, greeted: Greeted::No });
                }
                let mut open: Vec<_> = ifaces.iter().map(|i| (i.name.clone(), i.ifindex)).collect();
                open.extend(loopbacks.iter().map(|name| (name.clone(), 0)));
                events.extend(own.refresh(&open, &mut table, now, &updates).await);
                for ev in events {
                    forward_event(ev, vrf_table, &updates).await;
                }
                for iface in &mut ifaces {
                    greet(iface, &table, own.is_on(iface.ifindex)).await;
                }
                flush_triggered(&mut table, &ifaces).await;
                reconcile_bfd(&mut bfd_registered, &table, bfd, vrf_table, &bfd_register, &bfd_notify).await;
            }
            Some(r) = redist.recv() => {
                let now = start.elapsed().as_secs();
                apply_redistribution(&mut table, r, redistribute_metric, now);
                flush_triggered(&mut table, &ifaces).await;
            }
            Some(req) = queries.recv() => {
                let resp = match req.query {
                    RipQuery::Routes => render_rip_routes(&table.routes(), |idx| {
                        iface_by_index(&ifaces, idx).map(|i| i.name.clone())
                    }),
                };
                let _ = req.respond.send(resp);
            }
        }
    }
}

/// Open the exchange on a new interface: ask the neighbours for their whole tables
/// (RFC 2453 §3.9.1) and send them ours, once as soon as we can send at all, and once more when
/// we can do so from our address on the link (`addressed`).
async fn greet(iface: &mut Iface, table: &RipTable, addressed: bool) {
    if iface.greeted == Greeted::Addressed || (iface.greeted == Greeted::Yes && !addressed) {
        return;
    }
    let request = Message::request_full_table().encode();
    let group = SocketAddr::from((RIP_MCAST, PORT));
    if let Err(e) = iface.sock.send_to(&request, group).await {
        debug!(interface = %iface.name, error = %e, "sending RIP request; trying again");
        return;
    }
    send_response(&iface.sock, group, &table.advertise(iface.ifindex)).await;
    iface.greeted = if addressed {
        Greeted::Addressed
    } else {
        Greeted::Yes
    };
}

/// Fold a redistribution change from the central router into the RIP table: an
/// IPv4 route is injected as one of ours (advertised at `metric`); a withdrawal
/// poisons it (metric 16) so neighbours are told it is gone. Non-IPv4 routes are
/// ignored (those belong to RIPng).
fn apply_redistribution(table: &mut RipTable, r: Redistribution, metric: u32, now: u64) {
    match r {
        Redistribution::Announce(route) => {
            if route.prefix.is_ipv4() {
                table.add_redistributed(route.prefix, metric);
            }
        }
        Redistribution::Withdraw(prefix) => {
            table.withdraw_redistributed(&prefix, now);
        }
    }
}

/// Spawn a task that reads datagrams from one interface socket into `pkt_tx`.
fn spawn_receiver(
    sock: Arc<UdpSocket>,
    ifindex: u32,
    pkt_tx: mpsc::Sender<Packet>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; RECV_BUF];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, SocketAddr::V4(src))) => {
                    let pkt = Packet {
                        ifindex,
                        src,
                        data: buf[..n].to_vec(),
                    };
                    if pkt_tx.send(pkt).await.is_err() {
                        break; // central task gone
                    }
                }
                Ok((_, SocketAddr::V6(_))) => {} // RIPv2 is IPv4-only; ignore
                Err(e) => {
                    warn!(ifindex, error = %e, "RIP receive failed");
                    break;
                }
            }
        }
    })
}

/// Process one received datagram: learn from Responses, answer whole-table
/// Requests, forwarding any resulting RIB events.
async fn handle_packet(
    table: &mut RipTable,
    vrf_table: u32,
    ifaces: &[Iface],
    pkt: &Packet,
    now: u64,
    updates: &mpsc::Sender<RouteUpdate>,
) {
    let msg = match Message::decode(&pkt.data) {
        Ok(m) => m,
        Err(e) => {
            debug!(error = %e, src = %pkt.src, "ignoring malformed RIP datagram");
            return;
        }
    };
    let from = *pkt.src.ip();
    // A neighbour without an address yet cannot be a next hop.
    if from.is_unspecified() {
        debug!("ignoring RIP datagram without a source address");
        return;
    }

    match msg.command {
        Command::Request => {
            // Answer the standard "send me your whole table" request (§3.9.1) on
            // the same interface, applying split horizon. Specific-entry queries
            // are not answered yet.
            if msg.is_full_table_request() {
                if let Some(iface) = iface_by_index(ifaces, pkt.ifindex) {
                    let entries = table.advertise(pkt.ifindex);
                    send_response(&iface.sock, SocketAddr::V4(pkt.src), &entries).await;
                }
            }
        }
        Command::Response => {
            for entry in &msg.entries {
                if let Some(ev) = table.process(entry, from, pkt.ifindex, now) {
                    forward_event(ev, vrf_table, updates).await;
                }
            }
        }
    }
}

/// Keep the BFD (RFC 5880) registrations in step with the RIP gateways we forward
/// through: register a session as a neighbour first becomes a learned route's next
/// hop, deregister it once no learned route uses it any more. A no-op unless
/// `[rip] bfd` is set. The BFD engine reports a session going down on `bfd_notify`,
/// which the run loop turns into an immediate [`RipTable::expire_via`]. Connected
/// and redistributed routes are "ours" (no gateway to track), so they are skipped.
async fn reconcile_bfd(
    registered: &mut HashSet<Ipv4Addr>,
    table: &RipTable,
    bfd: bool,
    vrf_table: u32,
    bfd_register: &mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: &mpsc::Sender<crate::bfd_path::Target>,
) {
    if !bfd {
        return;
    }
    let active: HashSet<Ipv4Addr> = table
        .routes()
        .iter()
        .filter(|r| !r.connected && !r.redistributed && r.metric < METRIC_INFINITY)
        .filter_map(|r| match r.next_hop {
            IpAddr::V4(a) if !a.is_unspecified() => Some(a),
            _ => None,
        })
        .collect();
    for peer in active.difference(registered).copied().collect::<Vec<_>>() {
        let _ = bfd_register
            .send(crate::bfd::BfdCommand::Register {
                peer: IpAddr::V4(peer),
                scope_id: 0,
                table: vrf_table,
                path: crate::bfd_path::PathOptions::SINGLE_HOP,
                consumer: crate::bfd::BfdConsumer::Rip,
                notify: bfd_notify.clone(),
                auth: None, // RIP uses the global [bfd] key
            })
            .await;
    }
    for peer in registered.difference(&active).copied().collect::<Vec<_>>() {
        let _ = bfd_register
            .send(crate::bfd::BfdCommand::Deregister {
                peer: IpAddr::V4(peer),
                scope_id: 0,
                table: vrf_table,
                local: None,
                consumer: crate::bfd::BfdConsumer::Rip,
            })
            .await;
    }
    *registered = active;
}

/// Send a triggered update (only changed routes, RFC 2453 §3.10.1) out every
/// interface, then clear the change flags. A no-op when nothing changed.
///
/// This collapses the RFC's randomized 1–5 s triggered-update timer into the
/// 1 s housekeeping cadence (and an immediate flush after each received packet),
/// which is simpler and still rate-limits the bursts.
async fn flush_triggered(table: &mut RipTable, ifaces: &[Iface]) {
    if !table.has_changes() {
        return;
    }
    for iface in ifaces {
        let entries = table.triggered(iface.ifindex);
        send_response(&iface.sock, SocketAddr::from((RIP_MCAST, PORT)), &entries).await;
    }
    table.clear_changed();
}

/// Send the whole table (periodic update, RFC 2453 §3.8) out every interface.
///
/// When `poison` is set (graceful shutdown), every advertised route is forced to
/// `METRIC_INFINITY` (16) so neighbours withdraw it immediately instead of waiting
/// for the route to time out.
async fn send_full_update(table: &RipTable, ifaces: &[Iface], poison: bool) {
    for iface in ifaces {
        let mut entries = table.advertise(iface.ifindex);
        if poison {
            for entry in &mut entries {
                entry.metric = wren_rip::METRIC_INFINITY;
            }
        }
        send_response(&iface.sock, SocketAddr::from((RIP_MCAST, PORT)), &entries).await;
    }
}

/// Send `entries` as one or more Response datagrams to `dst`, splitting at the
/// 25-RTE-per-datagram limit (RFC 2453 §4). A no-op for an empty entry set.
async fn send_response(sock: &UdpSocket, dst: SocketAddr, entries: &[Entry]) {
    for chunk in entries.chunks(MAX_ENTRIES) {
        let msg = Message::response(chunk.to_vec()).encode();
        if let Err(e) = sock.send_to(&msg, dst).await {
            warn!(error = %e, %dst, "sending RIP response");
        }
    }
}

/// Translate a table event into the router's protocol-agnostic update. RIP
/// presents exactly one route per prefix, so its RIB source is a constant.
async fn forward_event(ev: RipEvent, vrf_table: u32, updates: &mpsc::Sender<RouteUpdate>) {
    let update = match ev {
        // Stamp the runner's VRF on every route it learns, so it lands in that VRF's
        // table (the default VRF / main table when not bound to one).
        RipEvent::Learned(route) => RouteUpdate::Announce(route.with_table(vrf_table)),
        RipEvent::Lost(prefix) => RouteUpdate::Withdraw {
            table: vrf_table,
            prefix,
            protocol: Protocol::Rip,
            source: 0,
        },
    };
    let _ = updates.send(update).await; // router gone → daemon is shutting down
}

fn iface_by_index(ifaces: &[Iface], ifindex: u32) -> Option<&Iface> {
    ifaces.iter().find(|i| i.ifindex == ifindex)
}

// ---------------------------------------------------------------------------
// Socket setup — the bits std/tokio don't expose, set via libc setsockopt.
// ---------------------------------------------------------------------------

/// Open a non-blocking UDP socket for RIP on `ifname`: reuse-port + bind-to-
/// device on `0.0.0.0:520`, joined to and sending out via `224.0.0.9` on that
/// interface. Returns its kernel index and the configured `std` socket.
fn open_rip_socket(ifname: &str) -> Result<(u32, std::net::UdpSocket)> {
    let cname = CString::new(ifname).context("interface name has an interior NUL")?;
    // SAFETY: `cname` is a valid NUL-terminated string for the call's duration.
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        anyhow::bail!("interface {ifname:?} not found");
    }

    // SAFETY: a plain socket(2); the fd is checked before use.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_INET, SOCK_DGRAM)");
    }
    // Take ownership immediately so any early return closes the fd exactly once.
    // SAFETY: `fd` was just returned by socket() and is owned by nobody else.
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };

    // Several RIP sockets share port 520 (one per interface).
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;

    // Pin every send/receive on this socket to `ifname`.
    // SAFETY: `ifname` bytes + their length describe a valid optval buffer.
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

    // bind 0.0.0.0:520
    // SAFETY: a zeroed sockaddr_in with family/port/addr set is a valid bind addr.
    let mut sa: libc::sockaddr_in = unsafe { mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_port = PORT.to_be();
    sa.sin_addr.s_addr = 0; // INADDR_ANY
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("bind 0.0.0.0:520");
    }

    // Join 224.0.0.9 on this interface, and send our multicast out of it.
    // SAFETY: ip_mreqn is a plain POD; we fill all three fields.
    let mut mreq: libc::ip_mreqn = unsafe { mem::zeroed() };
    mreq.imr_multiaddr.s_addr = u32::from(RIP_MCAST).to_be();
    mreq.imr_address.s_addr = 0;
    mreq.imr_ifindex = ifindex as libc::c_int;
    setsockopt_struct(fd, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreq)
        .context("IP_ADD_MEMBERSHIP 224.0.0.9")?;
    setsockopt_struct(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq)
        .context("IP_MULTICAST_IF")?;
    // Don't loop our own multicast back; keep it on the local link (TTL 1).
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, 0)?;
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, 1)?;

    Ok((ifindex, sock))
}

// The `setsockopt_int` / `setsockopt_struct` helpers now live in `crate::sockopt`
// (shared by every protocol runner) and are imported at the top of this module.

#[cfg(test)]
mod tests {
    use super::*;

    fn net(prefix: &str, ifname: &str) -> ConnectedNet {
        ConnectedNet {
            prefix: prefix.parse().unwrap(),
            ifname: ifname.into(),
        }
    }

    #[test]
    fn only_the_first_network_of_a_link_is_held_back_on_it() {
        let mut table = RipTable::new();
        let networks = own_networks(
            vec![
                net("10.0.0.0/24", "eth0"),
                net("10.1.2.0/24", "eth0"),
                net("10.2.0.0/24", "eth1"),
                net("10.255.0.1/32", "lo"),
            ],
            &[("eth0".into(), 4), ("eth1".into(), 5), ("lo".into(), 0)],
        );
        let mut own = OwnNetworks::new(true, 7);
        own.replace(networks, &mut table, 0);
        let held_back: Vec<String> = table
            .adverts(4)
            .iter()
            .filter(|a| a.metric == METRIC_INFINITY)
            .map(|a| a.prefix.to_string())
            .collect();
        assert_eq!(held_back, ["10.0.0.0/24"]);
        assert_eq!(table.adverts(4).len(), 4);
    }

    #[test]
    fn own_networks_follow_the_interfaces() {
        let on = |prefixes: &[&str], ifindex| {
            let found = prefixes.iter().map(|p| net(p, "late0")).collect();
            own_networks(found, &[("late0".into(), ifindex)])
        };
        let kinds = |updates: &[RouteUpdate]| -> Vec<(bool, String)> {
            let kind = |u: &RouteUpdate| match u {
                RouteUpdate::Announce(r) => (true, r.prefix.to_string()),
                RouteUpdate::Withdraw { prefix, .. } => (false, prefix.to_string()),
                other => panic!("unexpected {other:?}"),
            };
            updates.iter().map(kind).collect()
        };
        let mut table = RipTable::new();
        let mut own = OwnNetworks::new(true, 7);

        let first = on(&["10.0.0.0/24", "10.1.0.0/24"], 4);
        let (_, mut updates) = own.replace(first.clone(), &mut table, 0);
        // What an engine before this one announced is out of date now.
        let attached = updates.pop().unwrap();
        assert!(matches!(
            attached,
            RouteUpdate::Attached { engine: "rip", table: 7, networks } if networks.len() == 2
        ));
        assert_eq!(updates.len(), 2);
        assert!(own.is_on(4));

        table.clear_changed();
        let (_, updates) = own.replace(first, &mut table, 1);
        assert!(updates.is_empty());
        assert!(!table.has_changes());

        // One network left the interface, the other is on the interface created again.
        let (_, updates) = own.replace(on(&["10.0.0.0/24"], 9), &mut table, 2);
        assert_eq!(
            kinds(&updates),
            [(false, "10.1.0.0/24".into()), (true, "10.0.0.0/24".into())]
        );
        assert!(matches!(updates[0], RouteUpdate::Withdraw { table: 7, .. }));
        assert!(!own.is_on(4) && own.is_on(9));
        let gone = table.adverts(0);
        let gone: Vec<_> = gone
            .iter()
            .filter(|a| a.metric == METRIC_INFINITY)
            .collect();
        assert_eq!(gone.len(), 1);
    }
}
