//! # The RIPng socket runner (RFC 2080)
//!
//! The IPv6 sibling of [`crate::rip`]. It drives the same address-neutral
//! [`wren_rip::RipTable`] distance-vector engine, but over IPv6: one UDP socket
//! per interface bound to `[::]:521`, joined to the RIPng multicast group
//! `FF02::9`, with the RIPng (RFC 2080) wire codec from [`wren_rip::ng`]. The
//! socket-option plumbing is the IPv6 analogue of the RIP runner and reuses its
//! `setsockopt` helpers.

use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::mem;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::os::raw::c_void;
use std::os::unix::io::FromRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use wren_core::Protocol;
use wren_rip::{ng, Advert, Command, RipEvent, RipTable, METRIC_INFINITY, UPDATE_SECS};

use crate::connected;
use crate::links::Housekeeping;
use crate::rip::{render_rip_routes, Greeted, OwnNetworks, RipQuery, RipQueryRequest};
use crate::router::{Redistribution, RouteUpdate};
use crate::sockopt::{setsockopt_int, setsockopt_struct};
use crate::waiting::{with_link_local, Receiver, Waiting};

/// Advance timers / flush triggered updates this often (seconds).
const HOUSEKEEPING_SECS: u64 = 1;
/// Receive buffer (an IPv6 minimum-MTU RIPng datagram fits easily).
const RECV_BUF: usize = 1500;

/// One RIPng-speaking interface.
struct Iface {
    name: String,
    ifindex: u32,
    sock: Arc<UdpSocket>,
    receiver: Receiver,
    greeted: Greeted,
}

/// A datagram received on one interface.
struct Packet {
    ifindex: u32,
    src: SocketAddrV6,
    data: Vec<u8>,
}

/// Run RIPng on `interfaces`, forwarding learned/lost routes to `updates`.
///
/// `redist` carries RIB best-path routes the central router pushes for
/// redistribution; RIPng advertises each IPv6 route to its neighbours (at
/// `redistribute_metric`, 1..=15) and poisons it again when its best path goes
/// away. This is the IPv6 sibling of [`crate::rip::run`]'s redistribution, over
/// the same address-neutral [`wren_rip::RipTable`].
pub async fn run(
    interfaces: Vec<String>,
    updates: mpsc::Sender<RouteUpdate>,
    mut redist: mpsc::Receiver<Redistribution>,
    redistribute_metric: u32,
    mut queries: mpsc::Receiver<RipQueryRequest>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    // Also if there are none at all.
    if interfaces.iter().all(|name| connected::is_loopback(name)) {
        warn!("RIPng is enabled but no interface with neighbours is configured — nothing to do");
        return Ok(());
    }
    let mut waiting = Waiting::new("RIPng");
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
    let mut own = OwnNetworks::new(false, wren_core::RT_TABLE_MAIN);

    let start = Instant::now();
    let mut periodic = tokio::time::interval(Duration::from_secs(UPDATE_SECS));
    periodic.set_missed_tick_behavior(MissedTickBehavior::Delay);
    periodic.tick().await;
    // The first tick, which is immediate, starts on the interfaces that are there.
    let housekeeping = tokio::time::interval(Duration::from_secs(HOUSEKEEPING_SECS));
    let mut housekeeping = Housekeeping::new(housekeeping, &interfaces);

    loop {
        tokio::select! {
            // Graceful shutdown (M10): flush a poisoned update (metric 16 =
            // infinity) for every advertised route so neighbours withdraw them
            // now rather than on timeout, then exit.
            _ = shutdown.changed() => {
                info!("RIPng shutting down; poisoning advertised routes");
                send_full_update(&table, &ifaces, true).await;
                return Ok(());
            }
            Some(pkt) = pkt_rx.recv() => {
                let now = start.elapsed().as_secs();
                handle_packet(&mut table, &ifaces, &pkt, now, &updates).await;
                flush_triggered(&mut table, &ifaces).await;
            }
            _ = periodic.tick() => {
                let now = start.elapsed().as_secs();
                for ev in table.tick(now) {
                    forward_event(ev, &updates).await;
                }
                send_full_update(&table, &ifaces, false).await;
                table.clear_changed();
            }
            _ = housekeeping.tick() => {
                let now = start.elapsed().as_secs();
                let mut events = table.tick(now);
                let (kept, lost): (Vec<_>, Vec<_>) = ifaces
                    .into_iter()
                    .partition(|i| !i.receiver.is_lost("RIPng", &i.name, i.ifindex));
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
                    let (ifindex, sock) = open_ripng_socket(name)?;
                    Ok(Some((ifindex, Arc::new(UdpSocket::from_std(sock)?))))
                }) {
                    let Some((ifindex, sock)) = opened else {
                        loopbacks.push(name);
                        continue;
                    };
                    info!(interface = %name, ifindex, "RIPng listening on [ff02::9]:521");
                    let receiver = Receiver::new(spawn_receiver(sock.clone(), ifindex, pkt_tx.clone()));
                    ifaces.push(Iface { name, ifindex, sock, receiver, greeted: Greeted::No });
                }
                let mut open: Vec<_> = ifaces.iter().map(|i| (i.name.clone(), i.ifindex)).collect();
                open.extend(loopbacks.iter().map(|name| (name.clone(), 0)));
                events.extend(own.refresh(&open, &mut table, now, &updates).await);
                for ev in events {
                    forward_event(ev, &updates).await;
                }
                let addressed = match ifaces.iter().any(|i| i.greeted != Greeted::Addressed) {
                    true => with_link_local(),
                    false => HashSet::new(),
                };
                for iface in &mut ifaces {
                    greet(iface, &table, addressed.contains(&iface.name)).await;
                }
                flush_triggered(&mut table, &ifaces).await;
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
/// (RFC 2080 §2.4.1) and send them ours, once as soon as we can send at all, and once more when
/// we can do so from our address on the link (`addressed`).
async fn greet(iface: &mut Iface, table: &RipTable, addressed: bool) {
    if iface.greeted == Greeted::Addressed || (iface.greeted == Greeted::Yes && !addressed) {
        return;
    }
    let request = ng::Message::request_full_table().encode();
    let group = SocketAddr::from((ng::ALL_RIP_ROUTERS, ng::PORT));
    if let Err(e) = iface.sock.send_to(&request, group).await {
        debug!(interface = %iface.name, error = %e, "sending RIPng request; trying again");
        return;
    }
    send_response(&iface.sock, group, &table.adverts(iface.ifindex)).await;
    iface.greeted = if addressed {
        Greeted::Addressed
    } else {
        Greeted::Yes
    };
}

/// Fold a redistribution change from the central router into the RIPng table: an
/// IPv6 route is injected as one of ours (advertised at `metric`); a withdrawal
/// poisons it (metric 16) so neighbours are told it is gone. Non-IPv6 routes are
/// ignored (those belong to RIP).
fn apply_redistribution(table: &mut RipTable, r: Redistribution, metric: u32, now: u64) {
    match r {
        Redistribution::Announce(route) => {
            if !route.prefix.is_ipv4() {
                table.add_redistributed(route.prefix, metric);
            }
        }
        Redistribution::Withdraw(prefix) => {
            table.withdraw_redistributed(&prefix, now);
        }
    }
}

fn spawn_receiver(
    sock: Arc<UdpSocket>,
    ifindex: u32,
    pkt_tx: mpsc::Sender<Packet>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; RECV_BUF];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, SocketAddr::V6(src))) => {
                    let pkt = Packet {
                        ifindex,
                        src,
                        data: buf[..n].to_vec(),
                    };
                    if pkt_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
                Ok((_, SocketAddr::V4(_))) => {} // an AF_INET6 socket; shouldn't happen
                Err(e) => {
                    warn!(ifindex, error = %e, "RIPng receive failed");
                    break;
                }
            }
        }
    })
}

async fn handle_packet(
    table: &mut RipTable,
    ifaces: &[Iface],
    pkt: &Packet,
    now: u64,
    updates: &mpsc::Sender<RouteUpdate>,
) {
    let msg = match ng::Message::decode(&pkt.data) {
        Ok(m) => m,
        Err(e) => {
            debug!(error = %e, src = %pkt.src, "ignoring malformed RIPng datagram");
            return;
        }
    };
    let from = IpAddr::V6(*pkt.src.ip());

    match msg.command {
        Command::Request => {
            if msg.is_full_table_request() {
                if let Some(iface) = iface_by_index(ifaces, pkt.ifindex) {
                    let adverts = table.adverts(pkt.ifindex);
                    send_response(&iface.sock, SocketAddr::V6(pkt.src), &adverts).await;
                }
            }
        }
        Command::Response => {
            let ifname = iface_by_index(ifaces, pkt.ifindex).map(|i| i.name.as_str());
            for rte in &msg.entries {
                let next_hop = rte.next_hop.map(IpAddr::V6);
                if let Some(ev) = table.process_route(
                    rte.prefix,
                    rte.metric as u32,
                    next_hop,
                    from,
                    pkt.ifindex,
                    now,
                ) {
                    let ev = match ifname {
                        Some(name) => pin_linklocal_nexthop(ev, name),
                        None => ev,
                    };
                    forward_event(ev, updates).await;
                }
            }
        }
    }
}

/// A route via a link-local IPv6 gateway can only be installed in the kernel if
/// the outgoing interface is pinned, so attach the receiving interface to such a
/// next hop. Global/ULA next hops are routable on their own and left untouched.
fn pin_linklocal_nexthop(ev: RipEvent, ifname: &str) -> RipEvent {
    let RipEvent::Learned(mut route) = ev else {
        return ev;
    };
    for nh in &mut route.nexthops {
        if let Some(IpAddr::V6(a)) = nh.gateway {
            if (a.segments()[0] & 0xffc0) == 0xfe80 {
                nh.iface = Some(ifname.to_string());
            }
        }
    }
    RipEvent::Learned(route)
}

async fn flush_triggered(table: &mut RipTable, ifaces: &[Iface]) {
    if !table.has_changes() {
        return;
    }
    for iface in ifaces {
        let adverts = table.triggered_adverts(iface.ifindex);
        send_response(
            &iface.sock,
            SocketAddr::from((ng::ALL_RIP_ROUTERS, ng::PORT)),
            &adverts,
        )
        .await;
    }
    table.clear_changed();
}

/// Send every advertised route to all interfaces. When `poison` is set, each
/// route is rewritten to metric 16 (infinity) — the RFC 2080 graceful-shutdown
/// goodbye that makes neighbours withdraw our routes immediately.
async fn send_full_update(table: &RipTable, ifaces: &[Iface], poison: bool) {
    for iface in ifaces {
        let mut adverts = table.adverts(iface.ifindex);
        if poison {
            for advert in &mut adverts {
                advert.metric = METRIC_INFINITY;
            }
        }
        send_response(
            &iface.sock,
            SocketAddr::from((ng::ALL_RIP_ROUTERS, ng::PORT)),
            &adverts,
        )
        .await;
    }
}

/// Send `adverts` as one or more RIPng Response datagrams to `dst`.
async fn send_response(sock: &UdpSocket, dst: SocketAddr, adverts: &[Advert]) {
    for chunk in adverts.chunks(ng::MAX_ENTRIES) {
        let msg = ng::Message::from_adverts(chunk);
        if msg.entries.is_empty() {
            continue;
        }
        if let Err(e) = sock.send_to(&msg.encode(), dst).await {
            warn!(error = %e, %dst, "sending RIPng response");
        }
    }
}

async fn forward_event(ev: RipEvent, updates: &mpsc::Sender<RouteUpdate>) {
    let update = match ev {
        RipEvent::Learned(route) => RouteUpdate::Announce(route),
        RipEvent::Lost(prefix) => RouteUpdate::Withdraw {
            table: wren_core::RT_TABLE_MAIN,
            prefix,
            protocol: Protocol::Rip,
            source: 0,
        },
    };
    let _ = updates.send(update).await;
}

fn iface_by_index(ifaces: &[Iface], ifindex: u32) -> Option<&Iface> {
    ifaces.iter().find(|i| i.ifindex == ifindex)
}

/// Open a non-blocking IPv6 UDP socket for RIPng on `ifname`: reuse-port +
/// bind-to-device on `[::]:521`, joined to and sending out via `FF02::9` on that
/// interface (hop limit 255, no loopback). Returns its index and the socket.
fn open_ripng_socket(ifname: &str) -> Result<(u32, std::net::UdpSocket)> {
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
    // SAFETY: `fd` was just returned by socket() and is owned by nobody else;
    // wrapping it ensures it is closed on any early return.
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

    // bind [::]:521
    // SAFETY: a zeroed sockaddr_in6 with family/port set is a valid bind addr
    // (sin6_addr stays :: = in6addr_any).
    let mut sa: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_port = ng::PORT.to_be();
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("bind [::]:521");
    }

    // Join ff02::9 on this interface, and send our multicast out of it.
    // SAFETY: ipv6_mreq is a plain POD; we fill both fields.
    let mut mreq: libc::ipv6_mreq = unsafe { mem::zeroed() };
    mreq.ipv6mr_multiaddr.s6_addr = ng::ALL_RIP_ROUTERS.octets();
    mreq.ipv6mr_interface = ifindex;
    setsockopt_struct(fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &mreq)
        .context("IPV6_ADD_MEMBERSHIP ff02::9")?;
    setsockopt_int(
        fd,
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_IF,
        ifindex as i32,
    )?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)?;
    // RIPng is exchanged with hop limit 255 (as RIPng/OSPFv3 implementations do).
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 255)?;

    Ok((ifindex, sock))
}
