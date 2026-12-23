//! The sockets of the BFD runner: one receive socket per VRF and address family, shared by
//! the sessions there, and a transmit socket per session.
//!
//! A VRF is named by its kernel routing table, as everywhere in wren, and its sockets are
//! bound to the VRF device: only then do they receive its packets and use its routes. The
//! sockets of the default VRF are left unbound. All are opened when a session first needs
//! them, so neither a VRF nor a route has to exist before that.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::mem;
use std::net::{self, IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use anyhow::{bail, Context, Result};
use tokio::net::UdpSocket;
use tracing::{info, warn};
use wren_core::RT_TABLE_MAIN;

use crate::bfd_path::{unspecified, Hops, SessionKey, Target};
use crate::bfd_rx::{self, Kernel, LinkSource, Links, Received};
use crate::bfd_vrf;
use crate::sockopt::setsockopt_int;

/// The UDP port for single-hop BFD Control packets (RFC 5881 §4).
const SINGLE_HOP_PORT: u16 = 3784;

/// The UDP port for multihop BFD Control packets (RFC 5883 §5).
const MULTIHOP_PORT: u16 = 4784;

/// The IP TTL / IPv6 Hop Limit BFD transmits with. It lets the receiver check that a
/// single-hop neighbour is exactly one hop away (RFC 5881 §5), or how far a multihop one is.
pub const SENT_TTL: u8 = 255;

/// The port packets of a session of kind `hops` are sent to.
fn port_of(hops: Hops) -> u16 {
    match hops {
        Hops::Single => SINGLE_HOP_PORT,
        Hops::Multi => MULTIHOP_PORT,
    }
}

/// The first source port a session may use, up to 65535 (RFC 5881 §4).
const FIRST_SOURCE_PORT: u16 = 49152;

/// How many source ports are tried before giving up, should they be in use.
const SOURCE_PORT_TRIES: u16 = 64;

/// Which receive socket: the VRF's routing table, whether for IPv6, and the kind of session.
type ListenerKey = (u32, bool, Hops);

/// Where a transmit socket sends from.
#[derive(Clone, Copy, Default, Debug)]
pub struct Source {
    /// The address, `None` for the one the kernel chooses.
    pub addr: Option<IpAddr>,
    /// The port, `0` for any BFD may use.
    pub port: u16,
}

/// The receive socket of one VRF, address family and kind of session.
struct Listener {
    /// The VRF device it is bound to, `0` for none. A VRF that is deleted and created
    /// again has another index, and needs another socket.
    device: u32,
    sock: UdpSocket,
}

/// All sockets that are not a session's own, and what is known about the interfaces.
pub struct Net {
    /// The table of the VRF the whole process runs in (`ip vrf exec`), if it does: every
    /// socket it opens is bound to that VRF, so that is its default one.
    home: Option<u32>,
    listeners: HashMap<ListenerKey, Listener>,
    /// Counts the datagrams, so that each socket is the first to be asked in turn: a flood
    /// on one of them does not keep the others from being read.
    turn: AtomicUsize,
    links: Links,
}

impl Net {
    pub fn new() -> Net {
        Net {
            home: home_table(),
            listeners: HashMap::new(),
            turn: AtomicUsize::new(0),
            links: Links::default(),
        }
    }

    /// The table that stands for `table` in this process.
    pub fn table(&self, table: u32) -> u32 {
        match self.home {
            Some(home) if table == RT_TABLE_MAIN => home,
            _ => table,
        }
    }

    /// Whether a packet for the session `key` may arrive on interface `ifindex`; see
    /// [`Links::accept`] and [`Links::accept_from_afar`].
    pub fn may_arrive(&mut self, key: SessionKey, ifindex: u32) -> bool {
        let (peer, table) = (key.to.peer, vrf_table(key.to));
        match key.hops {
            Hops::Single => self.links.accept(peer, ifindex, table, &Kernel),
            Hops::Multi => self.links.accept_from_afar(peer, ifindex, table, &Kernel),
        }
    }

    /// Whether the peer is on a connected network, `None` if that is not known.
    pub fn connected(&mut self, to: Target) -> Option<bool> {
        self.links.connected(to.peer, vrf_table(to), &Kernel)
    }

    /// Whether interface `ifindex` is in the VRF packets to `to` leave through.
    pub fn in_vrf(&mut self, to: Target, ifindex: u32) -> bool {
        self.links
            .shares_vrf(to.peer, to.scope, vrf_table(to), ifindex, &Kernel)
    }

    /// The VRF device to bind to for `to`, `0` for none.
    fn device(&mut self, to: Target) -> Result<u32> {
        let table = self.socket_table(to);
        if table == RT_TABLE_MAIN {
            return Ok(0);
        }
        let interfaces = self.links.interfaces(&Kernel);
        interfaces
            .and_then(|i| i.vrfs.devices.get(&table).copied())
            .with_context(|| format!("there is no VRF device for table {table}"))
    }

    /// The table of the sockets that serve `to`: a link-local peer is wherever its
    /// interface is.
    fn socket_table(&mut self, to: Target) -> u32 {
        self.known_table(to, &Kernel)
            .unwrap_or(self.table(RT_TABLE_MAIN))
    }

    /// The same, or `None` if the interfaces could never be read.
    fn known_table(&mut self, to: Target, source: &impl LinkSource) -> Option<u32> {
        if to.scope == 0 {
            return Some(to.table);
        }
        let table = self.links.interfaces(source)?.vrfs.table_of(to.scope);
        Some(self.table(table.unwrap_or(RT_TABLE_MAIN)))
    }

    /// Open a transmit socket for the session `key`, and the receive socket its answers
    /// arrive on if that is not open yet.
    pub fn open(&mut self, key: SessionKey, from: Source) -> Result<net::UdpSocket> {
        let (to, hops) = (key.to, key.hops);
        let device = self.device(to)?;
        let table = self.socket_table(to);
        let v6 = to.peer.is_ipv6();
        let current = self.listeners.get(&(table, v6, hops));
        if current.is_none_or(|l| l.device != device) {
            // The old one first, or its port is still taken.
            self.listeners.remove(&(table, v6, hops));
            let port = port_of(hops);
            let sock = self
                .listen(v6, device, port)
                .with_context(|| format!("opening the receive socket on port {port}"))?;
            info!(port, ipv6 = v6, table, "BFD listening");
            self.listeners
                .insert((table, v6, hops), Listener { device, sock });
        }
        transmit(to, device, port_of(hops), from)
    }

    /// Close the receive sockets that serve none of `sessions`.
    pub fn close_unused(&mut self, sessions: impl Iterator<Item = SessionKey>) {
        self.close_unused_by(sessions, &Kernel);
    }

    /// Closes nothing while it is unknown which sockets a session uses: one that is Up would
    /// not open its receive socket again before it has failed.
    fn close_unused_by(
        &mut self,
        mut sessions: impl Iterator<Item = SessionKey>,
        source: &impl LinkSource,
    ) {
        let mut listener_of = |key: SessionKey| -> Option<ListenerKey> {
            let table = self.known_table(key.to, source)?;
            Some((table, key.to.peer.is_ipv6(), key.hops))
        };
        let Some(used) = sessions.try_fold(HashSet::new(), |mut used, key| {
            used.insert(listener_of(key)?);
            Some(used)
        }) else {
            return;
        };
        self.listeners.retain(|key, _| {
            let keep = used.contains(key);
            if !keep {
                let (table, ipv6, hops) = *key;
                info!(port = port_of(hops), ipv6, table, "BFD no longer listening");
            }
            keep
        });
    }

    /// Open a receive socket next to the ones there are. To the kernel, a socket bound to a
    /// device and one that is not are in each other's way, unless both may share the port.
    /// They may for as long as this takes, and nobody else can take a share of it later.
    fn listen(&self, v6: bool, device: u32, port: u16) -> Result<UdpSocket> {
        let share = |on| {
            for l in self.listeners.values() {
                let fd = l.sock.as_raw_fd();
                if let Err(e) = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, on) {
                    warn!(error = %e, "BFD could not change SO_REUSEPORT");
                }
            }
        };
        share(1);
        let sock = listen(v6, device, port);
        share(0);
        sock
    }

    /// Receive a datagram on any of the receive sockets, with the table of the VRF it
    /// arrived in and the kind of session it is for. Waits for ever while there are none. Cancel safe.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<((u32, Hops), Received)> {
        poll_fn(|cx| {
            let count = self.listeners.len();
            let first = self.turn.load(Ordering::Relaxed) % count.max(1);
            for (&(table, _, hops), l) in self.listeners.iter().cycle().skip(first).take(count) {
                loop {
                    match l.sock.poll_recv_ready(cx) {
                        Poll::Pending => break,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {}
                    }
                    match bfd_rx::try_recv(&l.sock, buf) {
                        // It was not ready after all; ask again, to be woken.
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        r => {
                            self.turn.fetch_add(1, Ordering::Relaxed);
                            return Poll::Ready(r.map(|rx| ((table, hops), rx)));
                        }
                    }
                }
            }
            Poll::Pending
        })
        .await
    }
}

/// The table of the VRF `to` is configured in, `None` for the default one.
fn vrf_table(to: Target) -> Option<u32> {
    (to.table != RT_TABLE_MAIN).then_some(to.table)
}

/// The table of the VRF that new sockets of this process are bound to, if any.
fn home_table() -> Option<u32> {
    let sock = socket(false).ok()?;
    let device = bound_ifindex(sock.as_raw_fd());
    if device == 0 {
        return None;
    }
    bfd_vrf::read().ok()?.table_of(device)
}

fn socket(v6: bool) -> io::Result<OwnedFd> {
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: a plain socket(2) call; the returned fd is checked and owned at once.
    let fd = unsafe { libc::socket(family, kind, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The interface `fd` is bound to, `0` for none.
fn bound_ifindex(fd: RawFd) -> u32 {
    let mut value: libc::c_int = 0;
    let mut len = mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: `value` is writable for the length passed.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            ptr::addr_of_mut!(value).cast(),
            &mut len,
        )
    };
    if rc == 0 {
        value.try_into().unwrap_or(0)
    } else {
        0
    }
}

/// A socket bound to the VRF device `device`, unless that is `0`.
fn socket_in(v6: bool, device: u32) -> Result<OwnedFd> {
    let sock = socket(v6).context("socket")?;
    // Binding again to the same device needs a capability that the first time does not.
    if device != 0 && bound_ifindex(sock.as_raw_fd()) != device {
        setsockopt_int(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTOIFINDEX,
            device as i32,
        )
        .context("binding to the VRF device")?;
    }
    Ok(sock)
}

/// The receive socket on `port` for one family in the VRF of `device`, reporting each packet's TTL
/// and interface.
fn listen(v6: bool, device: u32, port: u16) -> Result<UdpSocket> {
    let sock = socket_in(v6, device)?;
    let fd = sock.as_raw_fd();
    let share =
        |on| setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, on).context("SO_REUSEPORT");
    share(1)?;
    if v6 {
        // It has to coexist with the IPv4 socket on the same port.
        setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1).context("IPV6_V6ONLY")?;
        bfd_rx::request_metadata_v6(fd)?;
        bind(&sock, (Ipv6Addr::UNSPECIFIED, port).into()).context("bind")?;
    } else {
        bfd_rx::request_metadata_v4(fd)?;
        bind(&sock, (Ipv4Addr::UNSPECIFIED, port).into()).context("bind")?;
    }
    share(0)?;
    UdpSocket::from_std(sock.into()).context("registering the socket")
}

/// A connected transmit socket to `port` on the peer, with TTL / Hop Limit 255. For an IPv6
/// link-local peer the scope pins the interface.
fn transmit(to: Target, device: u32, port: u16, from: Source) -> Result<net::UdpSocket> {
    let sock = socket_in(to.peer.is_ipv6(), device)?;
    let fd = sock.as_raw_fd();
    let ttl = i32::from(SENT_TTL);
    let dst = match to.peer {
        IpAddr::V4(_) => {
            setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_TTL, ttl).context("IP_TTL")?;
            SocketAddr::new(to.peer, port)
        }
        IpAddr::V6(peer) => {
            setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, ttl)
                .context("IPV6_UNICAST_HOPS")?;
            // Or an IPv4 session with the same port would be in its way.
            setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1).context("IPV6_V6ONLY")?;
            SocketAddrV6::new(peer, port, 0, to.scope).into()
        }
    };
    let addr = from.addr.unwrap_or(unspecified(to.peer));
    bind_source(&sock, addr, from.port)?;
    let sock = net::UdpSocket::from(sock);
    sock.connect(dst).context("no way to the peer")?;
    // In a VRF whose interfaces have no address yet, the kernel connects all the same, and
    // the packets would go nowhere for good.
    if sock.local_addr()?.ip().is_unspecified() {
        bail!("no source address for the peer");
    }
    Ok(sock)
}

/// Bind `sock` to `addr` and `port`, or a free port of the range for BFD (RFC 5881 §4) if
/// that is `0` or taken.
fn bind_source(sock: &OwnedFd, addr: IpAddr, port: u16) -> Result<()> {
    let ports = u16::MAX - FIRST_SOURCE_PORT + 1;
    let start = RandomState::new().build_hasher().finish() as u16;
    let random = (0..SOURCE_PORT_TRIES).map(|i| FIRST_SOURCE_PORT + start.wrapping_add(i) % ports);
    let mut last = None;
    for port in (port != 0).then_some(port).into_iter().chain(random) {
        match bind(sock, SocketAddr::new(addr, port)) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = Some(e),
            Err(e) => return Err(e).with_context(|| format!("sending from {addr}")),
        }
    }
    Err(last.unwrap_or_else(|| io::ErrorKind::AddrInUse.into())).context("no free source port")
}

fn bind(sock: &OwnedFd, addr: SocketAddr) -> io::Result<()> {
    // SAFETY: zeroed socket addresses are valid; the fields that matter are set below.
    let (mut v4, mut v6): (libc::sockaddr_in, libc::sockaddr_in6) =
        unsafe { (mem::zeroed(), mem::zeroed()) };
    let (name, len) = match addr {
        SocketAddr::V4(a) => {
            v4.sin_family = libc::AF_INET as libc::sa_family_t;
            v4.sin_port = a.port().to_be();
            v4.sin_addr.s_addr = u32::from(*a.ip()).to_be();
            (ptr::from_ref(&v4).cast(), mem::size_of_val(&v4))
        }
        SocketAddr::V6(a) => {
            v6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            v6.sin6_port = a.port().to_be();
            v6.sin6_addr.s6_addr = a.ip().octets();
            (ptr::from_ref(&v6).cast(), mem::size_of_val(&v6))
        }
    };
    // SAFETY: `name` points to a socket address of `len` bytes that outlives the call.
    let rc = unsafe { libc::bind(sock.as_raw_fd(), name, len as libc::socklen_t) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn net(home: Option<u32>) -> Net {
        Net {
            home,
            listeners: HashMap::new(),
            turn: AtomicUsize::new(0),
            links: Links::default(),
        }
    }

    fn to(peer: &str, table: u32) -> Target {
        Target {
            peer: peer.parse().unwrap(),
            scope: 0,
            table,
        }
    }

    #[test]
    fn the_default_vrf_is_the_one_the_process_runs_in() {
        assert_eq!(net(None).table(RT_TABLE_MAIN), RT_TABLE_MAIN);
        assert_eq!(net(None).table(100), 100);
        assert_eq!(net(Some(100)).table(RT_TABLE_MAIN), 100);
        assert_eq!(net(Some(100)).table(200), 200);
        // The tests do not run in a VRF, and their sockets are bound to nothing.
        assert_eq!(home_table(), None);
        assert_eq!(bound_ifindex(-1), 0);
    }

    #[tokio::test]
    async fn a_vrf_that_does_not_exist_is_an_error_not_the_default_one() {
        let mut net = net(None);
        let e = net
            .open(SessionKey::single_hop(to("127.0.0.1", 0x7fff_fff0)), ANY)
            .unwrap_err();
        assert!(e.to_string().contains("no VRF device"), "{e:#}");
        assert!(net.listeners.is_empty());
        assert!(!net.in_vrf(to("127.0.0.1", 0x7fff_fff0), 1));
    }

    #[tokio::test]
    async fn the_receive_socket_goes_with_the_last_session_it_serves() {
        let mut net = net(None);
        let single = |peer, table| SessionKey::single_hop(to(peer, table));
        let multi = |peer, table| SessionKey::multihop(to(peer, table), None);
        for key in [
            (100, false, Hops::Single),
            (100, true, Hops::Single),
            (100, false, Hops::Multi),
            (200, false, Hops::Multi),
        ] {
            let sock = net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            sock.set_nonblocking(true).unwrap();
            let listener = Listener {
                device: 0,
                sock: UdpSocket::from_std(sock).unwrap(),
            };
            net.listeners.insert(key, listener);
        }
        for (left, open) in [
            (vec![single("10.0.0.2", 100), multi("10.0.0.2", 200)], 2),
            (vec![multi("10.0.0.3", 200)], 1),
            (vec![], 0),
        ] {
            net.close_unused(left.iter().copied());
            assert_eq!(net.listeners.len(), open);
            assert!(left.iter().all(|key| net.listeners.contains_key(&(
                key.to.table,
                false,
                key.hops
            ))));
        }
    }

    /// Any source.
    const ANY: Source = Source {
        addr: None,
        port: 0,
    };
    /// A link-local peer is wherever its interface is, which can be unknown.
    #[tokio::test]
    async fn no_receive_socket_is_closed_while_its_sessions_are_unknown() {
        struct Unreadable;
        impl LinkSource for Unreadable {
            fn interfaces(&self) -> io::Result<bfd_rx::Interfaces> {
                Err(io::ErrorKind::Other.into())
            }
            fn egress(&self, _peer: IpAddr) -> Option<u32> {
                None
            }
        }
        let mut net = net(None);
        let sock = net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let listener = Listener {
            device: 0,
            sock: UdpSocket::from_std(sock).unwrap(),
        };
        net.listeners.insert((100, true, Hops::Single), listener);
        let peer = SessionKey::single_hop(Target {
            scope: 7,
            ..to("fe80::2", RT_TABLE_MAIN)
        });
        net.close_unused_by([peer].into_iter(), &Unreadable);
        assert_eq!(net.listeners.len(), 1);
        net.close_unused_by([].into_iter(), &Unreadable);
        assert!(net.listeners.is_empty(), "no session is left");
    }

    #[test]
    fn a_transmit_socket_sends_with_255_from_a_port_for_bfd() {
        for peer in ["127.0.0.1", "::1"] {
            // A host without IPv6 has nothing to test.
            let Ok(sock) = transmit(to(peer, RT_TABLE_MAIN), 0, 3784, ANY) else {
                assert_eq!(peer, "::1");
                continue;
            };
            let local = sock.local_addr().unwrap();
            let dst = SocketAddr::new(peer.parse().unwrap(), 3784);
            assert_eq!((sock.peer_addr().unwrap(), local.ip()), (dst, dst.ip()));
            assert!(local.port() >= FIRST_SOURCE_PORT);
            if dst.is_ipv4() {
                assert_eq!(sock.ttl().unwrap(), 255);
            }
            // The port asked for, unless it is taken.
            let port = local.port();
            let other = transmit(to(peer, RT_TABLE_MAIN), 0, 3784, Source { port, ..ANY }).unwrap();
            assert_ne!(other.local_addr().unwrap().port(), port);
            drop(sock);
            let again = transmit(to(peer, RT_TABLE_MAIN), 0, 3784, Source { port, ..ANY }).unwrap();
            assert_eq!(again.local_addr().unwrap().port(), port);
        }
    }

    #[tokio::test]
    async fn receives_from_every_socket_and_says_which() {
        let mut net = net(None);
        let mut senders = Vec::new();
        for table in [100, 200, 300] {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            senders.push((table, sock.local_addr().unwrap()));
            let listener = Listener { device: 0, sock };
            net.listeners.insert((table, false, Hops::Multi), listener);
        }
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 16];
        for _ in 0..3 {
            for &(table, dst) in &senders {
                tx.send_to(b"x", dst).await.unwrap();
                let (from, rx) = net.recv(&mut buf).await.unwrap();
                assert_eq!((from, rx.len), ((table, Hops::Multi), 1));
            }
        }
        // A flood on one of them does not keep the others waiting.
        for &(table, flooded) in &senders {
            for _ in 0..30 {
                tx.send_to(b"flood", flooded).await.unwrap();
            }
            let others = senders.iter().filter(|(t, _)| *t != table);
            for &(_, dst) in others.clone() {
                tx.send_to(b"x", dst).await.unwrap();
            }
            // Let the runtime see that all three can be read.
            tokio::time::sleep(Duration::from_millis(5)).await;
            let mut early = 0;
            for n in 0..32 {
                let (_, rx) = net.recv(&mut buf).await.unwrap();
                early += usize::from(n < 6 && rx.len == 1);
            }
            assert_eq!(early, others.count());
        }
    }

    #[test]
    fn a_multihop_session_sends_from_its_own_address() {
        let from = |addr: &str| {
            let source = Source {
                addr: Some(addr.parse().unwrap()),
                port: 0,
            };
            transmit(to("127.0.0.1", RT_TABLE_MAIN), 0, MULTIHOP_PORT, source)
        };
        let sock = from("127.0.0.5").unwrap();
        assert_eq!(sock.local_addr().unwrap().ip().to_string(), "127.0.0.5");
        assert_eq!(sock.peer_addr().unwrap().port(), 4784);
        // An address the system does not have, or not yet.
        let e = from("192.0.2.1").unwrap_err();
        assert!(format!("{e:#}").contains("sending from 192.0.2.1"), "{e:#}");
    }
}
