//! Receiving BFD Control packets together with what the single-hop rules need to know
//! about each of them: the TTL / Hop Limit it arrived with and the interface it arrived
//! on (RFC 5881 §5, §9).
//!
//! The receive sockets are shared by every session of an address family, so neither can
//! be left to the kernel: `IP_MINTTL` would drop silently, and a socket bound to one
//! interface could not serve the others. Both come as ancillary data instead, and a
//! packet that lacks either is treated like one that fails the check.

use std::collections::HashMap;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, RawFd};
use std::ptr;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::Instant;
use tracing::debug;

use crate::bfd_vrf::{self, Vrfs, DEFAULT_VRF};
use crate::sockopt::setsockopt_int;

/// Room for the two control messages asked for, with space to spare.
const CONTROL_LEN: usize = 128;

/// One received datagram's metadata; the payload is in the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Received {
    /// The payload length.
    pub len: usize,
    /// The sender.
    pub src: SocketAddr,
    /// The TTL (IPv4) or Hop Limit (IPv6) it arrived with, if the kernel reported it.
    pub ttl: Option<u8>,
    /// The index of the interface it arrived on, if the kernel reported it.
    pub ifindex: Option<u32>,
    /// The address it was sent to, if the kernel reported it.
    pub dst: Option<IpAddr>,
}

/// Ask the kernel to report the TTL and the receiving interface on an IPv4 socket.
pub fn request_metadata_v4(fd: RawFd) -> Result<()> {
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_RECVTTL, 1).context("IP_RECVTTL")?;
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1).context("IP_PKTINFO")
}

/// Ask the kernel to report the Hop Limit and the receiving interface on an IPv6 socket.
pub fn request_metadata_v6(fd: RawFd) -> Result<()> {
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT, 1)
        .context("IPV6_RECVHOPLIMIT")?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1).context("IPV6_RECVPKTINFO")
}

/// Receive one datagram into `buf`, if there is one.
pub fn try_recv(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<Received> {
    let fd = sock.as_raw_fd();
    sock.try_io(Interest::READABLE, || recvmsg(fd, buf))
}

fn recvmsg(fd: RawFd, buf: &mut [u8]) -> io::Result<Received> {
    // `u64`s, so the buffer is aligned for `cmsghdr`.
    let mut control = [0u64; CONTROL_LEN / 8];
    // SAFETY: a zeroed sockaddr_storage and msghdr are valid; the pointers set below
    // outlive the call and carry the sizes of what they point to.
    let mut name: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_name = ptr::addr_of_mut!(name).cast();
    msg.msg_namelen = mem::size_of_val(&name) as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control) as _;
    // SAFETY: see above.
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let src = socket_addr(&name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown address family"))?;
    let (ttl, ifindex, dst) = metadata(&msg);
    Ok(Received {
        len: n as usize,
        src,
        ttl,
        ifindex,
        dst,
    })
}

/// The TTL / Hop Limit, interface index and destination address out of a received message's
/// control data.
fn metadata(msg: &libc::msghdr) -> (Option<u8>, Option<u32>, Option<IpAddr>) {
    let (mut ttl, mut ifindex, mut dst) = (None, None, None);
    // SAFETY: `msg` was filled in by recvmsg(2), so the CMSG macros stay inside its
    // control buffer; each payload is read unaligned with the type its level and type
    // are defined to carry.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(msg);
        while !c.is_null() {
            let data = libc::CMSG_DATA(c);
            match ((*c).cmsg_level, (*c).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_TTL) | (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT) => {
                    ttl = u8::try_from(ptr::read_unaligned(data.cast::<libc::c_int>())).ok();
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = ptr::read_unaligned(data.cast::<libc::in_pktinfo>());
                    ifindex = u32::try_from(info.ipi_ifindex).ok();
                    dst = Some(Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)).into());
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = ptr::read_unaligned(data.cast::<libc::in6_pktinfo>());
                    ifindex = Some(info.ipi6_ifindex);
                    dst = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).into());
                }
                _ => {}
            }
            c = libc::CMSG_NXTHDR(msg, c);
        }
    }
    (ttl, ifindex, dst)
}

fn socket_addr(name: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(name.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says this storage holds a sockaddr_in.
            let a = unsafe { &*ptr::from_ref(name).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr));
            Some(SocketAddrV4::new(ip, u16::from_be(a.sin_port)).into())
        }
        libc::AF_INET6 => {
            // SAFETY: the family says this storage holds a sockaddr_in6.
            let a = unsafe { &*ptr::from_ref(name).cast::<libc::sockaddr_in6>() };
            let ip = Ipv6Addr::from(a.sin6_addr.s6_addr);
            let port = u16::from_be(a.sin6_port);
            Some(SocketAddrV6::new(ip, port, a.sin6_flowinfo, a.sin6_scope_id).into())
        }
        _ => None,
    }
}

/// An address configured on an interface, with the prefix it makes on-link there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkAddr {
    /// The interface's index.
    pub ifindex: u32,
    /// The address (for a point-to-point address also the far end's).
    pub addr: IpAddr,
    /// The prefix length.
    pub prefix_len: u32,
}

/// The addresses of this system and the VRF each interface belongs to.
#[derive(Clone, Debug, Default)]
pub struct Interfaces {
    /// Every configured address.
    pub addrs: Vec<LinkAddr>,
    /// The VRFs they are in.
    pub vrfs: Vrfs,
}

impl Interfaces {
    /// Whether a packet from `peer`, a neighbour in `vrf`, may arrive on interface
    /// `ifindex`: it may on the interface whose connected prefix holds the peer (the
    /// longest one; several interfaces can share it). Only the prefixes in that VRF count,
    /// as another one can use the same addresses for something else. A peer on no
    /// connected prefix — loopback peering, an unnumbered link — is tied to its VRF, but
    /// not to an interface: only the TTL vouches for it.
    fn arrives_on_link(&self, vrf: u32, peer: IpAddr, ifindex: u32) -> bool {
        if self.vrfs.of(ifindex) != vrf {
            return false;
        }
        let holding = || self.holding(vrf, peer);
        let longest = holding().map(|a| a.prefix_len).max();
        longest.is_none_or(|len| holding().any(|a| a.prefix_len == len && a.ifindex == ifindex))
    }

    /// The addresses in `vrf` whose connected prefix holds `peer`.
    fn holding(&self, vrf: u32, peer: IpAddr) -> impl Iterator<Item = &LinkAddr> {
        self.addrs.iter().filter(move |a| {
            self.vrfs.of(a.ifindex) == vrf && same_prefix(a.addr, peer, a.prefix_len)
        })
    }
}

/// Where [`Links`] gets its knowledge from.
pub trait LinkSource {
    /// The addresses and VRFs as they are now.
    fn interfaces(&self) -> io::Result<Interfaces>;
    /// The interface packets to `peer` leave through, if there is a route.
    fn egress(&self, peer: IpAddr) -> Option<u32>;
}

/// The running system.
pub struct Kernel;

impl LinkSource for Kernel {
    fn interfaces(&self) -> io::Result<Interfaces> {
        Ok(Interfaces {
            addrs: link_addrs()?,
            vrfs: bfd_vrf::read()?,
        })
    }

    fn egress(&self, peer: IpAddr) -> Option<u32> {
        bfd_vrf::egress_ifindex(peer)
    }
}

/// How long the listed addresses are used without reading them again.
const LINKS_MAX_AGE: Duration = Duration::from_secs(10);

/// How old they must be before a packet that does not match makes them be read again: an
/// address may have moved, but packets must not be able to force a listing each.
const LINKS_RETRY_AGE: Duration = Duration::from_secs(1);

/// The interface addresses, shared by all sessions and read on demand. What one packet
/// does here never depends on another one: a flood on the wrong interface costs a listing
/// per second and leaves the answer for the right interface alone.
#[derive(Default)]
pub struct Links {
    /// The interfaces as last read; `None` until that has worked once.
    interfaces: Option<Interfaces>,
    /// The VRF each peer was found to be reached through since then.
    peers: HashMap<IpAddr, u32>,
    /// When they were last read, or tried to be.
    read_at: Option<Instant>,
}

impl Links {
    /// Whether a packet from `peer` may arrive on interface `ifindex` (see
    /// [`Interfaces::arrives_on_link`]); no while the addresses could never be read.
    ///
    /// `table` is the table of the VRF the peer is configured in, `None` for the default
    /// one. The socket there is not bound to a VRF: it receives from the default one, and
    /// with `net.ipv4.udp_l3mdev_accept` set from all that have no socket of their own. The
    /// peer is then in the VRF that packets to it leave through, which a leaked route can
    /// make another one.
    pub fn accept(
        &mut self,
        peer: IpAddr,
        ifindex: u32,
        table: Option<u32>,
        source: &impl LinkSource,
    ) -> bool {
        self.refresh(LINKS_MAX_AGE, source);
        if self.matches(peer, ifindex, table, source) {
            return true;
        }
        self.refresh(LINKS_RETRY_AGE, source) && self.matches(peer, ifindex, table, source)
    }

    fn matches(
        &mut self,
        peer: IpAddr,
        ifindex: u32,
        table: Option<u32>,
        source: &impl LinkSource,
    ) -> bool {
        self.vrf(peer, table, source)
            .zip(self.interfaces.as_ref())
            .is_some_and(|(vrf, i)| i.arrives_on_link(vrf, peer, ifindex))
    }

    /// The VRF packets from and to `peer` are in, as described for [`Self::accept`].
    fn vrf(&mut self, peer: IpAddr, table: Option<u32>, source: &impl LinkSource) -> Option<u32> {
        let vrfs = &self.interfaces.as_ref()?.vrfs;
        if let Some(table) = table {
            return vrfs.devices.get(&table).copied();
        }
        let vrf = self.peers.entry(peer).or_insert_with(|| {
            let egress = source.egress(peer);
            egress.map_or(DEFAULT_VRF, |egress| vrfs.of(egress))
        });
        Some(*vrf)
    }

    /// Whether `peer` is on a connected network of its VRF, `None` if that is not known.
    pub fn connected(
        &mut self,
        peer: IpAddr,
        table: Option<u32>,
        source: &impl LinkSource,
    ) -> Option<bool> {
        self.refresh(LINKS_RETRY_AGE, source);
        let vrf = self.vrf(peer, table, source)?;
        let interfaces = self.interfaces.as_ref()?;
        let connected = interfaces.holding(vrf, peer).next().is_some();
        Some(connected)
    }

    /// Whether a packet from a multihop `peer` may arrive on interface `ifindex`. It may on
    /// any that is in the peer's VRF; the socket of a VRF receives from no other. That of
    /// the default VRF can, and the peer may be reached through a leaked route.
    pub fn accept_from_afar(
        &mut self,
        peer: IpAddr,
        ifindex: u32,
        table: Option<u32>,
        source: &impl LinkSource,
    ) -> bool {
        let fits = |links: &mut Links| {
            let arrived = links.interfaces.as_ref().map(|i| i.vrfs.of(ifindex));
            arrived
                .is_some_and(|vrf| vrf == DEFAULT_VRF || links.vrf(peer, None, source) == Some(vrf))
        };
        if table.is_some() {
            return true;
        }
        self.refresh(LINKS_MAX_AGE, source);
        fits(self) || (self.refresh(LINKS_RETRY_AGE, source) && fits(self))
    }

    /// Whether interface `ifindex` is in the same VRF as `peer`, which is on the interface
    /// `scope` if that is not `0`.
    pub fn shares_vrf(
        &mut self,
        peer: IpAddr,
        scope: u32,
        table: Option<u32>,
        ifindex: u32,
        source: &impl LinkSource,
    ) -> bool {
        self.refresh(LINKS_RETRY_AGE, source);
        let vrf = match (scope, &self.interfaces) {
            (0, _) => self.vrf(peer, table, source),
            (_, interfaces) => interfaces.as_ref().map(|i| i.vrfs.of(scope)),
        };
        let interfaces = self.interfaces.as_ref();
        vrf.is_some() && vrf == interfaces.map(|i| i.vrfs.of(ifindex))
    }

    /// The interfaces as they were less than [`LINKS_RETRY_AGE`] ago, if they can be read.
    pub fn interfaces(&mut self, source: &impl LinkSource) -> Option<&Interfaces> {
        self.refresh(LINKS_RETRY_AGE, source);
        self.interfaces.as_ref()
    }

    /// Read the addresses again if they are at least `age` old. A failure keeps the ones
    /// known so far. Returns whether they were read.
    fn refresh(&mut self, age: Duration, source: &impl LinkSource) -> bool {
        let now = Instant::now();
        if self.read_at.is_some_and(|t| now.duration_since(t) < age) {
            return false;
        }
        self.read_at = Some(now);
        self.peers.clear();
        match source.interfaces() {
            Ok(interfaces) => {
                self.interfaces = Some(interfaces);
                true
            }
            Err(e) => {
                debug!(error = %e, "BFD could not list the interface addresses");
                false
            }
        }
    }
}

fn same_prefix(a: IpAddr, b: IpAddr, len: u32) -> bool {
    match (a, b) {
        _ if len == 0 => false,
        (IpAddr::V4(a), IpAddr::V4(b)) if len <= 32 => {
            (u32::from(a) ^ u32::from(b)) >> (32 - len) == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if len <= 128 => {
            (u128::from(a) ^ u128::from(b)) >> (128 - len) == 0
        }
        _ => false,
    }
}

/// Every address configured in this network namespace.
fn link_addrs() -> io::Result<Vec<LinkAddr>> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs allocates a list into `head`; checked here and freed below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node of the list, whose pointers are either null or
        // valid for as long as the list is; `ifa_name` is NUL-terminated.
        unsafe {
            let ifa = &*cur;
            cur = ifa.ifa_next;
            let Some(mask) = ip_of(ifa.ifa_netmask) else {
                continue;
            };
            let prefix_len = match mask {
                IpAddr::V4(m) => u32::from(m).count_ones(),
                IpAddr::V6(m) => u128::from(m).count_ones(),
            };
            let ifindex = libc::if_nametoindex(ifa.ifa_name);
            if ifindex == 0 {
                continue;
            }
            // The second is the far end of a point-to-point address, or the broadcast
            // address, which is in the same prefix anyway.
            for addr in [ip_of(ifa.ifa_addr), ip_of(ifa.ifa_ifu)]
                .into_iter()
                .flatten()
            {
                out.push(LinkAddr {
                    ifindex,
                    addr,
                    prefix_len,
                });
            }
        }
    }
    // SAFETY: freeing exactly the list getifaddrs allocated above.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// The IP address in `sa`, if it is one.
///
/// # Safety
/// `sa` must be null or point to a socket address valid for its family.
unsafe fn ip_of(sa: *const libc::sockaddr) -> Option<IpAddr> {
    // SAFETY: the caller guarantees validity; the family selects the type read.
    unsafe {
        match i32::from(sa.as_ref()?.sa_family) {
            libc::AF_INET => {
                let a = &*sa.cast::<libc::sockaddr_in>();
                Some(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into())
            }
            libc::AF_INET6 => {
                let a = &*sa.cast::<libc::sockaddr_in6>();
                Some(Ipv6Addr::from(a.sin6_addr.s6_addr).into())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(ifindex: u32, addr: &str, prefix_len: u32) -> LinkAddr {
        LinkAddr {
            ifindex,
            addr: addr.parse().unwrap(),
            prefix_len,
        }
    }

    fn interfaces(addrs: &[LinkAddr], vrfs: &[(u32, u32)]) -> Interfaces {
        Interfaces {
            addrs: addrs.to_vec(),
            vrfs: Vrfs {
                members: vrfs.iter().copied().collect(),
                devices: HashMap::from([(BLUE_TABLE, BLUE), (RED_TABLE, RED)]),
            },
        }
    }

    fn arrives_on_link(addrs: &[LinkAddr], peer: IpAddr, ifindex: u32) -> bool {
        interfaces(addrs, &[]).arrives_on_link(DEFAULT_VRF, peer, ifindex)
    }

    /// A system as the test wants it: its interfaces (`None`: unreadable), the interface
    /// every peer is reached through, and how often it was read.
    #[derive(Default)]
    struct Fake {
        interfaces: std::cell::RefCell<Option<Interfaces>>,
        egress: std::cell::Cell<Option<u32>>,
        reads: std::cell::Cell<u32>,
    }

    impl Fake {
        fn new(interfaces: Interfaces, egress: Option<u32>) -> Fake {
            Fake {
                interfaces: Some(interfaces).into(),
                egress: egress.into(),
                ..Fake::default()
            }
        }

        /// Whether fresh [`Links`] accept a packet from 10.0.0.2.
        fn accepts(&self, ifindex: u32, table: Option<u32>) -> bool {
            Links::default().accept("10.0.0.2".parse().unwrap(), ifindex, table, self)
        }
    }

    impl LinkSource for Fake {
        fn interfaces(&self) -> io::Result<Interfaces> {
            self.reads.set(self.reads.get() + 1);
            let interfaces = self.interfaces.borrow().clone();
            interfaces.ok_or_else(|| io::ErrorKind::Other.into())
        }

        fn egress(&self, _peer: IpAddr) -> Option<u32> {
            self.egress.get()
        }
    }

    const BLUE_TABLE: u32 = 100;
    const RED_TABLE: u32 = 200;
    const BLUE: u32 = 10;
    const RED: u32 = 20;
    const VRFS: [(u32, u32); 5] = [(3, BLUE), (5, BLUE), (BLUE, BLUE), (4, RED), (RED, RED)];

    #[tokio::test(start_paused = true)]
    async fn a_prefix_in_another_vrf_does_not_count() {
        // The same addresses in three VRFs, more specific in red than in the others.
        let addrs = [
            link(2, "10.0.0.1", 24),
            link(3, "10.0.0.1", 24),
            link(4, "10.0.0.3", 28),
        ];
        let on = |egress| Fake::new(interfaces(&addrs, &VRFS), egress);
        // A peer configured in a VRF.
        let (blue, red) = (Some(BLUE_TABLE), Some(RED_TABLE));
        let system = on(None);
        assert!(system.accepts(3, blue) && system.accepts(4, red));
        assert!(!system.accepts(5, blue), "blue, wrong interface");
        assert!(!system.accepts(RED, red), "red, wrong interface");
        assert!(!system.accepts(3, red) && !system.accepts(4, blue));
        assert!(!system.accepts(2, blue), "not in a VRF at all");
        assert!(!system.accepts(3, Some(300)), "no such VRF");
        let shares = |scope, table, ifindex| {
            let peer = "10.0.0.2".parse().unwrap();
            Links::default().shares_vrf(peer, scope, table, ifindex, &system)
        };
        assert!(shares(0, blue, 3) && !shares(0, blue, 4) && !shares(0, blue, 2));
        assert!(shares(4, None, 4) && !shares(4, None, 3), "link-local");
        assert!(!shares(0, Some(300), 3));
        // From several hops away: any interface of the VRF will do.
        let afar = |table, ifindex| {
            let peer = "10.9.9.9".parse().unwrap();
            Links::default().accept_from_afar(peer, ifindex, table, &system)
        };
        assert!(afar(None, 2) && !afar(None, 3) && !afar(None, 4));
        assert!(afar(blue, 3), "the socket is bound to the VRF");
        // One configured in the default VRF, and reached there. No route: the same.
        for system in [on(Some(2)), on(None)] {
            assert!(system.accepts(2, None));
            assert!(!system.accepts(6, None), "wrong interface");
            assert!(!system.accepts(3, None), "blue is another VRF");
            assert!(
                !system.accepts(4, None),
                "the longer prefix does not help red"
            );
        }
        // One configured in the default VRF, and reached through a route leaked from blue: by its
        // port, or by the VRF device.
        for system in [on(Some(3)), on(Some(BLUE))] {
            assert!(system.accepts(3, None));
            assert!(!system.accepts(5, None), "blue, wrong interface");
            assert!(!system.accepts(2, None), "the default VRF is another one");
            assert!(!system.accepts(4, None), "red is another one");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_on_no_connected_prefix_is_tied_to_its_vrf_only() {
        // Its address is connected in red alone, where it is another host.
        let all = interfaces(&[link(4, "10.0.0.3", 28)], &VRFS);
        let system = Fake::new(all.clone(), Some(2));
        assert!(system.accepts(2, None) && system.accepts(6, None));
        assert!(!system.accepts(3, None) && !system.accepts(4, None));
        assert!(system.accepts(3, Some(BLUE_TABLE)) && system.accepts(5, Some(BLUE_TABLE)));
        let leaked = Fake::new(all, Some(3));
        assert!(leaked.accepts(3, None) && leaked.accepts(5, None));
        assert!(!leaked.accepts(2, None) && !leaked.accepts(4, None));
    }

    #[test]
    fn a_connected_peer_is_tied_to_its_interface() {
        let addrs = [
            link(1, "127.0.0.1", 8),
            link(2, "10.0.0.1", 24),
            link(3, "10.0.0.9", 31), // more specific than interface 2's prefix
            link(4, "2001:db8::1", 64),
            link(5, "10.0.0.7", 24), // a second interface on the same subnet
        ];
        let ok = |peer: &str, ifindex| arrives_on_link(&addrs, peer.parse().unwrap(), ifindex);
        assert!(ok("10.0.0.2", 2));
        assert!(ok("10.0.0.2", 5));
        assert!(!ok("10.0.0.2", 3));
        assert!(!ok("10.0.0.2", 4));
        assert!(ok("10.0.0.8", 3), "the longest prefix decides");
        assert!(!ok("10.0.0.8", 2));
        assert!(ok("2001:db8::2", 4));
        assert!(!ok("2001:db8::2", 2));
        // On no connected prefix: a loopback peering, or an unnumbered link.
        assert!(ok("192.0.2.1", 2) && ok("192.0.2.1", 3));
        assert!(ok("2001:db8:1::1", 2));
    }

    #[test]
    fn the_far_end_of_a_point_to_point_address_counts() {
        let addrs = [link(2, "192.0.2.1", 32), link(2, "192.0.2.77", 32)];
        assert!(arrives_on_link(&addrs, "192.0.2.77".parse().unwrap(), 2));
        assert!(!arrives_on_link(&addrs, "192.0.2.77".parse().unwrap(), 3));
    }

    #[test]
    fn a_zero_length_prefix_holds_nobody() {
        let addrs = [link(2, "10.0.0.1", 0)];
        assert!(arrives_on_link(&addrs, "192.0.2.1".parse().unwrap(), 9));
    }

    #[tokio::test(start_paused = true)]
    async fn the_addresses_are_read_again_when_old_or_when_a_packet_does_not_match() {
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let on = |ifindex| interfaces(&[link(ifindex, "10.0.0.1", 24)], &[]);
        let system = Fake::new(on(2), Some(2));
        let mut links = Links::default();
        for _ in 0..50 {
            assert!(links.accept(peer, 2, None, &system));
            assert!(!links.accept(peer, 3, None, &system));
        }
        assert_eq!(system.reads.get(), 1);
        // The address moves: the new interface is accepted within a second.
        system.interfaces.replace(Some(on(3)));
        tokio::time::advance(LINKS_RETRY_AGE).await;
        assert!(links.accept(peer, 3, None, &system));
        assert!(!links.accept(peer, 2, None, &system));
        assert_eq!(system.reads.get(), 2);
        // Nothing but matching packets: read again once they are old.
        system.interfaces.replace(Some(on(2)));
        tokio::time::advance(LINKS_MAX_AGE).await;
        assert!(!links.accept(peer, 3, None, &system));
        assert_eq!(system.reads.get(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn the_way_to_the_peer_is_looked_up_again_too() {
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let addrs = [link(2, "10.0.0.1", 24), link(3, "10.0.0.1", 24)];
        let system = Fake::new(interfaces(&addrs, &VRFS), Some(2));
        let mut links = Links::default();
        assert!(links.accept(peer, 2, None, &system));
        system.egress.set(Some(3));
        assert!(
            !links.accept(peer, 3, None, &system),
            "not for every packet"
        );
        tokio::time::advance(LINKS_RETRY_AGE).await;
        assert!(links.accept(peer, 3, None, &system));
        assert!(!links.accept(peer, 2, None, &system));
    }

    #[tokio::test(start_paused = true)]
    async fn unreadable_addresses_accept_nothing_or_keep_the_last_ones() {
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let system = Fake::default();
        let mut links = Links::default();
        assert!(!links.accept(peer, 2, None, &system));
        tokio::time::advance(LINKS_RETRY_AGE).await;
        let readable = Some(interfaces(&[link(2, "10.0.0.1", 24)], &[]));
        system.interfaces.replace(readable);
        assert!(links.accept(peer, 2, None, &system));
        tokio::time::advance(LINKS_MAX_AGE).await;
        system.interfaces.replace(None);
        assert!(links.accept(peer, 2, None, &system));
        assert!(!links.accept(peer, 3, None, &system));
    }

    #[test]
    fn lists_the_loopback_address() {
        let addrs = link_addrs().unwrap();
        assert!(addrs
            .iter()
            .any(|a| a.addr == IpAddr::V4(Ipv4Addr::LOCALHOST) && a.prefix_len == 8));
    }

    async fn received(rx: UdpSocket, tx: UdpSocket, hops: i32) -> Received {
        let v6 = rx.local_addr().unwrap().is_ipv6();
        let (level, name) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
        } else {
            (libc::IPPROTO_IP, libc::IP_TTL)
        };
        setsockopt_int(tx.as_raw_fd(), level, name, hops).unwrap();
        tx.send_to(b"hello", rx.local_addr().unwrap())
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        rx.readable().await.unwrap();
        let r = try_recv(&rx, &mut buf).unwrap();
        assert_eq!(&buf[..r.len], b"hello");
        assert_eq!(r.src, tx.local_addr().unwrap());
        r
    }

    #[tokio::test]
    async fn reports_ttl_and_interface_over_ipv4() {
        for ttl in [255, 254, 1] {
            let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            request_metadata_v4(rx.as_raw_fd()).unwrap();
            let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let r = received(rx, tx, ttl).await;
            assert_eq!(r.ttl.map(i32::from), Some(ttl));
            assert_eq!(r.ifindex, Some(crate::bfd_echo::name_to_index("lo")));
        }
    }

    #[tokio::test]
    async fn reports_hop_limit_and_interface_over_ipv6() {
        for ttl in [255, 254, 1] {
            // A host without IPv6 has nothing to test.
            let Ok(rx) = UdpSocket::bind("[::1]:0").await else {
                return;
            };
            request_metadata_v6(rx.as_raw_fd()).unwrap();
            let tx = UdpSocket::bind("[::1]:0").await.unwrap();
            let r = received(rx, tx, ttl).await;
            assert_eq!(r.ttl.map(i32::from), Some(ttl));
            assert_eq!(r.ifindex, Some(crate::bfd_echo::name_to_index("lo")));
        }
    }

    #[tokio::test]
    async fn without_the_options_nothing_is_reported() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let r = received(rx, tx, 255).await;
        assert_eq!((r.ttl, r.ifindex), (None, None));
    }
}
