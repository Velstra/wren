//! Receiving BFD Control packets together with what the single-hop rules need to know
//! about each of them: the TTL / Hop Limit it arrived with and the interface it arrived
//! on (RFC 5881 §5, §9).
//!
//! The receive sockets are shared by every session of an address family, so neither can
//! be left to the kernel: `IP_MINTTL` would drop silently, and a socket bound to one
//! interface could not serve the others. Both come as ancillary data instead, and a
//! packet that lacks either is treated like one that fails the check.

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

/// Receive one datagram into `buf`. Cancel safe, like [`UdpSocket::recv_from`].
pub async fn recv(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<Received> {
    let fd = sock.as_raw_fd();
    sock.async_io(Interest::READABLE, || recvmsg(fd, buf)).await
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
    let (ttl, ifindex) = metadata(&msg);
    Ok(Received {
        len: n as usize,
        src,
        ttl,
        ifindex,
    })
}

/// The TTL / Hop Limit and interface index out of a received message's control data.
fn metadata(msg: &libc::msghdr) -> (Option<u8>, Option<u32>) {
    let (mut ttl, mut ifindex) = (None, None);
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
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = ptr::read_unaligned(data.cast::<libc::in6_pktinfo>());
                    ifindex = Some(info.ipi6_ifindex);
                }
                _ => {}
            }
            c = libc::CMSG_NXTHDR(msg, c);
        }
    }
    (ttl, ifindex)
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
    /// The addresses as last read; `None` until that has worked once.
    addrs: Option<Vec<LinkAddr>>,
    /// When they were last read, or tried to be.
    read_at: Option<Instant>,
}

impl Links {
    /// Whether a packet from `peer` may arrive on interface `ifindex` (see
    /// [`arrives_on_link`]); no while the addresses could never be read. `list` reads them.
    pub fn accept(
        &mut self,
        peer: IpAddr,
        ifindex: u32,
        list: impl Fn() -> io::Result<Vec<LinkAddr>>,
    ) -> bool {
        self.refresh(LINKS_MAX_AGE, &list);
        if self.matches(peer, ifindex) {
            return true;
        }
        self.refresh(LINKS_RETRY_AGE, &list) && self.matches(peer, ifindex)
    }

    fn matches(&self, peer: IpAddr, ifindex: u32) -> bool {
        self.addrs
            .as_ref()
            .is_some_and(|addrs| arrives_on_link(addrs, peer, ifindex))
    }

    /// Read the addresses again if they are at least `age` old. A failure keeps the ones
    /// known so far. Returns whether they were read.
    fn refresh(&mut self, age: Duration, list: impl Fn() -> io::Result<Vec<LinkAddr>>) -> bool {
        let now = Instant::now();
        if self.read_at.is_some_and(|t| now.duration_since(t) < age) {
            return false;
        }
        self.read_at = Some(now);
        match list() {
            Ok(addrs) => {
                self.addrs = Some(addrs);
                true
            }
            Err(e) => {
                debug!(error = %e, "BFD could not list the interface addresses");
                false
            }
        }
    }
}

/// Whether a packet from `peer` may arrive on interface `ifindex`: it may on the
/// interface whose connected prefix holds the peer (the longest one; several interfaces
/// can share it). A peer on no connected prefix — loopback peering, an unnumbered link —
/// is not tied to an interface by its address, and only the TTL vouches for it.
pub fn arrives_on_link(addrs: &[LinkAddr], peer: IpAddr, ifindex: u32) -> bool {
    let holds = |a: &&LinkAddr| same_prefix(a.addr, peer, a.prefix_len);
    let Some(longest) = addrs.iter().filter(holds).map(|a| a.prefix_len).max() else {
        return true;
    };
    addrs
        .iter()
        .filter(holds)
        .any(|a| a.prefix_len == longest && a.ifindex == ifindex)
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
pub fn link_addrs() -> io::Result<Vec<LinkAddr>> {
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
        let reads = std::cell::Cell::new(0);
        let on = std::cell::Cell::new(2);
        let list = || {
            reads.set(reads.get() + 1);
            Ok(vec![link(on.get(), "10.0.0.1", 24)])
        };
        let mut links = Links::default();
        for _ in 0..50 {
            assert!(links.accept(peer, 2, list));
            assert!(!links.accept(peer, 3, list));
        }
        assert_eq!(reads.get(), 1);
        // The address moves: the new interface is accepted within a second.
        on.set(3);
        tokio::time::advance(LINKS_RETRY_AGE).await;
        assert!(links.accept(peer, 3, list));
        assert!(!links.accept(peer, 2, list));
        assert_eq!(reads.get(), 2);
        // Nothing but matching packets: read again once they are old.
        on.set(2);
        tokio::time::advance(LINKS_MAX_AGE).await;
        assert!(!links.accept(peer, 3, list));
        assert_eq!(reads.get(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn unreadable_addresses_accept_nothing_or_keep_the_last_ones() {
        let peer: IpAddr = "10.0.0.2".parse().unwrap();
        let fail = || Err(io::Error::from(io::ErrorKind::Other));
        let mut links = Links::default();
        assert!(!links.accept(peer, 2, fail));
        tokio::time::advance(LINKS_RETRY_AGE).await;
        assert!(links.accept(peer, 2, || Ok(vec![link(2, "10.0.0.1", 24)])));
        tokio::time::advance(LINKS_MAX_AGE).await;
        assert!(links.accept(peer, 2, fail));
        assert!(!links.accept(peer, 3, fail));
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
        let r = recv(&rx, &mut buf).await.unwrap();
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
