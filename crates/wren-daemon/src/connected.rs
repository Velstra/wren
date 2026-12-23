//! # Connected-route discovery
//!
//! Reads the IPv4 **and** IPv6 networks directly attached to the daemon's
//! interfaces — an interface configured `10.0.0.1/24` is directly connected to
//! `10.0.0.0/24` — so they can be redistributed: announced to the
//! [`Rib`](wren_core::Rib) as [`Protocol::Connected`](wren_core::Protocol::Connected)
//! routes (the highest default preference) and advertised by RIP/RIPng to
//! neighbours.
//!
//! IPv6 link-local prefixes (`fe80::/10`) are skipped: they are not routable and
//! must never be redistributed. So are `127.0.0.0/8` and `::1`, which mean "this
//! host" on every host. Any other address of a loopback interface is this router's
//! alone, whatever its mask says, and becomes a host route.
//!
//! An address that can move to another router must not leave a route to the wrong one
//! behind: a host address inside a subnet of its interface is not a network of its own,
//! and the virtual addresses of our VRRP routers are left out.
//!
//! It uses `getifaddrs(3)` via `libc`, the same minimal-dependency style as the rest of
//! the daemon's platform glue.

#[cfg(feature = "_ifaddr")]
use std::collections::HashMap;
#[cfg(feature = "_connected")]
use std::collections::HashSet;
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

#[cfg(any(feature = "_ifaddr", feature = "vrrp"))]
use std::sync::RwLock;
use wren_core::Prefix;

/// The virtual addresses our VRRP routers add and remove, with their interfaces.
#[cfg(any(feature = "_ifaddr", feature = "vrrp"))]
static VIRTUAL: RwLock<Vec<(String, IpAddr)>> = RwLock::new(Vec::new());

/// Leave these addresses out of everything read from now on: whichever router is
/// master at that moment has them, and would go on advertising them after a failover.
#[cfg(feature = "vrrp")]
pub fn set_virtual_addresses(addrs: Vec<(String, IpAddr)>) {
    *VIRTUAL.write().unwrap_or_else(|e| e.into_inner()) = addrs;
}

/// Convert an IPv4 netmask to a prefix length, or `None` if it is not a contiguous
/// run of high bits. Kept local so this module (used by every protocol runner) does
/// not depend on a protocol crate.
fn netmask_to_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let len = bits.leading_ones();
    let expected = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    (bits == expected).then_some(len as u8)
}

/// An address on one of our interfaces that means something outside this host.
#[cfg(feature = "_ifaddr")]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfaceAddr {
    pub addr: IpAddr,
    /// The prefix length it is configured with.
    pub len: u8,
    /// Whether the interface is a loopback.
    pub loopback: bool,
}

#[cfg(feature = "_ifaddr")]
impl IfaceAddr {
    /// The network this address attaches us to: its subnet, or on a loopback, where
    /// no other host can be, the address alone.
    pub fn network(&self) -> Option<Prefix> {
        let host = if self.addr.is_ipv4() { 32 } else { 128 };
        let len = if self.loopback { host } else { self.len };
        Prefix::new(self.addr, len).ok()
    }

    /// Whether this is an IPv6 link-local address.
    pub fn is_link_local(&self) -> bool {
        matches!(self.addr, IpAddr::V6(a) if (a.segments()[0] & 0xffc0) == 0xfe80)
    }
}

/// Call `f` with the name and the entry of every interface address, and once more
/// for each interface itself (family `AF_PACKET`).
pub fn for_each_ifaddr(mut f: impl FnMut(&str, &libc::ifaddrs)) -> io::Result<()> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs allocates a linked list into `head`; we check its result
    // and free the list below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the kernel-provided list.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: `ifa_name` is a valid NUL-terminated C string.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        f(without_label(&name), ifa);
    }
    // SAFETY: freeing exactly the list getifaddrs allocated above.
    unsafe { libc::freeifaddrs(head) };
    Ok(())
}

/// The interface of an address that getifaddrs names by its label, such as `lo:1`.
/// The kernel allows no colon in the name of an interface.
fn without_label(name: &str) -> &str {
    name.split(':').next().unwrap_or(name)
}

#[cfg(feature = "_ifaddr")]
fn has_loopback_flag(ifa: &libc::ifaddrs) -> bool {
    ifa.ifa_flags & libc::IFF_LOOPBACK as libc::c_uint != 0
}

/// The interface that has the address `local` and the neighbour `peer` on its link: in the
/// subnet of that address, or at the other end it is configured with (`addr A peer B`), as
/// is usual on a tunnel but possible on any interface. `None` also if several have it, as
/// they may in different VRFs.
pub fn link_between(local: IpAddr, peer: IpAddr) -> Option<String> {
    let mut found: Vec<(String, bool)> = Vec::new();
    for_each_ifaddr(|name, ifa| {
        if ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
            return;
        }
        let Some((_, len)) = addr_of(ifa.ifa_addr, ifa.ifa_netmask).filter(|a| a.0 == local) else {
            return;
        };
        // Of an address without another end this is the address itself or the broadcast
        // address, neither of which is a neighbour's.
        let other_end = (!ifa.ifa_ifu.is_null())
            .then(|| ip_of(ifa.ifa_ifu))
            .flatten();
        let on_link = |addr| Prefix::new(addr, len).is_ok_and(|net| net.contains(peer));
        found.push((
            name.to_string(),
            on_link(local) || other_end.is_some_and(on_link),
        ));
    })
    .ok()?;
    let (name, is_neighbour) = found.pop()?;
    (is_neighbour && found.iter().all(|(other, _)| *other == name)).then_some(name)
}

/// Whether `ifname` is a loopback interface: it has addresses, but no neighbours. `false`
/// if the interfaces can't be read.
#[cfg(feature = "_ifaddr")]
pub fn is_loopback(ifname: &str) -> bool {
    let mut loopback = false;
    let read = for_each_ifaddr(|name, ifa| loopback |= name == ifname && has_loopback_flag(ifa));
    read.is_ok() && loopback
}

/// The addresses of all interfaces, from one reading. Reading them takes longer the more
/// interfaces there are, whether for one or for all: whoever needs those of several
/// interfaces must not read them for each.
#[cfg(feature = "_ifaddr")]
#[derive(Default)]
pub struct IfaceAddrs(HashMap<String, Vec<IfaceAddr>>);

#[cfg(feature = "_ifaddr")]
impl IfaceAddrs {
    /// Read them now. Nobody may take a failure for interfaces that have lost their
    /// addresses.
    pub fn read() -> io::Result<Self> {
        let managed = VIRTUAL.read().unwrap_or_else(|e| e.into_inner());
        let is_virtual = |name: &str, addr| managed.iter().any(|(n, a)| n == name && *a == addr);
        let mut all: HashMap<String, Vec<IfaceAddr>> = HashMap::new();
        for_each_ifaddr(|name, ifa| {
            if ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
                return;
            }
            let Some((addr, len)) = addr_of(ifa.ifa_addr, ifa.ifa_netmask) else {
                return;
            };
            if addr.is_loopback() || is_virtual(name, addr) {
                return;
            }
            let loopback = has_loopback_flag(ifa);
            let addr = IfaceAddr {
                addr,
                len,
                loopback,
            };
            all.entry(name.to_owned()).or_default().push(addr);
        })?;
        Ok(Self(all))
    }

    /// The IPv4 and IPv6 addresses of `ifname`, in the kernel's order (the primary
    /// first), without those that no other host may see: `127.0.0.0/8` and `::1`
    /// (RFC 1122 §3.2.1.3, RFC 4291 §2.5.3), on whatever interface they are, and without
    /// the virtual addresses of our VRRP routers.
    pub fn of(&self, ifname: &str) -> &[IfaceAddr] {
        self.0.get(ifname).map_or(&[], Vec::as_slice)
    }
}

/// The addresses of the one interface `ifname`, as [`IfaceAddrs::of`] has them.
#[cfg(any(
    feature = "ospf",
    feature = "ospf3",
    feature = "isis",
    all(test, feature = "_ifaddr")
))]
pub fn addresses(ifname: &str) -> io::Result<Vec<IfaceAddr>> {
    Ok(IfaceAddrs::read()?.of(ifname).to_vec())
}

/// The networks that the addresses of one interface attach us to, each once, without
/// the IPv6 link-local one. A host address inside another of them is left out: the
/// subnet leads to it already, and a route of its own would outlast its move to
/// another router, as a virtual IP address does.
#[cfg(feature = "_ifaddr")]
pub fn networks(addrs: &[IfaceAddr]) -> Vec<Prefix> {
    let mut found: Vec<Prefix> = Vec::new();
    for a in addrs.iter().filter(|a| !a.is_link_local()) {
        if let Some(net) = a.network().filter(|net| !found.contains(net)) {
            found.push(net);
        }
    }
    let is_host = |p: &Prefix| p.len() == if p.is_ipv4() { 32 } else { 128 };
    let covered = |p: &Prefix| is_host(p) && found.iter().any(|n| n != p && n.contains(p.addr()));
    found.iter().filter(|p| !covered(p)).copied().collect()
}

/// A directly-attached network found on one of our interfaces.
#[cfg(feature = "_connected")]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConnectedNet {
    /// The interface the network is reached on.
    pub ifname: String,
    /// The attached network (the interface address with host bits cleared, or a
    /// loopback address as a host route).
    pub prefix: Prefix,
}

/// Discover the IPv4/IPv6 networks directly attached to `ifnames`, each once.
/// Interfaces not in the list, non-contiguous netmasks, IPv6 link-local prefixes and
/// the host-only addresses [`IfaceAddrs::of`] leaves out are skipped.
#[cfg(feature = "_connected")]
pub fn discover(ifnames: &[String]) -> io::Result<Vec<ConnectedNet>> {
    let addrs = IfaceAddrs::read()?;
    let mut out: Vec<ConnectedNet> = Vec::new();
    let mut seen = HashSet::new();
    for ifname in ifnames {
        if !seen.insert(ifname) {
            continue; // listed twice
        }
        out.extend(
            networks(addrs.of(ifname))
                .into_iter()
                .map(|prefix| ConnectedNet {
                    ifname: ifname.clone(),
                    prefix,
                }),
        );
    }
    Ok(out)
}

/// Resolve the local interface facing a BGP transport whose local IPv4 address is
/// `local_ip`: its name and that interface's IPv6 link-local (`fe80::/10`), if any.
///
/// Used for MP-BGP link-local next hops (RFC 2545): the name pins a received
/// link-local next hop to the right interface, and the link-local is what we
/// advertise as the second next-hop address toward a directly-connected peer.
/// Returns `None` if the address can't be matched or the interface has no
/// link-local.
pub fn resolve_link(local_ip: Ipv4Addr) -> Option<(String, Ipv6Addr)> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs allocates a linked list into `head`; checked and freed.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }

    let mut matched: Option<String> = None;
    let mut link_locals: Vec<(String, Ipv6Addr)> = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the kernel-provided list.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a valid NUL-terminated C string.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: reading sa_family from a valid sockaddr is always sound.
        match unsafe { (*ifa.ifa_addr).sa_family } as i32 {
            libc::AF_INET if read_sin_addr(ifa.ifa_addr) == local_ip => {
                matched = Some(name);
            }
            libc::AF_INET6 => {
                let a = read_sin6_addr(ifa.ifa_addr);
                if (a.segments()[0] & 0xffc0) == 0xfe80 {
                    link_locals.push((name, a));
                }
            }
            _ => {}
        }
    }

    // SAFETY: freeing exactly the list getifaddrs allocated above.
    unsafe { libc::freeifaddrs(head) };

    let ifname = matched?;
    link_locals.into_iter().find(|(n, _)| *n == ifname)
}

/// The addresses at the other end of `ifname`, for its addresses that are configured
/// with one: `10.0.0.1 peer 10.0.0.2/32`, as usual on a tunnel. The kernel has a route
/// to them, while the network of the own address is only the address itself.
/// (Of other addresses it returns our own or the broadcast address, which are no peers.)
#[cfg(feature = "isis")]
pub fn peer_addresses(ifname: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs allocates a linked list into `head`; checked and freed.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the kernel-provided list.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: `ifa_name` is a valid NUL-terminated C string.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        if name != ifname || ifa.ifa_ifu.is_null() {
            continue;
        }
        // SAFETY: reading sa_family from a valid sockaddr is always sound.
        match unsafe { (*ifa.ifa_ifu).sa_family } as i32 {
            libc::AF_INET => out.push(IpAddr::V4(read_sin_addr(ifa.ifa_ifu))),
            libc::AF_INET6 => out.push(IpAddr::V6(read_sin6_addr(ifa.ifa_ifu))),
            _ => {}
        }
    }
    // SAFETY: freeing exactly the list getifaddrs allocated above.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// Resolve the local interface facing a BGP transport whose local IPv6 address is
/// `local_v6` (an unnumbered / RFC 5549 session): its name and that interface's IPv6
/// link-local (`fe80::/10`), if any. `local_v6` may itself be the link-local.
///
/// Used for RFC 2545 next hops the same way [`resolve_link`] is, but keyed on the
/// IPv6 transport address. Returns `None` if the address can't be matched or the
/// interface has no link-local.
pub fn resolve_link6(local_v6: Ipv6Addr) -> Option<(String, Ipv6Addr)> {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: getifaddrs allocates a linked list into `head`; checked and freed.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return None;
    }

    let mut matched: Option<String> = None;
    let mut link_locals: Vec<(String, Ipv6Addr)> = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a non-null node in the kernel-provided list.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a valid NUL-terminated C string.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: reading sa_family from a valid sockaddr is always sound.
        if unsafe { (*ifa.ifa_addr).sa_family } as i32 == libc::AF_INET6 {
            let a = read_sin6_addr(ifa.ifa_addr);
            if (a.segments()[0] & 0xffc0) == 0xfe80 {
                link_locals.push((name.clone(), a));
            }
            // Match on either the global or the link-local local address.
            if a == local_v6 {
                matched = Some(name);
            }
        }
    }

    // SAFETY: freeing exactly the list getifaddrs allocated above.
    unsafe { libc::freeifaddrs(head) };

    let ifname = matched?;
    link_locals.into_iter().find(|(n, _)| *n == ifname)
}

/// An interface's address and prefix length from its address and netmask sockaddrs,
/// for AF_INET / AF_INET6. Returns `None` for other families and a non-contiguous
/// mask.
fn addr_of(addr: *const libc::sockaddr, netmask: *const libc::sockaddr) -> Option<(IpAddr, u8)> {
    let addr = ip_of(addr)?;
    let len = match addr {
        IpAddr::V4(_) => netmask_to_len(read_sin_addr(netmask))?,
        IpAddr::V6(_) => v6_mask_len(read_sin6_addr(netmask))?,
    };
    Some((addr, len))
}

/// The IP address in a socket address of `getifaddrs`, if there is one.
pub fn ip_of(addr: *const libc::sockaddr) -> Option<IpAddr> {
    if addr.is_null() {
        return None;
    }
    // SAFETY: a non-null `addr` points to a sockaddr, whose family says which one it is.
    match i32::from(unsafe { (*addr).sa_family }) {
        libc::AF_INET => Some(read_sin_addr(addr).into()),
        libc::AF_INET6 => Some(read_sin6_addr(addr).into()),
        _ => None,
    }
}

/// Read the 4-byte IPv4 address out of a `sockaddr` known to be `AF_INET`.
fn read_sin_addr(sa: *const libc::sockaddr) -> Ipv4Addr {
    // SAFETY: the caller only passes pointers whose family is AF_INET, so the
    // sockaddr is really a sockaddr_in. `s_addr` is in network byte order.
    let sin = unsafe { &*(sa as *const libc::sockaddr_in) };
    Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))
}

/// Read the 16-byte IPv6 address out of a `sockaddr` known to be `AF_INET6`.
fn read_sin6_addr(sa: *const libc::sockaddr) -> Ipv6Addr {
    // SAFETY: the caller only passes pointers whose family is AF_INET6, so the
    // sockaddr is really a sockaddr_in6. `s6_addr` is already in byte order.
    let sin6 = unsafe { &*(sa as *const libc::sockaddr_in6) };
    Ipv6Addr::from(sin6.sin6_addr.s6_addr)
}

/// The prefix length implied by a 16-byte IPv6 netmask, or `None` if it is not a
/// contiguous run of one-bits.
fn v6_mask_len(mask: Ipv6Addr) -> Option<u8> {
    let bits = u128::from(mask);
    let ones = bits.leading_ones();
    let expected = if ones == 0 {
        0
    } else {
        u128::MAX << (128 - ones)
    };
    (bits == expected).then_some(ones as u8)
}

#[cfg(all(test, feature = "_ifaddr"))]
mod tests {
    use super::*;

    fn addr(ifname: &str, addr: &str, len: u8) -> IfaceAddr {
        IfaceAddr {
            addr: addr.parse().unwrap(),
            len,
            loopback: ifname == "lo",
        }
    }

    fn shown(addrs: &[IfaceAddr]) -> Vec<String> {
        networks(addrs).iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_loopback_address_is_a_host_route_and_any_other_a_subnet() {
        let lo = [
            addr("lo", "10.255.0.1", 32),
            addr("lo", "10.255.1.1", 24),
            addr("lo", "10.255.1.2", 32),
            addr("lo", "2001:db8:ffff::1", 64),
        ];
        assert_eq!(
            shown(&lo),
            [
                "10.255.0.1/32",
                "10.255.1.1/32",
                "10.255.1.2/32",
                "2001:db8:ffff::1/128"
            ]
        );
        assert_eq!(
            shown(&[addr("dummy0", "10.254.0.1", 32)]),
            ["10.254.0.1/32"]
        );
        let eth0 = [
            addr("eth0", "10.0.0.1", 24),
            addr("eth0", "10.1.2.1", 24),
            addr("eth0", "10.0.0.9", 24), // the same subnet: once is enough
            addr("eth0", "fe80::1", 64),
            addr("eth0", "2001:db8:1::1", 64),
        ];
        assert_eq!(
            shown(&eth0),
            ["10.0.0.0/24", "10.1.2.0/24", "2001:db8:1::/64"]
        );
    }

    #[test]
    fn a_host_address_inside_a_subnet_of_its_interface_is_no_network() {
        let eth0 = [
            addr("eth0", "10.1.2.100", 32), // inside a subnet listed after it
            addr("eth0", "10.0.0.1", 16),
            addr("eth0", "10.1.2.1", 24),
            addr("eth0", "10.0.0.100", 32),
            addr("eth0", "10.0.5.1", 24), // a longer subnet is still one
            addr("eth0", "192.0.2.7", 32),
            addr("eth0", "2001:db8:1::100", 128),
            addr("eth0", "2001:db8:1::1", 64),
            addr("eth0", "2001:db8:2::100", 128),
        ];
        assert_eq!(
            shown(&eth0),
            [
                "10.0.0.0/16",
                "10.1.2.0/24",
                "10.0.5.0/24",
                "192.0.2.7/32",
                "2001:db8:1::/64",
                "2001:db8:2::100/128",
            ]
        );
    }

    #[test]
    fn a_labelled_address_belongs_to_its_interface() {
        assert_eq!(without_label("lo:1"), "lo");
        assert_eq!(without_label("eth0.100"), "eth0.100");
    }

    /// Read from the real `lo`, which has `127.0.0.1/8` wherever the tests run.
    #[test]
    fn the_loopback_networks_are_never_discovered() {
        assert!(is_loopback("lo"));
        assert!(!is_loopback("no-such-interface"));
        let found = networks(&addresses("lo").unwrap());
        assert!(!found.iter().any(|n| n.addr().is_loopback()), "{found:?}");
    }

    /// `lo` has `127.0.0.1/8`.
    #[test]
    fn a_neighbour_is_on_the_link_whose_subnet_it_is_in() {
        let link =
            |local: &str, peer: &str| link_between(local.parse().unwrap(), peer.parse().unwrap());
        assert_eq!(link("127.0.0.1", "127.9.9.9").as_deref(), Some("lo"));
        assert_eq!(link("127.0.0.1", "192.0.2.1"), None, "further away");
        assert_eq!(link("192.0.2.2", "192.0.2.1"), None, "not our address");
    }
}
