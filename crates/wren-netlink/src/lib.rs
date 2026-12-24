//! # wren-netlink — the Linux kernel FIB backend
//!
//! A [`wren_core::Fib`] that installs the RIB's chosen routes into the kernel
//! routing table over **rtnetlink** (`NETLINK_ROUTE`). It is hand-rolled on a raw
//! `AF_NETLINK` socket via `libc`, on purpose:
//!
//! * it stays **synchronous**, matching the [`Fib`] trait, with no async runtime;
//! * it pulls in **no netlink dependency tree** — just `libc`.
//!
//! A route install is an `RTM_NEWROUTE` request with `NLM_F_CREATE|NLM_F_REPLACE`
//! (so a best-path change cleanly overwrites the previous route); a withdraw is
//! an `RTM_DELROUTE` matched on the destination prefix. Each request asks for an
//! ACK (`NLM_F_ACK`) and the reply's error code is surfaced as a [`FibError`].
//!
//! Routes are tagged with the standard rtnetlink protocol id for the source
//! protocol (`proto rip`, `proto ospf`, `proto bgp`, …), so an operator can see —
//! and selectively flush — exactly which daemon owns each route.
//!
//! [`KernelMonitor`] is the other direction: the link, address and route changes the
//! kernel announces, which tell the daemon when a route it installed is gone or one
//! that was refused can be installed.
//!
//! Requires `CAP_NET_ADMIN` (real root, or root inside a user+network namespace).

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use wren_core::{Fib, FibChange, FibError, FibErrorKind, NextHop, Prefix, Protocol, Route};

mod addresses;
mod monitor;

pub use addresses::{addresses_on, interface_addresses, Address, InterfaceAddress};
pub use monitor::{KernelEvent, KernelMonitor, Link, RouteChange, FIRST_LISTING};

// --- rtnetlink constants (stable kernel ABI; not all are in `libc`) ----------

const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_REPLACE: u16 = 0x100;
// A dump request is `NLM_F_ROOT | NLM_F_MATCH` (0x100 | 0x200). Those bits mean
// REPLACE/EXCL on a NEW request but ROOT/MATCH on a GET request — context decides.
const NLM_F_DUMP: u16 = 0x0100 | 0x0200;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

// The main table id (254); now only referenced by tests (routes carry their own
// table), but kept named for clarity at the call sites.
#[allow(dead_code)]
const RT_TABLE_MAIN: u8 = 254;
/// The "unspecified" table (0): set in `rtm_table` when the real id is carried in the
/// `RTA_TABLE` attribute, for table ids that do not fit the one-octet field (> 255).
const RT_TABLE_UNSPEC: u8 = 0;
const RTN_UNICAST: u8 = 1;
/// A route that discards what it matches. The kernel's own word for a route
/// with nowhere to send — which is exactly a route carrying no next-hop.
const RTN_BLACKHOLE: u8 = 6;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
/// The "nowhere" scope (255): a wildcard on a delete request — it matches a
/// stored route of any scope, exactly as `ip route del` sends it.
const RT_SCOPE_NOWHERE: u8 = 255;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
/// `RTA_TABLE`: the 32-bit routing-table id, for VRF tables that exceed the one-octet
/// `rtm_table` field (and read back to learn which VRF a dumped route is in).
const RTA_TABLE: u16 = 15;
/// `RTA_VIA` (RFC 5549 in the kernel): a next-hop gateway in a *different* address
/// family from the route's destination — an IPv4 route reached via an IPv6 gateway.
/// Its payload is a `struct rtvia` = a 2-octet family followed by the gateway octets,
/// where a same-family `RTA_GATEWAY` would carry the bare octets.
const RTA_VIA: u16 = 18;

/// Length of the fixed `struct rtnexthop` header inside an `RTA_MULTIPATH`
/// attribute (`rtnh_len` u16 + `rtnh_flags` u8 + `rtnh_hops` u8 + `rtnh_ifindex`
/// i32), before its own nested attributes.
const RTNH_HDR_LEN: usize = 8;
/// `RTNH_F_ONLINK`, in `rtnh_flags` and `rtm_flags`: the gateway is on the link although
/// no route says so.
const RTNH_F_ONLINK: u8 = 4;

// Standard Linux route-origin protocol ids (`/usr/include/linux/rtnetlink.h`).
/// The "unspecified" origin (0): a wildcard on a delete request — it matches a
/// stored route of any protocol, exactly as `ip route del` sends it.
const RTPROT_UNSPEC: u8 = 0;
const RTPROT_KERNEL: u8 = 2;
const RTPROT_STATIC: u8 = 4;
const RTPROT_BABEL: u8 = 42;
const RTPROT_BGP: u8 = 186;
const RTPROT_ISIS: u8 = 187;
const RTPROT_OSPF: u8 = 188;
const RTPROT_RIP: u8 = 189;

const NLMSGHDR_LEN: usize = 16;
const RTMSG_LEN: usize = 12;

/// Map a [`Protocol`] to its conventional rtnetlink route-origin id, so kernel
/// route dumps attribute each route to the daemon that produced it.
pub fn rtprot(p: Protocol) -> u8 {
    match p {
        Protocol::Connected | Protocol::Kernel => RTPROT_KERNEL,
        Protocol::Static => RTPROT_STATIC,
        Protocol::Rip => RTPROT_RIP,
        Protocol::Ospf => RTPROT_OSPF,
        Protocol::Isis => RTPROT_ISIS,
        Protocol::Babel => RTPROT_BABEL,
        Protocol::Bgp => RTPROT_BGP,
    }
}

/// The inverse of [`rtprot`]: map a kernel route-origin id back to the Wren
/// [`Protocol`] that owns it, or `None` for ids Wren never installs (kernel,
/// boot, DHCP, RA, …). Connected routes are tagged `RTPROT_KERNEL` on the way out,
/// so they correctly map to `None` here — Wren must never reclaim a kernel route.
fn owned_protocol(rtprot: u8) -> Option<Protocol> {
    Some(match rtprot {
        RTPROT_STATIC => Protocol::Static,
        RTPROT_RIP => Protocol::Rip,
        RTPROT_OSPF => Protocol::Ospf,
        RTPROT_ISIS => Protocol::Isis,
        RTPROT_BABEL => Protocol::Babel,
        RTPROT_BGP => Protocol::Bgp,
        _ => return None,
    })
}

/// The name of the interface with this index, or `None` if it is gone.
pub fn interface_name(index: u32) -> Option<String> {
    if_name(index)
}

/// Resolve an interface index back to its name, or `None` if it is gone.
fn if_name(idx: u32) -> Option<String> {
    let mut buf = [0u8; libc::IF_NAMESIZE];
    // SAFETY: `buf` is `IF_NAMESIZE` bytes, exactly what `if_indextoname` requires.
    let p = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr() as *mut libc::c_char) };
    if p.is_null() {
        return None;
    }
    // SAFETY: on success `p` points at a NUL-terminated name within `buf`.
    let c = unsafe { CStr::from_ptr(p) };
    c.to_str().ok().map(|s| s.to_string())
}

/// `lookup`, asked only once for each interface index. For the length of one readback only:
/// an interface can be renamed, and its index can go to another one.
fn once_per_interface(
    mut lookup: impl FnMut(u32) -> Option<String>,
) -> impl FnMut(u32) -> Option<String> {
    let mut names = HashMap::new();
    move |index| names.entry(index).or_insert_with(|| lookup(index)).clone()
}

/// Reassemble an [`IpAddr`] from a route attribute's raw octets. A missing
/// destination (`None`) is the unspecified address of `family` — the default route.
fn ip_from_octets(family: u8, octets: Option<&[u8]>) -> Option<IpAddr> {
    match family as i32 {
        libc::AF_INET => match octets {
            None => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Some(o) if o.len() == 4 => Some(IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], o[3]))),
            _ => None,
        },
        libc::AF_INET6 => match octets {
            None => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            Some(o) if o.len() == 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(o);
                Some(IpAddr::V6(Ipv6Addr::from(a)))
            }
            _ => None,
        },
        _ => None,
    }
}

fn af(addr: &IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    }
}

fn addr_octets(addr: &IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// Append a next-hop gateway attribute to `buf` for a route whose destination is in
/// `dst_family`: an ordinary `RTA_GATEWAY` (bare octets) when the gateway is the same
/// family, or an `RTA_VIA` (`struct rtvia`: 2-octet family + octets) when it differs —
/// the kernel's RFC 5549 encoding for, e.g., an IPv4 route via an IPv6 gateway.
fn push_gateway(buf: &mut Vec<u8>, dst_family: u8, gw: &IpAddr) {
    let gw_family = af(gw);
    if gw_family == dst_family {
        push_attr(buf, RTA_GATEWAY, &addr_octets(gw));
    } else {
        let mut via = Vec::with_capacity(2 + 16);
        via.extend_from_slice(&(gw_family as u16).to_ne_bytes());
        via.extend_from_slice(&addr_octets(gw));
        push_attr(buf, RTA_VIA, &via);
    }
}

/// Round `n` up to the next multiple of 4 (netlink alignment).
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Append one rtattr (`len`, `type`, payload) padded to a 4-byte boundary.
fn push_attr(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16; // header + payload, unpadded
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

/// The index of the interface `name`, or `None` if it doesn't exist. An error says nothing
/// about the interface: the lookup needs a socket, and there may be no descriptor for it.
pub fn interface_index(name: &str) -> io::Result<Option<u32>> {
    let Ok(c) = CString::new(name) else {
        return Ok(None);
    };
    // SAFETY: `c` is a valid NUL-terminated string for the duration of the call.
    let index = unsafe { libc::if_nametoindex(c.as_ptr()) };
    index_or_error(index, io::Error::last_os_error)
}

fn index_or_error(index: u32, error: impl FnOnce() -> io::Error) -> io::Result<Option<u32>> {
    if index != 0 {
        return Ok(Some(index));
    }
    match error() {
        e if matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) => Ok(None),
        e => Err(e),
    }
}

/// rtnetlink message types for interface-address changes.
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
/// rtattr types inside an `ifaddrmsg`.
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

/// Add `addr/prefix_len` to interface `ifname` (`RTM_NEWADDR`). Idempotent: an
/// identical existing address is replaced rather than rejected. Needs
/// `CAP_NET_ADMIN`. Used by the VRRP runner to assume a virtual IP on becoming
/// master.
pub fn add_address(ifname: &str, addr: IpAddr, prefix_len: u8) -> Result<(), FibError> {
    address_op(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        ifname,
        addr,
        prefix_len,
        0,
    )
}

/// Install an elected VIP without IPv6 DAD. Ownership was already arbitrated
/// by VRRP; ordinary addresses retain normal DAD through [`add_address`].
pub fn add_virtual_address(ifname: &str, addr: IpAddr, prefix_len: u8) -> Result<(), FibError> {
    address_op(
        RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        ifname,
        addr,
        prefix_len,
        if addr.is_ipv6() { 0x02 } else { 0 }, // IFA_F_NODAD
    )
}

/// Remove `addr/prefix_len` from interface `ifname` (`RTM_DELADDR`). Needs
/// `CAP_NET_ADMIN`. Used by the VRRP runner to release a virtual IP on becoming
/// backup. Deleting an absent address returns an error the caller may ignore.
pub fn del_address(ifname: &str, addr: IpAddr, prefix_len: u8) -> Result<(), FibError> {
    address_op(
        RTM_DELADDR,
        NLM_F_REQUEST | NLM_F_ACK,
        ifname,
        addr,
        prefix_len,
        0,
    )
}

/// Build and send one `ifaddrmsg` (with `IFA_LOCAL` + `IFA_ADDRESS`) to the kernel
/// over a transient netlink socket, and wait for its ACK.
fn address_op(
    msg_type: u16,
    flags: u16,
    ifname: &str,
    addr: IpAddr,
    prefix_len: u8,
    address_flags: u8,
) -> Result<(), FibError> {
    let ifindex = interface_index(ifname)
        .map_err(|error| lookup_failed(ifname, &error))?
        .ok_or_else(|| FibError::new(format!("unknown interface {ifname:?}")))?;
    let octets = addr_octets(&addr);
    // struct ifaddrmsg { family, prefixlen, flags, scope, index }
    let mut payload = Vec::with_capacity(8 + 2 * (4 + octets.len()));
    payload.push(af(&addr));
    payload.push(prefix_len);
    payload.push(address_flags);
    payload.push(RT_SCOPE_UNIVERSE);
    payload.extend_from_slice(&ifindex.to_ne_bytes());
    push_attr(&mut payload, IFA_LOCAL, &octets);
    push_attr(&mut payload, IFA_ADDRESS, &octets);

    let mut sock = KernelFib::new()?;
    let seq = sock.next_seq();
    let total = NLMSGHDR_LEN + payload.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(total as u32).to_ne_bytes()); // nlmsg_len
    buf.extend_from_slice(&msg_type.to_ne_bytes()); // nlmsg_type
    buf.extend_from_slice(&flags.to_ne_bytes()); // nlmsg_flags
    buf.extend_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    buf.extend_from_slice(&payload);
    sock.request(&buf)
}

/// The flags of a next hop. The kernel takes `onlink` only with a gateway and a device.
fn onlink_flag(nh: &NextHop) -> u8 {
    if nh.onlink && nh.gateway.is_some() && nh.iface.is_some() {
        RTNH_F_ONLINK
    } else {
        0
    }
}

/// Build the payload of an `RTA_MULTIPATH` attribute: one `struct rtnexthop` per
/// next-hop, each carrying its weight (`rtnh_hops` = weight − 1) and out-interface,
/// followed by a nested `RTA_GATEWAY` when it has a gateway. Each entry is padded
/// to a 4-byte boundary, as the kernel's `RTNH_ALIGN` requires.
fn build_multipath(
    dst_family: u8,
    nexthops: &[NextHop],
    interfaces: &InterfaceBindings,
) -> Result<Vec<u8>, FibError> {
    let mut payload = Vec::new();
    for nh in nexthops {
        let start = payload.len();
        payload.extend_from_slice(&0u16.to_ne_bytes()); // rtnh_len — patched below
        payload.push(onlink_flag(nh)); // rtnh_flags
        payload.push(nh.weight.saturating_sub(1).min(u8::MAX as u16) as u8); // rtnh_hops
        let ifindex = interfaces.index(nh.iface.as_deref())?.unwrap_or(0) as i32;
        payload.extend_from_slice(&ifindex.to_ne_bytes()); // rtnh_ifindex
        if let Some(gw) = nh.gateway {
            push_gateway(&mut payload, dst_family, &gw);
        }
        // rtnh_len covers the header + nested (4-aligned) attrs, not trailing pad.
        let len = (payload.len() - start) as u16;
        payload[start..start + 2].copy_from_slice(&len.to_ne_bytes());
        while payload.len() % 4 != 0 {
            payload.push(0);
        }
    }
    Ok(payload)
}

/// Keep the original name/index associations through every guarded retry.
/// Resolution failure is never permission to broaden an install/delete to a
/// gateway-only selector; a recreated name must not retarget an old request.
#[derive(Default)]
struct InterfaceBindings(std::collections::BTreeMap<String, u32>);

/// The request is not to blame, nor the interface: nothing is known about it.
fn lookup_failed(name: &str, error: &io::Error) -> FibError {
    FibError::new(format!("looking up interface {name:?}: {error}"))
}

impl InterfaceBindings {
    fn resolve(
        hops: &[NextHop],
        lookup: &mut impl FnMut(&str) -> io::Result<Option<u32>>,
    ) -> Result<Self, FibError> {
        let mut bindings = Self::default();
        for hop in hops {
            if hop.gateway.is_none() && hop.iface.is_none() {
                return Err(FibError::new(
                    "route nexthop has neither gateway nor interface",
                ));
            }
            if let Some(name) = hop.iface.as_deref() {
                if !bindings.0.contains_key(name) {
                    let index = lookup(name)
                        .map_err(|error| lookup_failed(name, &error))?
                        .filter(|index| *index > 0 && *index <= i32::MAX as u32)
                        .ok_or_else(|| {
                            FibError::new(format!("route interface {name:?} is absent or invalid"))
                                .of_kind(FibErrorKind::Unreachable)
                        })?;
                    bindings.0.insert(name.to_owned(), index);
                }
            }
        }
        Ok(bindings)
    }

    fn index(&self, name: Option<&str>) -> Result<Option<u32>, FibError> {
        name.map(|name| {
            self.0.get(name).copied().ok_or_else(|| {
                FibError::new(format!("route interface {name:?} has no validated binding"))
            })
        })
        .transpose()
    }

    fn validate(
        &self,
        lookup: &mut impl FnMut(&str) -> io::Result<Option<u32>>,
    ) -> Result<(), FibError> {
        for (name, expected) in &self.0 {
            if lookup(name).map_err(|error| lookup_failed(name, &error))? != Some(*expected) {
                return Err(FibError::new(format!("route interface {name:?} disappeared or changed identity; refusing stale request"))
                    .of_kind(FibErrorKind::Unreachable));
            }
        }
        Ok(())
    }
}

struct EncodedRouteRequest {
    bytes: Vec<u8>,
    interfaces: InterfaceBindings,
}

/// Build an `RTM_NEWROUTE`/`RTM_DELROUTE` netlink message for `prefix`.
///
/// When `route` is `Some`, the next-hop attributes (gateway / out-interface /
/// metric) and origin protocol are added — for an install or an exact owned
/// removal. `None` requests a prefix-only wildcard delete; the daemon must never
/// use it for reconciliation or withdrawal of a specific owned route.
fn build_route_msg(
    nlmsg_type: u16,
    flags: u16,
    seq: u32,
    prefix: &Prefix,
    table: u32,
    route: Option<&Route>,
) -> Result<EncodedRouteRequest, FibError> {
    let interfaces = InterfaceBindings::resolve(
        route.map_or(&[], |route| route.nexthops.as_slice()),
        &mut interface_index,
    )?;
    encode_route_msg(nlmsg_type, flags, seq, prefix, table, route, interfaces)
}

fn encode_route_msg(
    nlmsg_type: u16,
    flags: u16,
    seq: u32,
    prefix: &Prefix,
    table: u32,
    route: Option<&Route>,
    interfaces: InterfaceBindings,
) -> Result<EncodedRouteRequest, FibError> {
    let mut buf = vec![0u8; NLMSGHDR_LEN + RTMSG_LEN];

    // --- rtmsg (offset 16) ---
    let dst = prefix.addr();
    buf[16] = af(&dst); // rtm_family
    buf[17] = prefix.len(); // rtm_dst_len
                            // 18 rtm_src_len, 19 rtm_tos = 0
                            // The VRF's table id: it fits the one-octet rtm_table field up to 255; a larger
                            // id sets rtm_table to "unspecified" and travels in the RTA_TABLE attribute below.
    buf[20] = if table <= u8::MAX as u32 {
        table as u8
    } else {
        RT_TABLE_UNSPEC
    };
    // Preserve the actual origin and scope for exact deletion. The RIB chooses
    // one best route per prefix, but Linux can retain several protocols/metrics
    // at that prefix: wildcard deletion can remove a connected route instead.
    match route {
        Some(r) => {
            buf[21] = rtprot(r.protocol); // rtm_protocol
                                          // Universe scope if any next-hop has a gateway; link scope for purely
                                          // on-link routes (a connected/dev route the kernel forwards directly).
            let any_gateway = r.nexthops.iter().any(|n| n.gateway.is_some());
            // A discard route has no next-hop at all, so it is neither on-link
            // nor via anything: universe scope, like the kernel's own.
            // IPv6 rtnetlink canonicalizes even a dev-only route to universe
            // scope. Use that same representation on writes and exact deletes.
            buf[22] = if dst.is_ipv6() || any_gateway || r.nexthops.is_empty() {
                RT_SCOPE_UNIVERSE
            } else {
                RT_SCOPE_LINK
            }; // rtm_scope
        }
        None => {
            buf[21] = RTPROT_UNSPEC; // rtm_protocol — wildcard on delete
            buf[22] = RT_SCOPE_NOWHERE; // rtm_scope — wildcard on delete
        }
    }
    // A route with no next-hop is a discard route — the kernel has a type for
    // exactly that, and installing it as a unicast route with nothing to send
    // to would be rejected.
    buf[23] = match route {
        Some(r) if r.nexthops.is_empty() => RTN_BLACKHOLE,
        _ => RTN_UNICAST,
    }; // rtm_type
       // rtm_flags; several next hops carry their own instead.
    if let Some([nh]) = route.map(|r| r.nexthops.as_slice()) {
        buf[24..28].copy_from_slice(&u32::from(onlink_flag(nh)).to_ne_bytes());
    }

    // --- attributes ---
    // Destination (omitted for the default route, where dst_len == 0).
    if prefix.len() > 0 {
        push_attr(&mut buf, RTA_DST, &addr_octets(&dst));
    }
    // A VRF table id that did not fit rtm_table travels here.
    if table > u8::MAX as u32 {
        push_attr(&mut buf, RTA_TABLE, &table.to_ne_bytes());
    }
    if let Some(r) = route {
        // A single next-hop goes in the top-level RTA_GATEWAY/RTA_OIF; several
        // become an RTA_MULTIPATH (ECMP) so the kernel installs every path.
        match r.nexthops.as_slice() {
            [] => {}
            [nh] => {
                if let Some(gw) = nh.gateway {
                    push_gateway(&mut buf, af(&dst), &gw);
                }
                if let Some(idx) = interfaces.index(nh.iface.as_deref())? {
                    push_attr(&mut buf, RTA_OIF, &idx.to_ne_bytes());
                }
            }
            nexthops => {
                let mp = build_multipath(af(&dst), nexthops, &interfaces)?;
                push_attr(&mut buf, RTA_MULTIPATH, &mp);
            }
        }
        if r.metric > 0 || nlmsg_type == RTM_DELROUTE {
            push_attr(&mut buf, RTA_PRIORITY, &r.metric.to_ne_bytes());
        }
    }

    // --- fill the nlmsghdr now that the length is known ---
    let total = buf.len() as u32;
    buf[0..4].copy_from_slice(&total.to_ne_bytes()); // nlmsg_len
    buf[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes()); // nlmsg_type
    buf[6..8].copy_from_slice(&flags.to_ne_bytes()); // nlmsg_flags
    buf[8..12].copy_from_slice(&seq.to_ne_bytes()); // nlmsg_seq
                                                    // 12..16 nlmsg_pid = 0 (kernel assigns on bind)
    debug_assert_eq!(buf.len(), align4(buf.len()));
    Ok(EncodedRouteRequest {
        bytes: buf,
        interfaces,
    })
}

/// How many times a transient route write is retried before it is surfaced to the
/// router (which then owns the longer-term periodic reconciliation).
const FIB_MAX_RETRIES: u32 = 3;

/// Whether a raw errno from a netlink write is transient — i.e. worth retrying after
/// a brief pause rather than surfacing immediately. These come from a momentarily
/// busy kernel and clear on their own; everything else (unreachable, exists, perm)
/// is a real answer that a retry cannot change.
fn is_transient_errno(errno: i32) -> bool {
    // EAGAIN == EWOULDBLOCK on Linux, so the two need not be listed separately.
    matches!(
        errno,
        libc::EINTR | libc::EAGAIN | libc::ENOBUFS | libc::EBUSY
    )
}

/// Kernel identity, not RIB annotations (source, preference or communities).
/// A gateway-only install acquires an output interface in the kernel dump.
/// Linux also replaces an IPv6 metric of zero with its default of 1024.
/// Keep this comparison shared with the daemon's startup/reload readback gate.
pub fn same_kernel_route(expected: &Route, observed: &Route) -> bool {
    expected.prefix == observed.prefix
        && expected.table == observed.table
        && expected.protocol == observed.protocol
        && (expected.metric == observed.metric
            || (expected.prefix.addr().is_ipv6()
                && expected.metric == 0
                && observed.metric == 1024))
        && expected.nexthops.len() == observed.nexthops.len()
        && expected
            .nexthops
            .iter()
            .zip(&observed.nexthops)
            .all(|(want, have)| {
                want.gateway == have.gateway
                    && want
                        .iface
                        .as_ref()
                        .is_none_or(|iface| Some(iface) == have.iface.as_ref())
                    && want.onlink == have.onlink
                    && (expected.nexthops.len() == 1 || want.weight.clamp(1, 256) == have.weight)
            })
}

/// A failed netlink round-trip: the [`FibError`] to surface, plus the raw errno (when
/// one was available) so the caller can classify it as transient or terminal.
#[derive(Debug)]
struct NetlinkFailure {
    fib: FibError,
    errno: Option<i32>,
}

/// A [`Fib`] backed by the Linux kernel routing table via rtnetlink.
pub struct KernelFib {
    fd: i32,
    seq: u32,
    port: u32,
    inventory: Option<Inventory>,
    /// How often the kernel's routes were read.
    #[cfg(test)]
    dumps: u32,
}

/// How long [`KernelFib`] relies on what it read, at least, counted from the request. With
/// many routes it is twice the time the read took, so the inventory is used for about as
/// long as reading it takes.
const INVENTORY_LIFETIME: Duration = Duration::from_millis(100);

/// The IPv4 routes the kernel held a moment ago, for the check before a deletion that
/// could take another route instead (see [`KernelFib::holds`]). Reading them costs as
/// much as there are routes, so many deletions in a row share one inventory.
struct Inventory {
    read: Instant,
    lifetime: Duration,
    routes: BTreeMap<(u32, Prefix), Vec<Route>>,
}

impl Inventory {
    fn new(asked: Instant, answered: Instant, routes: Vec<Route>) -> Self {
        let mut by_prefix = BTreeMap::<_, Vec<Route>>::new();
        for route in routes {
            if route.prefix.addr().is_ipv4() {
                let key = (route.table, route.prefix);
                // Nearly every prefix has one route; an empty `Vec` would make room for four.
                let held = by_prefix.entry(key);
                held.or_insert_with(|| Vec::with_capacity(1)).push(route);
            }
        }
        // Reading a large table must not take more time than using what was read.
        let lifetime = INVENTORY_LIFETIME.max(2 * answered.duration_since(asked));
        Self {
            read: asked,
            lifetime,
            routes: by_prefix,
        }
    }

    fn is_recent(&self, now: Instant) -> bool {
        now.duration_since(self.read) < self.lifetime
    }

    fn holds(&self, route: &Route) -> bool {
        self.routes
            .get(&(route.table, route.prefix))
            .is_some_and(|held| held.iter().any(|held| same_kernel_route(route, held)))
    }

    fn forget(&mut self, table: u32, prefix: &Prefix) {
        self.routes.remove(&(table, *prefix));
    }
}

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Octets one exchange may take, so that an endless reply cannot hold the daemon or fill
/// its memory. A readback of the kernel table counts in full, with the routes of other
/// tables, address families and owners, because they are told apart only after receipt.
/// A plain IPv4 route takes about 68 octets, one with several next hops more. Beyond the
/// limit no readback succeeds, and wren then changes no route in the kernel at all.
const EXCHANGE_BYTES: usize = 256 * 1024 * 1024;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;

fn invalid(message: impl Into<String>) -> NetlinkFailure {
    NetlinkFailure {
        fib: FibError::new(message.into()),
        errno: None,
    }
}

/// A route that names an interface which is not (or no longer) the one it was meant for.
fn unanswered(fib: FibError) -> NetlinkFailure {
    NetlinkFailure { fib, errno: None }
}

fn syscall_error(context: &str, error: io::Error) -> NetlinkFailure {
    NetlinkFailure {
        fib: FibError::new(format!("{context}: {error}")),
        errno: error.raw_os_error(),
    }
}

struct ExchangeBudget {
    deadline: Instant,
    bytes: usize,
}

impl ExchangeBudget {
    fn new() -> Self {
        Self {
            deadline: Instant::now() + EXCHANGE_TIMEOUT,
            bytes: 0,
        }
    }

    fn remaining(&self) -> Result<Duration, NetlinkFailure> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| invalid("netlink exchange exceeded its absolute deadline"))
    }

    fn charge(&mut self, bytes: usize) -> Result<(), NetlinkFailure> {
        self.remaining()?;
        if bytes == 0 || bytes > EXCHANGE_BYTES - self.bytes {
            return Err(invalid("netlink exchange exceeded its wire-byte budget"));
        }
        self.bytes += bytes;
        Ok(())
    }
}

fn checked_attributes(mut bytes: &[u8]) -> Result<Vec<(u16, &[u8])>, NetlinkFailure> {
    let mut attributes = Vec::new();
    let mut kinds = std::collections::HashSet::new();
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(invalid("truncated netlink attribute header"));
        }
        let length = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        let kind = u16::from_ne_bytes([bytes[2], bytes[3]]);
        if length < 4 || length > bytes.len() || align4(length) > bytes.len() {
            return Err(invalid("invalid netlink attribute length/alignment"));
        }
        if !kinds.insert(kind) {
            return Err(invalid("duplicate netlink attribute"));
        }
        attributes.push((kind, &bytes[4..length]));
        bytes = &bytes[align4(length)..];
    }
    Ok(attributes)
}

fn checked_messages(bytes: &[u8], sequence: u32, port: u32) -> Result<Vec<&[u8]>, NetlinkFailure> {
    let mut rest = bytes;
    let mut messages = Vec::new();
    while !rest.is_empty() {
        if rest.len() < NLMSGHDR_LEN {
            return Err(invalid("truncated netlink message header"));
        }
        let length = u32::from_ne_bytes(rest[0..4].try_into().unwrap()) as usize;
        if length < NLMSGHDR_LEN || length > rest.len() || align4(length) > rest.len() {
            return Err(invalid("invalid netlink message length/alignment"));
        }
        let flags = u16::from_ne_bytes(rest[6..8].try_into().unwrap());
        if flags & NLM_F_DUMP_INTR != 0 {
            return Err(invalid(
                "interrupted netlink dump; partial inventory rejected",
            ));
        }
        if u32::from_ne_bytes(rest[8..12].try_into().unwrap()) != sequence
            || u32::from_ne_bytes(rest[12..16].try_into().unwrap()) != port
        {
            return Err(invalid("netlink reply sequence/port mismatch"));
        }
        messages.push(&rest[..length]);
        rest = &rest[align4(length)..];
    }
    if messages.is_empty() {
        return Err(invalid("empty netlink datagram"));
    }
    Ok(messages)
}

fn checked_error(code: i32) -> Result<(), NetlinkFailure> {
    if code > 0 || code == i32::MIN {
        return Err(invalid("invalid positive/overflow netlink error code"));
    }
    if code < 0 {
        let error = syscall_error("netlink", io::Error::from_raw_os_error(-code));
        return Err(NetlinkFailure {
            fib: error.fib.of_kind(refusal_kind(-code)),
            ..error
        });
    }
    Ok(())
}

/// What the kernel's answer to a route request says about the route. Linux 7.0 gives
/// `ENETUNREACH` (IPv4) and `EHOSTUNREACH` (IPv6) for a gateway it cannot reach over a
/// connected network, `ENETDOWN` for an interface that is down, `ENODEV` for one that
/// is gone, and `EINVAL` for an IPv6 gateway that is an address of this host.
/// `EINVAL` can also be about the destination, so it says nothing of other routes.
fn refusal_kind(errno: i32) -> FibErrorKind {
    match errno {
        libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENETDOWN | libc::ENODEV => {
            FibErrorKind::Unreachable
        }
        libc::EINVAL => FibErrorKind::Refused,
        _ => FibErrorKind::Failed,
    }
}

fn checked_ack(message: &[u8], request: &[u8]) -> Result<(), NetlinkFailure> {
    if request.len() < NLMSGHDR_LEN
        || message.len() < NLMSGHDR_LEN + 4 + NLMSGHDR_LEN
        || u16::from_ne_bytes(message[4..6].try_into().unwrap()) != NLMSG_ERROR
    {
        return Err(invalid("missing complete netlink ACK"));
    }
    let flags = u16::from_ne_bytes(message[6..8].try_into().unwrap());
    if flags & !(NLM_F_CAPPED | NLM_F_ACK_TLVS) != 0 {
        return Err(invalid("unexpected netlink ACK flags"));
    }
    let code = i32::from_ne_bytes(message[16..20].try_into().unwrap());
    // Adding an IPv6 multipath route path by path, Linux clears these two flags in the
    // request itself after the first path, and echoes it that way.
    let mut issued = request.to_vec();
    if u16::from_ne_bytes(request[4..6].try_into().unwrap()) == RTM_NEWROUTE {
        let sent = u16::from_ne_bytes(request[6..8].try_into().unwrap());
        let cleared = sent & !(NLM_F_REPLACE | NLM_F_EXCL);
        if message[26..28] == cleared.to_ne_bytes() {
            issued[6..8].copy_from_slice(&cleared.to_ne_bytes());
        }
    }
    let request = issued.as_slice();
    if message[20..36] != request[..NLMSGHDR_LEN] {
        return Err(invalid(
            "netlink ACK does not echo the issued request header",
        ));
    }
    let echoed = if code == 0 || flags & NLM_F_CAPPED != 0 {
        NLMSGHDR_LEN
    } else {
        request.len()
    };
    let end = 20 + align4(echoed);
    if message.len() < end || message[20..20 + echoed] != request[..echoed] {
        return Err(invalid(
            "netlink ACK has a truncated or mismatched request echo",
        ));
    }
    if flags & NLM_F_ACK_TLVS != 0 {
        checked_attributes(&message[end..])?;
    } else if message.len() != end {
        return Err(invalid("unexpected trailing netlink ACK data"));
    }
    checked_error(code)
}

fn checked_done(message: &[u8]) -> Result<(), NetlinkFailure> {
    if message.len() < NLMSGHDR_LEN + 4 {
        return Err(invalid("missing netlink dump completion status"));
    }
    let flags = u16::from_ne_bytes(message[6..8].try_into().unwrap());
    if flags & NLM_F_MULTI == 0 || flags & !(NLM_F_MULTI | NLM_F_ACK_TLVS) != 0 {
        return Err(invalid("unexpected netlink dump completion flags"));
    }
    if flags & NLM_F_ACK_TLVS != 0 {
        checked_attributes(&message[20..])?;
    } else if message.len() != 20 {
        return Err(invalid("unexpected trailing netlink dump completion data"));
    }
    checked_error(i32::from_ne_bytes(message[16..20].try_into().unwrap()))
}

fn validate_datagram(
    received: usize,
    expected: usize,
    message: &libc::msghdr,
    sender: &libc::sockaddr_nl,
) -> Result<(), NetlinkFailure> {
    if received == 0
        || received != expected
        || message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
    {
        return Err(invalid("truncated or changed netlink datagram"));
    }
    if message.msg_namelen as usize != mem::size_of::<libc::sockaddr_nl>()
        || sender.nl_family != libc::AF_NETLINK as u16
        || sender.nl_pid != 0
        || sender.nl_groups != 0
    {
        return Err(invalid(
            "netlink reply did not originate from the kernel unicast peer",
        ));
    }
    Ok(())
}

fn checked_gateway(family: u8, kind: u16, value: &[u8]) -> Result<IpAddr, NetlinkFailure> {
    let address = if kind == RTA_VIA {
        if value.len() < 2 {
            return Err(invalid("truncated owned route cross-family gateway"));
        }
        let via_family = u16::from_ne_bytes(value[..2].try_into().unwrap());
        if !matches!(via_family as i32, libc::AF_INET | libc::AF_INET6) {
            return Err(invalid("unsupported owned route gateway family"));
        }
        ip_from_octets(via_family as u8, Some(&value[2..]))
    } else {
        ip_from_octets(family, Some(value))
    };
    address.ok_or_else(|| invalid("invalid owned route gateway address"))
}

fn checked_interface(
    index: i32,
    lookup: &mut impl FnMut(u32) -> Option<String>,
) -> Result<String, NetlinkFailure> {
    if index <= 0 {
        return Err(invalid("owned route references an invalid interface"));
    }
    lookup(index as u32).ok_or_else(|| invalid("owned route references an absent interface"))
}

fn checked_multipath(
    family: u8,
    mut bytes: &[u8],
    lookup: &mut impl FnMut(u32) -> Option<String>,
) -> Result<Vec<NextHop>, NetlinkFailure> {
    if bytes.is_empty() {
        return Err(invalid("empty owned multipath route"));
    }
    let mut hops = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < RTNH_HDR_LEN {
            return Err(invalid("truncated owned route nexthop"));
        }
        let length = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as usize;
        if length < RTNH_HDR_LEN || length > bytes.len() || align4(length) > bytes.len() {
            return Err(invalid("invalid owned route nexthop length"));
        }
        let index = i32::from_ne_bytes(bytes[4..8].try_into().unwrap());
        // DEAD/OFFLOAD/LINKDOWN/TRAP report kernel state. PERVASIVE and unknown flags
        // change forwarding semantics which Route cannot retain.
        if bytes[2] & !(0x01 | RTNH_F_ONLINK | 0x08 | 0x10 | 0x40) != 0 {
            return Err(invalid("unsupported owned route nexthop flags"));
        }
        let iface = if index != 0 {
            Some(checked_interface(index, lookup)?)
        } else {
            None
        };
        let mut gateway = None;
        for (kind, value) in checked_attributes(&bytes[RTNH_HDR_LEN..length])? {
            if !matches!(kind, RTA_GATEWAY | RTA_VIA) || gateway.is_some() {
                return Err(invalid(
                    "unsupported or ambiguous owned route nexthop attribute",
                ));
            }
            gateway = Some(checked_gateway(family, kind, value)?);
        }
        if index == 0 && gateway.is_none() {
            return Err(invalid("owned route nexthop has no destination"));
        }
        let onlink = bytes[2] & RTNH_F_ONLINK != 0;
        if onlink && (index == 0 || gateway.is_none()) {
            return Err(invalid("owned onlink nexthop without gateway or interface"));
        }
        hops.push(NextHop {
            gateway,
            iface,
            weight: bytes[3] as u16 + 1,
            onlink,
        });
        bytes = &bytes[align4(length)..];
    }
    Ok(hops)
}

/// Foreign protocols are explicitly outside our inventory. An owned route is
/// different: malformed/unsupported identity must fail the whole dump, never
/// turn into apparent absence and authorize a destructive reconciliation.
fn parse_owned_route(message: &[u8]) -> Result<Option<Route>, NetlinkFailure> {
    parse_owned_route_with(message, &mut if_name)
}

fn parse_owned_route_with(
    message: &[u8],
    lookup: &mut impl FnMut(u32) -> Option<String>,
) -> Result<Option<Route>, NetlinkFailure> {
    if message.len() < NLMSGHDR_LEN + RTMSG_LEN {
        return Err(invalid("truncated route inventory record"));
    }
    let Some(protocol) = owned_protocol(message[21]) else {
        return Ok(None);
    };
    let family = message[16];
    if !matches!(family as i32, libc::AF_INET | libc::AF_INET6)
        || message[18] != 0
        || message[19] != 0
        || !matches!(message[23], RTN_UNICAST | RTN_BLACKHOLE)
    {
        return Err(invalid("unrepresentable owned route family/source/type"));
    }
    // Only informational hardware-offload/trap state and the state of the link
    // (DEAD, LINKDOWN: a route stays installed when its link loses the carrier) may
    // be discarded. ONLINK is part of the next hop.
    let flags = u32::from_ne_bytes(message[24..28].try_into().unwrap());
    let onlink = flags & u32::from(RTNH_F_ONLINK) != 0;
    let known = 0x01 | u32::from(RTNH_F_ONLINK) | 0x10 | 0x4000 | 0x8000 | 0x2000_0000;
    if flags & !known != 0 {
        return Err(invalid("unsupported owned route flags"));
    }
    let mut destination = None;
    let mut gateway = None;
    let mut interface = None;
    let mut multipath = None;
    let mut table = message[20] as u32;
    let mut metric = 0;
    for (kind, value) in checked_attributes(&message[NLMSGHDR_LEN + RTMSG_LEN..])? {
        match kind {
            RTA_DST => {
                destination = Some(
                    ip_from_octets(family, Some(value))
                        .ok_or_else(|| invalid("invalid owned route destination"))?,
                );
            }
            RTA_GATEWAY | RTA_VIA => {
                if gateway.is_some() {
                    return Err(invalid("ambiguous owned route gateway"));
                }
                gateway = Some(checked_gateway(family, kind, value)?);
            }
            RTA_OIF => {
                if value.len() != 4 {
                    return Err(invalid("invalid owned route interface attribute"));
                }
                interface = Some(checked_interface(
                    i32::from_ne_bytes(value.try_into().unwrap()),
                    lookup,
                )?);
            }
            RTA_PRIORITY | RTA_TABLE => {
                if value.len() != 4 {
                    return Err(invalid("invalid owned route scalar attribute"));
                }
                let scalar = u32::from_ne_bytes(value.try_into().unwrap());
                if kind == RTA_TABLE {
                    table = scalar;
                } else {
                    metric = scalar;
                }
            }
            RTA_MULTIPATH => {
                multipath = Some(checked_multipath(family, value, lookup)?);
            }
            // Kernel informational attributes do not participate in our exact
            // route deletion key: preferred source, cache statistics, IPv6
            // preference and expiry. Unknown forwarding forms (encap, nh-id,
            // source-specific routes, …) must not silently lose identity.
            7 => {
                checked_gateway(family, RTA_GATEWAY, value)?;
            }
            12 if value.len() == 32 => {}
            20 if value.len() == 1 => {}
            23 if value.len() == 4 => {}
            _ => return Err(invalid("unsupported owned route attribute")),
        }
    }
    // The kernel binds every IPv6 blackhole route to a device of its own choosing
    // (the loopback) and reports it back as RTA_OIF; we never program one, so it is
    // not part of the route's identity. Without this every IPv6 blackhole static
    // failed the owned-route read-back, and with it wren's startup.
    if message[23] == RTN_BLACKHOLE
        && family as i32 == libc::AF_INET6
        && gateway.is_none()
        && multipath.is_none()
    {
        interface = None;
    }
    let has_single = gateway.is_some() || interface.is_some();
    if (onlink && (gateway.is_none() || interface.is_none()))
        || (message[17] != 0 && destination.is_none())
        || (multipath.is_some() && has_single)
        || (message[23] == RTN_BLACKHOLE && (multipath.is_some() || has_single))
        || (message[23] == RTN_UNICAST && multipath.is_none() && !has_single)
    {
        return Err(invalid("incomplete or ambiguous owned route identity"));
    }
    let address = destination.unwrap_or_else(|| ip_from_octets(family, None).unwrap());
    let prefix = Prefix::new(address, message[17])
        .map_err(|_| invalid("invalid owned route prefix length"))?;
    let hops = multipath.unwrap_or_else(|| {
        if has_single {
            vec![NextHop {
                gateway,
                iface: interface,
                weight: 1,
                onlink,
            }]
        } else {
            Vec::new()
        }
    });
    let expected_scope =
        if address.is_ipv6() || hops.is_empty() || hops.iter().any(|hop| hop.gateway.is_some()) {
            RT_SCOPE_UNIVERSE
        } else {
            RT_SCOPE_LINK
        };
    if message[22] != expected_scope || table == 0 || prefix.addr() != address {
        return Err(invalid(
            "owned route scope/table/prefix cannot be represented exactly",
        ));
    }
    Ok(Some(
        Route::new(prefix, protocol, hops, metric).with_table(table),
    ))
}

impl KernelFib {
    /// Open a netlink route socket. Writes additionally require `CAP_NET_ADMIN`.
    pub fn new() -> Result<Self, FibError> {
        // SAFETY: a plain socket(2) call; the returned fd is checked.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(FibError::new(format!(
                "opening netlink socket: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: a zeroed sockaddr_nl with only the family set is a valid bind
        // address (the kernel auto-assigns the port id).
        let mut sa: libc::sockaddr_nl = unsafe { mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        let rc = unsafe {
            libc::bind(
                fd,
                &sa as *const _ as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: closing the fd we just opened.
            unsafe { libc::close(fd) };
            return Err(FibError::new(format!("binding netlink socket: {err}")));
        }
        let mut length = mem::size_of_val(&sa) as libc::socklen_t;
        // SAFETY: the sockaddr and its length are writable for this call.
        let rc =
            unsafe { libc::getsockname(fd, &mut sa as *mut _ as *mut libc::sockaddr, &mut length) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: closing the socket owned by this constructor.
            unsafe { libc::close(fd) };
            return Err(FibError::new(format!(
                "reading netlink local port: {error}"
            )));
        }
        if length as usize != mem::size_of_val(&sa)
            || sa.nl_family != libc::AF_NETLINK as u16
            || sa.nl_pid == 0
            || sa.nl_groups != 0
        {
            // SAFETY: closing the socket owned by this constructor.
            unsafe { libc::close(fd) };
            return Err(FibError::new("unexpected netlink local socket identity"));
        }
        let port = sa.nl_pid;
        sa.nl_pid = 0;
        // Connecting pins the peer to the kernel; recvmsg checks the sender too.
        // SAFETY: sockaddr_nl remains valid across the nonblocking connect.
        let rc = unsafe { libc::connect(fd, &sa as *const _ as *const libc::sockaddr, length) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: closing the socket owned by this constructor.
            unsafe { libc::close(fd) };
            return Err(FibError::new(format!(
                "connecting netlink kernel peer: {error}"
            )));
        }
        Ok(Self {
            fd,
            seq: 1,
            port,
            inventory: None,
            #[cfg(test)]
            dumps: 0,
        })
    }

    fn fresh_exchange(&mut self) -> Result<(), NetlinkFailure> {
        let mut fresh = Self::new().map_err(|fib| NetlinkFailure { fib, errno: None })?;
        fresh.seq = self.seq;
        fresh.inventory = self.inventory.take();
        #[cfg(test)]
        {
            fresh.dumps = self.dumps;
        }
        // Drop closes the old socket: a late reply from an ambiguous earlier
        // exchange can never be mistaken for the next request's ACK or dump.
        std::mem::swap(self, &mut fresh);
        Ok(())
    }

    fn io(
        &self,
        budget: &ExchangeBudget,
        events: i16,
        operation: impl FnMut() -> isize,
    ) -> Result<usize, NetlinkFailure> {
        self.io_checked(budget, events, || Ok(()), operation)
    }

    fn io_checked(
        &self,
        budget: &ExchangeBudget,
        events: i16,
        mut before_attempt: impl FnMut() -> Result<(), NetlinkFailure>,
        mut operation: impl FnMut() -> isize,
    ) -> Result<usize, NetlinkFailure> {
        loop {
            budget.remaining()?;
            before_attempt()?;
            budget.remaining()?;
            let result = operation();
            // Capture errno before any clock, allocation or logging work.
            let error = (result < 0).then(io::Error::last_os_error);
            if result >= 0 {
                budget.remaining()?;
                return Ok(result as usize);
            }
            let error = error.unwrap();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(syscall_error("netlink transport", error));
            }
            loop {
                let remaining = budget.remaining()?;
                let timeout = remaining
                    .as_millis()
                    .saturating_add(1)
                    .min(i32::MAX as u128) as i32;
                let mut poll = libc::pollfd {
                    fd: self.fd,
                    events,
                    revents: 0,
                };
                // SAFETY: poll points to one valid descriptor and is bounded.
                let result = unsafe { libc::poll(&mut poll, 1, timeout) };
                let error = (result < 0).then(io::Error::last_os_error);
                budget.remaining()?;
                if let Some(error) = error {
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(syscall_error("polling netlink", error));
                }
                if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                    return Err(invalid("netlink socket poll failed"));
                }
                if result > 0 && poll.revents & events != 0 {
                    break;
                }
            }
        }
    }

    fn send_to_kernel(
        &self,
        msg: &[u8],
        budget: &mut ExchangeBudget,
    ) -> Result<(), NetlinkFailure> {
        self.send_bound_to_kernel(msg, budget, &InterfaceBindings::default())
    }

    fn send_bound_to_kernel(
        &self,
        msg: &[u8],
        budget: &mut ExchangeBudget,
        interfaces: &InterfaceBindings,
    ) -> Result<(), NetlinkFailure> {
        budget.charge(msg.len())?;
        let sent = self.io_checked(
            budget,
            libc::POLLOUT,
            || {
                // Check on every actual send attempt, including internal EINTR /
                // EAGAIN retries, not merely once per logical ACK exchange. There
                // is still no atomic compare-and-send against kernel link changes.
                interfaces
                    .validate(&mut interface_index)
                    .map_err(|fib| NetlinkFailure { fib, errno: None })
            },
            || {
                // SAFETY: msg is readable; the connected peer is the kernel.
                unsafe { libc::send(self.fd, msg.as_ptr().cast(), msg.len(), 0) }
            },
        )?;
        if sent != msg.len() {
            return Err(invalid("short netlink datagram send"));
        }
        Ok(())
    }

    fn receive(&self, budget: &mut ExchangeBudget) -> Result<Vec<u8>, NetlinkFailure> {
        let mut byte = 0u8;
        let length = self.io(budget, libc::POLLIN, || {
            // SAFETY: one writable byte; PEEK|TRUNC returns full datagram length.
            unsafe {
                libc::recv(
                    self.fd,
                    (&mut byte as *mut u8).cast(),
                    1,
                    libc::MSG_PEEK | libc::MSG_TRUNC,
                )
            }
        })?;
        budget.charge(length)?;
        let mut bytes = vec![0u8; length];
        // SAFETY: sockaddr_nl/msghdr permit all-zero initialization.
        let mut sender: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut vector = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        message.msg_name = (&mut sender as *mut libc::sockaddr_nl).cast();
        message.msg_namelen = mem::size_of_val(&sender) as libc::socklen_t;
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        let received = self.io(budget, libc::POLLIN, || {
            // SAFETY: msghdr references live writable buffers of stated lengths.
            unsafe { libc::recvmsg(self.fd, &mut message, 0) }
        })?;
        validate_datagram(received, length, &message, &sender)?;
        Ok(bytes)
    }

    /// Send one route request and wait for its ACK, retrying a transient kernel
    /// error a bounded number of times before giving up. A busy kernel can reject a
    /// route write with ENOBUFS/EINTR/EAGAIN/EBUSY under load; those clear on their
    /// own, so a short backoff-and-retry here keeps a single flap from dropping a
    /// prefix (review finding M8). A non-transient error (e.g. ENETUNREACH, EEXIST)
    /// returns immediately — retrying it would only stall. Anything still failing
    /// after the retries is surfaced to the router, which queues it for its own
    /// periodic reconciliation.
    fn request(&mut self, msg: &[u8]) -> Result<(), FibError> {
        self.request_guarded(msg, None, &InterfaceBindings::default())
    }

    fn request_guarded(
        &mut self,
        msg: &[u8],
        expected: Option<&Route>,
        interfaces: &InterfaceBindings,
    ) -> Result<(), FibError> {
        self.request_retried(msg, expected, interfaces)
            .map_err(|error| error.fib)
    }

    fn request_retried(
        &mut self,
        msg: &[u8],
        expected: Option<&Route>,
        interfaces: &InterfaceBindings,
    ) -> Result<(), NetlinkFailure> {
        let mut budget = ExchangeBudget::new();
        let mut attempt = 0u32;
        loop {
            interfaces
                .validate(&mut interface_index)
                .map_err(unanswered)?;
            if let Some(expected) = expected {
                if !self.holds(expected, &mut budget, interfaces)? {
                    return Ok(());
                }
                self.forget(expected.table, &expected.prefix);
            }
            match self.request_once(msg, &mut budget, interfaces) {
                Ok(()) => return Ok(()),
                Err(e)
                    if e.errno == Some(libc::ESRCH)
                        && u16::from_ne_bytes([msg[4], msg[5]]) == RTM_DELROUTE =>
                {
                    return Ok(())
                }
                Err(e) if e.errno.is_some_and(is_transient_errno) && attempt < FIB_MAX_RETRIES => {
                    attempt += 1;
                    // Linear backoff (20ms, 40ms, 60ms): brief, since these bursts
                    // clear fast, and bounded so the router loop is never stalled long.
                    let remaining = budget.remaining()?;
                    std::thread::sleep(Duration::from_millis(20 * attempt as u64).min(remaining));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Whether the kernel has exactly this IPv4 route.
    ///
    /// Linux takes a metric of 0 in a deletion as "any", even when the attribute is
    /// explicitly present: with the route itself gone, the request would remove one
    /// with metric 20 instead. So this comes before EVERY send, also before a retry
    /// after a lost ACK or a transient error.
    ///
    /// A recent inventory can only say yes, and once per route: the caller forgets the
    /// prefix as soon as it sends something for it. Everything else is read anew.
    ///
    /// This is not atomic exclusion against concurrent foreign FIB writers: rtnetlink
    /// provides no compare-and-delete for zero. If someone else removes the route while
    /// the inventory is in use ([`INVENTORY_LIFETIME`] or, with many routes, about the
    /// time one read takes), the request can remove another route of the same prefix,
    /// protocol and next hops.
    fn holds(
        &mut self,
        route: &Route,
        budget: &mut ExchangeBudget,
        interfaces: &InterfaceBindings,
    ) -> Result<bool, NetlinkFailure> {
        let asked = Instant::now();
        let mut recent = self.inventory.iter().filter(|known| known.is_recent(asked));
        if recent.any(|known| known.holds(route)) {
            return Ok(true);
        }
        let routes = self.dump_owned_budget(budget)?;
        // Even an apparent absence cannot be trusted as successful deletion if the
        // selector's interface changed during the dump.
        interfaces
            .validate(&mut interface_index)
            .map_err(unanswered)?;
        let inventory = Inventory::new(asked, Instant::now(), routes);
        let holds = inventory.holds(route);
        self.inventory = Some(inventory);
        Ok(holds)
    }

    /// The kernel may hold something else for this prefix from now on.
    fn forget(&mut self, table: u32, prefix: &Prefix) {
        if let Some(inventory) = &mut self.inventory {
            inventory.forget(table, prefix);
        }
    }

    /// One isolated exchange. The shared caller budget also covers retries.
    fn request_once(
        &mut self,
        msg: &[u8],
        budget: &mut ExchangeBudget,
        interfaces: &InterfaceBindings,
    ) -> Result<(), NetlinkFailure> {
        self.fresh_exchange()?;
        self.send_bound_to_kernel(msg, budget, interfaces)?;
        let bytes = self.receive(budget)?;
        let sequence = u32::from_ne_bytes(msg[8..12].try_into().unwrap());
        let messages = checked_messages(&bytes, sequence, self.port)?;
        if messages.len() != 1 {
            return Err(invalid("expected exactly one correlated netlink ACK"));
        }
        checked_ack(messages[0], msg)
    }

    /// Whether this process may change the kernel's routes at all (`CAP_NET_ADMIN` in
    /// its network namespace). Linux checks that before it looks at the request, so an
    /// incomplete one shows it without changing anything.
    pub fn may_write(&mut self) -> Result<bool, FibError> {
        // An address family and nothing else: less is not even dispatched.
        let mut request = vec![0u8; NLMSGHDR_LEN + 4];
        request[0..4].copy_from_slice(&(NLMSGHDR_LEN as u32 + 4).to_ne_bytes());
        request[NLMSGHDR_LEN] = libc::AF_INET as u8;
        request[4..6].copy_from_slice(&RTM_DELROUTE.to_ne_bytes());
        request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        request[8..12].copy_from_slice(&self.next_seq().to_ne_bytes());
        let mut budget = ExchangeBudget::new();
        match self.request_once(&request, &mut budget, &InterfaceBindings::default()) {
            Err(error) if error.errno == Some(libc::EPERM) => Ok(false),
            Err(error) if error.errno == Some(libc::EINVAL) => Ok(true),
            Err(error) => Err(error.fib),
            Ok(()) => Err(FibError::new("an incomplete route request was accepted")),
        }
    }

    fn next_seq(&mut self) -> u32 {
        let sequence = self.seq;
        self.seq = self.seq.wrapping_add(1);
        sequence
    }

    fn dump_owned(&mut self) -> Result<Vec<Route>, FibError> {
        self.dump_owned_budget(&mut ExchangeBudget::new())
            .map_err(|error| error.fib)
    }

    fn dump_owned_budget(
        &mut self,
        budget: &mut ExchangeBudget,
    ) -> Result<Vec<Route>, NetlinkFailure> {
        self.fresh_exchange()?;
        #[cfg(test)]
        {
            self.dumps += 1;
        }
        let sequence = self.next_seq();
        let mut request = vec![0u8; NLMSGHDR_LEN + RTMSG_LEN];
        request[16] = libc::AF_UNSPEC as u8;
        let length = request.len() as u32;
        request[0..4].copy_from_slice(&length.to_ne_bytes());
        request[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
        request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        request[8..12].copy_from_slice(&sequence.to_ne_bytes());
        self.send_to_kernel(&request, budget)?;
        let mut routes = Vec::new();
        let mut interface = once_per_interface(if_name);
        loop {
            let bytes = self.receive(budget)?;
            let messages = checked_messages(&bytes, sequence, self.port)?;
            for (index, message) in messages.iter().enumerate() {
                budget.remaining()?;
                let kind = u16::from_ne_bytes(message[4..6].try_into().unwrap());
                match kind {
                    NLMSG_DONE => {
                        checked_done(message)?;
                        if index + 1 != messages.len() {
                            return Err(invalid("messages after netlink dump completion"));
                        }
                        return Ok(routes);
                    }
                    NLMSG_ERROR => {
                        checked_ack(message, &request)?;
                        return Err(invalid("unexpected success ACK instead of route dump"));
                    }
                    RTM_NEWROUTE => {
                        let flags = u16::from_ne_bytes(message[6..8].try_into().unwrap());
                        if flags != NLM_F_MULTI {
                            return Err(invalid("non-multipart route dump response"));
                        }
                        if let Some(route) = parse_owned_route_with(message, &mut interface)? {
                            routes.push(route);
                        }
                        budget.remaining()?;
                    }
                    _ => return Err(invalid("unexpected netlink dump message type")),
                }
            }
        }
    }
}

impl Fib for KernelFib {
    fn remove_owned(&mut self, route: &Route) -> Result<(), FibError> {
        if owned_protocol(rtprot(route.protocol)).is_none() {
            return Err(FibError::new("refusing to remove a kernel-owned route"));
        }
        let seq = self.next_seq();
        let msg = build_route_msg(
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            &route.prefix,
            route.table,
            Some(route),
        )?;
        let guard = (route.metric == 0 && route.prefix.addr().is_ipv4()).then_some(route);
        self.request_guarded(&msg.bytes, guard, &msg.interfaces)
    }
    fn apply(&mut self, change: &FibChange) -> Result<(), FibError> {
        let (table, prefix) = match change {
            FibChange::Install(route) => (route.table, &route.prefix),
            FibChange::Remove { table, prefix } => (*table, prefix),
        };
        self.forget(table, prefix);
        let seq = self.next_seq();
        let msg = match change {
            FibChange::Install(route) => build_route_msg(
                RTM_NEWROUTE,
                NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                seq,
                &route.prefix,
                route.table,
                Some(route),
            ),
            FibChange::Remove { table, prefix } => build_route_msg(
                RTM_DELROUTE,
                NLM_F_REQUEST | NLM_F_ACK,
                seq,
                prefix,
                *table,
                None,
            ),
        }?;
        self.request_guarded(&msg.bytes, None, &msg.interfaces)
    }

    /// Linux checks the next hops before it looks for a route to collide with, so a
    /// request to create one that exists already tells whether they are usable. If there
    /// is none, a usable next hop is installed by asking.
    fn accepts(&mut self, route: &Route) -> Result<(), FibError> {
        let seq = self.next_seq();
        let (prefix, table) = (&route.prefix, route.table);
        self.forget(table, prefix);
        let msg = build_route_msg(
            RTM_NEWROUTE,
            CREATE_ONLY_FLAGS,
            seq,
            prefix,
            table,
            Some(route),
        )?;
        match self.request_retried(&msg.bytes, None, &msg.interfaces) {
            Err(error) if error.errno != Some(libc::EEXIST) => Err(error.fib),
            _ => Ok(()),
        }
    }

    fn owned_routes(&mut self) -> Result<Vec<Route>, FibError> {
        // Whoever asks is done with its deletions: free the memory.
        self.inventory = None;
        self.dump_owned()
    }
}

impl Drop for KernelFib {
    fn drop(&mut self) {
        // SAFETY: closing our own socket fd exactly once.
        unsafe { libc::close(self.fd) };
    }
}

/// `NLM_F_EXCL` is exposed for callers that want create-only (fail if present)
/// semantics in a future API; the default install uses create-or-replace.
pub const CREATE_ONLY_FLAGS: u16 = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;

#[cfg(test)]
mod tests {
    use super::*;

    // Existing byte-level tests use the same fallible production encoder;
    // these adapters only unwrap successful requests and expose their bytes.
    fn build_route_msg(
        kind: u16,
        flags: u16,
        seq: u32,
        prefix: &Prefix,
        table: u32,
        route: Option<&Route>,
    ) -> Vec<u8> {
        super::build_route_msg(kind, flags, seq, prefix, table, route)
            .unwrap()
            .bytes
    }

    fn build_multipath(family: u8, hops: &[NextHop]) -> Vec<u8> {
        let interfaces = InterfaceBindings::resolve(hops, &mut interface_index).unwrap();
        super::build_multipath(family, hops, &interfaces).unwrap()
    }

    #[test]
    fn writes_require_every_explicit_interface_before_encoding() {
        let gateway = Some("192.0.2.1".parse().unwrap());
        for hops in [
            vec![NextHop {
                gateway,
                iface: Some("no-such-wren-interface".into()),
                weight: 1,
                onlink: false,
            }],
            vec![
                NextHop::dev("lo"),
                NextHop {
                    gateway,
                    iface: Some("no-such-wren-interface".into()),
                    weight: 1,
                    onlink: false,
                },
            ],
            vec![NextHop::dev("")],
            vec![NextHop::dev("bad\0name")],
            vec![NextHop {
                gateway: None,
                iface: None,
                weight: 1,
                onlink: false,
            }],
        ] {
            let route = Route::new(p("198.18.1.0/24"), Protocol::Static, hops, 0);
            for kind in [RTM_NEWROUTE, RTM_DELROUTE] {
                assert!(super::build_route_msg(
                    kind,
                    NLM_F_REQUEST | NLM_F_ACK,
                    7,
                    &route.prefix,
                    route.table,
                    Some(&route)
                )
                .is_err());
                // Even a caller incorrectly bypassing resolution cannot cause
                // an explicit interface to vanish from either encoder shape.
                if route.nexthops.iter().any(|hop| hop.iface.is_some()) {
                    assert!(encode_route_msg(
                        kind,
                        0,
                        7,
                        &route.prefix,
                        route.table,
                        Some(&route),
                        InterfaceBindings::default()
                    )
                    .is_err());
                }
            }
        }
    }

    #[test]
    fn writes_bind_repeated_interfaces_once_and_never_retarget_retries() {
        let hops = vec![NextHop::dev("same"), NextHop::dev("same")];
        let mut calls = 0;
        let bindings = InterfaceBindings::resolve(&hops, &mut |name| {
            assert_eq!(name, "same");
            calls += 1;
            Ok(Some(42 + calls - 1))
        })
        .unwrap();
        assert_eq!(calls, 1);
        let encoded = super::build_multipath(libc::AF_INET as u8, &hops, &bindings).unwrap();
        assert_eq!(i32::from_ne_bytes(encoded[4..8].try_into().unwrap()), 42);
        assert_eq!(i32::from_ne_bytes(encoded[12..16].try_into().unwrap()), 42);
        let socket = KernelFib::new().unwrap();
        for interrupted in [libc::EINTR, libc::EAGAIN] {
            for changed in [None, Some(43), Some(0)] {
                let mut checks = 0;
                let mut sends = 0;
                let retry = socket.io_checked(
                    &ExchangeBudget::new(),
                    libc::POLLOUT,
                    || {
                        checks += 1;
                        bindings
                            .validate(&mut |_| Ok(if checks == 1 { Some(42) } else { changed }))
                            .map_err(|fib| NetlinkFailure { fib, errno: None })
                    },
                    || {
                        sends += 1;
                        // SAFETY: fault injection only changes this test thread's errno.
                        unsafe {
                            *libc::__errno_location() = interrupted;
                        }
                        -1
                    },
                );
                assert!(retry.unwrap_err().fib.message.contains("changed identity"));
                assert_eq!(checks, 2);
                assert_eq!(sends, 1, "stale interface reached a syscall retry");
            }
        }
        let mut sends = 0;
        let sent = socket
            .io_checked(
                &ExchangeBudget::new(),
                libc::POLLOUT,
                || {
                    bindings
                        .validate(&mut |_| Ok(Some(42)))
                        .map_err(|fib| NetlinkFailure { fib, errno: None })
                },
                || {
                    sends += 1;
                    if sends == 1 {
                        // SAFETY: errno is local to this thread.
                        unsafe {
                            *libc::__errno_location() = libc::EINTR;
                        }
                        -1
                    } else {
                        20
                    }
                },
            )
            .unwrap();
        assert_eq!(sent, 20);
        assert_eq!(sends, 2);
        for invalid in [None, Some(0), Some(u32::MAX)] {
            assert!(InterfaceBindings::resolve(&hops, &mut |_| Ok(invalid)).is_err());
        }
    }

    #[test]
    fn only_a_missing_interface_makes_a_route_unreachable() {
        assert_eq!(interface_index("no-such-if").unwrap(), None);
        assert_eq!(interface_index("a\0b").unwrap(), None);
        assert!(interface_index("lo").unwrap().is_some());

        let os = |errno| move || io::Error::from_raw_os_error(errno);
        assert_eq!(index_or_error(0, os(libc::ENODEV)).unwrap(), None);
        assert!(index_or_error(0, os(libc::EMFILE)).is_err());

        let hops = [NextHop::dev("wan0")];
        let kind = |errno| {
            let mut lookup = |_: &str| index_or_error(0, os(errno));
            InterfaceBindings::resolve(&hops, &mut lookup)
                .map(drop)
                .unwrap_err()
                .kind
        };
        assert_eq!(kind(libc::ENODEV), FibErrorKind::Unreachable);
        assert_eq!(kind(libc::EMFILE), FibErrorKind::Failed);
    }

    fn reply(kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; NLMSGHDR_LEN];
        bytes.extend_from_slice(payload);
        let length = bytes.len() as u32;
        bytes[..4].copy_from_slice(&length.to_ne_bytes());
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        bytes[8..12].copy_from_slice(&7u32.to_ne_bytes());
        bytes[12..16].copy_from_slice(&99u32.to_ne_bytes());
        bytes
    }

    fn ack(request: &[u8], code: i32, capped: bool) -> Vec<u8> {
        let mut payload = code.to_ne_bytes().to_vec();
        payload.extend_from_slice(if code == 0 || capped {
            &request[..16]
        } else {
            request
        });
        reply(NLMSG_ERROR, if capped { NLM_F_CAPPED } else { 0 }, &payload)
    }

    #[test]
    fn replies_require_complete_correlated_frames() {
        let good = reply(NLMSG_DONE, NLM_F_MULTI, &0i32.to_ne_bytes());
        assert_eq!(checked_messages(&good, 7, 99).unwrap().len(), 1);
        assert!(checked_messages(&good, 8, 99).is_err());
        assert!(checked_messages(&good, 7, 100).is_err());
        for length in 0..good.len() {
            assert!(checked_messages(&good[..length], 7, 99).is_err());
        }
        for length in [0u32, 15, 21, u32::MAX] {
            let mut malformed = good.clone();
            malformed[..4].copy_from_slice(&length.to_ne_bytes());
            assert!(checked_messages(&malformed, 7, 99).is_err());
        }
        let mut interrupted = good.clone();
        interrupted[6..8].copy_from_slice(&(NLM_F_MULTI | NLM_F_DUMP_INTR).to_ne_bytes());
        // Also fail when an otherwise good record preceded the interrupted one.
        let bytes = [good.clone(), interrupted].concat();
        assert!(checked_messages(&bytes, 7, 99).is_err());
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(checked_messages(&trailing, 7, 99).is_err());
        assert_eq!(
            checked_messages(&[good.clone(), good].concat(), 7, 99)
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn ack_requires_exact_request_echo_and_checked_error_status() {
        let request = build_route_msg(
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            7,
            &p("198.18.1.0/24"),
            254,
            None,
        );
        for capped in [false, true] {
            let good = ack(&request, 0, capped);
            checked_ack(&good, &request).unwrap();
            for length in 0..good.len() {
                assert!(checked_ack(&good[..length], &request).is_err());
            }
            for byte in 20..36 {
                let mut wrong = good.clone();
                wrong[byte] ^= 1;
                assert!(checked_ack(&wrong, &request).is_err(), "echo offset {byte}");
            }
            let failure = ack(&request, -libc::EPERM, capped);
            assert_eq!(
                checked_ack(&failure, &request).unwrap_err().errno,
                Some(libc::EPERM)
            );
        }
        let mut wrong_payload = ack(&request, -libc::EBUSY, false);
        wrong_payload[36] ^= 1;
        assert_eq!(
            checked_ack(&wrong_payload, &request).unwrap_err().errno,
            None
        );
        let mut extack = ack(&request, 0, true);
        extack[6..8].copy_from_slice(&(NLM_F_CAPPED | NLM_F_ACK_TLVS).to_ne_bytes());
        push_attr(&mut extack, 1, b"diagnostic\0");
        checked_ack(&extack, &request).unwrap();
        extack.push(0);
        assert!(checked_ack(&extack, &request).is_err());
        for code in [1, i32::MIN] {
            assert_eq!(
                checked_ack(&ack(&request, code, true), &request)
                    .unwrap_err()
                    .errno,
                None
            );
        }
        assert!(checked_ack(&reply(NLMSG_DONE, 0, &[0; 20]), &request).is_err());
        assert!(checked_ack(&ack(&request, 0, true), &[]).is_err());
    }

    #[test]
    fn ack_may_echo_the_flags_linux_clears_for_an_ipv6_multipath_route() {
        const SENT: u16 = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
        let echoing = |kind: u16, flags: u16, code: i32, capped: bool| {
            let request = build_route_msg(kind, SENT, 7, &p("2001:db8:99::/48"), 254, None);
            let mut echo = request.clone();
            echo[6..8].copy_from_slice(&flags.to_ne_bytes());
            checked_ack(&ack(&echo, code, capped), &request)
        };
        let cleared = SENT & !NLM_F_REPLACE;
        for capped in [false, true] {
            echoing(RTM_NEWROUTE, cleared, 0, capped).unwrap();
            let refused = echoing(RTM_NEWROUTE, cleared, -libc::ENETUNREACH, capped);
            assert_eq!(refused.unwrap_err().errno, Some(libc::ENETUNREACH));
        }
        for (kind, flags) in [
            (RTM_NEWROUTE, SENT & !NLM_F_CREATE),
            (RTM_NEWROUTE, cleared & !NLM_F_ACK),
            (RTM_DELROUTE, cleared),
        ] {
            assert_eq!(echoing(kind, flags, 0, true).unwrap_err().errno, None);
        }
    }

    #[test]
    fn dump_completion_requires_status_and_valid_optional_attributes() {
        let good = reply(NLMSG_DONE, NLM_F_MULTI, &0i32.to_ne_bytes());
        checked_done(&good).unwrap();
        assert!(checked_done(&good[..16]).is_err());
        assert!(checked_done(&reply(NLMSG_DONE, 0, &0i32.to_ne_bytes())).is_err());
        for code in [-libc::ENOBUFS, -libc::EINTR] {
            let error =
                checked_done(&reply(NLMSG_DONE, NLM_F_MULTI, &code.to_ne_bytes())).unwrap_err();
            assert_eq!(error.errno, Some(-code));
        }
        let mut extack = reply(
            NLMSG_DONE,
            NLM_F_MULTI | NLM_F_ACK_TLVS,
            &0i32.to_ne_bytes(),
        );
        push_attr(&mut extack, 1, b"diagnostic\0");
        checked_done(&extack).unwrap();
        extack.push(0);
        assert!(checked_done(&extack).is_err());
        let mut unannounced = good;
        push_attr(&mut unannounced, 1, b"diagnostic\0");
        assert!(checked_done(&unannounced).is_err());
    }

    #[test]
    fn transport_rejects_truncation_and_non_kernel_senders() {
        // SAFETY: both ABI structs permit zero initialization.
        let mut message: libc::msghdr = unsafe { mem::zeroed() };
        let mut sender: libc::sockaddr_nl = unsafe { mem::zeroed() };
        message.msg_namelen = mem::size_of_val(&sender) as libc::socklen_t;
        sender.nl_family = libc::AF_NETLINK as u16;
        validate_datagram(20, 20, &message, &sender).unwrap();
        for flags in [libc::MSG_TRUNC, libc::MSG_CTRUNC] {
            message.msg_flags = flags;
            assert!(validate_datagram(20, 20, &message, &sender).is_err());
        }
        message.msg_flags = 0;
        for received in [0, 19, 21] {
            assert!(validate_datagram(received, 20, &message, &sender).is_err());
        }
        sender.nl_pid = 42;
        assert!(validate_datagram(20, 20, &message, &sender).is_err());
        sender.nl_pid = 0;
        sender.nl_groups = 1;
        assert!(validate_datagram(20, 20, &message, &sender).is_err());
        sender.nl_groups = 0;
        message.msg_namelen -= 1;
        assert!(validate_datagram(20, 20, &message, &sender).is_err());
    }

    #[test]
    fn owned_route_malformed_attributes_never_become_apparent_absence() {
        let route = Route::new(
            p("198.18.1.0/24"),
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            10,
        );
        let good = build_route_msg(
            RTM_NEWROUTE,
            NLM_F_MULTI,
            7,
            &route.prefix,
            route.table,
            Some(&route),
        );
        assert_eq!(parse_owned_route(&good).unwrap(), Some(route));
        for (kind, value) in [
            (RTA_OIF, vec![1]),
            (RTA_OIF, i32::MAX.to_ne_bytes().to_vec()),
            (RTA_PRIORITY, vec![0]),
            (RTA_MULTIPATH, vec![0; 8]),
            (RTA_VIA, vec![2, 1, 1, 2, 3, 4]),
            (30, 1u32.to_ne_bytes().to_vec()),
        ] {
            let mut malformed = good.clone();
            push_attr(&mut malformed, kind, &value);
            assert!(parse_owned_route(&malformed).is_err(), "attribute {kind}");
        }
        for suffix in [vec![1], vec![3, 0, 2, 0], vec![8, 0, 2, 0]] {
            let mut malformed = good.clone();
            malformed.extend(suffix);
            assert!(parse_owned_route(&malformed).is_err());
            malformed[21] = RTPROT_KERNEL;
            assert!(parse_owned_route(&malformed).unwrap().is_none());
        }
        for (offset, value) in [(16, 255), (17, 33), (18, 1), (19, 1), (23, 7)] {
            let mut malformed = good.clone();
            malformed[offset] = value;
            assert!(parse_owned_route(&malformed).is_err());
        }
        // Missing destination must not silently turn a non-default route into /0.
        let mut no_destination = good[..28].to_vec();
        push_attr(&mut no_destination, RTA_GATEWAY, &[192, 0, 2, 1]);
        assert!(parse_owned_route(&no_destination).is_err());
    }

    #[test]
    fn owned_multipath_never_silently_drops_a_bad_hop() {
        let paths = vec![
            NextHop::via("192.0.2.1".parse().unwrap()),
            NextHop::via("192.0.2.2".parse().unwrap()),
        ];
        let good = build_multipath(libc::AF_INET as u8, &paths);
        checked_multipath(libc::AF_INET as u8, &good, &mut if_name).unwrap();
        for length in 1..good.len() {
            if length == good.len() / 2 {
                continue;
            }
            assert!(checked_multipath(libc::AF_INET as u8, &good[..length], &mut if_name).is_err());
        }
        let mut invalid_hop = good.clone();
        let second = good.len() / 2;
        invalid_hop[second + 4..second + 8].copy_from_slice(&(-1i32).to_ne_bytes());
        assert!(checked_multipath(libc::AF_INET as u8, &invalid_hop, &mut if_name).is_err());
        let mut trailing = good;
        trailing.extend([0, 0, 0, 0]);
        assert!(checked_multipath(libc::AF_INET as u8, &trailing, &mut if_name).is_err());
    }

    #[test]
    fn owned_interface_identity_is_resolved_once_and_missing_is_an_error() {
        let route = Route::new(
            p("198.18.1.0/24"),
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            10,
        );
        let mut message =
            build_route_msg(RTM_NEWROUTE, 0, 7, &route.prefix, route.table, Some(&route));
        push_attr(&mut message, RTA_OIF, &42u32.to_ne_bytes());
        let mut calls = 0;
        let result = parse_owned_route_with(&message, &mut |index| {
            assert_eq!(index, 42);
            calls += 1;
            (calls == 1).then(|| "original-name".into())
        })
        .unwrap()
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(result.nexthops[0].iface.as_deref(), Some("original-name"));
        assert!(parse_owned_route_with(&message, &mut |_| None).is_err());
        let mut hop = build_multipath(libc::AF_INET as u8, &route.nexthops);
        hop[4..8].copy_from_slice(&42i32.to_ne_bytes());
        calls = 0;
        let hops = checked_multipath(libc::AF_INET as u8, &hop, &mut |_| {
            calls += 1;
            (calls == 1).then(|| "original-name".into())
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(hops[0].iface.as_deref(), Some("original-name"));
        assert!(checked_multipath(libc::AF_INET as u8, &hop, &mut |_| None).is_err());
    }

    #[test]
    fn a_readback_asks_for_the_name_of_each_interface_once() {
        let message = |prefix: &str, index: u32| {
            let hop = NextHop::via("192.0.2.1".parse().unwrap());
            let route = Route::new(p(prefix), Protocol::Bgp, vec![hop], 20);
            let mut message =
                build_route_msg(RTM_NEWROUTE, 0, 7, &route.prefix, route.table, Some(&route));
            push_attr(&mut message, RTA_OIF, &index.to_ne_bytes());
            message
        };
        let asked = std::cell::RefCell::new(Vec::new());
        let mut interface = once_per_interface(|index| {
            asked.borrow_mut().push(index);
            (index != 44).then(|| format!("port{index}"))
        });
        let mut name = |message: &[u8]| {
            parse_owned_route_with(message, &mut interface)
                .map(|route| route.unwrap().nexthops[0].iface.clone().unwrap())
        };
        assert_eq!(name(&message("198.18.1.0/24", 42)).unwrap(), "port42");
        assert_eq!(name(&message("198.18.2.0/24", 42)).unwrap(), "port42");
        assert_eq!(name(&message("198.18.3.0/24", 43)).unwrap(), "port43");
        // One that is gone stays an error for every route over it.
        assert!(name(&message("198.18.4.0/24", 44)).is_err());
        assert!(name(&message("198.18.5.0/24", 44)).is_err());
        assert_eq!(*asked.borrow(), [42, 43, 44]);
    }

    #[test]
    fn owned_scope_and_forwarding_flags_cannot_silently_change() {
        for route in [
            Route::new(p("198.18.1.0/24"), Protocol::Static, vec![], 10),
            Route::new(
                p("198.18.1.0/24"),
                Protocol::Static,
                vec![NextHop::via("192.0.2.1".parse().unwrap())],
                10,
            ),
        ] {
            let good =
                build_route_msg(RTM_NEWROUTE, 0, 7, &route.prefix, route.table, Some(&route));
            parse_owned_route(&good).unwrap();
            for scope in [RT_SCOPE_LINK, 254, 255] {
                let mut unsupported = good.clone();
                unsupported[22] = scope;
                assert!(parse_owned_route(&unsupported).is_err());
            }
            for flags in [2u32, 0x200, u32::MAX] {
                let mut unsupported = good.clone();
                unsupported[24..28].copy_from_slice(&flags.to_ne_bytes());
                assert!(parse_owned_route(&unsupported).is_err());
            }
            // A link without carrier marks its routes. They are still ours, and
            // one of them must not make the whole inventory unreadable.
            for flags in [0x10u32, 0x11] {
                let mut marked = good.clone();
                marked[24..28].copy_from_slice(&flags.to_ne_bytes());
                assert_eq!(
                    parse_owned_route(&marked).unwrap(),
                    parse_owned_route(&good).unwrap()
                );
            }
        }
        let mut hop = build_multipath(
            libc::AF_INET as u8,
            &[NextHop::via("192.0.2.1".parse().unwrap())],
        );
        hop[2] = 2; // PERVASIVE cannot be round-tripped by Route.
        assert!(checked_multipath(libc::AF_INET as u8, &hop, &mut if_name).is_err());
        hop[2] = 4; // ONLINK needs a device.
        assert!(checked_multipath(libc::AF_INET as u8, &hop, &mut if_name).is_err());
    }

    #[test]
    fn a_gateway_on_an_unnumbered_link_is_written_and_read_as_such() {
        let gateway = "192.0.2.1".parse().unwrap();
        let plain = NextHop::via_dev(gateway, "lo");
        let onlink = plain.clone().on_link();
        for hops in [
            vec![onlink.clone()],
            vec![
                onlink.clone(),
                NextHop::via_dev("192.0.2.2".parse().unwrap(), "lo"),
            ],
        ] {
            let route = Route::new(p("203.0.113.0/24"), Protocol::Isis, hops, 20);
            let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
            let read = parse_owned_route(&msg).unwrap().unwrap();
            assert_eq!(read, route);
            assert!(same_kernel_route(&route, &read));
            let mut other = route.clone();
            other.nexthops[0] = plain.clone();
            assert!(!same_kernel_route(&other, &read), "not the same route");
        }
        // Without a device it is an ordinary gateway; the kernel would refuse the flag.
        let route = Route::new(
            p("203.0.113.0/24"),
            Protocol::Isis,
            vec![NextHop::via(gateway).on_link()],
            20,
        );
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        assert_eq!(msg[24..28], [0; 4]);
    }

    #[test]
    fn a_readback_of_a_full_internet_table_fits_in_the_byte_budget() {
        const ROUTE: usize = 68;
        const ROUTES_PER_DATAGRAM: usize = 400;
        let mut budget = ExchangeBudget::new();
        budget.deadline = Instant::now() + Duration::from_secs(3600);
        for _ in 0..1_500_000 / ROUTES_PER_DATAGRAM {
            budget.charge(ROUTES_PER_DATAGRAM * ROUTE).unwrap();
        }
    }

    #[test]
    fn absolute_budget_bounds_eintr_idle_receive_and_wire_bytes() {
        let socket = KernelFib::new().unwrap();
        let mut budget = ExchangeBudget::new();
        budget.deadline = Instant::now();
        let mut calls = 0;
        assert!(socket
            .io(&budget, libc::POLLIN, || {
                calls += 1;
                0
            })
            .is_err());
        assert_eq!(calls, 0);
        budget.deadline = Instant::now() + Duration::from_millis(10);
        assert!(socket
            .io(&budget, libc::POLLIN, || {
                calls += 1;
                // SAFETY: errno is local to this thread.
                unsafe {
                    *libc::__errno_location() = libc::EINTR;
                }
                -1
            })
            .is_err());
        assert!(calls > 0);
        // Reset the deadline so this actually exercises ENOBUFS, not timeout.
        budget.deadline = Instant::now() + Duration::from_secs(1);
        calls = 0;
        let failure = socket
            .io(&budget, libc::POLLIN, || {
                calls += 1;
                // SAFETY: errno is local to this thread.
                unsafe {
                    *libc::__errno_location() = libc::ENOBUFS;
                }
                -1
            })
            .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(failure.errno, Some(libc::ENOBUFS));
        budget.deadline = Instant::now() + Duration::from_millis(10);
        let start = Instant::now();
        assert!(socket
            .receive(&mut budget)
            .unwrap_err()
            .fib
            .message
            .contains("deadline"));
        assert!(start.elapsed() < Duration::from_secs(1));
        let mut budget = ExchangeBudget::new();
        assert!(budget.charge(0).is_err());
        budget.charge(EXCHANGE_BYTES - 1).unwrap();
        assert!(budget.charge(2).is_err());
        budget.charge(1).unwrap();
        assert!(budget.charge(usize::MAX).is_err());
    }

    #[test]
    #[ignore = "requires an isolated route inventory; run scripts/netlink-kernel-smoke.sh"]
    fn actual_kernel_dump_has_correlated_port_and_explicit_done_status() {
        let mut socket = KernelFib::new().unwrap();
        // No mutation and no capabilities required. Actual kernel traffic tests
        // the framing assumptions, rather than only our synthetic constructors.
        socket.dump_owned().unwrap();
        socket.dump_owned().unwrap();
    }

    #[test]
    #[ignore = "needs disposable network namespaces; run scripts/netlink-kernel-smoke.sh"]
    fn kernel_inventory_scope_multipart_and_error_regressions() {
        const CHILD: &str = "WREN_NETLINK_INVENTORY_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // A separate namespace prevents the intentionally unsupported owned
            // route below from affecting concurrently running acceptance tests.
            let status = std::process::Command::new("unshare")
                .args(["-Urn", "--"])
                .arg(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "tests::kernel_inventory_scope_multipart_and_error_regressions",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let ip = |arguments: &[&str]| {
            let output = std::process::Command::new("ip")
                .args(arguments)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "ip {arguments:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        ip(&["link", "set", "lo", "up"]);
        ip(&["link", "add", "d0", "type", "dummy"]);
        ip(&["link", "set", "d0", "up"]);
        let mut kernel = KernelFib::new().unwrap();
        let interface = NextHop {
            gateway: None,
            iface: Some("d0".into()),
            weight: 1,
            onlink: false,
        };
        for prefix in ["198.18.10.0/24", "2001:db8:10::/64"] {
            let route = Route::new(p(prefix), Protocol::Static, vec![interface.clone()], 10)
                .with_table(42700);
            kernel.apply(&FibChange::Install(route.clone())).unwrap();
            assert!(kernel
                .dump_owned()
                .unwrap()
                .iter()
                .any(|found| same_kernel_route(&route, found)));
            kernel.remove_owned(&route).unwrap();
            assert!(!kernel
                .dump_owned()
                .unwrap()
                .iter()
                .any(|found| same_kernel_route(&route, found)));
        }
        // Keep real FIB state while the originally selected name is renamed,
        // then recreated at a different index. Neither an install nor an exact
        // zero-metric delete may reuse/broaden that old encoded selector.
        let zero = Route::new(
            p("198.18.20.0/24"),
            Protocol::Static,
            vec![interface.clone()],
            0,
        )
        .with_table(42700);
        kernel.apply(&FibChange::Install(zero.clone())).unwrap();
        let removal = super::build_route_msg(
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            70,
            &zero.prefix,
            zero.table,
            Some(&zero),
        )
        .unwrap();
        let addition = Route::new(
            p("198.18.21.0/24"),
            Protocol::Static,
            vec![interface.clone()],
            10,
        )
        .with_table(42700);
        let install = super::build_route_msg(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            71,
            &addition.prefix,
            addition.table,
            Some(&addition),
        )
        .unwrap();
        ip(&["link", "set", "d0", "down"]);
        ip(&["link", "set", "d0", "name", "renamed0"]);
        ip(&["link", "set", "renamed0", "up"]);
        // Administrative down removed the route. Restore the same numeric
        // interface's route under its actual new name before testing stale
        // requests; otherwise an empty FIB would make preservation vacuous.
        let mut renamed = zero.clone();
        renamed.nexthops[0].iface = Some("renamed0".into());
        kernel.apply(&FibChange::Install(renamed.clone())).unwrap();
        assert!(kernel
            .dump_owned()
            .unwrap()
            .iter()
            .any(|route| same_kernel_route(&renamed, route)));
        for recreated in [false, true] {
            if recreated {
                ip(&["link", "add", "d0", "type", "dummy"]);
                ip(&["link", "set", "d0", "up"]);
            }
            assert!(kernel
                .request_guarded(&removal.bytes, Some(&zero), &removal.interfaces)
                .unwrap_err()
                .message
                .contains("changed identity"));
            assert!(kernel
                .request_guarded(&install.bytes, None, &install.interfaces)
                .unwrap_err()
                .message
                .contains("changed identity"));
            let remaining = kernel.dump_owned().unwrap();
            let original = remaining
                .iter()
                .find(|route| route.prefix == zero.prefix && route.table == zero.table)
                .unwrap();
            assert_eq!(original.nexthops[0].iface.as_deref(), Some("renamed0"));
            assert_eq!(original.metric, 0);
            assert!(!remaining
                .iter()
                .any(|route| route.prefix == addition.prefix && route.table == addition.table));
        }
        kernel.remove_owned(&renamed).unwrap();
        assert!(!kernel
            .dump_owned()
            .unwrap()
            .iter()
            .any(|route| route.prefix == zero.prefix && route.table == zero.table));
        let mut expected = Vec::new();
        for index in 0..=255 {
            let route = Route::new(
                p(&format!("198.19.{index}.0/24")),
                Protocol::Static,
                vec![],
                10,
            )
            .with_table(42700);
            kernel.apply(&FibChange::Install(route.clone())).unwrap();
            expected.push(route);
        }
        let actual = kernel.dump_owned().unwrap();
        let actual: Vec<_> = actual.iter().filter(|route| route.table == 42700).collect();
        assert_eq!(actual.len(), expected.len());
        assert!(expected
            .iter()
            .all(|route| actual.iter().any(|found| same_kernel_route(route, found))));
        let invalid_route = Route::new(
            p("198.18.11.0/24"),
            Protocol::Static,
            vec![NextHop::via("203.0.113.1".parse().unwrap())],
            10,
        )
        .with_table(42700);
        assert!(kernel.apply(&FibChange::Install(invalid_route)).is_err());
        // A failed ACK exchange must not contaminate the next successful dump.
        assert_eq!(
            kernel
                .dump_owned()
                .unwrap()
                .iter()
                .filter(|route| route.table == 42700)
                .count(),
            256
        );
        ip(&[
            "route",
            "add",
            "198.18.12.0/24",
            "dev",
            "d0",
            "scope",
            "host",
            "proto",
            "static",
            "table",
            "42700",
        ]);
        assert!(kernel.dump_owned().unwrap_err().message.contains("scope"));
        ip(&[
            "route",
            "del",
            "198.18.12.0/24",
            "dev",
            "d0",
            "scope",
            "host",
            "proto",
            "static",
            "table",
            "42700",
        ]);
        assert_eq!(
            kernel
                .dump_owned()
                .unwrap()
                .iter()
                .filter(|route| route.table == 42700)
                .count(),
            256
        );
    }

    #[test]
    fn kernel_identity_accepts_only_the_ipv6_default_metric_normalization() {
        for prefix in ["198.18.254.0/24", "2001:db8:99::/64"] {
            for metric in [0, 1, 1024, 4096] {
                let expected = Route::new(p(prefix), Protocol::Static, vec![], metric);
                for observed_metric in [0, 1, 1024, 4096] {
                    let mut observed = expected.clone();
                    observed.metric = observed_metric;
                    assert_eq!(
                        same_kernel_route(&expected, &observed),
                        metric == observed_metric
                            || (expected.prefix.addr().is_ipv6()
                                && metric == 0
                                && observed_metric == 1024),
                        "{prefix}: wanted {metric}, observed {observed_metric}"
                    );
                }
            }
        }
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0; run scripts/netlink-kernel-smoke.sh"]
    fn ipv6_default_metric_readback_and_exact_removal() {
        let mut fib = KernelFib::new().expect("open kernel fib");
        for (index, metric) in [0, 1, 1024, 4096].into_iter().enumerate() {
            let route = Route::new(
                p(&format!("2001:db8:99:{index}::/64")),
                Protocol::Static,
                vec![NextHop::via("2001:db8::2".parse().unwrap())],
                metric,
            );
            fib.apply(&FibChange::Install(route.clone())).unwrap();
            let owned = fib.owned_routes().unwrap();
            let observed = owned.iter().find(|r| r.prefix == route.prefix).unwrap();
            assert_eq!(observed.metric, if metric == 0 { 1024 } else { metric });
            assert!(same_kernel_route(&route, observed));
            fib.remove_owned(observed).unwrap();
            assert!(fib
                .owned_routes()
                .unwrap()
                .iter()
                .all(|r| r.prefix != route.prefix));
        }
    }

    #[test]
    fn kernel_identity_ignores_rib_annotations_but_not_owner_or_next_hop() {
        let expected = Route::new(
            p("198.18.254.0/24"),
            Protocol::Ospf,
            vec![NextHop::via("192.168.2.2".parse().unwrap())],
            0,
        );
        let mut observed = expected.clone();
        observed.source = 42;
        observed.communities.push(123);
        observed.nexthops[0].iface = Some("d1".into());
        assert!(same_kernel_route(&expected, &observed));
        observed.metric = 20;
        assert!(!same_kernel_route(&expected, &observed));
        observed.metric = 0;
        observed.nexthops[0].gateway = Some("192.168.2.3".parse().unwrap());
        assert!(!same_kernel_route(&expected, &observed));
        observed.nexthops[0].gateway = expected.nexthops[0].gateway;
        observed.protocol = Protocol::Bgp;
        assert!(!same_kernel_route(&expected, &observed));
        observed.protocol = expected.protocol;
        observed.table += 1;
        assert!(!same_kernel_route(&expected, &observed));
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0; run scripts/netlink-kernel-smoke.sh"]
    fn elected_ipv6_address_is_immediately_usable_without_dad() {
        let address = "2001:db8::99".parse().unwrap();
        add_virtual_address("d0", address, 64).unwrap();
        add_virtual_address("d0", address, 64).unwrap();
        let output = std::process::Command::new("ip")
            .args(["-6", "-o", "address", "show", "dev", "d0"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        let vip = text
            .lines()
            .find(|line| line.contains("2001:db8::99/64"))
            .unwrap();
        assert!(vip.contains("nodad"), "{vip}");
        assert!(!vip.contains("tentative"), "{vip}");
        assert!(!vip.contains("dadfailed"), "{vip}");
        del_address("d0", address, 64).unwrap();
    }
    use wren_core::NextHop;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn install_message_has_header_rtmsg_and_attrs() {
        let route = Route::new(
            p("10.20.0.0/16"),
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            7,
        );
        let msg = build_route_msg(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            42,
            &route.prefix,
            route.table,
            Some(&route),
        );

        // nlmsg_len matches the buffer and is 4-aligned.
        assert_eq!(
            u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize,
            msg.len()
        );
        assert_eq!(msg.len() % 4, 0);
        assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), RTM_NEWROUTE);
        assert_eq!(u32::from_ne_bytes([msg[8], msg[9], msg[10], msg[11]]), 42); // seq

        // rtmsg: IPv4, /16, main table, static proto, universe scope (has gateway).
        assert_eq!(msg[16], libc::AF_INET as u8);
        assert_eq!(msg[17], 16);
        assert_eq!(msg[20], RT_TABLE_MAIN);
        assert_eq!(msg[21], RTPROT_STATIC);
        assert_eq!(msg[22], RT_SCOPE_UNIVERSE);
        assert_eq!(msg[23], RTN_UNICAST);

        // The destination, gateway and metric attributes are all present.
        assert!(has_attr(&msg, RTA_DST, &[10, 20, 0, 0]));
        assert!(has_attr(&msg, RTA_GATEWAY, &[192, 0, 2, 1]));
        assert!(has_attr(&msg, RTA_PRIORITY, &7u32.to_ne_bytes()));
    }

    #[test]
    fn delete_message_wildcards_protocol_and_scope() {
        // A delete (route == None) must NOT pin protocol/scope to a fixed value:
        // routes are installed with their real origin (bgp/ospf/…) and universe
        // scope, and the kernel matches a delete on any field we set non-wildcard.
        // Mirror `ip route del`: RTPROT_UNSPEC (0) + RT_SCOPE_NOWHERE (255) match a
        // stored route of any protocol and scope. (Sending RTPROT_STATIC here left
        // every non-static route undeletable → a stale FIB blackhole.)
        let msg = build_route_msg(
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            9,
            &p("10.20.0.0/16"),
            RT_TABLE_MAIN as u32,
            None,
        );
        assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), RTM_DELROUTE);
        assert_eq!(msg[21], RTPROT_UNSPEC); // rtm_protocol — wildcard
        assert_eq!(msg[22], RT_SCOPE_NOWHERE); // rtm_scope — wildcard
                                               // The destination key is still present so the kernel can find the route.
        assert!(has_attr(&msg, RTA_DST, &[10, 20, 0, 0]));
    }

    #[test]
    fn exact_owned_delete_keeps_protocol_metric_gateway_and_table() {
        for prefix in ["192.0.2.0/24", "2001:db8::/64"] {
            for metric in [0, 20] {
                let route = Route::new(
                    p(prefix),
                    Protocol::Ospf,
                    vec![NextHop::via("192.168.1.2".parse().unwrap())],
                    metric,
                )
                .with_table(1000);
                let msg = build_route_msg(
                    RTM_DELROUTE,
                    NLM_F_REQUEST | NLM_F_ACK,
                    1,
                    &route.prefix,
                    route.table,
                    Some(&route),
                );
                assert_eq!(msg[21], RTPROT_OSPF);
                assert_eq!(msg[22], RT_SCOPE_UNIVERSE);
                assert!(has_attr(&msg, RTA_PRIORITY, &metric.to_ne_bytes()));
                assert!(has_attr(&msg, RTA_TABLE, &1000u32.to_ne_bytes()));
                assert!(has_attr(
                    &msg,
                    if route.prefix.is_ipv4() {
                        RTA_GATEWAY
                    } else {
                        RTA_VIA
                    },
                    &[]
                ));
            }
        }
    }

    #[test]
    fn blackhole_routes_survive_owned_readback() {
        let route = Route::new(p("198.19.244.0/24"), Protocol::Static, vec![], 60);
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        assert_eq!(parse_owned_route(&msg).unwrap(), Some(route));

        // An IPv6 blackhole comes back from the kernel bound to the loopback
        // (`blackhole 2001:db8::/64 dev lo`): still the route we installed.
        let route = Route::new(p("2001:db8:11:5::/64"), Protocol::Static, vec![], 60);
        let mut msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        push_attr(&mut msg, RTA_OIF, &1u32.to_ne_bytes());
        let lo = |_| Some("lo".to_string());
        assert_eq!(
            parse_owned_route_with(&msg, &mut { lo }).unwrap(),
            Some(route)
        );
        // An IPv4 blackhole carries no device; one that does is not ours to read.
        let route = Route::new(p("198.19.244.0/24"), Protocol::Static, vec![], 60);
        let mut msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        push_attr(&mut msg, RTA_OIF, &1u32.to_ne_bytes());
        assert!(parse_owned_route_with(&msg, &mut { lo }).is_err());
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0/d1; run scripts/netlink-kernel-smoke.sh"]
    fn zero_metric_removal_retry_preserves_another_same_protocol_route() {
        let mut fib = KernelFib::new().unwrap();
        let prefix = p("198.18.254.0/24");
        for metric in [0, 20] {
            fib.apply(&FibChange::Install(Route::new(
                prefix,
                Protocol::Ospf,
                vec![NextHop::via("192.168.2.2".parse().unwrap())],
                metric,
            )))
            .unwrap();
        }
        let before = fib.owned_routes().unwrap();
        let selected = before
            .iter()
            .find(|route| route.prefix == prefix && route.metric == 0)
            .expect("the real kernel must actually have the metric-zero route");
        assert!(before
            .iter()
            .any(|route| route.prefix == prefix && route.metric == 20));
        fib.remove_owned(selected).unwrap();
        fib.remove_owned(selected).unwrap();
        let after = fib.owned_routes().unwrap();
        assert!(!after
            .iter()
            .any(|route| route.prefix == prefix && route.metric == 0));
        assert!(
            after
                .iter()
                .any(|route| route.prefix == prefix && route.metric == 20),
            "a retry for absent metric zero must not remove a different route"
        );
    }

    #[test]
    fn an_inventory_vouches_for_a_route_once_and_not_for_long() {
        let route = |metric| {
            let hops = vec![NextHop::via("192.168.2.2".parse().unwrap())];
            Route::new(p("198.18.254.0/24"), Protocol::Ospf, hops, metric)
        };
        let start = Instant::now();
        let inventory = |took| Inventory::new(start, start + took, vec![route(0), route(20)]);
        let ms = Duration::from_millis;

        let mut held = inventory(ms(1));
        assert!(held.is_recent(start + ms(99)));
        assert!(!held.is_recent(start + ms(100)));
        assert!(held.holds(&route(0)));
        assert!(!held.holds(&route(21)), "another metric");
        let mut elsewhere = route(0);
        elsewhere.table = 100;
        assert!(!held.holds(&elsewhere), "another table");
        // Whatever we send for a prefix, its entries may be wrong afterwards.
        held.forget(route(0).table, &route(0).prefix);
        assert!(!held.holds(&route(0)));

        // Reading a large table takes long; it must not be all that is done.
        assert!(inventory(ms(300)).is_recent(start + ms(599)));
        assert!(!inventory(ms(300)).is_recent(start + ms(600)));
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0/d1; run scripts/netlink-kernel-smoke.sh"]
    fn many_zero_metric_removals_read_the_table_a_few_times_and_spare_other_metrics() {
        const ROUTES: u32 = 2000;
        // So many writes would disturb the other tests, and theirs the count: this
        // thread gets a network namespace of its own.
        // SAFETY: unshare takes no pointers and concerns only the calling thread.
        assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0);
        for command in [
            "link add d1 type dummy",
            "address add 192.168.2.1/24 dev d1",
            "link set d1 up",
        ] {
            let ip = std::process::Command::new("ip")
                .args(command.split(' '))
                .status();
            assert!(ip.unwrap().success(), "ip {command}");
        }
        let mut fib = KernelFib::new().unwrap();
        let route = |n: u32, metric| {
            let prefix = Prefix::new(Ipv4Addr::from(0x0a40_0000 + (n << 8)).into(), 24).unwrap();
            let hops = vec![NextHop::via("192.168.2.2".parse().unwrap())];
            Route::new(prefix, Protocol::Ospf, hops, metric)
        };
        let install = |fib: &mut KernelFib, route| fib.apply(&FibChange::Install(route)).unwrap();
        for n in 0..ROUTES {
            install(&mut fib, route(n, 0));
        }
        // Every tenth prefix has another route with the same gateway.
        for n in (0..ROUTES).step_by(10) {
            install(&mut fib, route(n, 20));
        }
        let owned = fib.owned_routes().unwrap();
        let zero: Vec<_> = owned.iter().filter(|route| route.metric == 0).collect();
        assert_eq!(zero.len(), ROUTES as usize);
        let started = Instant::now();
        let before = fib.dumps;
        for route in &zero {
            fib.remove_owned(route).unwrap();
        }
        // One at the start and one per interval, not one per route.
        let allowed = 2 + started.elapsed().as_millis() / INVENTORY_LIFETIME.as_millis();
        assert!(u128::from(fib.dumps - before) <= allowed);

        // Once more: all are gone, and none may take its neighbour along.
        for route in zero.iter().step_by(10).take(20) {
            fib.remove_owned(route).unwrap();
        }
        let left = fib.owned_routes().unwrap();
        assert_eq!(left.len(), ROUTES as usize / 10);
        assert!(left.iter().all(|route| route.metric == 20));
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0/d1; run scripts/netlink-kernel-smoke.sh"]
    fn a_route_someone_else_removed_is_not_mistaken_for_another_after_a_while() {
        let mut fib = KernelFib::new().unwrap();
        let hops = vec![NextHop::via("192.168.2.2".parse().unwrap())];
        let route = |prefix, metric| Route::new(p(prefix), Protocol::Ospf, hops.clone(), metric);
        let (first, second) = (route("198.18.252.0/24", 0), route("198.18.253.0/24", 0));
        let sibling = route("198.18.253.0/24", 20);
        for route in [&first, &second, &sibling] {
            fib.apply(&FibChange::Install(route.clone())).unwrap();
        }
        fib.remove_owned(&first).unwrap(); // reads the inventory
        KernelFib::new().unwrap().remove_owned(&second).unwrap();
        std::thread::sleep(INVENTORY_LIFETIME);
        fib.remove_owned(&second).unwrap();
        let left = fib.owned_routes().unwrap();
        assert!(left.iter().any(|route| same_kernel_route(&sibling, route)));
        fib.remove_owned(&sibling).unwrap();
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0/d1; run scripts/netlink-kernel-smoke.sh"]
    fn a_route_we_replaced_is_not_mistaken_for_another() {
        let mut fib = KernelFib::new().unwrap();
        let route = |prefix, gateway: &str, metric| {
            let hops = vec![NextHop::via(gateway.parse().unwrap())];
            Route::new(p(prefix), Protocol::Ospf, hops, metric)
        };
        let other = route("198.18.249.0/24", "192.168.2.2", 0);
        let old = route("198.18.250.0/24", "192.168.2.2", 0);
        let sibling = route("198.18.250.0/24", "192.168.2.2", 20);
        let new = route("198.18.250.0/24", "192.168.2.3", 0);
        for route in [&other, &old, &sibling] {
            fib.apply(&FibChange::Install(route.clone())).unwrap();
        }
        fib.remove_owned(&other).unwrap(); // reads the inventory
        fib.inventory.as_mut().unwrap().lifetime = Duration::from_secs(3600);
        fib.apply(&FibChange::Install(new.clone())).unwrap();
        // The new route took its place, so there is nothing to remove.
        fib.remove_owned(&old).unwrap();
        let left = fib.owned_routes().unwrap();
        for route in [&new, &sibling] {
            assert!(left.iter().any(|held| same_kernel_route(route, held)));
            fib.remove_owned(route).unwrap();
        }
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0/d1; run scripts/netlink-kernel-smoke.sh"]
    fn installing_replaces_whatever_has_the_prefix_and_metric() {
        let mut fib = KernelFib::new().unwrap();
        for (prefix, gateways) in [
            ("198.18.251.0/24", ["192.168.2.2", "192.168.2.3"]),
            ("2001:db8:98::/64", ["2001:db8:2::2", "2001:db8:2::3"]),
        ] {
            let [one, other] = gateways.map(|gateway| NextHop::via(gateway.parse().unwrap()));
            let shapes = [
                vec![one.clone()],
                vec![other.clone()],
                vec![one.clone(), other.clone()],
                vec![],
                vec![other],
                vec![NextHop::dev("d1")],
                vec![one],
            ];
            for hops in shapes {
                let route = Route::new(p(prefix), Protocol::Static, hops, 30);
                fib.apply(&FibChange::Install(route.clone())).unwrap();
                let mut held = fib.owned_routes().unwrap();
                held.retain(|held| held.prefix == route.prefix);
                assert_eq!(held.len(), 1, "{route:?}: {held:?}");
                assert!(same_kernel_route(&route, &held[0]), "{route:?}: {held:?}");
            }
            let held = fib.owned_routes().unwrap();
            let last = held.iter().find(|held| held.prefix == p(prefix)).unwrap();
            fib.remove_owned(last).unwrap();
        }
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0/d1; run scripts/netlink-kernel-smoke.sh"]
    fn exact_owned_removal_preserves_connected_and_other_metrics() {
        let mut fib = KernelFib::new().unwrap();
        for (prefix, gateway) in [
            ("192.168.1.0/24", "192.168.2.2"),
            ("2001:db8::/64", "2001:db8:2::2"),
        ] {
            let connected = std::process::Command::new("ip")
                .args([
                    if prefix.contains(':') { "-6" } else { "-4" },
                    "route",
                    "show",
                    "exact",
                    prefix,
                ])
                .output()
                .unwrap();
            assert!(connected.status.success());
            let connected = String::from_utf8(connected.stdout).unwrap();
            assert!(
                connected.contains("proto kernel"),
                "namespace fixture missing: {connected}"
            );
            for metric in [20, 21] {
                let route = Route::new(
                    p(prefix),
                    Protocol::Ospf,
                    vec![NextHop::via(gateway.parse().unwrap())],
                    metric,
                );
                fib.apply(&FibChange::Install(route))
                    .unwrap_or_else(|e| panic!("install {prefix} metric {metric}: {e}"));
            }
            let owned = fib.owned_routes().unwrap();
            let target = owned
                .iter()
                .find(|r| r.prefix == p(prefix) && r.metric == 20)
                .unwrap();
            // Exactly the route a restarting daemon received from owned_routes.
            fib.remove_owned(target).unwrap();
            fib.remove_owned(target).unwrap(); // absent is idempotent, not a broad retry
            let remaining = fib.owned_routes().unwrap();
            assert!(!remaining
                .iter()
                .any(|r| r.prefix == p(prefix) && r.metric == 20));
            assert!(remaining
                .iter()
                .any(|r| r.prefix == p(prefix) && r.metric == 21));
            let after = std::process::Command::new("ip")
                .args([
                    if prefix.contains(':') { "-6" } else { "-4" },
                    "route",
                    "show",
                    "exact",
                    prefix,
                ])
                .output()
                .unwrap();
            assert!(after.status.success());
            let after = String::from_utf8(after.stdout).unwrap();
            assert!(
                after
                    .lines()
                    .any(|line| connected.lines().any(|original| original == line)),
                "connected route changed: before={connected}; after={after}"
            );
            // It wins over the connected route, so the gateways of other tests would
            // stay unreachable.
            let other = remaining
                .iter()
                .find(|r| r.prefix == p(prefix) && r.metric == 21)
                .unwrap();
            fib.remove_owned(other).unwrap();
        }
    }

    #[test]
    fn default_route_omits_dst_and_dev_route_is_link_scoped() {
        let def = Route::new(
            p("0.0.0.0/0"),
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            0,
        );
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &def.prefix, def.table, Some(&def));
        assert_eq!(msg[17], 0); // dst_len 0
        assert!(!has_attr(&msg, RTA_DST, &[])); // no RTA_DST for the default route

        let onlink = Route::new(
            p("10.0.0.0/24"),
            Protocol::Connected,
            vec![NextHop::dev("lo")],
            0,
        );
        let msg = build_route_msg(
            RTM_NEWROUTE,
            0,
            2,
            &onlink.prefix,
            onlink.table,
            Some(&onlink),
        );
        assert_eq!(msg[22], RT_SCOPE_LINK); // no gateway → link scope
        assert_eq!(msg[21], RTPROT_KERNEL); // connected → kernel proto
    }

    #[test]
    fn delete_message_carries_only_the_destination() {
        let msg = build_route_msg(
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            1,
            &p("10.0.0.0/24"),
            RT_TABLE_MAIN as u32,
            None,
        );
        assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), RTM_DELROUTE);
        assert!(has_attr(&msg, RTA_DST, &[10, 0, 0, 0]));
        assert!(!has_attr(&msg, RTA_GATEWAY, &[])); // no next-hop on a delete
    }

    #[test]
    fn vrf_table_in_rtm_table_byte_and_rta_table_attr() {
        let nh = || vec![NextHop::via("192.0.2.1".parse().unwrap())];
        // A small VRF table fits the one-octet rtm_table field, no RTA_TABLE.
        let r = Route::new(p("10.0.0.0/24"), Protocol::Static, nh(), 0).with_table(100);
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &r.prefix, r.table, Some(&r));
        assert_eq!(msg[20], 100);
        assert!(!has_attr(&msg, RTA_TABLE, &100u32.to_ne_bytes()));
        assert_eq!(parse_owned_route(&msg).unwrap(), Some(r));

        // A large VRF table travels in RTA_TABLE with rtm_table = unspecified.
        let r = Route::new(p("10.0.0.0/24"), Protocol::Static, nh(), 0).with_table(100_000);
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &r.prefix, r.table, Some(&r));
        assert_eq!(msg[20], RT_TABLE_UNSPEC);
        assert!(has_attr(&msg, RTA_TABLE, &100_000u32.to_ne_bytes()));
        assert_eq!(parse_owned_route(&msg).unwrap(), Some(r));
    }

    #[test]
    fn parse_route_round_trips_an_owned_ipv4_route() {
        let route = Route::new(
            p("10.20.0.0/16"),
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            7,
        );
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        // A built message parses straight back to the same route (proto, prefix,
        // gateway, metric all preserved).
        assert_eq!(parse_owned_route(&msg).unwrap(), Some(route));
    }

    #[test]
    fn parse_route_handles_the_default_route() {
        let def = Route::new(
            p("0.0.0.0/0"),
            Protocol::Bgp,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            0,
        );
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &def.prefix, def.table, Some(&def));
        let got = parse_owned_route(&msg)
            .unwrap()
            .expect("default route parses");
        assert!(got.prefix.is_default());
        assert_eq!(got.protocol, Protocol::Bgp);
    }

    #[test]
    fn parse_route_round_trips_ipv6() {
        let route = Route::new(
            p("2001:db8::/32"),
            Protocol::Ospf,
            vec![NextHop::via("fe80::1".parse().unwrap())],
            3,
        );
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        assert_eq!(parse_owned_route(&msg).unwrap(), Some(route));
    }

    #[test]
    fn ipv4_route_via_ipv6_gateway_uses_rta_via() {
        // RFC 5549: an IPv4 prefix with an IPv6 gateway must encode the gateway as
        // RTA_VIA (struct rtvia: family + octets), not a same-family RTA_GATEWAY, and
        // round-trip back to the same IPv6 gateway.
        let route = Route::new(
            p("10.99.0.0/24"),
            Protocol::Bgp,
            vec![NextHop::via("2001:db8::2".parse().unwrap())],
            0,
        );
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        // The cross-family gateway is in RTA_VIA, and there is no top-level RTA_GATEWAY.
        assert!(has_attr(&msg, RTA_VIA, &[]));
        assert!(!has_attr(&msg, RTA_GATEWAY, &[]));
        // The RTA_VIA payload is the family (AF_INET6) followed by the 16 octets.
        let mut via = (libc::AF_INET6 as u16).to_ne_bytes().to_vec();
        via.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        assert!(has_attr(&msg, RTA_VIA, &via));
        assert_eq!(parse_owned_route(&msg).unwrap(), Some(route));
    }

    /// Kernel-acceptance for the RFC 5549 case the round-trip test can't prove: that
    /// the real kernel accepts an IPv4 route with an IPv6 gateway via RTA_VIA. Needs
    /// `CAP_NET_ADMIN` and an interface carrying `2001:db8::1/64`, so it is `#[ignore]`d:
    ///
    /// ```sh
    /// unshare -Urn sh -c '
    ///   ip link add d0 type dummy; ip addr add 2001:db8::1/64 dev d0; ip link set d0 up
    ///   cargo test -p wren-netlink --ignored ipv4_via_ipv6_kernel_acceptance -- --nocapture'
    /// ```
    #[test]
    #[ignore = "needs CAP_NET_ADMIN + 2001:db8::/64 on an iface; run under unshare -Urn"]
    fn ipv4_via_ipv6_kernel_acceptance() {
        let mut fib = KernelFib::new().expect("open kernel fib");
        let route = Route::new(
            p("10.123.1.0/24"),
            Protocol::Bgp,
            vec![NextHop::via("2001:db8::2".parse().unwrap())],
            0,
        );
        fib.apply(&FibChange::Install(route.clone()))
            .expect("kernel accepts the IPv4-via-IPv6 (RTA_VIA) route");
        let back = fib.owned_routes().expect("dump routes");
        let got = back
            .iter()
            .find(|r| r.prefix == route.prefix)
            .expect("the IPv4-via-IPv6 route is present in the kernel");
        assert_eq!(
            got.nexthops[0].gateway,
            Some("2001:db8::2".parse().unwrap()),
            "the IPv6 gateway survives the kernel round trip"
        );
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN; run under unshare -Urn"]
    fn the_right_to_write_routes_is_recognised() {
        assert!(KernelFib::new().unwrap().may_write().unwrap());
    }

    /// Linux adds an IPv6 multipath route path by path and changes the request while
    /// doing so; its acknowledgement must still count as one.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN + d0/d1; run scripts/netlink-kernel-smoke.sh"]
    fn asking_about_a_route_tells_why_it_is_impossible_and_replaces_nothing() {
        for (prefix, usable, other, unreachable, own) in [
            (
                "10.98.0.0/24",
                "192.168.1.9",
                "192.168.2.9",
                "203.0.113.1",
                None,
            ),
            (
                "2001:db8:98::/48",
                "2001:db8::9",
                "2001:db8:2::9",
                "2001:db8:9::1",
                Some("2001:db8::1"),
            ),
        ] {
            let mut kernel = KernelFib::new().unwrap();
            let via = |gateway: &str| {
                let hop = NextHop::via(gateway.parse().unwrap());
                Route::new(p(prefix), Protocol::Static, vec![hop], 20)
            };
            let installed = via(usable);
            kernel
                .apply(&FibChange::Install(installed.clone()))
                .unwrap();
            assert_eq!(kernel.accepts(&installed), Ok(()));
            assert_eq!(kernel.accepts(&via(other)), Ok(()));
            let kind = |answer: Result<(), FibError>| answer.unwrap_err().kind;
            assert_eq!(
                kind(kernel.accepts(&via(unreachable))),
                FibErrorKind::Unreachable
            );
            if let Some(own) = own {
                assert_eq!(kind(kernel.accepts(&via(own))), FibErrorKind::Refused);
            }
            let mut owned = kernel.owned_routes().unwrap();
            owned.retain(|route| route.prefix == installed.prefix);
            assert_eq!(owned.len(), 1);
            assert_eq!(owned[0].nexthops[0].gateway, installed.nexthops[0].gateway);
            kernel.remove_owned(&owned[0]).unwrap();
        }
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN + 2001:db8{,:2}::/64 on two ifaces; run under unshare -Urn"]
    fn ipv6_multipath_install_is_acknowledged() {
        let mut fib = KernelFib::new().unwrap();
        let gateways = ["2001:db8::2", "2001:db8:2::2"];
        let hops = |n: usize| {
            gateways[..n]
                .iter()
                .map(|g| NextHop::via(g.parse().unwrap()))
        };
        for paths in [2, 1, 2] {
            let route = Route::new(
                p("2001:db8:99::/48"),
                Protocol::Bgp,
                hops(paths).collect(),
                20,
            );
            fib.apply(&FibChange::Install(route.clone())).unwrap();
            let back = fib.owned_routes().unwrap();
            let back: Vec<_> = back.iter().filter(|r| r.prefix == route.prefix).collect();
            assert_eq!(back.len(), 1);
            assert!(same_kernel_route(&route, back[0]), "{back:?}");
        }
    }

    /// Kernel-acceptance smoke for ECMP — the one thing the round-trip test can't
    /// prove: that the real kernel accepts our `RTA_MULTIPATH` message. Needs
    /// `CAP_NET_ADMIN` and an interface carrying `192.168.1.0/24`, so it is
    /// `#[ignore]`d; run it under a throwaway namespace:
    ///
    /// ```sh
    /// unshare -Urn sh -c '
    ///   ip link add d0 type dummy; ip addr add 192.168.1.1/24 dev d0; ip link set d0 up
    ///   cargo test -p wren-netlink --ignored ecmp_kernel_acceptance -- --nocapture'
    /// ```
    #[test]
    #[ignore = "needs CAP_NET_ADMIN + 192.168.1.0/24 on an iface; run under unshare -Urn"]
    fn ecmp_kernel_acceptance() {
        let mut fib = KernelFib::new().expect("open kernel fib");
        let route = Route::new(
            p("10.123.2.0/24"),
            Protocol::Ospf,
            vec![
                NextHop::via("192.168.1.2".parse().unwrap()),
                NextHop::via("192.168.1.3".parse().unwrap()),
            ],
            20,
        );
        fib.apply(&FibChange::Install(route.clone()))
            .expect("kernel accepts the ECMP route");
        // Read it back and confirm both next-hops survived the round trip.
        let back = fib.owned_routes().expect("dump routes");
        let got = back
            .iter()
            .find(|r| r.prefix == route.prefix)
            .expect("the ECMP route is present in the kernel");
        assert_eq!(got.nexthops.len(), 2, "both ECMP next-hops installed");
    }

    /// Kernel-acceptance for the BGP-multipath case the daemon actually performs:
    /// a prefix is first installed as a *single* path, then **replaced** by a
    /// multipath route whose two next hops sit on **different interfaces** (the
    /// real eBGP-multipath topology) — `CREATE|REPLACE` over an existing entry,
    /// gateway-only next hops (ifindex 0), metric 1, `proto bgp`. The fresh-install,
    /// single-interface ECMP test covers neither the replace transition nor the
    /// cross-interface gateway resolution. Run it the same way:
    ///
    /// ```sh
    /// unshare -Urn sh -c '
    ///   ip link add d0 type dummy; ip addr add 192.168.1.1/24 dev d0; ip link set d0 up
    ///   ip link add d1 type dummy; ip addr add 192.168.2.1/24 dev d1; ip link set d1 up
    ///   cargo test -p wren-netlink replace_single_path_with_multipath -- --ignored --nocapture'
    /// ```
    #[test]
    #[ignore = "needs CAP_NET_ADMIN + 192.168.{1,2}.0/24 on two ifaces; run under unshare -Urn"]
    fn replace_single_path_with_multipath_acceptance() {
        let mut fib = KernelFib::new().expect("open kernel fib");
        // Each kernel test owns its prefix. A route left by another test may
        // have a different metric and coexist with this one; selecting the
        // first matching prefix would then inspect an unrelated route.
        let dst = p("10.123.3.0/24");
        let single = Route::new(
            dst,
            Protocol::Bgp,
            vec![NextHop::via("192.168.1.2".parse().unwrap())],
            1,
        );
        fib.apply(&FibChange::Install(single))
            .expect("install the single path");
        let multi = Route::new(
            dst,
            Protocol::Bgp,
            vec![
                NextHop::via("192.168.1.2".parse().unwrap()),
                NextHop::via("192.168.2.2".parse().unwrap()),
            ],
            1,
        );
        fib.apply(&FibChange::Install(multi.clone()))
            .expect("kernel accepts replacing the single path with cross-interface multipath");
        let back = fib.owned_routes().expect("dump routes");
        let got = back
            .iter()
            .find(|r| r.prefix == dst)
            .expect("the route is present");
        assert_eq!(
            got.nexthops.len(),
            2,
            "both ECMP next-hops installed after the replace"
        );
    }

    #[test]
    fn build_and_parse_multipath_ecmp_route() {
        let route = Route::new(
            p("10.0.0.0/24"),
            Protocol::Ospf,
            vec![
                NextHop::via("192.0.2.1".parse().unwrap()),
                NextHop::via("192.0.2.2".parse().unwrap()),
            ],
            20,
        );
        let msg = build_route_msg(RTM_NEWROUTE, 0, 1, &route.prefix, route.table, Some(&route));
        // Two next-hops are encoded as RTA_MULTIPATH, not a top-level RTA_GATEWAY.
        assert!(has_attr(&msg, RTA_MULTIPATH, &[]));
        assert!(!has_attr(&msg, RTA_GATEWAY, &[]));
        // …and round-trip back to both gateways.
        let parsed = parse_owned_route(&msg)
            .unwrap()
            .expect("multipath route parses");
        assert_eq!(parsed, route);
        assert_eq!(parsed.nexthops.len(), 2);
    }

    #[test]
    fn parse_route_skips_foreign_routes() {
        // A connected route is tagged `RTPROT_KERNEL`, which Wren does not own — it
        // must never be reclaimed, so the parser drops it.
        let connected = Route::new(
            p("10.0.0.0/24"),
            Protocol::Connected,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            0,
        );
        let msg = build_route_msg(
            RTM_NEWROUTE,
            0,
            1,
            &connected.prefix,
            connected.table,
            Some(&connected),
        );
        assert_eq!(parse_owned_route(&msg).unwrap(), None);
    }

    /// Walk the rtattrs after the rtmsg looking for `(attr_type, payload)`.
    fn has_attr(msg: &[u8], attr_type: u16, payload: &[u8]) -> bool {
        let mut off = NLMSGHDR_LEN + RTMSG_LEN;
        while off + 4 <= msg.len() {
            let len = u16::from_ne_bytes([msg[off], msg[off + 1]]) as usize;
            let ty = u16::from_ne_bytes([msg[off + 2], msg[off + 3]]);
            if len < 4 || off + len > msg.len() {
                break;
            }
            let data = &msg[off + 4..off + len];
            if ty == attr_type && (payload.is_empty() || data == payload) {
                return true;
            }
            off += align4(len);
        }
        false
    }
}
