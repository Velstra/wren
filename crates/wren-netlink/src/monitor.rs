//! Kernel change notifications: what can make an installed route disappear, or a
//! refused one installable.
//!
//! Linux removes gateway routes when a link or address goes away and, for IPv4,
//! does not even say so: only the link or address change is announced. A
//! [`KernelMonitor`] subscribes to link, address and route changes of both families
//! in every table and turns them into [`KernelEvent`]s. It never writes and needs no
//! capability. An event is a hint to compare the kernel with the desired state, not
//! a replacement for reading it back, so anything lost or unreadable is reported as
//! a wider hint instead of being dropped.
//!
//! It also keeps a table of all links, complete from the start, for those who have to
//! act on the state of a link itself: see [`KernelMonitor::take_links`].

use std::collections::{HashMap, HashSet};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use wren_core::{FibError, Prefix, Protocol, Route};

use crate::{
    align4, ip_from_octets, owned_protocol, parse_owned_route, NLMSGHDR_LEN, RTA_DST, RTA_GATEWAY,
    RTA_MULTIPATH, RTA_TABLE, RTA_VIA, RTMSG_LEN, RTM_DELADDR, RTM_DELROUTE, RTM_NEWADDR,
    RTM_NEWROUTE, RTN_BLACKHOLE, RTN_UNICAST,
};

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
/// Set on every message of a dump, and on no notification about a link.
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP: u16 = 0x300;
const IFINFOMSG_LEN: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_MASTER: u16 = 10;
/// The attribute type without the nested / byte-order flag bits.
const NLA_TYPE_MASK: u16 = 0x3fff;
/// A cached per-destination clone, not a route anyone configured.
const RTM_F_CLONED: u32 = 0x200;

/// `RTMGRP_LINK | RTMGRP_IPV{4,6}_IFADDR | RTMGRP_IPV{4,6}_ROUTE`.
const GROUPS: u32 = 0x1 | 0x10 | 0x100 | 0x40 | 0x400;
/// Room for a burst of route changes while the reader is busy. An overflow is
/// recoverable (it is reported as [`KernelEvent::Lost`]), just less precise.
const RECEIVE_BUFFER: libc::c_int = 4 * 1024 * 1024;
/// Larger than any notification the kernel builds for these groups.
const DATAGRAM: usize = 64 * 1024;
/// Datagrams handled per [`KernelMonitor::read`], so a flood cannot hold its caller.
const MAX_DATAGRAMS: usize = 256;

/// One change in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelEvent {
    /// An interface appeared, vanished, was renamed or moved to another master, or
    /// went up or down (administratively or by carrier).
    Link,
    /// An address was added, removed or changed; for IPv6 also the end of duplicate
    /// address detection.
    Address,
    /// A route was added, replaced or removed, by anyone (this daemon included).
    Route(RouteChange),
    /// Notifications were lost. Any of the above may have happened.
    Lost,
}

/// A route the kernel announced as changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteChange {
    /// Whether the route is gone. Otherwise it was added or replaced another.
    pub removed: bool,
    /// The kernel table it is in.
    pub table: u32,
    /// Its destination.
    pub prefix: Prefix,
    /// The protocol it is tagged with, if that is one wren installs routes under.
    pub protocol: Option<Protocol>,
    /// The complete route, if it is tagged as ours and can be represented.
    pub route: Option<Route>,
    /// Whether it leads to an interface directly, so that a gateway can resolve
    /// through it.
    pub on_link: bool,
}

/// The part of a link's state that decides which routes it can carry. The kernel
/// also announces statistics, MTU, bridge port and many other changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinkState {
    flags: u32,
    name: Vec<u8>,
    master: Vec<u8>,
}

impl LinkState {
    /// Whether the link can carry traffic: administratively up, and with a carrier.
    fn is_up(&self) -> bool {
        const UP: u32 = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
        self.flags & UP == UP
    }
}

/// A network interface as [`KernelMonitor::take_links`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Its index. One that is deleted and created again gets another.
    pub index: u32,
    /// Its name.
    pub name: String,
    /// Whether it can carry traffic: administratively up, and with a carrier.
    pub up: bool,
    /// Whether it went down since the last report, however briefly.
    pub dropped: bool,
}

/// The links the kernel has. The first listing and every one after a loss is requested
/// (a dump); notifications keep it up to date.
#[derive(Debug, Default)]
struct LinkTable {
    known: HashMap<i32, LinkState>,
    /// Links that went down since the last report.
    dropped: HashSet<i32>,
    /// The sequence number of the last dump requested.
    sequence: u32,
    /// Whether that dump has ended.
    complete: bool,
    /// Whether another dump has to be requested.
    stale: bool,
    /// Whether anything changed since the last report.
    changed: bool,
}

impl LinkTable {
    fn set(&mut self, index: i32, state: LinkState) {
        if self.known.get(&index).is_some_and(LinkState::is_up) && !state.is_up() {
            self.dropped.insert(index);
        }
        self.known.insert(index, state);
        self.changed = true;
    }

    /// A dump ended, or was refused with the error `errno`.
    fn dump_ended(&mut self, sequence: u32, errno: i32) {
        if self.complete {
            return;
        }
        if sequence != self.sequence {
            // One from before the loss, which kept the kernel from starting ours.
            self.stale = true;
        } else if errno == 0 {
            self.complete = true;
            self.changed = true;
        }
    }
}

/// A subscription to the kernel's link, address and route changes.
#[derive(Debug)]
pub struct KernelMonitor {
    fd: OwnedFd,
    buffer: Vec<u8>,
    links: LinkTable,
    /// Changes that happened while the links were listed at the start.
    early: Vec<KernelEvent>,
}

impl KernelMonitor {
    /// Subscribe. Changes from this moment on are queued in the socket.
    pub fn open() -> Result<Self, FibError> {
        let failed = |what: &str| FibError::new(format!("{what}: {}", io::Error::last_os_error()));
        // SAFETY: a plain socket(2) call; the returned fd is checked.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(failed("opening netlink monitor socket"));
        }
        // SAFETY: a fresh descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // The forced size needs CAP_NET_ADMIN in the initial namespace; without it
        // the plain option takes what net.core.rmem_max allows. Either may fail: the
        // default buffer works too.
        for option in [libc::SO_RCVBUF, libc::SO_RCVBUFFORCE] {
            // SAFETY: a c_int option value that outlives the call.
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    (&RECEIVE_BUFFER as *const libc::c_int).cast(),
                    mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
        // SAFETY: all-zero is a valid sockaddr_nl (the kernel assigns the port id).
        let mut address: libc::sockaddr_nl = unsafe { mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as u16;
        address.nl_groups = GROUPS;
        // SAFETY: a valid sockaddr_nl and its exact length.
        let bound = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        if bound < 0 {
            return Err(failed("subscribing to kernel changes"));
        }
        let mut monitor = Self {
            fd,
            buffer: vec![0; DATAGRAM],
            links: LinkTable::default(),
            early: Vec::new(),
        };
        // The answer is there at once. If not, it is read along with the changes.
        let failed = |error| FibError::new(format!("listing the links: {error}"));
        monitor.request_links().map_err(failed)?;
        while !monitor.links.complete {
            match monitor.read() {
                Ok(events) => monitor.early.extend(events),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(failed(error)),
            }
        }
        Ok(monitor)
    }

    /// All links, if any changed since the last call. `None` also as long as they are not
    /// known completely, after changes were lost.
    pub fn take_links(&mut self) -> Option<Vec<Link>> {
        if !self.links.complete || !mem::take(&mut self.links.changed) {
            return None;
        }
        let dropped = mem::take(&mut self.links.dropped);
        let links = self.links.known.iter().map(|(index, state)| Link {
            index: *index as u32,
            name: String::from_utf8_lossy(state.name.strip_suffix(&[0]).unwrap_or(&state.name))
                .into_owned(),
            up: state.is_up(),
            dropped: dropped.contains(index),
        });
        Some(links.collect())
    }

    /// The changes seen by [`Self::open`] already. Nothing else announces that there are any.
    pub fn take_early(&mut self) -> Vec<KernelEvent> {
        mem::take(&mut self.early)
    }

    /// Ask for all links, forgetting those known.
    fn request_links(&mut self) -> io::Result<()> {
        self.links = LinkTable {
            sequence: self.links.sequence.wrapping_add(1),
            ..LinkTable::default()
        };
        let mut request = [0u8; NLMSGHDR_LEN + IFINFOMSG_LEN];
        let length = request.len() as u32;
        request[0..4].copy_from_slice(&length.to_ne_bytes());
        request[4..6].copy_from_slice(&RTM_GETLINK.to_ne_bytes());
        request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        request[8..12].copy_from_slice(&self.links.sequence.to_ne_bytes());
        // SAFETY: the request is readable for its length; an unconnected netlink socket
        // sends to the kernel.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Take the queued changes. `WouldBlock` means there are none; any other error
    /// means the subscription is unusable and has to be opened again.
    pub fn read(&mut self) -> io::Result<Vec<KernelEvent>> {
        let mut events = Vec::new();
        for received in 0..MAX_DATAGRAMS {
            match self.receive() {
                Ok(Some(length)) => {
                    let datagram = &self.buffer[..length];
                    decode(datagram, &mut self.links, &mut events);
                    if self.links.stale {
                        self.request_links()?;
                    }
                }
                // Not from the kernel.
                Ok(None) => {}
                Err(error) => match error.raw_os_error() {
                    Some(libc::EINTR) => {}
                    // The socket stays usable: what no longer fitted is gone, the
                    // rest is still queued. The link states may be outdated.
                    Some(libc::ENOBUFS) => {
                        self.request_links()?;
                        events.push(KernelEvent::Lost);
                    }
                    _ if error.kind() == io::ErrorKind::WouldBlock && received > 0 => break,
                    _ => return Err(error),
                },
            }
        }
        Ok(events)
    }

    /// Receive one datagram into the buffer; `None` if the kernel did not send it.
    fn receive(&mut self) -> io::Result<Option<usize>> {
        // SAFETY: all-zero is a valid sockaddr_nl.
        let mut sender: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut sender_length = mem::size_of_val(&sender) as libc::socklen_t;
        // SAFETY: buffer and sender are writable for the lengths passed. MSG_TRUNC
        // makes the call return the datagram's full length.
        let length = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                self.buffer.as_mut_ptr().cast(),
                self.buffer.len(),
                libc::MSG_TRUNC,
                (&mut sender as *mut libc::sockaddr_nl).cast(),
                &mut sender_length,
            )
        };
        if length < 0 {
            return Err(io::Error::last_os_error());
        }
        if sender.nl_pid != 0 {
            return Ok(None);
        }
        // A cut-off datagram fails to decode, which reports it as lost.
        Ok(Some((length as usize).min(self.buffer.len())))
    }
}

impl AsRawFd for KernelMonitor {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// Decode one datagram, appending what it announces to `events`.
fn decode(mut bytes: &[u8], links: &mut LinkTable, events: &mut Vec<KernelEvent>) {
    while !bytes.is_empty() {
        let length = bytes.get(..4).map_or(0, |raw| {
            u32::from_ne_bytes(raw.try_into().unwrap()) as usize
        });
        if length < NLMSGHDR_LEN || length > bytes.len() {
            events.push(KernelEvent::Lost);
            return;
        }
        let message = &bytes[..length];
        let event = match u16::from_ne_bytes(message[4..6].try_into().unwrap()) {
            kind @ (RTM_NEWLINK | RTM_DELLINK) => link_event(message, kind == RTM_DELLINK, links),
            RTM_NEWADDR | RTM_DELADDR => Some(KernelEvent::Address),
            kind @ (RTM_NEWROUTE | RTM_DELROUTE) => route_event(message, kind == RTM_DELROUTE),
            kind @ (NLMSG_DONE | NLMSG_ERROR) => {
                let word = |at: usize| Some(message.get(at..at + 4)?.try_into().unwrap());
                let sequence = word(8).map_or(0, u32::from_ne_bytes);
                let failed = kind == NLMSG_ERROR;
                let errno = word(NLMSGHDR_LEN).map_or(0, i32::from_ne_bytes);
                links.dump_ended(sequence, if failed { errno } else { 0 });
                None
            }
            _ => None,
        };
        // Repeats carry no information; a bulk change would only make the list long.
        if let Some(event) = event.filter(|event| events.last() != Some(event)) {
            events.push(event);
        }
        bytes = &bytes[align4(length).min(bytes.len())..];
    }
}

/// The attributes of a notification, or `None` if they are malformed. More lenient
/// than the inventory parser on purpose: links carry nested attributes this module
/// does not know, and nothing is deleted on the strength of an event.
fn attributes(mut bytes: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut found = Vec::new();
    while bytes.len() >= 4 {
        let length = u16::from_ne_bytes([bytes[0], bytes[1]]) as usize;
        if length < 4 || length > bytes.len() {
            return None;
        }
        let kind = u16::from_ne_bytes([bytes[2], bytes[3]]) & NLA_TYPE_MASK;
        found.push((kind, &bytes[4..length]));
        bytes = &bytes[align4(length).min(bytes.len())..];
    }
    Some(found)
}

/// Whether a link message says anything new about which routes the link can carry.
fn link_event(message: &[u8], removed: bool, links: &mut LinkTable) -> Option<KernelEvent> {
    let Some(header) = message.get(NLMSGHDR_LEN..NLMSGHDR_LEN + IFINFOMSG_LEN) else {
        return Some(KernelEvent::Lost);
    };
    // A bridge announces its ports in its own format, with the port's name but for
    // reasons of its own (learning, STP). The port's own message follows separately.
    if header[0] != libc::AF_UNSPEC as u8 {
        return None;
    }
    let index = i32::from_ne_bytes(header[4..8].try_into().unwrap());
    if removed {
        links.known.remove(&index);
        links.changed = true;
        return Some(KernelEvent::Link);
    }
    let Some(found) = attributes(&message[NLMSGHDR_LEN + IFINFOMSG_LEN..]) else {
        return Some(KernelEvent::Lost);
    };
    let value = |wanted: u16| {
        found
            .iter()
            .find(|(kind, _)| *kind == wanted)
            .map(|(_, value)| value.to_vec())
            .unwrap_or_default()
    };
    let relevant = (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_LOWER_UP) as u32;
    let state = LinkState {
        flags: u32::from_ne_bytes(header[8..12].try_into().unwrap()) & relevant,
        name: value(IFLA_IFNAME),
        master: value(IFLA_MASTER),
    };
    let known = links.known.get(&index);
    if u16::from_ne_bytes([message[6], message[7]]) & NLM_F_MULTI != 0 {
        // A listing is no change, and a notification since its start is newer.
        if known.is_none() {
            links.set(index, state);
        }
        return None;
    }
    if known == Some(&state) {
        return None;
    }
    links.set(index, state);
    Some(KernelEvent::Link)
}

fn route_event(message: &[u8], removed: bool) -> Option<KernelEvent> {
    let Some(header) = message.get(NLMSGHDR_LEN..NLMSGHDR_LEN + RTMSG_LEN) else {
        return Some(KernelEvent::Lost);
    };
    let family = header[0];
    let flags = u32::from_ne_bytes(header[8..12].try_into().unwrap());
    // Local, broadcast and multicast entries follow an address, which is announced
    // itself, and never carry a gateway.
    if !matches!(family as i32, libc::AF_INET | libc::AF_INET6)
        || !matches!(header[7], RTN_UNICAST | RTN_BLACKHOLE)
        || flags & RTM_F_CLONED != 0
    {
        return None;
    }
    let Some(found) = attributes(&message[NLMSGHDR_LEN + RTMSG_LEN..]) else {
        return Some(KernelEvent::Lost);
    };
    let value = |wanted: u16| {
        found
            .iter()
            .find(|(kind, _)| *kind == wanted)
            .map(|(_, value)| *value)
    };
    let prefix = ip_from_octets(family, value(RTA_DST))
        .and_then(|address| Prefix::new(address, header[1]).ok());
    let Some(prefix) = prefix else {
        return Some(KernelEvent::Lost);
    };
    let table = value(RTA_TABLE)
        .and_then(|raw| raw.try_into().ok())
        .map_or(header[4] as u32, u32::from_ne_bytes);
    let protocol = owned_protocol(header[5]);
    Some(KernelEvent::Route(RouteChange {
        removed,
        table,
        prefix,
        protocol,
        route: protocol.and_then(|_| parse_owned_route(message).ok().flatten()),
        on_link: header[7] == RTN_UNICAST
            && [RTA_GATEWAY, RTA_VIA, RTA_MULTIPATH]
                .iter()
                .all(|kind| value(*kind).is_none()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_route_msg, push_attr};
    use wren_core::NextHop;

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((NLMSGHDR_LEN + body.len()) as u32).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&[0; 10]);
        bytes.extend_from_slice(body);
        bytes.resize(align4(bytes.len()), 0);
        bytes
    }

    fn link(family: u8, index: i32, flags: i32, name: &str, extra: &[(u16, &[u8])]) -> Vec<u8> {
        let mut body = vec![family, 0, 0, 0];
        body.extend_from_slice(&index.to_ne_bytes());
        body.extend_from_slice(&(flags as u32).to_ne_bytes());
        body.extend_from_slice(&[0; 4]);
        push_attr(&mut body, IFLA_IFNAME, name.as_bytes());
        for (kind, value) in extra {
            push_attr(&mut body, *kind, value);
        }
        message(RTM_NEWLINK, &body)
    }

    fn decoded(bytes: &[u8], links: &mut LinkTable) -> Vec<KernelEvent> {
        let mut events = Vec::new();
        decode(bytes, links, &mut events);
        events
    }

    const UP: i32 = libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_LOWER_UP;

    #[test]
    fn a_link_is_reported_when_its_state_changes_and_not_when_it_repeats() {
        let mut links = LinkTable::default();
        let up = link(0, 7, UP, "wan0", &[]);
        assert_eq!(decoded(&up, &mut links), vec![KernelEvent::Link]);
        // The same state again: statistics, MTU, promiscuity, …
        assert_eq!(decoded(&up, &mut links), vec![]);
        let promiscuous = link(0, 7, UP | libc::IFF_PROMISC, "wan0", &[(4, &[0, 5, 0, 0])]);
        assert_eq!(decoded(&promiscuous, &mut links), vec![]);
        // Carrier loss, administrative down, rename and a new master all count.
        for changed in [
            link(0, 7, libc::IFF_UP, "wan0", &[]),
            link(0, 7, 0, "wan0", &[]),
            link(0, 7, 0, "wan1", &[]),
            link(0, 7, 0, "wan1", &[(IFLA_MASTER, &[9, 0, 0, 0])]),
        ] {
            assert_eq!(decoded(&changed, &mut links), vec![KernelEvent::Link]);
        }
        // The bridge's own report about its port is not a link change.
        let port = link(libc::AF_BRIDGE as u8, 7, UP, "wan1", &[]);
        assert_eq!(decoded(&port, &mut links), vec![]);
    }

    #[test]
    fn a_deleted_link_is_forgotten_so_its_return_is_reported() {
        let mut links = LinkTable::default();
        let up = link(0, 7, UP, "wan0", &[]);
        decoded(&up, &mut links);
        let mut gone = up.clone();
        gone[4..6].copy_from_slice(&RTM_DELLINK.to_ne_bytes());
        assert_eq!(decoded(&gone, &mut links), vec![KernelEvent::Link]);
        assert!(links.known.is_empty());
        assert_eq!(decoded(&up, &mut links), vec![KernelEvent::Link]);
    }

    /// `bytes` as part of the dump number `sequence`.
    fn dumped(mut bytes: Vec<u8>, sequence: u32) -> Vec<u8> {
        bytes[6..8].copy_from_slice(&NLM_F_MULTI.to_ne_bytes());
        bytes[8..12].copy_from_slice(&sequence.to_ne_bytes());
        bytes
    }

    #[test]
    fn a_listing_fills_the_table_without_events_and_yields_to_notifications() {
        let mut links = LinkTable::default();
        let listed = dumped(link(0, 7, UP, "wan0", &[]), 0);
        assert_eq!(decoded(&listed, &mut links), vec![]);
        assert!(links.known[&7].is_up() && !links.complete);
        // Known from the listing, so this is no change.
        assert_eq!(decoded(&link(0, 7, UP, "wan0", &[]), &mut links), vec![]);
        // Down since the listing began: the listing is older.
        let down = link(0, 7, libc::IFF_UP, "wan0", &[]);
        assert_eq!(decoded(&down, &mut links), vec![KernelEvent::Link]);
        decoded(&listed, &mut links);
        assert!(!links.known[&7].is_up());

        decoded(&dumped(message(NLMSG_DONE, &[0; 4]), 9), &mut links);
        assert!(!links.complete && links.stale, "another listing's end");
        decoded(&dumped(message(NLMSG_DONE, &[0; 4]), 0), &mut links);
        assert!(links.complete);
    }

    #[test]
    fn a_refused_listing_is_not_complete() {
        let mut links = LinkTable::default();
        let refused = message(NLMSG_ERROR, &(-libc::EBUSY).to_ne_bytes());
        decoded(&refused, &mut links);
        assert!(!links.complete);
    }

    /// Needs no privileges.
    #[test]
    fn the_links_are_known_from_the_start() {
        let mut monitor = KernelMonitor::open().unwrap();
        let links = monitor.take_links().expect("complete");
        let lo = links.iter().find(|link| link.name == "lo").unwrap();
        assert_eq!(Some(lo.index), crate::interface_index("lo").unwrap());
        assert_eq!(monitor.take_links(), None, "nothing changed");
    }

    #[test]
    fn a_short_drop_is_not_missed() {
        let mut links = LinkTable::default();
        for flags in [UP, libc::IFF_UP, UP] {
            decoded(&link(0, 7, flags, "wan0", &[]), &mut links);
        }
        assert!(links.known[&7].is_up() && links.dropped.contains(&7));
    }

    fn notified(kind: u16, route: &Route) -> KernelEvent {
        let request = build_route_msg(kind, 0, 1, &route.prefix, route.table, Some(route))
            .unwrap()
            .bytes;
        let mut events = decoded(&request, &mut LinkTable::default());
        assert_eq!(events.len(), 1);
        events.remove(0)
    }

    #[test]
    fn routes_of_both_families_and_any_table_are_decoded() {
        for (prefix, gateway, table) in [
            ("0.0.0.0/0", "192.0.2.1", 254),
            ("::/0", "2001:db8::1", 254),
            ("198.51.100.0/24", "192.0.2.1", 100),
            ("2001:db8:1::/48", "2001:db8::1", 70_000),
        ] {
            let route = Route::new(
                prefix.parse().unwrap(),
                Protocol::Ospf,
                vec![NextHop::via(gateway.parse().unwrap())],
                20,
            )
            .with_table(table);
            for (kind, removed) in [(RTM_NEWROUTE, false), (RTM_DELROUTE, true)] {
                assert_eq!(
                    notified(kind, &route),
                    KernelEvent::Route(RouteChange {
                        removed,
                        table,
                        prefix: route.prefix,
                        protocol: Some(Protocol::Ospf),
                        route: Some(route.clone()),
                        on_link: false,
                    })
                );
            }
        }
    }

    /// A connected route as the kernel announces it: `proto kernel`, link scope.
    #[test]
    fn a_connected_route_is_on_link_and_foreign() {
        let mut body = vec![libc::AF_INET as u8, 24, 0, 0, 254, 2, 253, RTN_UNICAST];
        body.extend_from_slice(&[0; 4]);
        push_attr(&mut body, RTA_DST, &[192, 0, 2, 0]);
        push_attr(&mut body, crate::RTA_OIF, &7u32.to_ne_bytes());
        let events = decoded(&message(RTM_NEWROUTE, &body), &mut LinkTable::default());
        assert_eq!(
            events,
            vec![KernelEvent::Route(RouteChange {
                removed: false,
                table: 254,
                prefix: "192.0.2.0/24".parse().unwrap(),
                protocol: None,
                route: None,
                on_link: true,
            })]
        );
        // The local entry of the same address says nothing new.
        body[7] = 2;
        assert_eq!(
            decoded(&message(RTM_NEWROUTE, &body), &mut LinkTable::default()),
            vec![]
        );
    }

    /// An owned route on an interface that no longer exists cannot be represented,
    /// but its removal must still be reported.
    #[test]
    fn an_unrepresentable_owned_route_is_still_reported() {
        let mut body = vec![libc::AF_INET as u8, 0, 0, 0, 254, 4, 0, RTN_UNICAST];
        body.extend_from_slice(&[0; 4]);
        push_attr(&mut body, RTA_GATEWAY, &[192, 0, 2, 1]);
        push_attr(&mut body, crate::RTA_OIF, &i32::MAX.to_ne_bytes());
        let events = decoded(&message(RTM_DELROUTE, &body), &mut LinkTable::default());
        let [KernelEvent::Route(change)] = events.as_slice() else {
            panic!("{events:?}");
        };
        assert!(change.removed && change.route.is_none());
        assert_eq!(change.protocol, Some(Protocol::Static));
        assert_eq!(change.prefix, "0.0.0.0/0".parse().unwrap());
    }

    #[test]
    fn a_datagram_carries_several_messages_and_a_broken_one_counts_as_lost() {
        let mut links = LinkTable::default();
        let mut datagram = link(0, 7, UP, "wan0", &[]);
        datagram.extend(message(RTM_NEWADDR, &[0; 8]));
        datagram.extend(message(RTM_DELADDR, &[0; 8]));
        let intact = datagram.len();
        datagram.extend(link(0, 8, UP, "wan1", &[]));
        assert_eq!(
            decoded(&datagram, &mut links),
            vec![KernelEvent::Link, KernelEvent::Address, KernelEvent::Link]
        );
        links.known.clear();
        assert_eq!(
            decoded(&datagram[..intact + 20], &mut links),
            vec![KernelEvent::Link, KernelEvent::Address, KernelEvent::Lost]
        );
        // Never a panic, whatever the kernel (or a truncation) leaves behind.
        for length in 0..datagram.len() {
            decoded(&datagram[..length], &mut LinkTable::default());
        }
    }

    /// A socket that overflows says so once and keeps working.
    #[test]
    #[ignore = "needs a disposable network namespace; run scripts/netlink-kernel-smoke.sh"]
    fn an_overflowed_subscription_reports_the_loss_and_goes_on() {
        let mut monitor = KernelMonitor::open().unwrap();
        // The smallest buffer the kernel allows.
        let size: libc::c_int = 1;
        // SAFETY: a c_int option value that outlives the call.
        let set = unsafe {
            libc::setsockopt(
                monitor.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0);
        let address = "203.0.113.77".parse().unwrap();
        for _ in 0..50 {
            crate::add_address("lo", address, 32).unwrap();
            crate::del_address("lo", address, 32).unwrap();
        }
        let mut seen = Vec::new();
        loop {
            match monitor.read() {
                Ok(events) => seen.extend(events),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{error}"),
            }
        }
        assert!(seen.contains(&KernelEvent::Lost), "{seen:?}");
        crate::add_address("lo", address, 32).unwrap();
        assert!(monitor.read().unwrap().contains(&KernelEvent::Address));
        crate::del_address("lo", address, 32).unwrap();
    }
}
