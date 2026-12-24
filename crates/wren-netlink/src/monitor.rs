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
//! It also keeps a table of all links and addresses for those who have to act on them: see
//! [`KernelMonitor::take_links`] and [`KernelMonitor::take_addresses`]. It is complete from
//! the start, unless the kernel is too busy to list them within [`FIRST_LISTING`].

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use wren_core::{FibError, Prefix, Protocol, Route};

use crate::addresses::{Address, AddressTable, IFADDRMSG_LEN, RTM_GETADDR};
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
/// Set on a dump during which something changed: it may be incomplete.
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const IFINFOMSG_LEN: usize = 16;
const IFLA_IFNAME: u16 = 3;
const IFLA_MASTER: u16 = 10;
const IFLA_CARRIER_DOWN_COUNT: u16 = 48;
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
/// How long one [`KernelMonitor::read`] may take. The caller has others to serve.
const READING: Duration = Duration::from_millis(5);
/// Listings of the links and addresses that may fail one after the other before there is a
/// pause. On a host that creates and deletes links all the time each one may. Also how many
/// disturbed ones in a row have to lack something for it to be gone.
const LISTINGS: u32 = 3;
/// How long [`KernelMonitor::open`] waits for the first listing. Usually it takes a few
/// milliseconds, but each link another program changes meanwhile holds it up.
pub const FIRST_LISTING: Duration = Duration::from_secs(1);
/// The longest pause between two listings.
const MAX_PAUSE: Duration = Duration::from_secs(30);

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
    /// How often it lost its carrier so far. The kernel announces a loss that is over
    /// quickly as one change, and none at all if the notification is lost.
    carrier_losses: Option<u32>,
}

impl LinkState {
    /// Whether the link went down between `self`, the earlier state, and `now`.
    fn dropped_until(&self, now: &Self) -> bool {
        self.is_up() && (!now.is_up() || self.carrier_losses != now.carrier_losses)
    }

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
    /// Whether it is a loopback.
    pub loopback: bool,
}

/// The links the kernel has. The first listing and every one after a loss is requested
/// (a dump); notifications keep it up to date. What is known stays in use until a listing
/// corrects it.
///
/// The addresses are part of each listing. They have a dump of their own, which follows
/// that of the links: a socket has one at a time.
#[derive(Debug, Default)]
struct LinkTable {
    addresses: AddressTable,
    /// Whether the dump of the addresses has to be requested, that of the links being over.
    addresses_next: bool,
    /// Whether the dump under way is that of the addresses.
    lists_addresses: bool,
    known: HashMap<i32, LinkState>,
    /// Links that a notification or the listing told about since that listing began.
    confirmed: HashSet<i32>,
    /// How many disturbed listings in a row lacked a link.
    missing: HashMap<i32, u32>,
    /// Links that went down since the last report.
    dropped: HashSet<i32>,
    /// The sequence number of the last dump requested.
    sequence: u32,
    /// Whether the listing has ended, and nothing was missing.
    complete: bool,
    /// When to request the next one, if one is needed.
    due: Option<Instant>,
    /// How many failed since the last complete one.
    failures: u32,
    /// Whether one was complete ever, or several together are as good as that.
    listed: bool,
    /// Whether something changed during the listing, so that some may be missing.
    interrupted: bool,
    /// Why the kernel refuses to list them.
    refused: Option<i32>,
    /// Links that are new, not as they were or gone since the last report.
    changed: HashSet<i32>,
}

impl LinkTable {
    /// Take over what a notification or a listing says about a link: whether that is new.
    fn set(&mut self, index: i32, state: LinkState) -> bool {
        self.confirm(index);
        let known = self.known.get(&index);
        if known == Some(&state) {
            return false;
        }
        if known.is_some_and(|known| known.dropped_until(&state)) {
            self.dropped.insert(index);
        }
        self.known.insert(index, state);
        self.changed.insert(index);
        true
    }

    fn remove(&mut self, index: i32) {
        self.addresses.remove_interface(index as u32);
        self.confirm(index);
        if self.known.remove(&index).is_some() {
            self.changed.insert(index);
        }
    }

    fn confirm(&mut self, index: i32) {
        if !self.complete {
            self.confirmed.insert(index);
            self.missing.remove(&index);
        }
    }

    /// Another listing begins; returns the number of its first dump, that of the links.
    fn list_again(&mut self) -> u32 {
        self.complete = false;
        self.interrupted = false;
        self.due = None;
        self.confirmed.clear();
        self.addresses.listing_begins();
        self.addresses_next = false;
        self.lists_addresses = false;
        self.next_dump()
    }

    /// The dump of the addresses begins; returns its number.
    fn list_addresses(&mut self) -> u32 {
        self.addresses_next = false;
        self.lists_addresses = true;
        self.next_dump()
    }

    fn next_dump(&mut self) -> u32 {
        self.sequence = self.sequence.wrapping_add(1);
        self.sequence
    }

    /// Notifications were lost. A listing under way has failed with that: it starts again,
    /// as nobody knows whether it has what they said.
    fn notifications_lost(&mut self) {
        if !self.complete && self.due.is_none() {
            self.failures = self.failures.saturating_add(1);
        }
        self.due = Some(Instant::now());
    }

    /// The listing failed. The next follows at once, or after a pause if several did.
    fn listing_failed(&mut self) {
        // Otherwise that was counted when notifications were lost.
        if self.due.is_none() {
            self.failures = self.failures.saturating_add(1);
        }
        self.due = Some(Instant::now() + pause_after(self.failures));
    }

    /// When there is something to request.
    fn next_request(&self) -> Option<Instant> {
        self.due.or_else(|| self.addresses_next.then(Instant::now))
    }

    /// A dump ended, with the error `errno` if it is not 0.
    fn dump_ended(&mut self, sequence: u32, errno: i32) {
        if self.complete || sequence != self.sequence {
            return;
        }
        if errno != 0 {
            self.refused = Some(errno);
        } else if !self.lists_addresses {
            self.addresses_next = true;
        } else if self.interrupted {
            // It may lack some that are there, but hardly the same ones each time.
            self.addresses.listing_disturbed();
            let known = self.known.keys().copied();
            for index in missing_again(&mut self.missing, known, &self.confirmed) {
                self.known.remove(&index);
                self.changed.insert(index);
            }
            self.listing_failed();
            self.listed |= self.failures >= LISTINGS;
        } else {
            self.addresses.listing_ends();
            // What it did not contain is gone.
            let confirmed = mem::take(&mut self.confirmed);
            let gone = self.known.keys().filter(|index| !confirmed.contains(index));
            self.changed.extend(gone);
            self.known.retain(|index, _| confirmed.contains(index));
            self.missing.clear();
            self.complete = true;
            self.listed = true;
            // Not if another has to follow because notifications were lost.
            if self.due.is_none() {
                self.failures = 0;
            }
        }
    }

    /// The dump number `sequence` was not started, because of the error `errno`.
    fn dump_refused(&mut self, sequence: u32, errno: i32) {
        if self.complete || sequence != self.sequence || errno == 0 {
            return;
        }
        if errno == -libc::EBUSY {
            // One from before is still under way.
            self.listing_failed();
        } else {
            self.refused = Some(errno);
        }
    }
}

/// A disturbed listing did not contain what is `known` but not `confirmed`: count that in
/// `missing`, and return what so many in a row lacked that it is gone.
pub(crate) fn missing_again<K: Copy + Eq + Hash>(
    missing: &mut HashMap<K, u32>,
    known: impl Iterator<Item = K>,
    confirmed: &HashSet<K>,
) -> Vec<K> {
    let before = mem::take(missing);
    let mut gone = Vec::new();
    for key in known.filter(|key| !confirmed.contains(key)) {
        let times = before.get(&key).map_or(1, |times| times + 1);
        if times < LISTINGS {
            missing.insert(key, times);
        } else {
            gone.push(key);
        }
    }
    gone
}

/// How long to wait with the next listing after `failures` in a row.
fn pause_after(failures: u32) -> Duration {
    match failures.checked_sub(LISTINGS) {
        None => Duration::ZERO,
        Some(more) => Duration::from_secs(1 << more.min(5)).min(MAX_PAUSE),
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
    /// Subscribe. Changes from this moment on are queued in the socket. If the links and
    /// addresses can't be listed within [`FIRST_LISTING`], the rest of them follows with the
    /// changes.
    pub fn open() -> Result<Self, FibError> {
        Self::open_within(FIRST_LISTING)
    }

    fn open_within(first_listing: Duration) -> Result<Self, FibError> {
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
        let failed = |error| FibError::new(format!("listing the links and addresses: {error}"));
        let limit = Instant::now() + first_listing;
        monitor.links.due = Some(Instant::now());
        while !monitor.links.listed && Instant::now() < limit {
            match monitor.read_until(Some(limit)) {
                Ok(events) => monitor.early.extend(events),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(failed(error)),
            }
        }
        Ok(monitor)
    }

    /// The links that changed since the last call, by index, `None` for one that is gone;
    /// at first all there are. After changes were lost, they may be late until
    /// [`Self::knows_all_links`].
    pub fn take_links(&mut self) -> Vec<(u32, Option<Link>)> {
        let dropped = mem::take(&mut self.links.dropped);
        let changed = mem::take(&mut self.links.changed).into_iter();
        let link = |index: i32| {
            let state = self.links.known.get(&index)?;
            let name = state.name.strip_suffix(&[0]).unwrap_or(&state.name);
            Some(Link {
                index: index as u32,
                name: String::from_utf8_lossy(name).into_owned(),
                up: state.is_up(),
                dropped: dropped.contains(&index),
                loopback: state.flags & libc::IFF_LOOPBACK as u32 != 0,
            })
        };
        changed.map(|index| (index as u32, link(index))).collect()
    }

    /// The interfaces whose addresses changed since the last call, by index, each with all
    /// it has: those that were there first come first. At first all there are, and `None` as
    /// long as they were not listed: some that are known by then are not all. After changes
    /// were lost, they may be late like the links.
    pub fn take_addresses(&mut self) -> Option<Vec<(u32, Vec<Address>)>> {
        let listed = self.links.listed;
        listed.then(|| self.links.addresses.take_changed())
    }

    /// Whether links and addresses were listed completely since changes were last lost.
    pub fn knows_all_links(&self) -> bool {
        self.links.complete && self.links.due.is_none()
    }

    /// Whether several listings in a row failed since then, because something changed or
    /// notifications were lost during each.
    pub fn listings_fail(&self) -> bool {
        self.links.failures >= LISTINGS
    }

    /// When to call [`Self::read`] even if there is nothing to read: it lists the links
    /// again then, after they changed too often to be listed, or goes on with a listing.
    pub fn next_listing(&self) -> Option<Instant> {
        self.links.next_request()
    }

    /// The changes seen by [`Self::open`] already. Nothing else announces that there are any.
    pub fn take_early(&mut self) -> Vec<KernelEvent> {
        mem::take(&mut self.early)
    }

    /// Ask for all links or addresses if that is due. Returns whether it was. Only when the
    /// queue is empty: what is still in it is older than the answer, and after a loss the
    /// kernel drops further changes, without saying so again, until everything has been read.
    fn request_what_is_due(&mut self) -> io::Result<bool> {
        let (kind, body, sequence) = if self.links.due.is_some_and(|due| due <= Instant::now()) {
            (RTM_GETLINK, IFINFOMSG_LEN, self.links.list_again())
        } else if self.links.addresses_next {
            (RTM_GETADDR, IFADDRMSG_LEN, self.links.list_addresses())
        } else {
            return Ok(false);
        };
        let mut request = vec![0u8; NLMSGHDR_LEN + body];
        let length = request.len() as u32;
        request[0..4].copy_from_slice(&length.to_ne_bytes());
        request[4..6].copy_from_slice(&kind.to_ne_bytes());
        request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        request[8..12].copy_from_slice(&sequence.to_ne_bytes());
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
        Ok(true)
    }

    /// Take the queued changes. `WouldBlock` means there are none; any other error
    /// means the subscription is unusable and has to be opened again. If there are too many
    /// to take them within a few milliseconds, the rest is left for the next call.
    pub fn read(&mut self) -> io::Result<Vec<KernelEvent>> {
        self.read_until(Some(Instant::now() + READING))
    }

    /// [`Self::read`], but what is still queued at `limit` stays there.
    fn read_until(&mut self, limit: Option<Instant>) -> io::Result<Vec<KernelEvent>> {
        let mut events = Vec::new();
        for received in 0..MAX_DATAGRAMS {
            if limit.is_some_and(|limit| Instant::now() >= limit) {
                break;
            }
            match self.receive() {
                Ok(Some(length)) => {
                    let datagram = &self.buffer[..length];
                    decode(datagram, &mut self.links, &mut events);
                    if let Some(errno) = self.links.refused {
                        return Err(io::Error::from_raw_os_error(-errno));
                    }
                }
                // Not from the kernel.
                Ok(None) => {}
                Err(error) => match error.raw_os_error() {
                    Some(libc::EINTR) => {}
                    // The socket stays usable: what no longer fitted is gone, the
                    // rest is still queued. The link states may be outdated.
                    Some(libc::ENOBUFS) => {
                        self.links.notifications_lost();
                        events.push(KernelEvent::Lost);
                    }
                    _ if error.kind() == io::ErrorKind::WouldBlock
                        && self.request_what_is_due()? => {}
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
        links.interrupted |= message[6..8] == (NLM_F_MULTI | NLM_F_DUMP_INTR).to_ne_bytes();
        let event = match u16::from_ne_bytes(message[4..6].try_into().unwrap()) {
            kind @ (RTM_NEWLINK | RTM_DELLINK) => link_event(message, kind == RTM_DELLINK, links),
            kind @ (RTM_NEWADDR | RTM_DELADDR) => {
                let listed = is_multi(message);
                let body = &message[NLMSGHDR_LEN..];
                let removed = kind == RTM_DELADDR;
                match links.addresses.take_over(body, removed, listed) {
                    None => Some(KernelEvent::Lost),
                    Some(()) => (!listed).then_some(KernelEvent::Address),
                }
            }
            kind @ (RTM_NEWROUTE | RTM_DELROUTE) => route_event(message, kind == RTM_DELROUTE),
            kind @ (NLMSG_DONE | NLMSG_ERROR) => {
                let word = |at: usize| Some(message.get(at..at + 4)?.try_into().unwrap());
                let sequence = word(8).map_or(0, u32::from_ne_bytes);
                let errno = word(NLMSGHDR_LEN).map_or(0, i32::from_ne_bytes);
                match kind {
                    NLMSG_DONE => links.dump_ended(sequence, errno),
                    _ => links.dump_refused(sequence, errno),
                }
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

/// Whether a message is part of a dump.
fn is_multi(message: &[u8]) -> bool {
    u16::from_ne_bytes([message[6], message[7]]) & NLM_F_MULTI != 0
}

/// The attributes of a notification, or `None` if they are malformed. More lenient
/// than the inventory parser on purpose: links carry nested attributes this module
/// does not know, and nothing is deleted on the strength of an event.
pub(crate) fn attributes(mut bytes: &[u8]) -> Option<Vec<(u16, &[u8])>> {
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
        links.remove(index);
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
    let relevant = libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_LOWER_UP | libc::IFF_LOOPBACK;
    let known = links.known.get(&index);
    let carrier_losses = value(IFLA_CARRIER_DOWN_COUNT).try_into().ok();
    let state = LinkState {
        // Some messages, such as those about wireless events, do not tell.
        carrier_losses: carrier_losses
            .map(u32::from_ne_bytes)
            .or(known.and_then(|known| known.carrier_losses)),
        flags: u32::from_ne_bytes(header[8..12].try_into().unwrap()) & relevant as u32,
        name: value(IFLA_IFNAME),
        master: value(IFLA_MASTER),
    };
    if is_multi(message) {
        // A listing is no change, and a notification since its start is newer.
        if !links.confirmed.contains(&index) {
            links.set(index, state);
        }
        return None;
    }
    links.set(index, state).then_some(KernelEvent::Link)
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
        assert!(!links.complete, "another listing's end");
        end(&mut links);
        assert!(links.complete);
    }

    #[test]
    fn a_listing_that_fails_is_reported_unless_another_is_under_way() {
        for (kind, errno, refused) in [
            (NLMSG_ERROR, libc::EBUSY, None),
            (NLMSG_ERROR, libc::ENOMEM, Some(-libc::ENOMEM)),
            (NLMSG_DONE, libc::EMSGSIZE, Some(-libc::EMSGSIZE)),
        ] {
            let mut links = LinkTable::default();
            decoded(&message(kind, &(-errno).to_ne_bytes()), &mut links);
            assert_eq!((links.complete, links.refused), (false, refused));
        }
    }

    /// A message about the address `ip`/24 of the interface `index`.
    fn address(kind: u16, index: u32, ip: [u8; 4]) -> Vec<u8> {
        let mut body = vec![libc::AF_INET as u8, 24, 0, 0];
        body.extend_from_slice(&index.to_ne_bytes());
        push_attr(&mut body, crate::IFA_LOCAL, &ip);
        message(kind, &body)
    }

    /// Both dumps of a listing end, that of the links and that of the addresses.
    fn end(links: &mut LinkTable) {
        for _ in 0..2 {
            assert!(!links.complete);
            decoded(&dumped(message(NLMSG_DONE, &[0; 4]), links.sequence), links);
            if mem::take(&mut links.addresses_next) {
                links.list_addresses();
            }
        }
    }

    /// A listing of `messages` during which other links changed.
    fn interrupted(messages: &[Vec<u8>], links: &mut LinkTable) {
        for message in messages {
            let mut listed = dumped(message.clone(), links.sequence);
            listed[6..8].copy_from_slice(&(NLM_F_MULTI | NLM_F_DUMP_INTR).to_ne_bytes());
            decoded(&listed, links);
        }
        end(links);
    }

    fn listed(messages: &[Vec<u8>], links: &mut LinkTable) {
        for message in messages {
            decoded(&dumped(message.clone(), links.sequence), links);
        }
        end(links);
    }

    #[test]
    fn listings_during_which_links_change_are_repeated_but_not_without_a_pause() {
        let up = |index, name| link(0, index, UP, name, &[]);
        let mut links = LinkTable::default();
        decoded(&up(7, "wan0"), &mut links);
        decoded(&up(8, "wan1"), &mut links);
        let begin = Instant::now();
        for failures in 1..=LISTINGS {
            assert!(!links.listed);
            links.list_again();
            let others = [up(7, "wan0"), up(8, "wan1")];
            let others = &others[..if failures == 2 { 2 } else { 0 }];
            interrupted(&[others, &[up(9, "wan2")]].concat(), &mut links);
            assert!(!links.complete);
            let paused = links.due.unwrap() >= begin + Duration::from_secs(1);
            assert_eq!(paused, failures == LISTINGS);
        }
        assert!(links.listed, "together they are as good as a complete one");
        // What is known stays in use: from before, from the listings, and what follows.
        decoded(&link(0, 8, libc::IFF_UP, "wan1", &[]), &mut links);
        let mut known: Vec<i32> = links.known.keys().copied().collect();
        known.sort();
        assert_eq!(known, [7, 8, 9]);
        assert_eq!(links.dropped, HashSet::from([8]));

        // A complete one tells which are gone.
        links.list_again();
        listed(&[up(7, "wan0")], &mut links);
        assert!(links.complete && links.due.is_none() && links.failures == 0);
        assert_eq!(links.known.keys().collect::<Vec<_>>(), [&7]);
        assert!(links.changed.contains(&8) && links.changed.contains(&9));
    }

    #[test]
    fn what_several_disturbed_listings_in_a_row_lack_is_gone() {
        let up = |index, name| link(0, index, UP, name, &[]);
        let address = |last| address(RTM_NEWADDR, 7, [192, 0, 2, last]);
        let mut links = LinkTable::default();
        let all = [up(7, "wan0"), up(8, "wan1"), address(1), address(2)];
        links.list_again();
        listed(&all, &mut links);
        links.changed.clear();
        links.addresses.take_changed();
        // Their removal was lost, and links change all the time.
        let left = [up(7, "wan0"), address(1)];
        for times in 1..=LISTINGS {
            assert!(links.known.contains_key(&8) && links.changed.is_empty());
            assert_eq!(links.addresses.take_changed(), [], "{times}");
            links.list_again();
            interrupted(&left, &mut links);
        }
        assert_eq!(links.known.keys().collect::<Vec<_>>(), [&7]);
        assert_eq!(links.changed, HashSet::from([8]));
        let changed = links.addresses.take_changed();
        let [(7, of_wan0)] = changed.as_slice() else {
            panic!("{changed:?}");
        };
        assert_eq!(of_wan0.len(), 1);
        assert_eq!(of_wan0[0].addr.to_string(), "192.0.2.1");
    }

    #[test]
    fn a_link_is_not_gone_if_anything_told_about_it_meanwhile() {
        let up = |index, name| link(0, index, UP, name, &[]);
        let mut links = LinkTable::default();
        links.list_again();
        listed(&[up(7, "wan0"), up(8, "wan1")], &mut links);
        for round in 0..2 * LISTINGS {
            links.list_again();
            interrupted(&[up(8, "wan1")], &mut links);
            // After the listing, in the pause before the next.
            if round % 2 == 1 {
                decoded(&up(7, "wan0"), &mut links);
            }
        }
        assert!(links.known.contains_key(&7));
    }

    #[test]
    fn a_listing_cut_short_by_a_loss_has_failed() {
        let mut links = LinkTable::default();
        links.list_again();
        listed(&[], &mut links);
        links.notifications_lost();
        assert_eq!(links.failures, 0, "none was under way");
        for failures in 1..=LISTINGS {
            links.list_again();
            links.notifications_lost();
            // Before it has started again.
            links.notifications_lost();
            assert_eq!(links.failures, failures);
            // The kernel still sends the rest, disturbed or not. That is no other listing.
            if failures == 2 {
                interrupted(&[link(0, 7, UP, "wan0", &[])], &mut links);
            } else {
                end(&mut links);
            }
            assert_eq!(links.failures, failures);
            assert!(links.due.is_some(), "another one follows");
        }
        links.list_again();
        listed(&[], &mut links);
        assert!(links.complete && links.due.is_none() && links.failures == 0);
    }

    #[test]
    fn the_pause_between_listings_grows_up_to_a_limit() {
        let pauses: Vec<u64> = (1..=9).map(|n| pause_after(n).as_secs()).collect();
        assert_eq!(pauses, [0, 0, 1, 2, 4, 8, 16, 30, 30]);
        assert_eq!(pause_after(u32::MAX), MAX_PAUSE);
    }

    #[test]
    fn a_link_deleted_during_a_listing_does_not_come_back_with_it() {
        let mut links = LinkTable::default();
        let up = link(0, 7, UP, "wan0", &[]);
        let mut gone = up.clone();
        gone[4..6].copy_from_slice(&RTM_DELLINK.to_ne_bytes());
        decoded(&gone, &mut links);
        listed(&[up], &mut links);
        assert!(links.complete && links.known.is_empty());
    }

    /// Notifications were lost. The listing after that has to show what they said.
    #[test]
    fn a_drop_among_lost_notifications_is_found_and_other_links_are_left_alone() {
        let up = |index, name, losses: u32| {
            let losses = losses.to_ne_bytes();
            link(0, index, UP, name, &[(IFLA_CARRIER_DOWN_COUNT, &losses)])
        };
        let down = link(0, 9, libc::IFF_UP, "wan2", &[]);
        let mut links = LinkTable::default();
        for known in [
            up(7, "wan0", 3),
            up(8, "wan1", 1),
            up(9, "wan2", 1),
            up(10, "wan3", 1),
        ] {
            decoded(&known, &mut links);
        }
        // Seen, but not reported yet.
        decoded(&up(10, "wan3", 2), &mut links);
        links.list_again();
        // Lost again before the end: the first state is still the one to compare with.
        decoded(&dumped(up(8, "wan1", 1), 1), &mut links);
        links.list_again();
        listed(
            &[up(7, "wan0", 4), up(8, "wan1", 1), down, up(10, "wan3", 2)],
            &mut links,
        );
        assert!(links.complete);
        assert_eq!(links.dropped, HashSet::from([7, 9, 10]));
    }

    /// Needs no privileges.
    #[test]
    fn the_links_are_known_from_the_start() {
        let mut monitor = KernelMonitor::open().unwrap();
        assert!(monitor.knows_all_links());
        let links = monitor.take_links();
        let mut links = links.iter().flat_map(|(_, link)| link);
        let lo = links.find(|link| link.name == "lo").unwrap();
        assert_eq!(Some(lo.index), crate::interface_index("lo").unwrap());
        assert_eq!(monitor.take_links(), [], "nothing changed");
        let addresses = monitor.take_addresses().unwrap();
        let of_lo = addresses.iter().find(|(index, _)| *index == lo.index);
        let is_loopback = |a: &Address| a.addr.to_string() == "127.0.0.1" && a.len == 8;
        assert!(of_lo.unwrap().1.iter().any(is_loopback), "{of_lo:?}");
        assert_eq!(monitor.take_addresses(), Some(vec![]));
    }

    /// Needs no privileges.
    #[test]
    fn a_first_listing_that_takes_too_long_goes_on_later() {
        let mut monitor = KernelMonitor::open_within(Duration::ZERO).unwrap();
        assert!(!monitor.knows_all_links() && !monitor.listings_fail());
        assert_eq!(monitor.take_addresses(), None);
        // As the daemon does: it reads when something is due, or there is something to read.
        while !monitor.knows_all_links() {
            match monitor.read_until(monitor.next_listing().map(|_| in_a_moment())) {
                Err(error) if error.kind() != io::ErrorKind::WouldBlock => panic!("{error}"),
                _ => {}
            }
        }
        let links = monitor.take_links();
        assert!(links.iter().flat_map(|(_, l)| l).any(|l| l.name == "lo"));
        assert!(!monitor.take_addresses().unwrap().is_empty());
    }

    fn in_a_moment() -> Instant {
        Instant::now() + Duration::from_millis(1)
    }

    #[test]
    fn the_second_part_of_a_listing_is_due_as_soon_as_the_first_has_ended() {
        let mut links = LinkTable::default();
        links.list_again();
        assert_eq!(links.next_request(), None, "the kernel answers");
        let done = dumped(message(NLMSG_DONE, &[0; 4]), links.sequence);
        decoded(&done, &mut links);
        assert!(links.next_request().unwrap() <= Instant::now());
        links.list_addresses();
        assert_eq!(links.next_request(), None);
    }

    #[test]
    fn a_short_drop_is_not_missed() {
        let mut links = LinkTable::default();
        for flags in [UP, libc::IFF_UP, UP] {
            decoded(&link(0, 7, flags, "wan0", &[]), &mut links);
        }
        assert!(links.known[&7].is_up() && links.dropped.contains(&7));

        // The kernel may announce it as one change.
        let mut links = LinkTable::default();
        for losses in [1u32, 2] {
            let losses = losses.to_ne_bytes();
            let up = link(0, 7, UP, "wan0", &[(IFLA_CARRIER_DOWN_COUNT, &losses)]);
            assert_eq!(decoded(&up, &mut links), vec![KernelEvent::Link]);
            assert_eq!(decoded(&up, &mut links), vec![]);
        }
        assert!(links.dropped.contains(&7));
        // Not every message tells.
        assert_eq!(decoded(&link(0, 7, UP, "wan0", &[]), &mut links), vec![]);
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
        limit_buffer(&monitor, 1);
        let address = "203.0.113.77".parse().unwrap();
        flood(address);
        let seen = read_all(&mut monitor);
        assert!(seen.contains(&KernelEvent::Lost), "{seen:?}");
        crate::add_address("lo", address, 32).unwrap();
        assert!(monitor.read().unwrap().contains(&KernelEvent::Address));
        crate::del_address("lo", address, 32).unwrap();
    }

    fn ip(arguments: &str) {
        let mut ip = std::process::Command::new("ip");
        let status = ip.args(arguments.split(' ')).status().unwrap();
        assert!(status.success(), "ip {arguments}");
    }

    fn limit_buffer(monitor: &KernelMonitor, size: libc::c_int) {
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
    }

    /// Change more than a small buffer has room for.
    fn flood(address: std::net::IpAddr) {
        for _ in 0..200 {
            crate::add_address("lo", address, 32).unwrap();
            crate::del_address("lo", address, 32).unwrap();
        }
    }

    fn read_all(monitor: &mut KernelMonitor) -> Vec<KernelEvent> {
        let mut seen = Vec::new();
        loop {
            match monitor.read() {
                Ok(events) => seen.extend(events),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return seen,
                Err(error) => panic!("{error}"),
            }
        }
    }

    /// The kernel keeps what was queued before an overflow, and drops all that follows
    /// until that has been read.
    #[test]
    #[ignore = "needs a disposable network namespace; run scripts/netlink-kernel-smoke.sh"]
    fn after_a_loss_links_and_addresses_are_as_the_kernel_has_them() {
        // The other tests need the interfaces that are there.
        ip("link add lost0 type dummy");
        ip("link set lost0 up");
        let mut monitor = KernelMonitor::open().unwrap();
        monitor.take_links();
        limit_buffer(&monitor, 32 * 1024);
        ip("address add 192.0.2.77/24 dev lost0");
        read_all(&mut monitor);
        monitor.take_addresses();
        ip("link set lost0 down");
        ip("address add 192.0.2.78/24 dev lost0");
        flood("203.0.113.78".parse().unwrap());
        ip("link set lost0 up");
        ip("address delete 192.0.2.78/24 dev lost0");
        ip("address add 192.0.2.79/24 dev lost0");
        let seen = read_all(&mut monitor);
        assert!(seen.contains(&KernelEvent::Lost), "{seen:?}");
        assert!(monitor.knows_all_links());
        let links = monitor.take_links();
        let mut links = links.iter().flat_map(|(_, link)| link);
        let link = links.find(|link| link.name == "lost0").unwrap();
        assert!(link.up && link.dropped, "{link:?}");
        let addresses = monitor.take_addresses().unwrap();
        let (_, addresses) = addresses.iter().find(|(i, _)| *i == link.index).unwrap();
        let ipv4 = addresses.iter().filter(|a| a.addr.is_ipv4());
        let ipv4: Vec<String> = ipv4.map(|a| a.addr.to_string()).collect();
        assert_eq!(ipv4, ["192.0.2.77", "192.0.2.79"]);
        ip("link delete lost0");
    }

    #[test]
    #[ignore = "needs a disposable network namespace; run scripts/netlink-kernel-smoke.sh"]
    fn the_addresses_are_in_the_order_of_the_kernel() {
        ip("link add order0 type dummy");
        std::fs::write("/proc/sys/net/ipv4/conf/order0/promote_secondaries", "1").unwrap();
        let mut monitor = KernelMonitor::open().unwrap();
        for (change, addr) in [
            ("add", "192.0.2.81"),
            ("add", "192.0.2.82"),
            ("add", "198.51.100.81"),
            ("add", "192.0.2.83"),
            // The next one in the subnet becomes the primary address.
            ("delete", "192.0.2.81"),
        ] {
            ip(&format!("address {change} {addr}/24 dev order0"));
            read_all(&mut monitor);
        }
        let all = crate::interface_addresses().unwrap().into_iter();
        let all: Vec<_> = all.filter(|a| a.interface == "order0").collect();
        let kernel: Vec<_> = all.iter().map(|a| a.addr).collect();
        assert_eq!(kernel.len(), 3, "{kernel:?}");
        let followed = monitor.take_addresses().unwrap();
        let (_, followed) = followed.iter().find(|(i, _)| *i == all[0].index).unwrap();
        let followed: Vec<_> = followed.iter().map(|a| a.addr).collect();
        assert_eq!(followed, kernel);
        ip("link delete order0");
    }
}
