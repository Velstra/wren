//! The addresses of all interfaces: read once ([`interface_addresses`]), or kept up to date
//! by [`KernelMonitor`](crate::KernelMonitor) in an [`AddressTable`].
//!
//! `getifaddrs(3)` has them too, but it lists all links as well, and since glibc 2.42 at
//! the latest it repeats a listing during which something changed until one was not
//! disturbed. On a host that creates and deletes links all the time that takes seconds to
//! minutes.

use std::collections::{HashMap, HashSet};
use std::io;
use std::mem;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::monitor::{attributes, missing_again};
use crate::{
    align4, interface_name, ip_from_octets, IFA_ADDRESS, IFA_LOCAL, NLMSGHDR_LEN, NLMSG_DONE,
    NLMSG_ERROR, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, RTM_NEWADDR,
};

pub(crate) const RTM_GETADDR: u16 = 22;
/// `struct ifaddrmsg`.
pub(crate) const IFADDRMSG_LEN: usize = 8;
/// Lets the kernel look at what a request asks for (`linux/netlink.h`).
const NETLINK_GET_STRICT_CHK: libc::c_int = 12;
/// Listings to try if something changes during each.
const TRIES: u32 = 3;
/// The kernel answers at once. This only keeps a caller from waiting forever.
const TIMEOUT: libc::timeval = libc::timeval {
    tv_sec: 5,
    tv_usec: 0,
};
/// Larger than any part of a listing.
const DATAGRAM: usize = 64 * 1024;

/// An IP address and its interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceAddress {
    /// The name of the interface.
    pub interface: String,
    /// The index of the interface.
    pub index: u32,
    /// The address itself.
    pub addr: IpAddr,
    /// The address at the other end, if it is configured with one (`addr A peer B`).
    pub other_end: Option<IpAddr>,
    /// The length of the prefix that is on the link: that of the other end if there is one.
    pub len: u8,
}

/// An address of an interface, as in [`InterfaceAddress`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Address {
    /// The address itself.
    pub addr: IpAddr,
    /// The address at the other end, if it is configured with one.
    pub other_end: Option<IpAddr>,
    /// The length of the prefix that is on the link.
    pub len: u8,
    /// Whether another IPv4 address was in the same subnet before it.
    pub secondary: bool,
}

impl Address {
    /// This address on the interface `interface` with the index `index`.
    pub fn on(self, interface: String, index: u32) -> InterfaceAddress {
        InterfaceAddress {
            interface,
            index,
            addr: self.addr,
            other_end: self.other_end,
            len: self.len,
        }
    }
}

/// What tells an address from the others: IPv4 allows the same one several times with
/// different masks and other ends.
type Key = (u32, IpAddr, Option<(u8, Option<IpAddr>)>);

fn key(index: u32, address: &Address) -> Key {
    let more = address.addr.is_ipv4();
    let more = more.then_some((address.len, address.other_end));
    (index, address.addr, more)
}

/// The addresses of all interfaces, kept up to date by notifications, and by a listing at
/// the start and after a loss. What is known stays in use until a listing corrects it.
#[derive(Debug, Default)]
pub(crate) struct AddressTable {
    known: HashMap<u32, Vec<Address>>,
    /// Those that a notification or the listing told about since that listing began.
    confirmed: HashSet<Key>,
    /// How many disturbed listings in a row lacked an address.
    missing: HashMap<Key, u32>,
    /// Whether that listing goes on.
    listing: bool,
    /// Interfaces whose addresses changed since the last report.
    changed: HashSet<u32>,
}

impl AddressTable {
    pub(crate) fn listing_begins(&mut self) {
        self.confirmed.clear();
        self.listing = true;
    }

    /// The listing is complete: what neither it nor a notification told about is gone.
    pub(crate) fn listing_ends(&mut self) {
        self.listing = false;
        self.missing.clear();
        let confirmed = mem::take(&mut self.confirmed);
        self.retain(|address| confirmed.contains(address));
    }

    /// The listing has ended, but something changed meanwhile, so that it may lack some. What
    /// several in a row lack is gone.
    pub(crate) fn listing_disturbed(&mut self) {
        let of = |(index, all): (&u32, &Vec<Address>)| -> Vec<Key> {
            all.iter().map(|address| key(*index, address)).collect()
        };
        let known: Vec<Key> = self.known.iter().flat_map(of).collect();
        let gone = missing_again(&mut self.missing, known.into_iter(), &self.confirmed);
        if !gone.is_empty() {
            self.retain(|address| !gone.contains(address));
        }
    }

    fn retain(&mut self, stays: impl Fn(&Key) -> bool) {
        for (index, addresses) in &mut self.known {
            let before = addresses.len();
            addresses.retain(|address| stays(&key(*index, address)));
            if addresses.len() != before {
                self.changed.insert(*index);
            }
        }
        self.known.retain(|_, addresses| !addresses.is_empty());
    }

    /// Take over an `RTM_NEWADDR` or `RTM_DELADDR` with this body, from a listing if
    /// `listed`. `None` if it is malformed.
    pub(crate) fn take_over(&mut self, body: &[u8], removed: bool, listed: bool) -> Option<()> {
        let Some((index, address)) = parse(body)? else {
            return Some(());
        };
        let new = key(index, &address);
        // A notification since the listing began is newer.
        if listed && self.confirmed.contains(&new) {
            return Some(());
        }
        let known = self.known.entry(index).or_default();
        let at = known.iter().position(|a| key(index, a) == new);
        let changed = match (at, removed) {
            (Some(at), true) => {
                known.remove(at);
                true
            }
            // It becomes a primary one when the one before it is removed.
            (Some(at), false) if known[at].secondary != address.secondary => {
                known.remove(at);
                insert(known, address);
                true
            }
            (Some(at), false) => mem::replace(&mut known[at], address.clone()) != address,
            (None, true) => false,
            (None, false) => {
                insert(known, address);
                true
            }
        };
        if known.is_empty() {
            self.known.remove(&index);
        }
        if changed {
            self.changed.insert(index);
        }
        if self.listing {
            self.confirmed.insert(new);
            self.missing.remove(&new);
        }
        Some(())
    }

    /// The interface `index` is gone.
    pub(crate) fn remove_interface(&mut self, index: u32) {
        if self.known.remove(&index).is_some() {
            self.changed.insert(index);
        }
    }

    /// All addresses of each interface where any changed since the last call.
    pub(crate) fn take_changed(&mut self) -> Vec<(u32, Vec<Address>)> {
        let changed = mem::take(&mut self.changed).into_iter();
        let addresses = |index| self.known.get(&index).cloned().unwrap_or_default();
        changed.map(|index| (index, addresses(index))).collect()
    }
}

/// Add an address to those of its interface, the primary ones first, as the kernel does.
fn insert(known: &mut Vec<Address>, address: Address) {
    let first_secondary = known.iter().position(|a| a.secondary);
    let at = first_secondary.filter(|_| !address.secondary);
    known.insert(at.unwrap_or(known.len()), address);
}

/// An address by the index of its interface.
type Entry = (u32, Address);

/// The addresses of all interfaces of this network namespace, those of one interface in
/// the kernel's order. If something changes all the time, one that was just removed may
/// still be among them.
pub fn interface_addresses() -> io::Result<Vec<InterfaceAddress>> {
    let socket = open()?;
    let found = collect(|sequence| list(&socket, sequence, 0))?;
    let mut names = HashMap::new();
    let named = found.into_iter().filter_map(|(index, address)| {
        let name = names.entry(index).or_insert_with(|| interface_name(index));
        // None: deleted meanwhile, and its addresses with it.
        Some(address.on(name.clone()?, index))
    });
    Ok(named.collect())
}

/// The addresses of the interface with this index, as [`interface_addresses`] has them, but
/// the kernel lists only these. That takes no longer on a host with thousands of others, and
/// changes of the others hardly ever disturb it.
pub fn addresses_on(index: u32) -> io::Result<Vec<Address>> {
    let socket = open()?;
    // Before Linux 4.20 there is no such option, and the kernel lists all.
    let _ = set_option(&socket, libc::SOL_NETLINK, NETLINK_GET_STRICT_CHK, &1i32);
    let found = match collect(|sequence| list(&socket, sequence, index)) {
        Err(error) if error.raw_os_error() == Some(libc::ENODEV) => Vec::new(),
        found => found?,
    };
    let here = found.into_iter().filter(|(on, _)| *on == index);
    Ok(here.map(|(_, address)| address).collect())
}

/// The result of the first undisturbed listing, or of all together: a disturbed one may
/// lack addresses, but hardly the same ones each time.
fn collect(mut list: impl FnMut(u32) -> io::Result<(Vec<Entry>, bool)>) -> io::Result<Vec<Entry>> {
    let mut found: Vec<Entry> = Vec::new();
    let mut known = HashSet::new();
    for sequence in 1..=TRIES {
        let (listed, disturbed) = list(sequence)?;
        if !disturbed {
            return Ok(listed);
        }
        let new = |entry: &Entry| known.insert(entry.clone());
        found.extend(listed.into_iter().filter(new));
    }
    Ok(found)
}

fn open() -> io::Result<OwnedFd> {
    // SAFETY: a plain socket(2) call; the returned fd is checked.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor nobody else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    set_option(&fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &TIMEOUT)?;
    Ok(fd)
}

/// Set a socket option that takes a plain C value.
fn set_option<T: Copy>(
    socket: &OwnedFd,
    level: libc::c_int,
    name: libc::c_int,
    value: &T,
) -> io::Result<()> {
    // SAFETY: the value is readable for its size and outlives the call.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (value as *const T).cast(),
            mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if set < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// List the addresses once: those, and whether something changed meanwhile. The kernel may
/// leave out all but those of the interface `index`, unless that is 0.
fn list(socket: &OwnedFd, sequence: u32, index: u32) -> io::Result<(Vec<Entry>, bool)> {
    let mut request = [0u8; NLMSGHDR_LEN + IFADDRMSG_LEN];
    let length = request.len() as u32;
    request[0..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
    request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request[8..12].copy_from_slice(&sequence.to_ne_bytes());
    request[NLMSGHDR_LEN + 4..].copy_from_slice(&index.to_ne_bytes());
    // SAFETY: the request is readable for its length; an unconnected netlink socket sends
    // to the kernel.
    let sent = unsafe {
        libc::send(
            socket.as_raw_fd(),
            request.as_ptr().cast(),
            request.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0u8; DATAGRAM];
    let mut listing = Listing::default();
    while !listing.complete {
        // SAFETY: all-zero is a valid sockaddr_nl.
        let mut sender: libc::sockaddr_nl = unsafe { mem::zeroed() };
        let mut sender_length = mem::size_of_val(&sender) as libc::socklen_t;
        // SAFETY: buffer and sender are writable for the lengths passed.
        let received = unsafe {
            libc::recvfrom(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                (&mut sender as *mut libc::sockaddr_nl).cast(),
                &mut sender_length,
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        // Anyone may send to the socket; only the kernel has the port 0.
        if sender.nl_pid == 0 {
            listing.add(&buffer[..received as usize], sequence)?;
        }
    }
    Ok((listing.found, listing.disturbed))
}

/// A listing as far as it was received.
#[derive(Debug, Default)]
struct Listing {
    found: Vec<Entry>,
    disturbed: bool,
    complete: bool,
}

impl Listing {
    fn add(&mut self, mut bytes: &[u8], sequence: u32) -> io::Result<()> {
        let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed address listing");
        while !bytes.is_empty() {
            let header = bytes.get(..NLMSGHDR_LEN).ok_or_else(malformed)?;
            let length = u32::from_ne_bytes(header[0..4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(header[4..6].try_into().unwrap());
            let flags = u16::from_ne_bytes(header[6..8].try_into().unwrap());
            let body = bytes.get(NLMSGHDR_LEN..length).ok_or_else(malformed)?;
            if header[8..12] == sequence.to_ne_bytes() {
                self.disturbed |= flags & NLM_F_DUMP_INTR != 0;
                match kind {
                    NLMSG_DONE | NLMSG_ERROR => {
                        let errno = body.get(..4).ok_or_else(malformed)?;
                        let errno = i32::from_ne_bytes(errno.try_into().unwrap());
                        if errno != 0 {
                            return Err(io::Error::from_raw_os_error(errno.wrapping_neg()));
                        }
                        self.complete = true;
                    }
                    RTM_NEWADDR => self.found.extend(parse(body).ok_or_else(malformed)?),
                    _ => {}
                }
            }
            bytes = &bytes[align4(length).min(bytes.len())..];
        }
        Ok(())
    }
}

/// The address in the body of a message. `None` if it is malformed, and an inner `None` if
/// it is of another family.
fn parse(body: &[u8]) -> Option<Option<Entry>> {
    let header = body.get(..IFADDRMSG_LEN)?;
    let family = header[0];
    if !matches!(family as i32, libc::AF_INET | libc::AF_INET6) {
        return Some(None);
    }
    let found = attributes(&body[IFADDRMSG_LEN..])?;
    let value = |wanted: u16| {
        let (_, octets) = found.iter().find(|(kind, _)| *kind == wanted)?;
        ip_from_octets(family, Some(octets))
    };
    // With a peer, IFA_ADDRESS is that. IPv6 has no IFA_LOCAL without one.
    let address = value(IFA_ADDRESS);
    let addr = value(IFA_LOCAL).or(address)?;
    let index = u32::from_ne_bytes(header[4..8].try_into().unwrap());
    let address = Address {
        addr,
        other_end: address.filter(|other| *other != addr),
        len: header[1],
        // The same flag says something else about an IPv6 address.
        secondary: addr.is_ipv4() && u32::from(header[2]) & libc::IFA_F_SECONDARY != 0,
    };
    Some(Some((index, address)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push_attr;

    fn message(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((NLMSGHDR_LEN + body.len()) as u32).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&1u32.to_ne_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(body);
        bytes
    }

    fn address(index: u32, len: u8, attributes: &[(u16, &str)]) -> Vec<u8> {
        let ips: Vec<IpAddr> = attributes.iter().map(|(_, a)| a.parse().unwrap()).collect();
        let family = [libc::AF_INET6, libc::AF_INET][ips[0].is_ipv4() as usize];
        let mut body = vec![family as u8, len, 0, 0];
        body.extend_from_slice(&index.to_ne_bytes());
        for ((kind, _), ip) in attributes.iter().zip(&ips) {
            push_attr(&mut body, *kind, &crate::addr_octets(ip));
        }
        message(RTM_NEWADDR, 2, &body)
    }

    fn entry_of(index: u32, addr: &str, other_end: Option<&str>, len: u8) -> Entry {
        let address = Address {
            addr: addr.parse().unwrap(),
            other_end: other_end.map(|a| a.parse().unwrap()),
            len,
            secondary: false,
        };
        (index, address)
    }

    #[test]
    fn addresses_with_and_without_another_end_are_told_apart() {
        let mut listing = Listing::default();
        let mut datagram = address(
            2,
            24,
            &[(IFA_ADDRESS, "192.0.2.1"), (IFA_LOCAL, "192.0.2.1")],
        );
        datagram.extend(address(
            3,
            32,
            &[(IFA_ADDRESS, "192.0.2.9"), (IFA_LOCAL, "192.0.2.8")],
        ));
        datagram.extend(address(2, 64, &[(IFA_ADDRESS, "fe80::1")]));
        listing.add(&datagram, 1).unwrap();
        assert!(!listing.complete);
        listing.add(&message(NLMSG_DONE, 2, &[0; 4]), 1).unwrap();
        assert!(listing.complete && !listing.disturbed);
        assert_eq!(
            listing.found,
            [
                entry_of(2, "192.0.2.1", None, 24),
                entry_of(3, "192.0.2.8", Some("192.0.2.9"), 32),
                entry_of(2, "fe80::1", None, 64),
            ]
        );
    }

    #[test]
    fn errors_and_broken_messages_are_no_empty_listing() {
        let refused = (-libc::EPERM).to_ne_bytes();
        for kind in [NLMSG_DONE, NLMSG_ERROR] {
            let error = Listing::default().add(&message(kind, 0, &refused), 1);
            assert_eq!(error.unwrap_err().raw_os_error(), Some(libc::EPERM));
        }
        let whole = address(2, 24, &[(IFA_ADDRESS, "192.0.2.1")]);
        for length in 1..whole.len() {
            let result = Listing::default().add(&whole[..length], 1);
            assert!(result.is_err(), "{length}");
        }
        // What is left of an earlier listing is not part of this one.
        let mut listing = Listing::default();
        listing.add(&whole, 2).unwrap();
        assert!(listing.found.is_empty());
    }

    #[test]
    fn disturbed_listings_are_repeated_a_few_times_and_then_put_together() {
        let mut flagged = message(NLMSG_DONE, 2 | NLM_F_DUMP_INTR, &[0; 4]);
        let mut listing = Listing::default();
        listing.add(&flagged, 1).unwrap();
        assert!(listing.complete && listing.disturbed);
        flagged.clear();

        let [a, b] = [2, 3].map(|index| entry_of(index, "192.0.2.1", None, 24));
        let run = |results: Vec<(Vec<Entry>, bool)>| {
            let mut results = results.into_iter();
            let found = collect(|_| Ok(results.next().expect("no more tries"))).unwrap();
            (found, results.count())
        };
        let (one, two) = (vec![a.clone()], vec![b.clone()]);
        // The second is undisturbed: it alone counts.
        let left = (vec![], true);
        assert_eq!(
            run(vec![(one.clone(), true), (two.clone(), false), left]),
            (two.clone(), 1)
        );
        let disturbed = vec![(one.clone(), true), (two, true), (one, true)];
        assert_eq!(run(disturbed), (vec![a, b], 0));
    }

    /// The body of a message about the address `addr`, with this other end if it has one.
    fn body(index: u32, addr: &str, other_end: Option<&str>, len: u8) -> Vec<u8> {
        let far = other_end.unwrap_or(addr);
        address(index, len, &[(IFA_ADDRESS, far), (IFA_LOCAL, addr)])[NLMSGHDR_LEN..].to_vec()
    }

    fn shown(table: &mut AddressTable) -> Vec<(u32, Vec<String>)> {
        let mut changed: Vec<_> = table.take_changed();
        changed.sort_by_key(|(index, _)| *index);
        let show = |a: &Address| match a.other_end {
            Some(far) => format!("{} peer {far}/{}", a.addr, a.len),
            None => format!("{}/{}", a.addr, a.len),
        };
        let all = changed.iter();
        all.map(|(index, found)| (*index, found.iter().map(show).collect()))
            .collect()
    }

    #[test]
    fn the_table_follows_notifications() {
        let mut table = AddressTable::default();
        let mut tell = |body: Vec<u8>, removed| {
            table.take_over(&body, removed, false).unwrap();
            shown(&mut table)
        };
        let is = |index, all: &[&str]| vec![(index, all.iter().map(|a| a.to_string()).collect())];
        assert_eq!(
            tell(body(2, "192.0.2.1", None, 24), false),
            is(2, &["192.0.2.1/24"])
        );
        assert_eq!(tell(body(2, "192.0.2.1", None, 24), false), [], "a repeat");
        // The same address with another mask or another end is another one with IPv4 …
        let far = body(2, "192.0.2.1", Some("192.0.2.9"), 32);
        let both = ["192.0.2.1/24", "192.0.2.1 peer 192.0.2.9/32"];
        assert_eq!(tell(far.clone(), false), is(2, &both));
        assert_eq!(
            tell(body(2, "192.0.2.1", None, 24), true),
            is(2, &both[1..])
        );
        assert_eq!(
            tell(body(2, "192.0.2.1", None, 24), true),
            [],
            "gone already"
        );
        assert_eq!(tell(far, true), is(2, &[]));
        // … and the same one with IPv6.
        tell(body(3, "2001:db8::1", None, 64), false);
        let far = body(3, "2001:db8::1", Some("2001:db8::9"), 128);
        assert_eq!(
            tell(far, false),
            is(3, &["2001:db8::1 peer 2001:db8::9/128"])
        );
        table.remove_interface(3);
        assert_eq!(shown(&mut table), is(3, &[]));
        assert!(table.known.is_empty());
        assert_eq!(
            table.take_over(&[2, 24, 0], false, false),
            None,
            "malformed"
        );
    }

    #[test]
    fn the_primary_addresses_come_first() {
        let mut table = AddressTable::default();
        let mut tell = |addr, secondary: bool, removed| {
            let mut body = body(2, addr, None, 24);
            body[2] = u8::from(secondary);
            table.take_over(&body, removed, false).unwrap();
            let (_, all) = shown(&mut table).pop().unwrap();
            all.join(" ")
        };
        tell("192.0.2.1", false, false);
        tell("192.0.2.2", true, false);
        let all = tell("198.51.100.1", false, false);
        assert_eq!(all, "192.0.2.1/24 198.51.100.1/24 192.0.2.2/24");
        // The kernel makes the second one in the subnet the primary one.
        tell("192.0.2.1", false, true);
        tell("192.0.2.3", true, false);
        let all = tell("192.0.2.2", false, false);
        assert_eq!(all, "198.51.100.1/24 192.0.2.2/24 192.0.2.3/24");
    }

    #[test]
    fn a_listing_corrects_the_table_and_yields_to_notifications() {
        let mut table = AddressTable::default();
        let [a, b, c, d] = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"];
        let of = |addr| body(2, addr, None, 24);
        for known in [a, b] {
            table.take_over(&of(known), false, false).unwrap();
        }
        shown(&mut table);
        table.listing_begins();
        table.take_over(&of(b), false, true).unwrap();
        // Assigned and removed since it began, and the listing does not know yet.
        table.take_over(&of(c), false, false).unwrap();
        table.take_over(&of(d), true, false).unwrap();
        table.take_over(&of(d), false, true).unwrap();
        let all = |found: &[&str]| vec![(2, found.iter().map(|a| format!("{a}/24")).collect())];
        assert_eq!(
            shown(&mut table),
            all(&[a, b, c]),
            "nothing is missing meanwhile"
        );
        table.listing_ends();
        assert_eq!(shown(&mut table), all(&[b, c]));
    }

    /// Needs no privileges.
    #[test]
    fn the_loopback_address_is_found() {
        let found = interface_addresses().unwrap();
        let is_loopback = |a: &&InterfaceAddress| a.addr.to_string() == "127.0.0.1";
        let loopback = found.iter().find(is_loopback).unwrap();
        assert_eq!((loopback.interface.as_str(), loopback.len), ("lo", 8));
        assert_eq!(loopback.other_end, None);
        let here = addresses_on(loopback.index).unwrap();
        let same = found.iter().filter(|a| a.index == loopback.index);
        assert!(here.iter().map(|a| a.addr).eq(same.map(|a| a.addr)));
        assert!(addresses_on(u32::MAX).unwrap().is_empty());
    }

    /// Where the option exists the kernel itself leaves out the others, of which this
    /// machine has none if it only has a loopback.
    #[test]
    fn the_kernel_lists_a_single_interface() {
        let socket = open().unwrap();
        if set_option(&socket, libc::SOL_NETLINK, NETLINK_GET_STRICT_CHK, &1i32).is_err() {
            return;
        }
        let loopback = |a: &InterfaceAddress| a.addr.is_loopback();
        let all = interface_addresses().unwrap();
        let index = all.iter().find(|a| loopback(a)).unwrap().index;
        let (found, _) = list(&socket, 1, index).unwrap();
        assert!(!found.is_empty() && found.iter().all(|(on, _)| *on == index));
    }
}
