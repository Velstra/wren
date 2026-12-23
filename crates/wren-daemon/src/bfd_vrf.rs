//! Which VRF an interface belongs to and which way a peer is reached, for the BFD receive
//! checks: another VRF can use the same addresses, so a connected prefix only says
//! something about the packets in its own.
//!
//! A small `RTM_GETLINK` dump and `RTM_GETROUTE` request, in the dependency-free style of
//! the neighbour lookup in `bfd_echo`. A VRF device says so in its link information, and a
//! member names the VRF device as its master.

use std::collections::HashMap;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

const NLMSGHDR_LEN: usize = 16;
const IFINFOMSG_LEN: usize = 16;
const ATTR_HEADER_LEN: usize = 4;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTMSG_LEN: usize = 12;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x0100 | 0x0200;
/// The dump raced a change and may be incomplete.
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_VRF_TABLE: u16 = 1;
const IFLA_INFO_SLAVE_KIND: u16 = 4;
/// The attribute type without the nested / byte-order flag bits.
const NLA_TYPE_MASK: u16 = 0x3fff;
/// Larger than the datagrams the kernel builds for a dump.
const DATAGRAM: usize = 64 * 1024;

/// The VRFs of this system. A VRF is known by the index of its device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vrfs {
    /// The VRF of every interface, [`DEFAULT_VRF`] if it is in none. A VRF device is in its
    /// own.
    pub members: HashMap<u32, u32>,
    /// The VRF of each routing table that belongs to one.
    pub devices: HashMap<u32, u32>,
}

/// The VRF of the interfaces that are in no VRF.
pub const DEFAULT_VRF: u32 = 0;

impl Vrfs {
    /// The VRF interface `ifindex` is in.
    pub fn of(&self, ifindex: u32) -> u32 {
        self.members.get(&ifindex).copied().unwrap_or(DEFAULT_VRF)
    }

    /// The routing table of the VRF interface `ifindex` is in, if it is in one.
    pub fn table_of(&self, ifindex: u32) -> Option<u32> {
        let vrf = self.of(ifindex);
        let mut devices = self.devices.iter();
        devices.find(|(_, d)| **d == vrf).map(|(table, _)| *table)
    }
}

/// Dumps to try if links change during each. On a host that creates and deletes links all
/// the time they always do.
const TRIES: usize = 3;

/// Read the VRFs from the kernel.
pub fn read() -> io::Result<Vrfs> {
    collect(|| {
        let sock = request(RTM_GETLINK, NLM_F_DUMP, &[0; IFINFOMSG_LEN])?;
        let mut dump = Dump::default();
        let mut buf = vec![0u8; DATAGRAM];
        loop {
            let n = receive(&sock, &mut buf)?;
            if read_links(&buf[..n], &mut dump)? {
                return Ok(dump);
            }
        }
    })
}

/// What a dump of the links says.
#[derive(Default)]
struct Dump {
    vrfs: Vrfs,
    /// Whether links changed meanwhile, so that some may be missing.
    interrupted: bool,
}

/// The result of the first undisturbed dump, or of all together: a disturbed one may lack
/// links, but hardly the same ones each time. The last one that has a link counts.
fn collect(mut dump: impl FnMut() -> io::Result<Dump>) -> io::Result<Vrfs> {
    let mut found = Vrfs::default();
    for _ in 0..TRIES {
        let Dump { vrfs, interrupted } = dump()?;
        if !interrupted {
            return Ok(vrfs);
        }
        found.members.extend(vrfs.members);
        found.devices.extend(vrfs.devices);
    }
    Ok(found)
}

/// The index of the interface the kernel sends to `dst` through, if there is a route.
pub fn egress_ifindex(dst: IpAddr) -> Option<u32> {
    let (family, octets) = match dst {
        IpAddr::V4(a) => (libc::AF_INET, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6, a.octets().to_vec()),
    };
    let mut body = vec![0u8; RTMSG_LEN];
    body[0] = family as u8;
    body[1] = (octets.len() * 8) as u8;
    body.extend(((ATTR_HEADER_LEN + octets.len()) as u16).to_ne_bytes());
    body.extend(RTA_DST.to_ne_bytes());
    body.extend(octets);
    let sock = request(RTM_GETROUTE, 0, &body).ok()?;
    let mut buf = [0u8; 4096];
    let n = receive(&sock, &mut buf).ok()?;
    read_route(&buf[..n])
}

/// Send one request to the kernel, on a socket of its own that then holds the answer.
fn request(kind: u16, flags: u16, body: &[u8]) -> io::Result<OwnedFd> {
    // SAFETY: a plain socket(2) call; the returned fd is checked and owned at once.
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
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut req = ((NLMSGHDR_LEN + body.len()) as u32).to_ne_bytes().to_vec();
    req.extend(kind.to_ne_bytes());
    req.extend((NLM_F_REQUEST | flags).to_ne_bytes());
    req.resize(NLMSGHDR_LEN, 0);
    req.extend(body);
    // SAFETY: an all-zero sockaddr_nl is valid and addresses the kernel.
    let mut dst: libc::sockaddr_nl = unsafe { mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: both pointers are valid for the lengths passed.
    let sent = unsafe {
        libc::sendto(
            sock.as_raw_fd(),
            req.as_ptr().cast(),
            req.len(),
            0,
            ptr::from_ref(&dst).cast(),
            mem::size_of_val(&dst) as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

fn receive(sock: &OwnedFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: `buf` is writable for its length.
        let n = unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// The outgoing interface in the answer to a route request.
fn read_route(data: &[u8]) -> Option<u32> {
    let header = data.get(..NLMSGHDR_LEN)?;
    if u16::from_ne_bytes([header[4], header[5]]) != RTM_NEWROUTE {
        return None;
    }
    let len = u32::from_ne_bytes(header[..4].try_into().ok()?) as usize;
    let attrs = data.get(NLMSGHDR_LEN + RTMSG_LEN..len)?;
    let (_, value) = attributes(attrs).find(|(kind, _)| *kind == RTA_OIF)?;
    Some(u32::from_ne_bytes(value.try_into().ok()?))
}

/// Add the links in one dump datagram to `out`. Returns whether it was the last one.
fn read_links(mut data: &[u8], out: &mut Dump) -> io::Result<bool> {
    let malformed = || io::Error::from(io::ErrorKind::InvalidData);
    if data.is_empty() {
        return Err(malformed());
    }
    while !data.is_empty() {
        let header = data.get(..NLMSGHDR_LEN).ok_or_else(malformed)?;
        let len = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let message = data.get(NLMSGHDR_LEN..len).ok_or_else(malformed)?;
        out.interrupted |= u16::from_ne_bytes([header[6], header[7]]) & NLM_F_DUMP_INTR != 0;
        match u16::from_ne_bytes([header[4], header[5]]) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => return Err(io::Error::other("the link dump failed")),
            RTM_NEWLINK => {
                read_link(message, &mut out.vrfs).ok_or_else(malformed)?;
            }
            _ => {}
        }
        data = &data[align4(len).min(data.len())..];
    }
    Ok(false)
}

/// Add one link to `out`.
fn read_link(message: &[u8], out: &mut Vrfs) -> Option<()> {
    let header = message.get(..IFINFOMSG_LEN)?;
    let ifindex = u32::from_ne_bytes(header[4..8].try_into().ok()?);
    let number = |value: &[u8]| value.try_into().ok().map(u32::from_ne_bytes);
    let (mut master, mut table, mut is_vrf, mut in_vrf) = (None, None, false, false);
    for (kind, value) in attributes(&message[IFINFOMSG_LEN..]) {
        match kind {
            IFLA_MASTER => master = number(value),
            IFLA_LINKINFO => {
                for (kind, value) in attributes(value) {
                    let names_vrf = value.strip_suffix(b"\0").unwrap_or(value) == b"vrf";
                    match kind {
                        IFLA_INFO_KIND => is_vrf = names_vrf,
                        IFLA_INFO_SLAVE_KIND => in_vrf = names_vrf,
                        // Its meaning depends on the kind; only a VRF's is used.
                        IFLA_INFO_DATA => {
                            let mut data = attributes(value);
                            table = data
                                .find(|(kind, _)| *kind == IFLA_VRF_TABLE)
                                .and_then(|(_, value)| number(value));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    let vrf = if is_vrf {
        out.devices.extend(table.map(|table| (table, ifindex)));
        ifindex
    } else {
        master.filter(|_| in_vrf).unwrap_or(DEFAULT_VRF)
    };
    out.members.insert(ifindex, vrf);
    Some(())
}

/// The attributes in `data`, up to the first malformed one.
fn attributes(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let header = data.get(..ATTR_HEADER_LEN)?;
        let len = u16::from_ne_bytes([header[0], header[1]]) as usize;
        let kind = u16::from_ne_bytes([header[2], header[3]]) & NLA_TYPE_MASK;
        let value = data.get(ATTR_HEADER_LEN..len)?;
        data = &data[align4(len).min(data.len())..];
        Some((kind, value))
    })
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = ((ATTR_HEADER_LEN + value.len()) as u16)
            .to_ne_bytes()
            .to_vec();
        out.extend(kind.to_ne_bytes());
        out.extend(value);
        out.resize(align4(out.len()), 0);
        out
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = ((NLMSGHDR_LEN + body.len()) as u32).to_ne_bytes().to_vec();
        out.extend(kind.to_ne_bytes());
        out.resize(NLMSGHDR_LEN, 0);
        out.extend(body);
        out
    }

    fn link(ifindex: u32, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0u8; IFINFOMSG_LEN];
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body.extend(attrs.concat());
        message(RTM_NEWLINK, &body)
    }

    #[test]
    fn finds_the_vrf_devices_and_their_members() {
        let nested = IFLA_LINKINFO | 0x8000;
        let data = [
            link(1, &[attr(3, b"lo\0")]),
            link(
                10,
                &[attr(
                    nested,
                    &[
                        attr(IFLA_INFO_KIND, b"vrf\0"),
                        attr(IFLA_INFO_DATA, &attr(IFLA_VRF_TABLE, &100u32.to_ne_bytes())),
                    ]
                    .concat(),
                )],
            ),
            // A VLAN in the VRF: its own kind, then what it is to its master.
            link(
                3,
                &[
                    attr(IFLA_MASTER, &10u32.to_ne_bytes()),
                    attr(
                        nested,
                        &[
                            attr(IFLA_INFO_KIND, b"vlan\0"),
                            attr(IFLA_INFO_DATA, &attr(1, &10u32.to_ne_bytes())),
                            attr(IFLA_INFO_SLAVE_KIND, b"vrf\0"),
                        ]
                        .concat(),
                    ),
                ],
            ),
            // A bridge port has a master as well, but is in no VRF.
            link(
                4,
                &[
                    attr(IFLA_MASTER, &5u32.to_ne_bytes()),
                    attr(nested, &attr(IFLA_INFO_SLAVE_KIND, b"bridge\0")),
                ],
            ),
        ]
        .concat();
        let mut out = Dump::default();
        assert!(!read_links(&data, &mut out).unwrap());
        let none = DEFAULT_VRF;
        assert_eq!(
            out.vrfs.members,
            HashMap::from([(1, none), (10, 10), (3, 10), (4, none)])
        );
        assert_eq!(out.vrfs.devices, HashMap::from([(100, 10)]));
        assert_eq!((out.vrfs.of(3), out.vrfs.of(4)), (10, DEFAULT_VRF));
        assert_eq!(
            (out.vrfs.table_of(3), out.vrfs.table_of(4)),
            (Some(100), None)
        );
        assert!(read_links(&message(NLMSG_DONE, &[0; 4]), &mut out).unwrap());
        assert!(!out.interrupted);
    }

    #[test]
    fn interrupted_dumps_are_repeated_but_not_forever() {
        let vrfs = |members: &[(u32, u32)]| Vrfs {
            members: members.iter().copied().collect(),
            devices: HashMap::from([(100, 10)]),
        };
        let run = |mut dumps: Vec<(Vrfs, bool)>| {
            dumps.reverse();
            let found = collect(|| {
                let (vrfs, interrupted) = dumps.pop().unwrap();
                Ok(Dump { vrfs, interrupted })
            });
            (found.unwrap(), dumps.len())
        };
        let gone = (vrfs(&[(10, 10), (9, 10)]), true);
        let whole = (vrfs(&[(10, 10), (3, 10)]), false);
        assert_eq!(run(vec![gone.clone(), whole.clone()]), (whole.0, 0));
        let halves = [vrfs(&[(10, 10)]), vrfs(&[(3, 10)]), vrfs(&[(4, 10)])];
        let halves = halves.map(|half| (half, true)).to_vec();
        assert_eq!(
            run([halves, vec![gone]].concat()),
            (vrfs(&[(10, 10), (3, 10), (4, 10)]), 1)
        );
        // An interface that left the VRF meanwhile is not in it any more.
        let left = [&[(10, 10), (3, 10)][..], &[(3, DEFAULT_VRF)], &[(10, 10)]];
        let (left, _) = run(left.map(|m| (vrfs(m), true)).to_vec());
        assert_eq!((left.of(3), left.of(10)), (DEFAULT_VRF, 10));
        assert!(collect(|| Err(io::ErrorKind::Other.into())).is_err());
    }

    #[test]
    fn a_failed_or_malformed_dump_is_an_error() {
        let mut out = Dump::default();
        assert!(read_links(&message(NLMSG_ERROR, &[0xff; 4]), &mut out).is_err());
        let whole = link(1, &[]);
        for cut in [0, 3, NLMSGHDR_LEN, whole.len() - 1] {
            assert!(read_links(&whole[..cut], &mut out).is_err(), "{cut}");
        }
        assert!(
            read_links(&[0u8; NLMSGHDR_LEN], &mut out).is_err(),
            "length 0"
        );
        let mut interrupted = link(1, &[]);
        interrupted[6..8].copy_from_slice(&NLM_F_DUMP_INTR.to_ne_bytes());
        assert!(out.vrfs.members.is_empty());
        assert!(!read_links(&interrupted, &mut out).unwrap() && out.interrupted);
    }

    #[test]
    fn finds_the_outgoing_interface() {
        let lo = crate::bfd_echo::name_to_index("lo");
        assert_eq!(egress_ifindex("127.0.0.1".parse().unwrap()), Some(lo));
        let route = |attrs: &[Vec<u8>]| {
            message(RTM_NEWROUTE, &[vec![0; RTMSG_LEN], attrs.concat()].concat())
        };
        let oif = attr(RTA_OIF, &7u32.to_ne_bytes());
        let dst = attr(RTA_DST, &[10, 0, 0, 2]);
        assert_eq!(read_route(&route(&[dst.clone(), oif.clone()])), Some(7));
        assert_eq!(read_route(&route(&[dst])), None);
        // Unreachable, and cut short.
        assert_eq!(read_route(&message(NLMSG_ERROR, &[0xff; 20])), None);
        assert_eq!(read_route(&route(&[oif])[..30]), None);
        assert_eq!(read_route(&[]), None);
    }

    #[test]
    fn reads_the_links_of_this_system() {
        // Loopback is in no VRF, and every VRF named is an interface of its own.
        let vrfs = read().unwrap();
        let lo = crate::bfd_echo::name_to_index("lo");
        assert_eq!((vrfs.of(lo), vrfs.table_of(lo)), (DEFAULT_VRF, None));
        assert!(vrfs.members.values().all(|vrf| vrfs.of(*vrf) == *vrf));
        assert!(vrfs.devices.values().all(|vrf| vrfs.of(*vrf) == *vrf));
    }
}
