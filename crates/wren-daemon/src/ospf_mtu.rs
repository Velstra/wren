//! The interface MTU, as OSPFv2 and OSPFv3 use it.
//!
//! A Database Description packet names the MTU of the interface it leaves on, and a
//! receiver rejects one that names more than its own interface can take (RFC 2328
//! §10.6, RFC 5340 §A.3.3). The same MTU bounds every packet we send, so that OSPF
//! does not lean on IP fragmentation. Both runners share the reading, the check and
//! its warning here; how a packet is filled is the codecs' business.
//!
//! The MTU field is 0 on a virtual link. The daemon does not configure virtual
//! links, so every interface here is a real one.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;

use tracing::{info, warn};

/// Receive buffer: the largest IP datagram there is. What a neighbour may send is
/// bounded by *its* choices — its MTU with `mtu-ignore`, or an LSA larger than any
/// MTU that arrives in fragments — and a buffer that is too small truncates the
/// packet, which then fails its checksum on every retransmission.
pub(crate) const RECV_BUF: usize = 65_535;

/// The MTU assumed while the interface's own cannot be read: Ethernet's.
const FALLBACK_MTU: u16 = 1500;

/// The IP version OSPF runs over on an interface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Family {
    /// OSPFv2.
    V4,
    /// OSPFv3.
    #[cfg_attr(not(feature = "ospf3"), allow(dead_code))]
    V6,
}

/// The IP MTU of one interface, re-read while the daemon runs.
#[derive(Debug)]
pub(crate) struct LinkMtu {
    value: u16,
    readable: bool,
}

/// What a fresh reading did to a [`LinkMtu`].
#[derive(Debug)]
enum Change {
    None,
    /// The MTU was this before.
    From(u16),
    /// The MTU cannot be read any more; the last known value stays.
    Unreadable(io::Error),
}

impl LinkMtu {
    /// Read the MTU of `ifname`, falling back to [`FALLBACK_MTU`] with a warning.
    pub(crate) fn read(sock: &impl AsRawFd, ifname: &str, family: Family) -> Self {
        match read_ip_mtu(sock, ifname, family) {
            Ok(mtu) => LinkMtu {
                value: clamp(mtu),
                readable: true,
            },
            Err(error) => {
                warn!(interface = %ifname, %error, assumed = FALLBACK_MTU, "cannot read the interface MTU; assuming the Ethernet default until it can be read");
                LinkMtu {
                    value: FALLBACK_MTU,
                    readable: false,
                }
            }
        }
    }

    /// A known MTU, for the runners' tests.
    #[cfg(test)]
    pub(crate) fn fixed(value: u16) -> Self {
        LinkMtu {
            value,
            readable: true,
        }
    }

    /// The MTU as the 16-bit Interface MTU field carries it.
    pub(crate) fn get(&self) -> u16 {
        self.value
    }

    /// Read the MTU again and log a change. A new MTU applies to the packets sent
    /// and the Database Descriptions received from now on. An adjacency already past
    /// ExStart stays: the MTU is only negotiated when a database exchange starts.
    pub(crate) fn refresh(&mut self, sock: &impl AsRawFd, ifname: &str, family: Family) {
        match self.update(read_ip_mtu(sock, ifname, family)) {
            Change::None => {}
            Change::From(from) => {
                info!(interface = %ifname, ?family, from, to = self.value, "OSPF interface MTU changed")
            }
            Change::Unreadable(error) => {
                warn!(interface = %ifname, %error, mtu = self.value, "cannot read the interface MTU; keeping the last known one")
            }
        }
    }

    /// Take over a reading; report a failure only when the one before succeeded.
    fn update(&mut self, reading: io::Result<u32>) -> Change {
        let was_readable = std::mem::replace(&mut self.readable, reading.is_ok());
        match reading {
            Ok(mtu) => {
                let before = std::mem::replace(&mut self.value, clamp(mtu));
                if before == self.value {
                    Change::None
                } else {
                    Change::From(before)
                }
            }
            Err(e) if was_readable => Change::Unreadable(e),
            Err(_) => Change::None,
        }
    }
}

/// An MTU as the 16-bit field carries it. A larger one (a loopback interface has
/// 65536) becomes 65535, which is also the largest IP packet OSPF can send.
fn clamp(mtu: u32) -> u16 {
    u16::try_from(mtu).unwrap_or(u16::MAX)
}

/// The largest IP packet of `family` that `ifname` sends unfragmented. For IPv6 that
/// can be less than the device MTU (`net.ipv6.conf.<interface>.mtu`).
fn read_ip_mtu(sock: &impl AsRawFd, ifname: &str, family: Family) -> io::Result<u32> {
    let device = device_mtu(sock, ifname)?;
    if family == Family::V4 {
        return Ok(device);
    }
    let ipv6 = std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{ifname}/mtu"))
        .ok()
        .and_then(|s| s.trim().parse().ok());
    Ok(ipv6.map_or(device, |mtu: u32| mtu.min(device)))
}

/// The device MTU of `ifname`, via `SIOCGIFMTU` on `sock`. Like the runners' other
/// interface ioctls this is network-namespace-aware, which `/sys/class/net` is not.
fn device_mtu(sock: &impl AsRawFd, ifname: &str) -> io::Result<u32> {
    let name = ifname.as_bytes();
    if name.len() >= libc::IF_NAMESIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    // `struct ifreq`: a 16-byte name, then `ifr_mtu`, an int.
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name);
    // SAFETY: `ifr` is a 40-byte `ifreq` buffer; SIOCGIFMTU fills it in place.
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFMTU, ifr.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    match i32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]) {
        mtu @ 1.. => Ok(mtu as u32),
        mtu => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the kernel reports an MTU of {mtu}"),
        )),
    }
}

/// The MTU check on one neighbour's Database Descriptions (RFC 2328 §10.6). It
/// remembers the mismatch it warned about: the neighbour repeats its first packet
/// every few seconds for as long as the mismatch lasts.
#[derive(Default, Debug)]
pub(crate) struct MtuCheck {
    warned: Option<(u16, u16)>,
}

impl MtuCheck {
    /// Whether to accept a Database Description that names MTU `theirs` on an
    /// interface with MTU `ours`. An MTU of 0 (a virtual link, or a sender that opts
    /// out) is always accepted, and `ignore` accepts any.
    ///
    /// A rejection is logged once, until either MTU changes: it is the only sign of
    /// why an adjacency stays in ExStart.
    pub(crate) fn accepts(
        &mut self,
        protocol: &str,
        interface: &str,
        neighbor: Ipv4Addr,
        (theirs, ours): (u16, u16),
        ignore: bool,
    ) -> bool {
        if ignore || theirs <= ours {
            self.warned = None;
            return true;
        }
        if self.is_new((theirs, ours)) {
            warn!(
                %interface,
                %neighbor,
                neighbor_mtu = theirs,
                interface_mtu = ours,
                "{protocol} Database Description rejected: the neighbour's MTU is larger than this interface's, so the adjacency stays in ExStart; set the same MTU on both ends"
            );
        }
        false
    }

    fn is_new(&mut self, mismatch: (u16, u16)) -> bool {
        self.warned.replace(mismatch) != Some(mismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gone() -> io::Result<u32> {
        Err(io::Error::from_raw_os_error(libc::ENODEV))
    }

    #[test]
    fn the_loopback_mtu_is_read_and_clamped_to_the_field() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let device = device_mtu(&sock, "lo").unwrap();
        assert!(device > 0);
        for family in [Family::V4, Family::V6] {
            let read = LinkMtu::read(&sock, "lo", family);
            assert!(read.readable);
            assert!(u32::from(read.get()) <= device);
        }
        assert_eq!(clamp(9100), 9100);
        assert_eq!(clamp(65_535), 65_535);
        assert_eq!(clamp(65_536), 65_535);
    }

    #[test]
    fn an_unreadable_mtu_falls_back_to_ethernet() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for name in ["wren-no-such", "an-interface-name-that-is-too-long"] {
            let read = LinkMtu::read(&sock, name, Family::V4);
            assert_eq!((read.get(), read.readable), (1500, false));
        }
    }

    #[test]
    fn a_failed_reading_keeps_the_last_mtu_and_is_reported_once() {
        let mut m = LinkMtu::fixed(9000);
        assert!(matches!(m.update(gone()), Change::Unreadable(_)));
        assert!(matches!(m.update(gone()), Change::None));
        assert_eq!(m.get(), 9000);
        assert!(matches!(m.update(Ok(9000)), Change::None));
        assert!(matches!(m.update(gone()), Change::Unreadable(_)));
    }

    #[test]
    fn a_changed_mtu_is_taken_over_and_reported_once() {
        let mut m = LinkMtu::fixed(1500);
        assert!(matches!(m.update(Ok(9100)), Change::From(1500)));
        assert!(matches!(m.update(Ok(9100)), Change::None));
        assert_eq!(m.get(), 9100);
    }

    #[test]
    fn only_a_larger_neighbour_mtu_is_rejected() {
        let nbr = Ipv4Addr::new(10, 0, 0, 2);
        let accepts = |theirs, ours, ignore| {
            MtuCheck::default().accepts("OSPFv2", "eth0", nbr, (theirs, ours), ignore)
        };
        assert!(accepts(9100, 9100, false));
        assert!(accepts(1500, 9100, false));
        assert!(!accepts(9100, 1500, false));
        assert!(!accepts(1501, 1500, false));
        assert!(accepts(0, 1500, false));
        assert!(accepts(9100, 1500, true));
    }

    #[test]
    fn a_mismatch_is_new_once_until_an_mtu_changes_or_it_is_resolved() {
        let mut check = MtuCheck::default();
        assert!(check.is_new((9100, 1500)));
        assert!(!check.is_new((9100, 1500)));
        assert!(check.is_new((9100, 4000)));
        assert!(!check.is_new((9100, 4000)));
        let nbr = Ipv4Addr::new(10, 0, 0, 2);
        assert!(check.accepts("OSPFv2", "eth0", nbr, (9100, 9100), false));
        assert!(check.is_new((9100, 4000)));
    }
}
