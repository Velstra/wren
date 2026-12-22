//! The addresses of this machine, as OSPFv2 and OSPFv3 need them.
//!
//! An external route whose forwarding address is our own must not be used: it would
//! have ourselves as the gateway. That holds for every address in the routing domain,
//! not only for those of the OSPF interfaces, and it changes while we run: a virtual
//! address moves from one router of a pair to the other.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::os::fd::AsRawFd;

use tracing::warn;

use crate::connected;

/// How many devices may be stacked on each other when looking for the VRF.
const MAX_STACK: usize = 8;

/// The local addresses and the state of the interfaces, read again on request.
#[derive(Debug, Default)]
pub(crate) struct LocalAddrs {
    /// An interface of the routing domain (VRF) the addresses are wanted for; `None`: a
    /// fixed set, for the tests.
    domain: Option<String>,
    state: State,
    changed: bool,
    /// The last reading failed, which was reported.
    failed: bool,
}

/// What one reading found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) addrs: BTreeSet<IpAddr>,
    /// The interfaces that are up and have a carrier.
    pub(crate) up: BTreeSet<String>,
}

impl LocalAddrs {
    /// The addresses in the VRF of `ifname`, or outside any VRF if it is in none.
    pub(crate) fn read(ifname: &str) -> Self {
        let mut local = LocalAddrs {
            domain: Some(ifname.to_string()),
            ..Self::default()
        };
        local.refresh();
        local.changed = false;
        local
    }

    /// A known state that [`Self::refresh`] leaves alone, for the runners' tests.
    #[cfg(test)]
    pub(crate) fn fixed(addrs: &[&str], up: &[&str]) -> Self {
        LocalAddrs {
            state: State {
                addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
                up: up.iter().map(|i| i.to_string()).collect(),
            },
            ..Self::default()
        }
    }

    /// Read everything again. If that fails, the last known state stays.
    pub(crate) fn refresh(&mut self) {
        let Some(domain) = &self.domain else {
            return;
        };
        let state = read(domain);
        let failed = state.is_err();
        match state {
            Ok(state) => {
                self.changed |= state != self.state;
                self.state = state;
            }
            Err(error) if !self.failed => {
                warn!(%error, "cannot read the local addresses; keeping the last known ones");
            }
            Err(_) => {}
        }
        self.failed = failed;
    }

    /// Whether anything changed since this was last asked.
    pub(crate) fn take_change(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    pub(crate) fn addrs(&self) -> &BTreeSet<IpAddr> {
        &self.state.addrs
    }

    #[cfg_attr(not(feature = "ospf"), allow(dead_code))]
    pub(crate) fn contains(&self, addr: impl Into<IpAddr>) -> bool {
        self.state.addrs.contains(&addr.into())
    }

    /// Whether the interface `ifname` can carry traffic.
    #[cfg_attr(not(feature = "ospf"), allow(dead_code))]
    pub(crate) fn is_up(&self, ifname: &str) -> bool {
        self.state.up.contains(ifname)
    }
}

/// One entry of `getifaddrs`: every interface has one without an address, too.
struct Entry {
    ifname: String,
    up: bool,
    addr: Option<IpAddr>,
}

fn read(domain: &str) -> io::Result<State> {
    let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    let domain = vrf_of(&probe, domain);
    let mut state = State::default();
    let mut vrfs = BTreeMap::new();
    for entry in entries()? {
        if let Some(addr) = entry.addr {
            let vrf = vrfs
                .entry(entry.ifname.clone())
                .or_insert_with_key(|ifname| vrf_of(&probe, ifname));
            if *vrf == domain {
                state.addrs.insert(addr);
            }
        }
        if entry.up {
            state.up.insert(entry.ifname);
        }
    }
    Ok(state)
}

fn entries() -> io::Result<Vec<Entry>> {
    const UP: u32 = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    let mut out = Vec::new();
    connected::for_each_ifaddr(|ifname, ifa| {
        out.push(Entry {
            ifname: ifname.to_string(),
            up: ifa.ifa_flags & UP == UP,
            addr: connected::ip_of(ifa.ifa_addr),
        })
    })?;
    Ok(out)
}

/// The VRF device `ifname` is or belongs to, also through a bridge or a bond.
///
/// `/sys` shows the network namespace it was mounted in. If that is another one, the
/// interfaces are usually not found there and count as outside any VRF, so that more
/// addresses are taken for local, not fewer.
fn vrf_of(probe: &UdpSocket, ifname: &str) -> Option<String> {
    let mut device = ifname.to_string();
    for _ in 0..MAX_STACK {
        if driver(probe, &device).is_ok_and(|name| name == b"vrf") {
            return Some(device);
        }
        let master = std::fs::read_link(format!("/sys/class/net/{device}/master")).ok()?;
        device = master.file_name()?.to_string_lossy().into_owned();
    }
    None
}

/// The driver of `ifname`, via `ETHTOOL_GDRVINFO`, which needs no privilege.
fn driver(probe: &UdpSocket, ifname: &str) -> io::Result<Vec<u8>> {
    const ETHTOOL_GDRVINFO: u32 = 3;
    /// `struct ethtool_drvinfo`: the command, then the 32-byte name of the driver.
    const DRVINFO_LEN: usize = 196;
    #[repr(C, align(8))]
    struct DrvInfo([u8; DRVINFO_LEN]);
    /// `struct ifreq` with `ifr_data`, padded to its full size.
    #[repr(C)]
    struct IfReq {
        name: [u8; libc::IF_NAMESIZE],
        data: *mut DrvInfo,
        pad: [u8; 16],
    }

    let mut info = DrvInfo([0; DRVINFO_LEN]);
    info.0[..4].copy_from_slice(&ETHTOOL_GDRVINFO.to_ne_bytes());
    let mut req = IfReq {
        name: [0; libc::IF_NAMESIZE],
        data: &mut info,
        pad: [0; 16],
    };
    if ifname.len() >= req.name.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    req.name[..ifname.len()].copy_from_slice(ifname.as_bytes());
    // SAFETY: `req` is an ifreq whose data points to an `ethtool_drvinfo`; both outlive
    // the call.
    if unsafe { libc::ioctl(probe.as_raw_fd(), libc::SIOCETHTOOL as _, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = &info.0[4..36];
    let len = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    Ok(name[..len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_loopback_addresses_are_found_and_a_change_is_told_once() {
        let mut local = LocalAddrs::read("lo");
        assert!(local.contains(Ipv4Addr::LOCALHOST));
        assert!(!local.contains(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(local.is_up("lo") && !local.is_up("no-such-interface"));
        assert!(!local.take_change());

        // As if an address had gone away since.
        local.state.addrs.insert("192.0.2.1".parse().unwrap());
        local.refresh();
        assert!(!local.contains(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(local.take_change());
        assert!(!local.take_change());
    }
}
