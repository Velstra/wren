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

use crate::{connected, links, waiting};

/// How many devices may be stacked on each other when looking for the VRF.
const MAX_STACK: usize = 8;

/// The local addresses and the state of the interfaces, read again on request.
#[derive(Debug, Default)]
pub(crate) struct LocalAddrs {
    /// The OSPF interfaces, which are all in the same routing domain (VRF). None: a fixed
    /// state, for the tests.
    ifaces: Vec<String>,
    /// The VRF device of that domain, `None` outside any VRF.
    vrf: Option<String>,
    state: State,
    changed: bool,
    /// The last reading failed, which was reported.
    failed: bool,
}

/// What one reading found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) addrs: BTreeSet<IpAddr>,
    /// The OSPF interfaces that are up and have a carrier.
    pub(crate) up: BTreeSet<String>,
}

impl LocalAddrs {
    /// The addresses in the VRF of the OSPF interfaces `ifaces`, or outside any VRF if they
    /// are in none. These are all that are configured: some may appear later. Each comes
    /// with its own addresses: as long as nothing can be read, they are the local ones.
    pub(crate) fn read(ifaces: impl IntoIterator<Item = (String, Vec<IpAddr>)>) -> Self {
        let mut local = Self::before_reading(ifaces);
        local.refresh();
        local.changed = false;
        local
    }

    fn before_reading(ifaces: impl IntoIterator<Item = (String, Vec<IpAddr>)>) -> Self {
        let (ifaces, addrs): (Vec<_>, Vec<_>) = ifaces.into_iter().unzip();
        LocalAddrs {
            state: State {
                addrs: addrs.into_iter().flatten().collect(),
                up: ifaces.iter().cloned().collect(),
            },
            ifaces,
            ..Self::default()
        }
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
        if self.ifaces.is_empty() {
            return;
        }
        let probe = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0));
        let reading = probe.and_then(|probe| Ok((Reading::new(&self.ifaces)?, probe)));
        let failed = reading.is_err();
        match reading {
            Ok((reading, probe)) => self.update(&reading, |ifname| vrf_of(&probe, ifname)),
            Err(error) if !self.failed => {
                warn!(%error, "cannot read the local addresses; keeping the last known ones");
            }
            Err(_) => {}
        }
        self.failed = failed;
    }

    /// Take over a reading; `vrf_of` tells the VRF of an interface.
    fn update(&mut self, reading: &Reading, vrf_of: impl Fn(&str) -> Option<String>) {
        let with_address = reading.addrs.iter().map(|(ifname, _)| ifname.as_str());
        let vrfs: BTreeMap<&str, Option<String>> = with_address
            .chain(reading.up.keys().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|ifname| (ifname, vrf_of(ifname)))
            .collect();
        // An interface that is gone, or was just created again, says nothing about the
        // VRF. The known one stays while an OSPF interface is in it, or none is left.
        let mut ours = self.ifaces.iter().filter_map(|i| vrfs.get(i.as_str()));
        if let Some(first) = ours.clone().next() {
            if !ours.any(|vrf| *vrf == self.vrf) {
                self.vrf = first.clone();
            }
        }
        let ours = |ifname: &str| vrfs[ifname] == self.vrf;
        let addrs = reading.addrs.iter().filter(|(ifname, _)| ours(ifname));
        let up = reading.up.iter().filter(|(_, up)| **up);
        let state = State {
            addrs: addrs.map(|(_, addr)| *addr).collect(),
            up: up.map(|(ifname, _)| ifname.clone()).collect(),
        };
        self.changed |= state != self.state;
        self.state = state;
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

    /// The IPv4 addresses, in ascending order.
    #[cfg_attr(not(feature = "ospf"), allow(dead_code))]
    pub(crate) fn ipv4(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.state.addrs.iter().filter_map(|addr| match addr {
            IpAddr::V4(addr) => Some(*addr),
            IpAddr::V6(_) => None,
        })
    }

    /// Whether the interface `ifname` can carry traffic.
    #[cfg_attr(not(feature = "ospf"), allow(dead_code))]
    pub(crate) fn is_up(&self, ifname: &str) -> bool {
        self.state.up.contains(ifname)
    }
}

/// What the kernel has now.
#[derive(Default)]
struct Reading {
    /// The OSPF interfaces that exist, and whether each is up and has a carrier.
    up: BTreeMap<String, bool>,
    /// The addresses of all interfaces.
    addrs: Vec<(String, IpAddr)>,
}

impl Reading {
    fn new(ifaces: &[String]) -> io::Result<Self> {
        let mut up = BTreeMap::new();
        for ifname in ifaces {
            match is_up(ifname) {
                Ok(is_up) => {
                    up.insert(ifname.clone(), is_up);
                }
                Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {}
                Err(e) => return Err(e),
            }
        }
        let addrs = connected::all()?.into_iter();
        Ok(Reading {
            up,
            addrs: addrs.map(|a| (a.interface, a.addr)).collect(),
        })
    }
}

/// Whether the interface `ifname` is up and has a carrier; `ENODEV` if there is none.
fn is_up(ifname: &str) -> io::Result<bool> {
    if let Some(up) = links::is_up(ifname) {
        return Ok(up);
    }
    let has = |flag| waiting::has_flag(ifname, flag);
    Ok(has(libc::IFF_UP)? && has(libc::IFF_RUNNING)?)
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
        let mut local = LocalAddrs::read([("lo".to_string(), Vec::new())]);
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

    fn on(ifname: &str, addr: &str) -> (String, IpAddr) {
        (ifname.into(), addr.parse().unwrap())
    }

    /// `vlan1` and `vlan2` with OSPF are in the VRF `blue`, `veth0` is outside.
    fn in_blue() -> (LocalAddrs, Reading) {
        let local = LocalAddrs {
            ifaces: vec!["vlan1".into(), "vlan2".into()],
            ..LocalAddrs::default()
        };
        let reading = Reading {
            up: BTreeMap::from([("vlan1".into(), true), ("vlan2".into(), true)]),
            addrs: vec![
                on("vlan1", "10.0.1.1"),
                on("vlan2", "10.0.2.1"),
                on("lan", "10.0.3.1"),
                on("veth0", "172.17.0.1"),
            ],
        };
        (local, reading)
    }

    fn blue(ifname: &str) -> Option<String> {
        (ifname != "veth0").then(|| "blue".into())
    }

    fn addrs(local: &LocalAddrs) -> Vec<String> {
        local.addrs().iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn the_vrf_stays_known_when_its_interfaces_go() {
        let (mut local, mut now) = in_blue();
        local.update(&now, blue);
        assert_eq!(addrs(&local), ["10.0.1.1", "10.0.2.1", "10.0.3.1"]);
        // The first interface is deleted, a virtual address arrives on another one.
        now.up.remove("vlan1");
        now.addrs.remove(0);
        now.addrs.push(on("lan", "10.0.3.9"));
        local.update(&now, blue);
        assert_eq!(addrs(&local), ["10.0.2.1", "10.0.3.1", "10.0.3.9"]);
        // It is created again and not in the VRF yet.
        now.up.insert("vlan1".into(), true);
        now.addrs.push(on("vlan1", "10.0.1.1"));
        let not_yet = |ifname: &str| blue(ifname).filter(|_| ifname != "vlan1");
        local.update(&now, not_yet);
        assert_eq!(addrs(&local), ["10.0.2.1", "10.0.3.1", "10.0.3.9"]);
        // No OSPF interface is left.
        now.up.clear();
        now.addrs.retain(|(ifname, _)| !ifname.starts_with("vlan"));
        local.update(&now, blue);
        assert_eq!(addrs(&local), ["10.0.3.1", "10.0.3.9"]);
        // They come back, all of them outside the VRF.
        now.up.insert("vlan2".into(), true);
        now.addrs.push(on("vlan2", "10.0.2.1"));
        local.update(&now, |ifname| blue(ifname).filter(|_| ifname == "lan"));
        assert_eq!(addrs(&local), ["10.0.2.1", "172.17.0.1"]);
    }

    /// As at a start before the interfaces exist: what is known changes when they come.
    #[test]
    fn an_interface_without_an_address_tells_the_vrf() {
        let (mut local, mut now) = in_blue();
        now.up.clear();
        now.addrs.drain(..2);
        local.update(&now, blue);
        assert_eq!(addrs(&local), ["172.17.0.1"]);
        now.up.insert("vlan1".into(), false);
        local.take_change();
        local.update(&now, blue);
        assert_eq!(addrs(&local), ["10.0.3.1"]);
        assert!(local.take_change() && !local.is_up("vlan1"));
        now.up.insert("vlan1".into(), true);
        local.update(&now, blue);
        assert!(local.take_change() && local.is_up("vlan1"));
    }

    /// Before the first successful reading the addresses of the interfaces are known.
    #[test]
    fn the_interfaces_own_addresses_count_until_a_reading_succeeds() {
        let own = |ifname: &str, addr: &str| (ifname.to_string(), vec![addr.parse().unwrap()]);
        let known =
            LocalAddrs::before_reading([own("vlan1", "10.0.1.1"), own("vlan2", "10.0.2.1")]);
        assert_eq!(addrs(&known), ["10.0.1.1", "10.0.2.1"]);
        assert!(known.is_up("vlan2"));
        // A virtual address that was there at the start and has moved is not kept.
        let mut local = known;
        local.update(
            &Reading {
                addrs: vec![on("vlan1", "10.0.1.1"), on("vlan2", "10.0.2.2")],
                ..Reading::default()
            },
            |_| None,
        );
        assert_eq!(addrs(&local), ["10.0.1.1", "10.0.2.2"]);
    }
}
