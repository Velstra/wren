//! Which kind of BFD session a peer gets, and how a session is identified.
//!
//! A **single-hop** session (RFC 5881) watches a neighbour on the link, a **multihop** one
//! (RFC 5883) a peer any number of routers away. The two use different UDP ports and never
//! talk to each other, so both ends have to choose the same kind. Left to itself, wren
//! chooses as FRR does: multihop for an iBGP peer, or an eBGP peer allowed more than one
//! hop, that is not on a connected network.

use std::net::{IpAddr, Ipv6Addr};

use wren_core::RT_TABLE_MAIN;

use crate::bfd_echo::is_link_local_v6;

/// Where a session's packets go: the peer, the interface it is on if its address is a
/// link-local one (`0` otherwise), and the VRF's routing table.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Target {
    pub peer: IpAddr,
    pub scope: u32,
    pub table: u32,
}

impl Target {
    /// `scope` is the interface of a link-local peer, which says all there is to say about
    /// where the peer is: its VRF is left out, so that protocols that know it and protocols
    /// that do not share the session.
    pub fn new(peer: IpAddr, scope: u32, table: u32) -> Target {
        let link_local = is_link_local(peer);
        Target {
            peer,
            scope: if link_local { scope } else { 0 },
            table: if link_local { RT_TABLE_MAIN } else { table },
        }
    }

    /// Whether this is the neighbour with address `peer` on interface `ifindex`. Only a
    /// link-local address needs the interface: another one is the same neighbour on all.
    #[cfg_attr(
        not(any(feature = "ospf3", feature = "isis", feature = "babel")),
        allow(dead_code)
    )]
    pub fn is_neighbour(&self, peer: IpAddr, ifindex: u32) -> bool {
        self.peer == peer && (self.scope == 0 || self.scope == ifindex)
    }
}

/// Whether `ip` is an IPv6 link-local address, which no router forwards to.
pub fn is_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if is_link_local_v6(&v6))
}

/// The kind of a session.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Hops {
    /// RFC 5881: the peer is a neighbour on the link.
    Single,
    /// RFC 5883: there may be routers in between.
    Multi,
}

/// How a session is found: the kind, the peer, and for a multihop session the local
/// address as well. The local address of a single-hop session is the kernel's choice, as
/// two systems have only one such session on a link.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SessionKey {
    pub to: Target,
    pub hops: Hops,
    /// The local address a multihop session was configured with, `None` if it was not.
    pub local: Option<IpAddr>,
}

impl SessionKey {
    pub fn single_hop(to: Target) -> SessionKey {
        SessionKey {
            to,
            hops: Hops::Single,
            local: None,
        }
    }

    pub fn multihop(to: Target, local: Option<IpAddr>) -> SessionKey {
        SessionKey {
            to,
            hops: Hops::Multi,
            local,
        }
    }
}

/// Which kind of session a protocol asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach {
    /// This kind.
    Fixed(Hops),
    /// Multihop, unless the peer is on a connected network.
    Auto,
}

/// What a protocol wants of the session to a peer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PathOptions {
    pub reach: Reach,
    /// The local address of a multihop session, `None` for the kernel's choice.
    pub local: Option<IpAddr>,
    /// The lowest TTL / Hop Limit a packet of a multihop session may arrive with.
    pub min_ttl: u8,
    /// Whether that limit is configured (`bfd-min-ttl`), so that a single-hop session, which
    /// has no use for it, deserves a warning.
    pub limited: bool,
}

impl PathOptions {
    /// For the neighbours of the IGPs, which are on the link by definition.
    #[cfg_attr(
        not(any(
            feature = "rip",
            feature = "babel",
            feature = "ospf",
            feature = "ospf3",
            feature = "isis"
        )),
        allow(dead_code)
    )]
    pub const SINGLE_HOP: PathOptions = PathOptions {
        reach: Reach::Fixed(Hops::Single),
        local: None,
        min_ttl: 1,
        limited: false,
    };

    /// The session that serves these options now. `connected` tells whether the peer is on
    /// a connected network, `None` if that is not known; single-hop then, as an address can
    /// be on several links but a wrong guess here corrects itself.
    pub fn place(&self, to: Target, connected: impl FnOnce() -> Option<bool>) -> SessionKey {
        let hops = match self.reach {
            Reach::Fixed(hops) => hops,
            Reach::Auto if to.scope != 0 || is_link_local(to.peer) => Hops::Single,
            Reach::Auto => match connected() {
                Some(false) => Hops::Multi,
                Some(true) | None => Hops::Single,
            },
        };
        match hops {
            Hops::Single => SessionKey::single_hop(to),
            Hops::Multi => SessionKey::multihop(to, self.local),
        }
    }
}

/// The unspecified address of the family of `ip`.
pub fn unspecified(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auto(local: Option<&str>) -> PathOptions {
        PathOptions {
            reach: Reach::Auto,
            local: local.map(|l| l.parse().unwrap()),
            min_ttl: 1,
            limited: false,
        }
    }

    #[test]
    fn a_peer_on_no_connected_network_is_multihop() {
        let to = Target::new("192.0.2.2".parse().unwrap(), 0, RT_TABLE_MAIN);
        let local = Some("192.0.2.1");
        let far = auto(local).place(to, || Some(false));
        assert_eq!(far, SessionKey::multihop(to, auto(local).local));
        // On the link there is one session, whatever the local address.
        let near = auto(local).place(to, || Some(true));
        assert_eq!(near, SessionKey::single_hop(to));
        assert_eq!(auto(None).place(to, || None).hops, Hops::Single);
    }

    #[test]
    fn a_fixed_kind_does_not_ask() {
        let to = Target::new("192.0.2.2".parse().unwrap(), 0, RT_TABLE_MAIN);
        for hops in [Hops::Single, Hops::Multi] {
            let options = PathOptions {
                reach: Reach::Fixed(hops),
                ..auto(None)
            };
            assert_eq!(options.place(to, || unreachable!()).hops, hops);
        }
    }

    #[test]
    fn a_link_local_peer_is_never_multihop() {
        for scope in [0, 7] {
            let to = Target::new("fe80::1".parse().unwrap(), scope, 100);
            assert_eq!(to.table, RT_TABLE_MAIN);
            assert_eq!(auto(None).place(to, || Some(false)).hops, Hops::Single);
        }
        let global = Target::new("2001:db8::1".parse().unwrap(), 7, 100);
        assert_eq!((global.scope, global.table), (0, 100));
    }
}
