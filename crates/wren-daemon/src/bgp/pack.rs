//! Packing routes into UPDATE messages.
//!
//! One UPDATE carries any number of routes with the same path attributes (RFC 4271
//! §4.3), up to the message size. A full table has several routes per set of
//! attributes, so packing them saves most of the messages.

use std::collections::{BTreeMap, HashMap};

use wren_bgp::attr::PathAttribute;
use wren_bgp::evpn::{encode_evpn_nlri, EvpnNlri};
use wren_bgp::flowspec_rib::FlowSpecNlri;
use wren_bgp::link_state::LinkStateNlri;
use wren_bgp::message::{AddPath, Message, Update};
use wren_bgp::sr_policy::SrPolicyNlri;
use wren_bgp::vpn::VpnNlri;
use wren_bgp::{AFI_IPV4, AFI_IPV6, MAX_MESSAGE_LEN, SAFI_UNICAST};
use wren_core::Prefix;

/// Room left in a message for the length field of a multiprotocol attribute, which
/// gains an octet once its value passes 255 octets.
const MARGIN: usize = 8;

/// The NLRI of one address family, as UPDATEs carry it.
pub(super) trait Nlri: Clone {
    /// Where an announcement puts the routes: the attribute and its next hop.
    type Reach: Clone;

    /// The address family, for one whose withdrawals name it.
    fn afi(&self) -> u16;
    /// The octets the route takes in a message; `add_path` with a Path Identifier.
    fn wire_len(&self, add_path: bool) -> usize;
    /// The UPDATE that announces `routes` with `attributes`.
    fn announce(reach: &Self::Reach, attributes: Vec<PathAttribute>, routes: Vec<Self>) -> Update;
    /// The UPDATE that withdraws `routes`, all of the address family `afi`.
    fn withdraw(afi: u16, routes: Vec<Self>) -> Update;
}

/// Collects routes and packs them into as few UPDATEs as their attributes and the
/// message size allow.
pub(super) struct Packer<N: Nlri> {
    four_octet: bool,
    add_path: bool,
    withdrawn: BTreeMap<u16, Vec<N>>,
    groups: Vec<Group<N>>,
    /// The group for each set of attributes, by their encoding.
    by_attributes: HashMap<Vec<u8>, usize>,
}

/// The routes that share an UPDATE.
struct Group<N: Nlri> {
    reach: N::Reach,
    attributes: Vec<PathAttribute>,
    /// The octets a message has for routes next to the attributes.
    room: usize,
    routes: Vec<N>,
}

/// A set of attributes a [`Packer`] knows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct GroupId(usize);

impl<N: Nlri> Packer<N> {
    /// A packer for a session that encodes 4-octet AS numbers (RFC 6793) and Path
    /// Identifiers (RFC 7911) as given.
    pub(super) fn new(four_octet: bool, add_path: bool) -> Self {
        Self {
            four_octet,
            add_path,
            withdrawn: BTreeMap::new(),
            groups: Vec::new(),
            by_attributes: HashMap::new(),
        }
    }

    /// The group of the routes announced with `attributes` and `reach`. `None` if they
    /// leave no room for a single route in a message, so that they cannot be announced.
    pub(super) fn group(
        &mut self,
        attributes: Vec<PathAttribute>,
        reach: N::Reach,
    ) -> Option<GroupId> {
        // The message without a route is measured, not computed, and serves as the key
        // too: equal octets are equal attributes and the same next hop.
        let empty = self.encode(N::announce(&reach, attributes.clone(), vec![]));
        let room = MAX_MESSAGE_LEN.saturating_sub(empty.len() + MARGIN);
        // The longest route: an EVPN or BGP-LS one may need more, and is then refused
        // by `announce`.
        const LONGEST_PREFIX: usize = 4 + 1 + 16;
        if room < LONGEST_PREFIX {
            return None;
        }
        let next = self.groups.len();
        let index = *self.by_attributes.entry(empty).or_insert(next);
        if index == next {
            self.groups.push(Group {
                reach,
                attributes,
                room,
                routes: Vec::new(),
            });
        }
        Some(GroupId(index))
    }

    /// Announce `route` in `group`. Returns `false` if the two do not fit into one
    /// message, so that the route cannot be announced.
    #[must_use]
    pub(super) fn announce(&mut self, group: GroupId, route: N) -> bool {
        let group = &mut self.groups[group.0];
        let fits = route.wire_len(self.add_path) <= group.room;
        if fits {
            group.routes.push(route);
        }
        fits
    }

    pub(super) fn withdraw(&mut self, route: N) {
        self.withdrawn.entry(route.afi()).or_default().push(route);
    }

    /// The encoded messages, withdrawals first: they free resources at the peer.
    pub(super) fn into_messages(mut self) -> Vec<Vec<u8>> {
        let mut messages = Vec::new();
        for (afi, routes) in std::mem::take(&mut self.withdrawn) {
            let empty = self.encode(N::withdraw(afi, vec![])).len();
            let room = MAX_MESSAGE_LEN - empty - MARGIN;
            for chunk in self.split(routes, room) {
                messages.push(self.encode(N::withdraw(afi, chunk)));
            }
        }
        for group in std::mem::take(&mut self.groups) {
            for chunk in self.split(group.routes, group.room) {
                let update = N::announce(&group.reach, group.attributes.clone(), chunk);
                messages.push(self.encode(update));
            }
        }
        messages
    }

    /// Split `routes` into chunks of at most `room` octets.
    fn split(&self, routes: Vec<N>, room: usize) -> Vec<Vec<N>> {
        let mut chunks = Vec::new();
        let mut chunk = Vec::new();
        let mut used = 0;
        for route in routes {
            let len = route.wire_len(self.add_path);
            if used + len > room && !chunk.is_empty() {
                chunks.push(std::mem::take(&mut chunk));
                used = 0;
            }
            chunk.push(route);
            used += len;
        }
        if !chunk.is_empty() {
            chunks.push(chunk);
        }
        chunks
    }

    fn encode(&self, update: Update) -> Vec<u8> {
        Message::Update(update).encode(self.four_octet, AddPath::ipv4(self.add_path))
    }
}

/// A unicast route: its prefix, and the Path Identifier it is announced under
/// (RFC 7911), 0 for the only one.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) struct UnicastNlri {
    pub(super) prefix: Prefix,
    pub(super) path_id: u32,
}

impl From<Prefix> for UnicastNlri {
    fn from(prefix: Prefix) -> Self {
        Self { prefix, path_id: 0 }
    }
}

/// Where a unicast announcement puts its prefixes.
#[derive(Clone)]
pub(super) enum UnicastReach {
    /// The NLRI field, for IPv4. The next hop is the NEXT_HOP attribute.
    Nlri,
    /// MP_REACH_NLRI (RFC 4760): IPv6, or IPv4 with an IPv6 next hop (RFC 8950).
    Mp { afi: u16, next_hop: Vec<u8> },
}

impl Nlri for UnicastNlri {
    type Reach = UnicastReach;

    fn afi(&self) -> u16 {
        if self.prefix.is_ipv4() {
            AFI_IPV4
        } else {
            AFI_IPV6
        }
    }

    fn wire_len(&self, add_path: bool) -> usize {
        // One length octet and the octets the prefix length covers (RFC 4271 §4.3).
        let prefix = 1 + usize::from(self.prefix.len()).div_ceil(8);
        // Path Identifiers are negotiated for IPv4 only.
        prefix
            + if add_path && self.prefix.is_ipv4() {
                4
            } else {
                0
            }
    }

    fn announce(
        reach: &UnicastReach,
        mut attributes: Vec<PathAttribute>,
        routes: Vec<Self>,
    ) -> Update {
        let nlri = routes.iter().map(|r| r.prefix).collect();
        let path_ids = routes.iter().map(|r| r.path_id).collect();
        match reach {
            UnicastReach::Nlri => Update {
                attributes,
                nlri,
                nlri_path_ids: path_ids,
                ..Default::default()
            },
            UnicastReach::Mp { afi, next_hop } => {
                attributes.push(PathAttribute::MpReachNlri {
                    afi: *afi,
                    safi: SAFI_UNICAST,
                    next_hop: next_hop.clone(),
                    nlri,
                    path_ids,
                });
                Update {
                    attributes,
                    ..Default::default()
                }
            }
        }
    }

    fn withdraw(afi: u16, routes: Vec<Self>) -> Update {
        let withdrawn = routes.iter().map(|r| r.prefix).collect();
        if afi == AFI_IPV4 {
            return Update {
                withdrawn,
                withdrawn_path_ids: routes.iter().map(|r| r.path_id).collect(),
                ..Default::default()
            };
        }
        with_attribute(PathAttribute::MpUnreachNlri {
            afi,
            safi: SAFI_UNICAST,
            withdrawn,
            path_ids: vec![],
        })
    }
}

/// The UPDATE that consists of one attribute.
fn with_attribute(attribute: PathAttribute) -> Update {
    Update {
        attributes: vec![attribute],
        ..Default::default()
    }
}

/// `attributes` and one more, as an UPDATE.
fn with_reach(mut attributes: Vec<PathAttribute>, reach: PathAttribute) -> Update {
    attributes.push(reach);
    Update {
        attributes,
        ..Default::default()
    }
}

/// The octets `encode` writes.
fn encoded_len(encode: impl FnOnce(&mut Vec<u8>)) -> usize {
    let mut out = Vec::new();
    encode(&mut out);
    out.len()
}

impl Nlri for EvpnNlri {
    /// The next hop.
    type Reach = Vec<u8>;

    fn afi(&self) -> u16 {
        wren_bgp::AFI_L2VPN
    }

    fn wire_len(&self, _: bool) -> usize {
        encoded_len(|out| encode_evpn_nlri(out, self))
    }

    fn announce(next_hop: &Vec<u8>, attributes: Vec<PathAttribute>, nlri: Vec<Self>) -> Update {
        let next_hop = next_hop.clone();
        with_reach(attributes, PathAttribute::MpReachEvpn { next_hop, nlri })
    }

    fn withdraw(_: u16, withdrawn: Vec<Self>) -> Update {
        with_attribute(PathAttribute::MpUnreachEvpn { withdrawn })
    }
}

impl Nlri for VpnNlri {
    /// The next hop in its VPN form.
    type Reach = Vec<u8>;

    fn afi(&self) -> u16 {
        AFI_IPV4
    }

    fn wire_len(&self, _: bool) -> usize {
        // Length octet, one label, the RD, the prefix (RFC 4364 §4.3.4, RFC 8277 §2).
        1 + 3 + 8 + usize::from(self.prefix.len()).div_ceil(8)
    }

    fn announce(next_hop: &Vec<u8>, attributes: Vec<PathAttribute>, nlri: Vec<Self>) -> Update {
        let next_hop = next_hop.clone();
        with_reach(attributes, PathAttribute::MpReachVpn { next_hop, nlri })
    }

    fn withdraw(_: u16, withdrawn: Vec<Self>) -> Update {
        with_attribute(PathAttribute::MpUnreachVpn { withdrawn })
    }
}

impl Nlri for FlowSpecNlri {
    /// The address family. A flow rule has no next hop (RFC 8955 §4).
    type Reach = u16;

    fn afi(&self) -> u16 {
        self.afi
    }

    fn wire_len(&self, _: bool) -> usize {
        encoded_len(|out| self.spec.encode(out))
    }

    fn announce(afi: &u16, attributes: Vec<PathAttribute>, routes: Vec<Self>) -> Update {
        let reach = PathAttribute::MpReachFlowSpec {
            afi: *afi,
            next_hop: vec![],
            nlri: routes.into_iter().map(|r| r.spec).collect(),
        };
        with_reach(attributes, reach)
    }

    fn withdraw(afi: u16, routes: Vec<Self>) -> Update {
        with_attribute(PathAttribute::MpUnreachFlowSpec {
            afi,
            withdrawn: routes.into_iter().map(|r| r.spec).collect(),
        })
    }
}

impl Nlri for SrPolicyNlri {
    /// The address family of the endpoint (RFC 9256 §2.1), and the next hop, which no
    /// receiver uses.
    type Reach = (u16, Vec<u8>);

    fn afi(&self) -> u16 {
        if self.endpoint.is_ipv6() {
            AFI_IPV6
        } else {
            AFI_IPV4
        }
    }

    fn wire_len(&self, _: bool) -> usize {
        encoded_len(|out| self.encode(out))
    }

    fn announce(
        (afi, next_hop): &(u16, Vec<u8>),
        attributes: Vec<PathAttribute>,
        nlri: Vec<Self>,
    ) -> Update {
        let reach = PathAttribute::MpReachSrPolicy {
            afi: *afi,
            next_hop: next_hop.clone(),
            nlri,
        };
        with_reach(attributes, reach)
    }

    fn withdraw(afi: u16, withdrawn: Vec<Self>) -> Update {
        with_attribute(PathAttribute::MpUnreachSrPolicy { afi, withdrawn })
    }
}

impl Nlri for LinkStateNlri {
    /// The next hop, which carries no meaning for BGP-LS but has to be there.
    type Reach = Vec<u8>;

    fn afi(&self) -> u16 {
        wren_bgp::AFI_LINK_STATE
    }

    fn wire_len(&self, _: bool) -> usize {
        encoded_len(|out| self.encode(out))
    }

    fn announce(next_hop: &Vec<u8>, attributes: Vec<PathAttribute>, nlri: Vec<Self>) -> Update {
        let next_hop = next_hop.clone();
        with_reach(
            attributes,
            PathAttribute::MpReachLinkState { next_hop, nlri },
        )
    }

    fn withdraw(_: u16, withdrawn: Vec<Self>) -> Update {
        with_attribute(PathAttribute::MpUnreachLinkState { withdrawn })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;
    use wren_bgp::attr::{AsPathSegment, Origin};
    use wren_bgp::evpn::Esi;
    use wren_bgp::vpn::encode_vpn_next_hop;

    const NEXT_HOP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    /// The attributes of a route with the MED `med`.
    fn attributes(med: u32) -> Vec<PathAttribute> {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001, 65002, 65003])]),
            PathAttribute::NextHop(NEXT_HOP),
            PathAttribute::MultiExitDisc(med),
        ]
    }

    fn v4(k: u32, path_id: u32) -> UnicastNlri {
        let addr = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + k));
        let prefix = Prefix::new(addr, 32).unwrap();
        UnicastNlri { prefix, path_id }
    }

    fn v6(k: u128) -> UnicastNlri {
        let addr = IpAddr::V6(Ipv6Addr::from((0x2001_0db8 << 96) + k));
        Prefix::new(addr, 128).unwrap().into()
    }

    fn vpn(k: u32) -> VpnNlri {
        let rd = wren_core::RouteDistinguisher::parse("65001:1").unwrap();
        VpnNlri {
            rd: rd.into(),
            prefix: v4(k, 0).prefix,
            label: 16,
        }
    }

    fn evpn(k: u32, ip: Option<IpAddr>) -> EvpnNlri {
        let [a, b, c, d] = k.to_be_bytes();
        EvpnNlri::MacIp {
            rd: vpn(0).rd,
            esi: Esi::ZERO,
            eth_tag: 0,
            mac: [2, 0, a, b, c, d],
            ip,
            label1: 100,
            label2: None,
        }
    }

    const V6_REACH: fn() -> UnicastReach = || UnicastReach::Mp {
        afi: AFI_IPV6,
        next_hop: vec![1; 32],
    };

    fn decode(wire: &[u8], add_path: bool) -> Update {
        assert!(wire.len() <= MAX_MESSAGE_LEN, "{} octets", wire.len());
        match Message::decode(wire, true, AddPath::ipv4(add_path)) {
            Ok(Message::Update(update)) => update,
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Announce and withdraw `routes`: both ways, more than one message, every message
    /// within the limit, full bar one route, and each route in exactly one of them.
    fn splits<N: Nlri + Ord + std::fmt::Debug>(
        add_path: bool,
        reach: N::Reach,
        routes: Vec<N>,
        read: impl Fn(&Update) -> Vec<N>,
    ) {
        for announce in [true, false] {
            let mut packer = Packer::new(true, add_path);
            for route in &routes {
                if announce {
                    let group = packer.group(attributes(0), reach.clone()).unwrap();
                    assert!(packer.announce(group, route.clone()));
                } else {
                    packer.withdraw(route.clone());
                }
            }
            let messages = packer.into_messages();
            assert!(messages.len() > 1);
            let longest = routes.iter().map(|r| r.wire_len(add_path)).max().unwrap();
            for full in &messages[..messages.len() - 1] {
                assert!(full.len() + longest + MARGIN > MAX_MESSAGE_LEN, "full");
            }
            let read = |wire: &Vec<u8>| read(&decode(wire, add_path));
            let mut seen: Vec<N> = messages.iter().flat_map(read).collect();
            seen.sort();
            let mut expected = routes.clone();
            expected.sort();
            assert!(seen == expected, "a route is lost, doubled or changed");
        }
    }

    impl PartialOrd for UnicastNlri {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    impl Ord for UnicastNlri {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            (self.prefix, self.path_id).cmp(&(other.prefix, other.path_id))
        }
    }

    #[test]
    fn a_large_table_is_split_to_the_message_size_in_every_family() {
        let ipv4 = |u: &Update| {
            let nlri = u.nlri.iter().zip(&u.nlri_path_ids);
            let withdrawn = u.withdrawn.iter().zip(&u.withdrawn_path_ids);
            let route = |(&prefix, &path_id)| UnicastNlri { prefix, path_id };
            nlri.chain(withdrawn).map(route).collect()
        };
        let routes = (0..4000).map(|k| v4(k, 0)).collect();
        let single = |u: &Update| {
            let prefixes = u.nlri.iter().chain(&u.withdrawn);
            prefixes.map(|p| UnicastNlri::from(*p)).collect()
        };
        splits(false, UnicastReach::Nlri, routes, single);
        let routes = (0..4000).map(|k| v4(k / 2, k)).collect();
        splits(true, UnicastReach::Nlri, routes, ipv4);
        // IPv4 with an IPv6 next hop has its Path Identifiers in the attribute.
        let routes: Vec<_> = (0..2000).map(|k| v4(k / 2, k)).collect();
        let reach = UnicastReach::Mp {
            afi: AFI_IPV4,
            next_hop: vec![0x20; 16],
        };
        assert_eq!(
            routes[0].wire_len(true),
            encoder_len(true, &reach, &routes[0])
        );
        splits(true, reach, routes, |u| {
            let announced = u.attributes.iter().flat_map(|a| match a {
                PathAttribute::MpReachNlri { nlri, path_ids, .. } => {
                    nlri.iter().zip(path_ids).collect()
                }
                _ => vec![],
            });
            let withdrawn = u.withdrawn.iter().zip(&u.withdrawn_path_ids);
            let route = |(&prefix, &path_id)| UnicastNlri { prefix, path_id };
            announced.chain(withdrawn).map(route).collect()
        });
        splits(false, V6_REACH(), (0..2000).map(v6).collect(), |u| {
            let read = |a: &PathAttribute| match a {
                PathAttribute::MpReachNlri { nlri, .. } => nlri.clone(),
                PathAttribute::MpUnreachNlri { withdrawn, .. } => withdrawn.clone(),
                _ => vec![],
            };
            u.attributes
                .iter()
                .flat_map(read)
                .map(UnicastNlri::from)
                .collect()
        });
        let next_hop = encode_vpn_next_hop(NEXT_HOP);
        splits(false, next_hop, (0..1000).map(vpn).collect(), |u| {
            let read = |a: &PathAttribute| match a {
                PathAttribute::MpReachVpn { nlri, .. } => nlri.clone(),
                PathAttribute::MpUnreachVpn { withdrawn } => withdrawn.clone(),
                _ => vec![],
            };
            // A withdrawal carries no label (RFC 8277 §2.4).
            let routes = u.attributes.iter().flat_map(read);
            routes.map(|n| VpnNlri { label: 16, ..n }).collect()
        });
        let routes = (0..1000).map(|k| evpn(k, None)).collect();
        splits(false, NEXT_HOP.octets().to_vec(), routes, |u| {
            let read = |a: &PathAttribute| match a {
                PathAttribute::MpReachEvpn { nlri, .. } => nlri.clone(),
                PathAttribute::MpUnreachEvpn { withdrawn } => withdrawn.clone(),
                _ => vec![],
            };
            u.attributes.iter().flat_map(read).collect()
        });
    }

    /// The octets one more `route` adds to a message.
    fn encoder_len<N: Nlri>(add_path: bool, reach: &N::Reach, route: &N) -> usize {
        let packer: Packer<N> = Packer::new(true, add_path);
        let len = |n| {
            packer
                .encode(N::announce(reach, vec![], vec![route.clone(); n]))
                .len()
        };
        // Not from an empty message: the length field of the attribute may grow.
        len(21) - len(20)
    }

    #[test]
    fn the_length_of_a_route_is_what_the_encoder_writes() {
        let slash8 = UnicastNlri::from("10.0.0.0/8".parse::<Prefix>().unwrap());
        for add_path in [false, true] {
            for route in [v4(1, 7), slash8] {
                let len = encoder_len(add_path, &UnicastReach::Nlri, &route);
                assert_eq!(route.wire_len(add_path), len);
            }
            let len = encoder_len(add_path, &V6_REACH(), &v6(1));
            assert_eq!(v6(1).wire_len(add_path), len);
        }
        let next_hop = encode_vpn_next_hop(NEXT_HOP);
        assert_eq!(
            vpn(1).wire_len(false),
            encoder_len(false, &next_hop, &vpn(1))
        );
        for ip in [
            None,
            Some(v4(1, 0).prefix.addr()),
            Some(v6(1).prefix.addr()),
        ] {
            let route = evpn(1, ip);
            let len = encoder_len(false, &vec![10, 0, 0, 1], &route);
            assert_eq!(route.wire_len(false), len);
        }
    }

    #[test]
    fn routes_with_equal_attributes_share_an_update() {
        let mut packer = Packer::new(true, false);
        for k in 0..300 {
            let group = packer.group(attributes(k % 3), UnicastReach::Nlri).unwrap();
            assert!(packer.announce(group, v4(k, 0)));
        }
        packer.withdraw(v4(1000, 0));
        let updates: Vec<Update> = packer
            .into_messages()
            .iter()
            .map(|m| decode(m, false))
            .collect();
        assert_eq!(updates.len(), 4);
        assert_eq!(updates[0].withdrawn, [v4(1000, 0).prefix], "it goes first");
        for (med, update) in updates[1..].iter().enumerate() {
            assert_eq!(update.nlri.len(), 100);
            assert_eq!(update.attributes, attributes(med as u32));
        }
    }

    #[test]
    fn a_different_next_hop_is_a_different_update() {
        let mut packer: Packer<UnicastNlri> = Packer::new(true, false);
        let reach = |last| UnicastReach::Mp {
            afi: AFI_IPV6,
            next_hop: vec![last; 16],
        };
        let groups: BTreeSet<usize> = [1, 2, 1]
            .map(|last| packer.group(vec![], reach(last)).unwrap().0)
            .into();
        assert_eq!(groups.len(), 2);
    }

    #[test]
    fn attributes_that_fill_a_message_are_refused() {
        // 1010 communities take 4040 octets; the rest leaves no room for a route.
        let with = |communities| {
            let mut attributes = attributes(0);
            attributes.push(PathAttribute::Communities(vec![1; communities]));
            attributes
        };
        let mut packer: Packer<UnicastNlri> = Packer::new(true, false);
        assert_eq!(packer.group(with(1010), UnicastReach::Nlri), None);
        // A few octets are left with 990: every message still carries a route.
        let group = packer.group(with(990), UnicastReach::Nlri).unwrap();
        for k in 0..20 {
            assert!(packer.announce(group, v4(k, 0)));
        }
        let messages = packer.into_messages();
        let routes: usize = messages.iter().map(|m| decode(m, false).nlri.len()).sum();
        assert_eq!(routes, 20);

        // An EVPN route is longer than a prefix: it may not fit where one does.
        let mut packer: Packer<EvpnNlri> = Packer::new(true, false);
        let group = packer.group(with(995), vec![10, 0, 0, 1]).unwrap();
        assert!(!packer.announce(group, evpn(1, None)));
        assert!(packer.into_messages().is_empty());
    }
}
