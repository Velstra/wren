//! From the changes in a session's [`Outbox`](super::outbox::Outbox) to UPDATEs.
//!
//! The central task says what the best route is; what this peer may get of it, and with
//! which attributes, is decided here: the propagation rules, the well-known communities,
//! the export filter, the peer's role and the next hop. The session records what the
//! peer holds from us (its Adj-RIB-Out, RFC 4271 §3.2), so that a route which is gone, or
//! which the peer may no longer get (§9.1.3), is withdrawn if and only if it was
//! announced.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::Arc;

use tracing::warn;
use wren_bgp::attr::PathAttribute;
use wren_bgp::decision::Path;
use wren_bgp::evpn::{pmsi_ingress_replication, EvpnKey, EvpnNlri};
use wren_bgp::flowspec_rib::FlowSpecNlri;
use wren_bgp::link_state::{BgpLsAttribute, LinkStateNlri};
use wren_bgp::message::{Message, Update};
use wren_bgp::sr_policy::{SrPolicyEncoding, SrPolicyNlri, TunnelTlv};
use wren_bgp::srv6::Srv6ServiceTlv;
use wren_bgp::vpn::{encode_vpn_next_hop, VpnKey, VpnNlri};
use wren_bgp::{AFI_IPV4, AFI_IPV6, AS_TRANS, SAFI_UNICAST};
use wren_core::Prefix;

use super::outbox::{EvpnRoute, UnicastRoute};
use super::pack::{GroupId, Nlri, Packer, UnicastNlri, UnicastReach};
use super::{
    filter_origin, filter_path, should_advertise, should_propagate, vtep_next_hop_octets,
    EvpnOriginRoute, FlowSpecRuleCfg, OriginRoute, Session, VpnAdvert,
};

/// How many changes of one address family are turned into messages at once. Enough to
/// find the routes that share attributes, and little enough that the messages waiting
/// in front of a slow peer stay small: what is not encoded yet can still change.
const PORTION: usize = 2048;

/// The routes this peer holds from us, per address family.
#[derive(Default)]
pub(super) struct AdjRibOut {
    unicast: HashSet<UnicastNlri>,
    /// With the NLRI as announced, which a withdrawal repeats.
    evpn: HashMap<EvpnKey, EvpnNlri>,
    vpnv4: HashSet<VpnKey>,
    flowspec: HashSet<FlowSpecNlri>,
    sr_policy: HashSet<SrPolicyNlri>,
    link_state: HashSet<LinkStateNlri>,
}

/// Put the change of one route into `packer`: announce it in `group`, or withdraw it if
/// the peer has it and there is no group for it.
fn put<K: Eq + Hash, N: Nlri>(
    held: &mut HashSet<K>,
    packer: &mut Packer<N>,
    key: K,
    route: N,
    group: Option<GroupId>,
) {
    if group.is_some_and(|group| packer.announce(group, route.clone())) {
        held.insert(key);
    } else if held.remove(&key) {
        packer.withdraw(route);
    }
}

impl Session<'_> {
    /// Encode the next portion of the waiting changes of every address family. Returns
    /// whether more is waiting.
    pub(super) fn send_changes(&mut self) -> bool {
        let routes = Arc::clone(&self.routes);
        let (ipv4, complete) = routes.take(|lanes| lanes.ipv4.take(PORTION));
        self.send_unicast(ipv4);
        if complete && self.mp_ipv4 {
            self.send(&Message::Update(Update::end_of_rib_marker(
                AFI_IPV4,
                SAFI_UNICAST,
            )));
        }
        let (ipv6, complete) = routes.take(|lanes| lanes.ipv6.take(PORTION));
        self.send_unicast(ipv6);
        if complete && self.mp_ipv6 {
            self.send(&Message::Update(Update::end_of_rib_marker(
                AFI_IPV6,
                SAFI_UNICAST,
            )));
        }
        let (evpn, complete) = routes.take(|lanes| lanes.evpn.take(PORTION));
        self.send_evpn(evpn);
        if complete && self.mp_evpn {
            self.send(&Message::Update(EvpnNlri::withdraw(0, vec![])));
        }
        let (flowspec, complete) = routes.take(|lanes| lanes.flowspec.take(PORTION));
        self.send_flowspec(flowspec);
        if complete && self.mp_flowspec {
            self.send(&Message::Update(FlowSpecNlri::withdraw(AFI_IPV4, vec![])));
        }
        self.send_sr_policy(routes.take(|lanes| lanes.sr_policy.take(PORTION)).0);
        self.send_link_state(routes.take(|lanes| lanes.link_state.take(PORTION)).0);
        let (vpnv4, complete) = routes.take(|lanes| lanes.vpnv4.take(PORTION));
        self.send_vpnv4(vpnv4);
        if complete && self.mp_vpnv4 {
            self.send(&Message::Update(VpnNlri::withdraw(0, vec![])));
        }
        !routes.take(|lanes| lanes.is_empty())
    }

    fn packer<N: Nlri>(&self) -> Packer<N> {
        Packer::new(self.four_octet, self.add_path_send)
    }

    fn push<N: Nlri>(&mut self, packer: Packer<N>) {
        for message in packer.into_messages() {
            self.out.push_update(message);
        }
    }

    fn send_unicast(&mut self, changes: Changes<UnicastNlri, UnicastRoute>) {
        let mut packer = self.packer();
        let mut held = std::mem::take(&mut self.adj_rib_out.unicast);
        // Most neighbours in line share their attributes, so the group of the last
        // originated route and those of the learned paths are remembered. The paths are
        // kept with them: their address identifies them only while they exist.
        let mut originated: Option<(OriginRoute, Option<GroupId>)> = None;
        let mut learned: HashMap<*const Path, (Arc<Path>, Option<GroupId>)> = HashMap::new();
        for (nlri, route) in changes {
            let group = match route {
                None => None,
                Some(UnicastRoute::Originated(route)) => {
                    self.exported_origin(&route)
                        .and_then(|route| match &originated {
                            Some((last, group)) if same_tags(last, &route) => *group,
                            _ => {
                                let group = self.origin_group(&mut packer, &route);
                                originated = Some((route, group));
                                group
                            }
                        })
                }
                Some(UnicastRoute::Learned(path)) => {
                    self.exported_path(nlri.prefix, &path).and_then(|path| {
                        let known = learned.entry(Arc::as_ptr(&path)).or_insert_with(|| {
                            let group = self.path_group(&mut packer, &nlri, &path);
                            (path, group)
                        });
                        known.1
                    })
                }
            };
            put(&mut held, &mut packer, nlri, nlri, group);
        }
        self.adj_rib_out.unicast = held;
        self.push(packer);
    }

    /// Whether the peer takes routes of the address family of `prefix` (RFC 4760 §8).
    fn negotiated(&self, prefix: &Prefix) -> bool {
        if prefix.is_ipv4() {
            self.mp_ipv4
        } else {
            self.mp_ipv6
        }
    }

    /// The originated `route` as this peer gets it: after the export filter, and `None`
    /// if that rejects it, if a well-known community forbids the peer (RFC 1997), or if
    /// RFC 8212 denies everything because there is no filter. The community counts if the
    /// route has it; one that the filter sets is an instruction to the peer.
    fn exported_origin(&self, route: &OriginRoute) -> Option<OriginRoute> {
        if self.export_deny_all()
            || !self.negotiated(&route.prefix)
            || !should_advertise(&route.communities, self.peer_type)
        {
            return None;
        }
        filter_origin(self.export.as_ref(), route)
    }

    /// The learned `path` to `prefix` as this peer gets it: after the export filter, and
    /// `None` if it must not get it. Never echo a route back to the peer it came from,
    /// never pass an iBGP-learned route to another iBGP peer (split horizon, absent route
    /// reflection), honour NO_EXPORT and NO_ADVERTISE, and RFC 8212.
    fn exported_path(&self, prefix: Prefix, path: &Arc<Path>) -> Option<Arc<Path>> {
        if self.export_deny_all()
            || !self.negotiated(&prefix)
            || !should_propagate(path, self.peer_type, self.peer.rr_client, self.peer.addr)
        {
            return None;
        }
        filter_path(self.export.as_ref(), prefix, path)
    }

    /// The attributes and the next hop of an originated route: the ones every route of
    /// ours has toward this peer, and its tags. An aggregate (RFC 4271 §9.2.2.2) carries
    /// ATOMIC_AGGREGATE and AGGREGATOR too, and AS4_AGGREGATOR toward a peer without
    /// 4-octet AS numbers (RFC 6793 §3).
    fn origin_group(
        &self,
        packer: &mut Packer<UnicastNlri>,
        route: &OriginRoute,
    ) -> Option<GroupId> {
        let mut attributes = self.base_path_attrs();
        if route.atomic_aggregate {
            attributes.push(PathAttribute::AtomicAggregate);
            let (asn, id) = (self.eff_external_as(), self.local.router_id);
            if !self.four_octet && asn > u32::from(u16::MAX) {
                attributes.push(PathAttribute::Aggregator {
                    asn: AS_TRANS.into(),
                    id,
                });
                attributes.push(PathAttribute::As4Aggregator { asn, id });
            } else {
                attributes.push(PathAttribute::Aggregator { asn, id });
            }
        }
        push_tags(
            &mut attributes,
            &route.communities,
            &route.large_communities,
            &route.ext_communities,
        );
        let reach = if !route.prefix.is_ipv4() {
            let Some(next_hop6) = self.local.next_hop6 else {
                warn!(peer = %self.peer.addr, "IPv6 routes to advertise but no `[bgp] next-hop6` configured");
                return None;
            };
            UnicastReach::Mp {
                afi: AFI_IPV6,
                next_hop: self.v6_next_hop_field(next_hop6, true),
            }
        } else if let (true, Some(next_hop6)) = (self.ext_nexthop_send, self.local.next_hop6) {
            // Extended Next Hop (RFC 8950): the peer reaches our IPv4 prefixes through
            // our IPv6 address.
            UnicastReach::Mp {
                afi: AFI_IPV4,
                next_hop: self.v6_next_hop_field(next_hop6, true),
            }
        } else {
            attributes.push(PathAttribute::NextHop(self.local_ip));
            UnicastReach::Nlri
        };
        self.group(packer, attributes, reach)
    }

    /// The attributes and the next hop of a learned path: `None` if the peer's role
    /// forbids it (RFC 9234), or if there is no next hop to give the peer.
    fn path_group(
        &self,
        packer: &mut Packer<UnicastNlri>,
        nlri: &UnicastNlri,
        path: &Path,
    ) -> Option<GroupId> {
        let mut attributes = self.propagated_attrs(path)?;
        if nlri.prefix.is_ipv4() {
            attributes.push(PathAttribute::NextHop(self.propagated_next_hop4(path)?));
            return self.group(packer, attributes, UnicastReach::Nlri);
        }
        // Toward eBGP we are the next hop (with our link-local on a shared link); toward
        // iBGP the next hop is preserved.
        let next_hop = if self.from_ebgp {
            let Some(next_hop6) = self.local.next_hop6 else {
                warn!(peer = %self.peer.addr, "IPv6 route to propagate but no `[bgp] next-hop6` configured");
                return None;
            };
            self.v6_next_hop_field(next_hop6, true)
        } else {
            match path.next_hop {
                std::net::IpAddr::V6(next_hop6) => self.v6_next_hop_field(next_hop6, false),
                std::net::IpAddr::V4(_) => return None,
            }
        };
        let reach = UnicastReach::Mp {
            afi: AFI_IPV6,
            next_hop,
        };
        self.group(packer, attributes, reach)
    }

    /// [`Packer::group`], with a word about attributes that do not fit a message.
    fn group<N: Nlri>(
        &self,
        packer: &mut Packer<N>,
        attributes: Vec<PathAttribute>,
        reach: N::Reach,
    ) -> Option<GroupId> {
        let group = packer.group(attributes, reach);
        if group.is_none() {
            warn!(peer = %self.peer.addr, "routes with path attributes too large for a BGP message are not announced");
        }
        group
    }

    /// Whether this peer gets routes of an address family other than unicast. Its export
    /// filter matches unicast only, but RFC 8212 asks for one in every family.
    fn sends(&self, negotiated: bool) -> bool {
        negotiated && !self.export_deny_all()
    }

    fn send_evpn(&mut self, changes: Changes<EvpnKey, EvpnRoute>) {
        let sends = self.sends(self.mp_evpn);
        let mut packer = self.packer();
        let mut held = std::mem::take(&mut self.adj_rib_out.evpn);
        for (key, route) in changes {
            let announced = match route {
                _ if !sends => None,
                None => None,
                Some(EvpnRoute::Originated(route)) => {
                    let attributes = self.evpn_origin_attrs(&route);
                    self.group(&mut packer, attributes, route.next_hop.clone())
                        .map(|group| (group, route.nlri.clone()))
                }
                Some(EvpnRoute::Learned(nlri, path)) => self
                    .evpn_path_attrs(&path)
                    // A route reflector does not rewrite the next hop (RFC 7432 §7.7).
                    .and_then(|attributes| {
                        let next_hop = vtep_next_hop_octets(path.next_hop);
                        self.group(&mut packer, attributes, next_hop)
                    })
                    .map(|group| (group, nlri)),
            };
            match announced {
                Some((group, nlri)) if packer.announce(group, nlri.clone()) => {
                    held.insert(key, nlri);
                }
                _ => {
                    if let Some(nlri) = held.remove(&key) {
                        packer.withdraw(nlri);
                    }
                }
            }
        }
        self.adj_rib_out.evpn = held;
        self.push(packer);
    }

    /// The attributes of a route of a local EVPN instance: its Route Targets and
    /// encapsulation, its SRv6 service SID (RFC 9252), and for an IMET route the PMSI
    /// Tunnel (RFC 7432 §11.2).
    fn evpn_origin_attrs(&self, route: &EvpnOriginRoute) -> Vec<PathAttribute> {
        let mut attributes = self.base_path_attrs();
        push_tags(&mut attributes, &[], &[], &route.ext_communities);
        if let Some(tlvs) = &route.srv6 {
            attributes.push(PathAttribute::PrefixSid {
                srv6: tlvs.clone(),
                other: vec![],
            });
        }
        if let (EvpnNlri::Imet { orig_ip, .. }, Some(vni)) = (&route.nlri, route.pmsi_vni) {
            attributes.push(pmsi_ingress_replication(vni, *orig_ip));
        }
        attributes
    }

    /// The attributes of a learned EVPN route, or `None` if this peer must not get it.
    /// The Route Targets are among the path's extended communities, and the SRv6 service
    /// SID is passed on unchanged, like the next hop.
    fn evpn_path_attrs(&self, path: &Path) -> Option<Vec<PathAttribute>> {
        if !should_propagate(path, self.peer_type, self.peer.rr_client, self.peer.addr) {
            return None;
        }
        let mut attributes = self.propagated_base_attrs(path);
        if let Some(sid) = path.srv6_sid {
            attributes.push(PathAttribute::PrefixSid {
                srv6: vec![Srv6ServiceTlv {
                    is_l2: true,
                    sids: vec![sid],
                }],
                other: vec![],
            });
        }
        Some(attributes)
    }

    /// VPN-IPv4 routes exported from local VRFs (RFC 4364 §4.3.4), with ourselves as the
    /// next hop.
    fn send_vpnv4(&mut self, changes: Changes<VpnKey, Arc<VpnAdvert>>) {
        let mut packer = self.packer();
        let mut held = std::mem::take(&mut self.adj_rib_out.vpnv4);
        let sends = self.sends(self.mp_vpnv4);
        for (key, route) in changes {
            let route = route.filter(|r| sends && should_advertise(&r.communities, self.peer_type));
            let group = route.as_ref().and_then(|r| {
                let mut attributes = self.base_path_attrs();
                push_tags(
                    &mut attributes,
                    &r.communities,
                    &r.large_communities,
                    &r.ext_communities,
                );
                self.group(&mut packer, attributes, encode_vpn_next_hop(self.local_ip))
            });
            // A withdrawal names the route without its label (RFC 8277 §2.4).
            let label = route.map_or(0, |r| r.nlri.label);
            let nlri = VpnNlri {
                rd: key.rd,
                prefix: key.prefix,
                label,
            };
            put(&mut held, &mut packer, key, nlri, group);
        }
        self.adj_rib_out.vpnv4 = held;
        self.push(packer);
    }

    /// Flow rules (RFC 8955), each with its action as an extended community (§7).
    fn send_flowspec(&mut self, changes: Changes<FlowSpecNlri, Arc<FlowSpecRuleCfg>>) {
        let sends = self.sends(self.mp_flowspec);
        let mut packer = self.packer();
        let mut held = std::mem::take(&mut self.adj_rib_out.flowspec);
        for (nlri, rule) in changes {
            let group = rule.filter(|_| sends).and_then(|rule| {
                let mut attributes = self.base_path_attrs();
                push_tags(&mut attributes, &[], &[], &[rule.action.encode()]);
                self.group(&mut packer, attributes, nlri.afi)
            });
            put(&mut held, &mut packer, nlri.clone(), nlri, group);
        }
        self.adj_rib_out.flowspec = held;
        self.push(packer);
    }

    /// SR Policies (RFC 9256), each with its contents in the Tunnel Encapsulation
    /// attribute.
    fn send_sr_policy(&mut self, changes: Changes<SrPolicyNlri, Arc<SrPolicyEncoding>>) {
        let sends = self.sends(self.mp_srpolicy);
        let mut packer = self.packer();
        let mut held = std::mem::take(&mut self.adj_rib_out.sr_policy);
        for (nlri, policy) in changes {
            let group = policy.filter(|_| sends).and_then(|policy| {
                let mut attributes = self.base_path_attrs();
                let tunnel = TunnelTlv::SrPolicy(SrPolicyEncoding::clone(&policy));
                attributes.push(PathAttribute::TunnelEncap(vec![tunnel]));
                let reach = (nlri.afi(), self.local_ip.octets().to_vec());
                self.group(&mut packer, attributes, reach)
            });
            put(&mut held, &mut packer, nlri, nlri, group);
        }
        self.adj_rib_out.sr_policy = held;
        self.push(packer);
    }

    /// BGP-LS objects (RFC 7752), each with its attribute TLVs.
    fn send_link_state(&mut self, changes: Changes<LinkStateNlri, Arc<BgpLsAttribute>>) {
        let sends = self.sends(self.mp_link_state);
        let mut packer = self.packer();
        let mut held = std::mem::take(&mut self.adj_rib_out.link_state);
        for (nlri, attribute) in changes {
            let group = attribute.filter(|_| sends).and_then(|attr| {
                let mut attributes = self.base_path_attrs();
                if !attr.tlvs.is_empty() {
                    attributes.push(PathAttribute::BgpLs(BgpLsAttribute::clone(&attr)));
                }
                self.group(&mut packer, attributes, self.local_ip.octets().to_vec())
            });
            put(&mut held, &mut packer, nlri.clone(), nlri, group);
        }
        self.adj_rib_out.link_state = held;
        self.push(packer);
    }
}

/// What [`Lane::take`] returns of the changes of an address family.
type Changes<K, V> = Vec<(K, Option<V>)>;

/// Whether two originated routes are announced with the same attributes.
fn same_tags(a: &OriginRoute, b: &OriginRoute) -> bool {
    a.atomic_aggregate == b.atomic_aggregate
        && a.communities == b.communities
        && a.large_communities == b.large_communities
        && a.ext_communities == b.ext_communities
}

/// Add the communities a route is tagged with, as far as it has any.
fn push_tags(
    attributes: &mut Vec<PathAttribute>,
    communities: &[u32],
    large_communities: &[(u32, u32, u32)],
    ext_communities: &[[u8; 8]],
) {
    if !communities.is_empty() {
        attributes.push(PathAttribute::Communities(communities.to_vec()));
    }
    if !large_communities.is_empty() {
        attributes.push(PathAttribute::LargeCommunities(large_communities.to_vec()));
    }
    if !ext_communities.is_empty() {
        attributes.push(PathAttribute::ExtendedCommunities(ext_communities.to_vec()));
    }
}
