//! What the central BGP task tells the sessions: which route there is for a destination
//! now. It writes that into each session's [`Outbox`] and never waits for a session;
//! what a peer may get of it is up to the session ([`super::export`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::mpsc;
use wren_bgp::decision::Path;
use wren_bgp::evpn::EvpnKey;
use wren_bgp::evpn_rib::EvpnRib;
use wren_bgp::link_state::{BgpLsAttribute, LinkStateNlri, AFI_LINK_STATE, SAFI_LINK_STATE};
use wren_bgp::rib::{BgpRib, RibEvent};
use wren_bgp::sr_policy::{SrPolicyEncoding, SrPolicyNlri, SAFI_SR_POLICY};
use wren_bgp::vpn::SAFI_MPLS_VPN;
use wren_bgp::{AFI_IPV4, AFI_IPV6, AFI_L2VPN, SAFI_EVPN, SAFI_FLOWSPEC, SAFI_UNICAST};
use wren_core::Prefix;

use super::outbox::{EvpnRoute, Outbox, UnicastRoute};
use super::pack::UnicastNlri;
use super::{EvpnOriginRoute, FlowSpecRuleCfg, OriginRoute, SessionCmd, VpnAdvert};

/// The central task's end of an established session.
pub(super) struct SessionHandle {
    /// Control commands.
    pub(super) cmd: mpsc::Sender<SessionCmd>,
    /// The changes the session has yet to announce.
    pub(super) routes: Arc<Outbox>,
    /// The peer takes every path of an IPv4 prefix, not only the best (RFC 7911).
    pub(super) add_path: bool,
    /// `default-originate`: the default route this peer gets from us in any case.
    pub(super) default_route: Option<Arc<OriginRoute>>,
}

/// The established sessions by peer.
pub(super) type Sessions = HashMap<IpAddr, SessionHandle>;

/// The routes this router originates, by prefix.
pub(super) type Advertised = BTreeMap<Prefix, Arc<OriginRoute>>;

/// The EVPN routes this router originates.
pub(super) type EvpnOriginated = BTreeMap<EvpnKey, Arc<EvpnOriginRoute>>;

impl SessionHandle {
    /// The route of `prefix` is now `route`.
    fn offer(&self, prefix: Prefix, route: Option<UnicastRoute>) {
        let route = self.own_view(prefix, route);
        let nlri = UnicastNlri::from(prefix);
        self.routes
            .write(|lanes| lanes.unicast(&nlri).put(nlri, route));
    }

    /// `route` as far as it concerns this session: with `default-originate`, and
    /// without the best path where the peer gets every path under an identifier.
    fn own_view(&self, prefix: Prefix, route: Option<UnicastRoute>) -> Option<UnicastRoute> {
        match (route, &self.default_route) {
            (Some(UnicastRoute::Originated(route)), _) => Some(UnicastRoute::Originated(route)),
            (_, Some(default)) if default.prefix == prefix => {
                Some(UnicastRoute::Originated(Arc::clone(default)))
            }
            (Some(UnicastRoute::Learned(_)), _) if self.add_path && prefix.is_ipv4() => None,
            (route, _) => route,
        }
    }
}

/// The unicast route to announce for `prefix`: our own before a learned one, as in the
/// decision process of a router that puts its local routes first.
fn unicast_route(prefix: &Prefix, advertised: &Advertised, rib: &BgpRib) -> Option<UnicastRoute> {
    match advertised.get(prefix) {
        Some(route) => Some(UnicastRoute::Originated(Arc::clone(route))),
        None => rib
            .best(prefix)
            .map(|path| UnicastRoute::Learned(Arc::clone(path))),
    }
}

/// Tell every session about a change in the Loc-RIB. A prefix we originate ourselves is
/// announced as ours whatever is learned for it.
pub(super) fn propagate(ev: &RibEvent, sessions: &Sessions, advertised: &Advertised) {
    let (prefix, path) = match ev {
        RibEvent::Best { prefix, path, .. } => (*prefix, Some(path)),
        RibEvent::Withdrawn(prefix) => (*prefix, None),
    };
    if advertised.contains_key(&prefix) {
        return;
    }
    for session in sessions.values() {
        session.offer(prefix, path.map(|p| UnicastRoute::Learned(Arc::clone(p))));
    }
}

/// Tell every session that the origination of `prefixes` has changed.
pub(super) fn propagate_originated(
    prefixes: impl IntoIterator<Item = Prefix>,
    advertised: &Advertised,
    rib: &BgpRib,
    sessions: &Sessions,
) {
    for prefix in prefixes {
        let route = unicast_route(&prefix, advertised, rib);
        for session in sessions.values() {
            session.offer(prefix, route.clone());
        }
    }
}

/// Which paths ADD-PATH peers (RFC 7911) are offered, and under which Path Identifiers.
#[derive(Default)]
pub(super) struct AddPathState {
    /// Source path `(learned-from peer, received path-id)` → the Path Identifier we
    /// advertise it under. Stable while the peer is up, so a later withdrawal names the
    /// same id. Ids start at 1; 0 is the route we originate.
    ids: HashMap<(IpAddr, u32), u32>,
    /// The last id handed out.
    next: u32,
    /// The Path Identifiers on offer for each prefix. The same for every peer; which of
    /// them a peer may not have is up to its session. Empty without such a peer.
    offered: HashMap<Prefix, BTreeSet<u32>>,
}

impl AddPathState {
    /// The Path Identifier for a source path, a fresh one the first time it is seen.
    fn id_for(&mut self, src: (IpAddr, u32)) -> u32 {
        *self.ids.entry(src).or_insert_with(|| {
            self.next += 1;
            self.next
        })
    }

    /// Forget the Path Identifiers of the paths learned from `peer`, whose session went
    /// down: they would otherwise pile up with every flap.
    pub(super) fn drop_peer(&mut self, peer: IpAddr) {
        self.ids.retain(|(src_peer, _), _| *src_peer != peer);
    }

    /// What there is for `prefix` now: every path under its identifier, and `None` for
    /// each identifier that was on offer and is not any more.
    fn changes(&mut self, prefix: Prefix, rib: &BgpRib) -> Vec<(UnicastNlri, Option<Arc<Path>>)> {
        let mut changes = Vec::new();
        let mut current = BTreeSet::new();
        for (src, path) in rib.paths(&prefix) {
            let path_id = self.id_for(src);
            current.insert(path_id);
            changes.push((UnicastNlri { prefix, path_id }, Some(Arc::clone(path))));
        }
        let before = if current.is_empty() {
            self.offered.remove(&prefix)
        } else {
            self.offered.insert(prefix, current.clone())
        };
        let gone = before.unwrap_or_default();
        changes.extend(
            gone.difference(&current)
                .map(|&path_id| (UnicastNlri { prefix, path_id }, None)),
        );
        changes
    }
}

/// Tell the ADD-PATH peers about every one of `prefixes`: some path for each has come,
/// gone or changed. Needed wherever that happens, next to [`propagate`], which is about
/// the best path. IPv4 only, like the capability.
pub(super) fn propagate_paths(
    prefixes: impl IntoIterator<Item = Prefix>,
    rib: &BgpRib,
    state: &mut AddPathState,
    sessions: &Sessions,
) {
    if !sessions.values().any(|s| s.add_path) {
        state.offered.clear();
        return;
    }
    for prefix in prefixes.into_iter().filter(Prefix::is_ipv4) {
        let changes = state.changes(prefix, rib);
        for session in sessions.values().filter(|s| s.add_path) {
            session.routes.write(|lanes| {
                for (nlri, path) in &changes {
                    let route = path.clone().map(UnicastRoute::Learned);
                    lanes.ipv4.put(*nlri, route);
                }
            });
        }
    }
}

/// Everything there is to announce.
pub(super) struct Tables<'a> {
    pub(super) advertised: &'a Advertised,
    pub(super) rib: &'a BgpRib,
    pub(super) paths: &'a mut AddPathState,
    pub(super) evpn_originated: &'a EvpnOriginated,
    pub(super) evpn_rib: &'a EvpnRib,
    pub(super) flowspec: &'a [Arc<FlowSpecRuleCfg>],
    pub(super) sr_policies: &'a [(SrPolicyNlri, Arc<SrPolicyEncoding>)],
    pub(super) link_state: &'a [(LinkStateNlri, Arc<BgpLsAttribute>)],
    pub(super) vpnv4: Vec<VpnAdvert>,
}

impl Tables<'_> {
    /// The whole table for a session that has just come up, and the End-of-RIB markers
    /// behind it (RFC 4724 §2).
    pub(super) fn offer_all(&mut self, session: &SessionHandle) {
        for (afi, safi) in [
            (AFI_IPV4, SAFI_UNICAST),
            (AFI_IPV6, SAFI_UNICAST),
            (AFI_L2VPN, SAFI_EVPN),
            (AFI_IPV4, SAFI_FLOWSPEC),
            (AFI_IPV6, SAFI_FLOWSPEC),
            (AFI_IPV4, SAFI_SR_POLICY),
            (AFI_IPV6, SAFI_SR_POLICY),
            (AFI_LINK_STATE, SAFI_LINK_STATE),
            (AFI_IPV4, SAFI_MPLS_VPN),
        ] {
            self.offer_family(session, afi, safi);
        }
        session.routes.write(|lanes| {
            lanes.ipv4.mark_end_of_rib();
            lanes.ipv6.mark_end_of_rib();
            lanes.evpn.mark_end_of_rib();
            lanes.flowspec.mark_end_of_rib();
            lanes.vpnv4.mark_end_of_rib();
        });
    }

    /// The table of one address family, as a ROUTE-REFRESH asks for it (RFC 2918 §4).
    /// The session leaves out a family that is not negotiated.
    pub(super) fn offer_family(&mut self, session: &SessionHandle, afi: u16, safi: u8) {
        match (afi, safi) {
            (AFI_IPV4 | AFI_IPV6, SAFI_UNICAST) => self.offer_unicast(session, afi == AFI_IPV4),
            (AFI_L2VPN, SAFI_EVPN) => self.offer_evpn(session),
            (AFI_IPV4 | AFI_IPV6, SAFI_FLOWSPEC) => {
                let rules = self.flowspec.iter().filter(|r| r.nlri.afi == afi);
                session.routes.write_table(rules, |lanes, rule| {
                    let nlri = rule.nlri.clone();
                    lanes.flowspec.put(nlri, Some(Arc::clone(rule)));
                });
            }
            (AFI_IPV4 | AFI_IPV6, SAFI_SR_POLICY) => {
                let ipv6 = afi == AFI_IPV6;
                let policies = self.sr_policies.iter();
                let policies = policies.filter(|(nlri, _)| nlri.endpoint.is_ipv6() == ipv6);
                session
                    .routes
                    .write_table(policies, |lanes, (nlri, policy)| {
                        lanes.sr_policy.put(*nlri, Some(Arc::clone(policy)));
                    });
            }
            (AFI_LINK_STATE, SAFI_LINK_STATE) => {
                let objects = self.link_state;
                session
                    .routes
                    .write_table(objects, |lanes, (nlri, attribute)| {
                        let attribute = Arc::clone(attribute);
                        lanes.link_state.put(nlri.clone(), Some(attribute));
                    });
            }
            (AFI_IPV4, SAFI_MPLS_VPN) => {
                session.routes.write_table(&self.vpnv4, |lanes, route| {
                    let nlri = route.nlri.key();
                    lanes.vpnv4.put(nlri, Some(Arc::new(route.clone())));
                });
            }
            _ => {}
        }
    }

    fn offer_unicast(&mut self, session: &SessionHandle, ipv4: bool) {
        if session.add_path && ipv4 {
            let prefixes: Vec<Prefix> = self.rib.iter_best().map(|(p, _)| *p).collect();
            for prefix in prefixes.into_iter().filter(Prefix::is_ipv4) {
                let changes = self.paths.changes(prefix, self.rib);
                session.routes.write(|lanes| {
                    for (nlri, path) in changes {
                        lanes.ipv4.put(nlri, path.map(UnicastRoute::Learned));
                    }
                });
            }
        }
        let ours = self
            .advertised
            .iter()
            .map(|(prefix, route)| (*prefix, UnicastRoute::Originated(Arc::clone(route))));
        let learned = self
            .rib
            .iter_best()
            .filter(|(prefix, _)| !self.advertised.contains_key(prefix))
            .map(|(prefix, path)| (*prefix, UnicastRoute::Learned(Arc::clone(path))));
        let default = session
            .default_route
            .iter()
            .map(|route| (route.prefix, UnicastRoute::Originated(Arc::clone(route))));
        let routes = default.chain(ours).chain(learned);
        let routes = routes
            .filter(|(prefix, _)| prefix.is_ipv4() == ipv4)
            .filter_map(|(prefix, route)| {
                let route = session.own_view(prefix, Some(route))?;
                Some((UnicastNlri::from(prefix), route))
            });
        session.routes.write_table(routes, |lanes, (nlri, route)| {
            lanes.unicast(&nlri).put(nlri, Some(route));
        });
    }

    fn offer_evpn(&self, session: &SessionHandle) {
        let ours = self
            .evpn_originated
            .iter()
            .map(|(key, route)| (key.clone(), EvpnRoute::Originated(Arc::clone(route))));
        let learned = self
            .evpn_rib
            .iter_best()
            .map(|(nlri, path)| (nlri.key(), nlri, path))
            .filter(|(key, ..)| !self.evpn_originated.contains_key(key))
            .map(|(key, nlri, path)| {
                let route = EvpnRoute::Learned(nlri.clone(), Arc::new(path.clone()));
                (key, route)
            });
        session
            .routes
            .write_table(ours.chain(learned), |lanes, (key, route)| {
                lanes.evpn.put(key, Some(route));
            });
    }
}

/// Tell the sessions in `peers` that the EVPN route of `key` is now `route`.
pub(super) fn offer_evpn_route<'a>(
    peers: impl Iterator<Item = &'a SessionHandle>,
    key: &EvpnKey,
    route: Option<EvpnRoute>,
) {
    for session in peers {
        session
            .routes
            .write(|lanes| lanes.evpn.put(key.clone(), route.clone()));
    }
}
