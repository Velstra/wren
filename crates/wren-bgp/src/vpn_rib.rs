//! The VPN-IPv4 routing information base (AFI 1 / SAFI 128, RFC 4364) — the
//! per-peer store of received VPN routes with BGP best-path selection per
//! `(RD, prefix)`, plus the per-VRF import view that turns those routes into
//! ordinary IPv4 routes of a VRF.
//!
//! Two stages, mirroring RFC 4364 §4.3.3 / §9:
//!
//!   1. **Per VPN route** — [`VpnRib`] keeps every path the peers offer for one
//!      `(RD, prefix)` and selects one with the usual decision process
//!      ([`is_better`]). The RD is part of the key, so the same customer prefix
//!      from two PEs (two RDs) stays two routes here.
//!   2. **Per VRF** — a [`VrfImportTable`] admits each selected VPN route whose
//!      Route Targets intersect the VRF's import set, strips the RD, and picks one
//!      route per IPv4 prefix among everything it admitted (several RDs can carry
//!      the same prefix into one VRF).
//!
//! Both stages are pure: they report what changed and leave programming a RIB,
//! a kernel table or an MPLS dataplane to the caller.

use std::collections::BTreeMap;
use std::net::IpAddr;

use wren_core::Prefix;

use crate::decision::{is_better, Path};
use crate::vpn::{Rd, VpnKey};

/// One stored VPN path: the BGP path plus what the VPN NLRI and its next hop add.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VpnEntry {
    /// The BGP path (attributes + decision inputs) the route arrived on. Its
    /// extended communities carry the Route Targets.
    pub path: Path,
    /// The MPLS label the advertising PE bound to the route (RFC 8277).
    pub label: u32,
    /// The advertised next hop, the address out of the VPN next-hop field.
    pub next_hop: IpAddr,
}

/// What changed in the VPN Loc-RIB when a path was offered or withdrawn.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VpnRibEvent {
    /// `key`'s best path appeared or changed.
    Best {
        /// The route whose best path changed.
        key: VpnKey,
        /// Its new best entry.
        entry: VpnEntry,
    },
    /// `key` has no path left.
    Withdrawn(VpnKey),
}

impl VpnRibEvent {
    /// The route the event is about.
    pub fn key(&self) -> VpnKey {
        match self {
            VpnRibEvent::Best { key, .. } | VpnRibEvent::Withdrawn(key) => *key,
        }
    }
}

/// The VPN-IPv4 BGP table: per-peer Adj-RIB-In plus a selected best per route.
#[derive(Clone, Default)]
pub struct VpnRib {
    /// Every offered path per route, keyed by the advertising peer.
    entries: BTreeMap<VpnKey, BTreeMap<IpAddr, VpnEntry>>,
    /// The selected best path per route (for change detection).
    best: BTreeMap<VpnKey, VpnEntry>,
}

impl VpnRib {
    /// An empty VPN table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record (or replace) the path `peer` offers for `key`, re-select, and return
    /// the resulting change.
    pub fn update(&mut self, peer: IpAddr, key: VpnKey, entry: VpnEntry) -> Option<VpnRibEvent> {
        self.entries.entry(key).or_default().insert(peer, entry);
        self.reselect(key)
    }

    /// Withdraw the path `peer` offered for `key`, re-select, and return the
    /// resulting change, if any.
    pub fn withdraw(&mut self, peer: IpAddr, key: VpnKey) -> Option<VpnRibEvent> {
        if let Some(peers) = self.entries.get_mut(&key) {
            peers.remove(&peer);
            if peers.is_empty() {
                self.entries.remove(&key);
            }
        }
        self.reselect(key)
    }

    /// Drop every path learned from `peer` (its session went down), returning the
    /// change for each affected route.
    pub fn withdraw_peer(&mut self, peer: IpAddr) -> Vec<VpnRibEvent> {
        let affected: Vec<VpnKey> = self
            .entries
            .iter()
            .filter(|(_, peers)| peers.contains_key(&peer))
            .map(|(k, _)| *k)
            .collect();
        affected
            .into_iter()
            .filter_map(|key| self.withdraw(peer, key))
            .collect()
    }

    /// Every route `peer` currently offers a path for.
    pub fn keys_from(&self, peer: IpAddr) -> Vec<VpnKey> {
        self.entries
            .iter()
            .filter(|(_, peers)| peers.contains_key(&peer))
            .map(|(k, _)| *k)
            .collect()
    }

    /// The current best entry for `key`, if any.
    pub fn best(&self, key: &VpnKey) -> Option<&VpnEntry> {
        self.best.get(key)
    }

    /// Iterate every route's best entry, in `(RD, prefix)` order.
    pub fn iter_best(&self) -> impl Iterator<Item = (&VpnKey, &VpnEntry)> {
        self.best.iter()
    }

    /// Number of routes with a selected best path.
    pub fn len(&self) -> usize {
        self.best.len()
    }

    /// Whether the table holds no routes.
    pub fn is_empty(&self) -> bool {
        self.best.is_empty()
    }

    fn reselect(&mut self, key: VpnKey) -> Option<VpnRibEvent> {
        let best = self
            .entries
            .get(&key)
            .and_then(|peers| select_best(peers.values()))
            .cloned();
        match best {
            Some(entry) if self.best.get(&key) == Some(&entry) => None,
            Some(entry) => {
                self.best.insert(key, entry.clone());
                Some(VpnRibEvent::Best { key, entry })
            }
            None => self.best.remove(&key).map(|_| VpnRibEvent::Withdrawn(key)),
        }
    }
}

/// The best entry among `entries` per the BGP decision order over their paths;
/// the first of equals wins, so iteration order breaks ties deterministically.
fn select_best<'a>(entries: impl Iterator<Item = &'a VpnEntry>) -> Option<&'a VpnEntry> {
    let mut best: Option<&VpnEntry> = None;
    for e in entries {
        match best {
            Some(b) if !is_better(&e.path, &b.path) => {}
            _ => best = Some(e),
        }
    }
    best
}

/// Whether a path tagged with `ext_communities` carries one of the Route Targets
/// in `rt_import` (RFC 4364 §4.3.1). Compared as raw 8-octet values, so the RT
/// form (2-octet AS, IPv4, 4-octet AS) must match too.
pub fn rt_intersects(ext_communities: &[[u8; 8]], rt_import: &[[u8; 8]]) -> bool {
    ext_communities.iter().any(|c| rt_import.contains(c))
}

/// The route a VRF selected for one IPv4 prefix, out of every VPN route it
/// imported for it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Imported {
    /// The Route Distinguisher of the VPN route that won.
    pub rd: Rd,
    /// Its entry (path, label, next hop).
    pub entry: VpnEntry,
}

/// A change to what a VRF imports for one prefix.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ImportChange {
    /// `prefix` is now reached through this imported route (new or changed).
    Selected {
        /// The IPv4 prefix, RD stripped.
        prefix: Prefix,
        /// The winning route.
        route: Imported,
    },
    /// Nothing imported is left for `prefix`.
    Gone {
        /// The IPv4 prefix whose imported route went away.
        prefix: Prefix,
    },
}

/// One VRF's import view (RFC 4364 §4.3.3): the VPN routes whose Route Targets
/// meet the VRF's import set, with one selection per IPv4 prefix.
#[derive(Clone, Debug, Default)]
pub struct VrfImportTable {
    /// The Route Targets admitting a VPN route into this VRF.
    rt_import: Vec<[u8; 8]>,
    /// Every admitted route per prefix, keyed by its RD.
    candidates: BTreeMap<Prefix, BTreeMap<Rd, VpnEntry>>,
    /// The selected route per prefix.
    selected: BTreeMap<Prefix, Imported>,
}

impl VrfImportTable {
    /// An empty view admitting routes tagged with any of `rt_import`.
    pub fn new(rt_import: Vec<[u8; 8]>) -> Self {
        Self {
            rt_import,
            ..Self::default()
        }
    }

    /// Fold one VPN Loc-RIB change into the view. A best path whose Route Targets
    /// meet the import set is admitted (replacing an earlier path for the same
    /// RD); one that no longer does — its RTs changed — is dropped, as is a
    /// withdrawn route. Returns the change to the prefix's selection, if any.
    pub fn apply(&mut self, ev: &VpnRibEvent) -> Option<ImportChange> {
        let key = ev.key();
        match ev {
            VpnRibEvent::Best { entry, .. }
                if rt_intersects(&entry.path.ext_communities, &self.rt_import) =>
            {
                self.candidates
                    .entry(key.prefix)
                    .or_default()
                    .insert(key.rd, entry.clone());
            }
            _ => {
                if let Some(by_rd) = self.candidates.get_mut(&key.prefix) {
                    by_rd.remove(&key.rd);
                    if by_rd.is_empty() {
                        self.candidates.remove(&key.prefix);
                    }
                }
            }
        }
        self.reselect(key.prefix)
    }

    /// The route selected for `prefix`, if any.
    pub fn get(&self, prefix: &Prefix) -> Option<&Imported> {
        self.selected.get(prefix)
    }

    /// Iterate every imported prefix with its selected route, in prefix order.
    pub fn iter(&self) -> impl Iterator<Item = (&Prefix, &Imported)> {
        self.selected.iter()
    }

    /// Number of imported prefixes.
    pub fn len(&self) -> usize {
        self.selected.len()
    }

    /// Whether nothing is imported.
    pub fn is_empty(&self) -> bool {
        self.selected.is_empty()
    }

    fn reselect(&mut self, prefix: Prefix) -> Option<ImportChange> {
        let winner = self.candidates.get(&prefix).and_then(|by_rd| {
            let mut best: Option<(&Rd, &VpnEntry)> = None;
            for (rd, e) in by_rd {
                match best {
                    Some((_, b)) if !is_better(&e.path, &b.path) => {}
                    _ => best = Some((rd, e)),
                }
            }
            best.map(|(rd, e)| Imported {
                rd: *rd,
                entry: e.clone(),
            })
        });
        match winner {
            Some(route) if self.selected.get(&prefix) == Some(&route) => None,
            Some(route) => {
                self.selected.insert(prefix, route.clone());
                Some(ImportChange::Selected { prefix, route })
            }
            None => self
                .selected
                .remove(&prefix)
                .map(|_| ImportChange::Gone { prefix }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr::{AsPathSegment, Origin};
    use crate::ext_community::parse_ext_community;
    use std::net::Ipv4Addr;

    fn ip(o: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(o))
    }

    fn rt(s: &str) -> [u8; 8] {
        parse_ext_community(s).unwrap()
    }

    fn path(local_pref: u32, peer: [u8; 4], rts: &[&str]) -> Path {
        Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![65002])],
            next_hop: ip(peer),
            next_hop_iface: None,
            local_pref,
            med: 0,
            from_ebgp: true,
            from_confed: false,
            peer_as: 65002,
            igp_metric: 0,
            peer_id: Ipv4Addr::from(peer),
            peer_addr: ip(peer),
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![],
            large_communities: vec![],
            ext_communities: rts.iter().map(|s| rt(s)).collect(),
            srv6_sid: None,
            otc: None,
            pass_through: vec![],
        }
    }

    fn entry(local_pref: u32, peer: [u8; 4], label: u32, rts: &[&str]) -> VpnEntry {
        VpnEntry {
            path: path(local_pref, peer, rts),
            label,
            next_hop: ip(peer),
        }
    }

    fn key(rd: &str, prefix: &str) -> VpnKey {
        VpnKey {
            rd: wren_core::RouteDistinguisher::parse(rd).unwrap().into(),
            prefix: prefix.parse().unwrap(),
        }
    }

    #[test]
    fn best_path_per_rd_and_prefix() {
        let mut rib = VpnRib::new();
        let k = key("65002:1", "10.99.0.0/24");
        let ev = rib.update(ip([10, 0, 0, 1]), k, entry(100, [10, 0, 0, 1], 16, &[]));
        assert!(matches!(ev, Some(VpnRibEvent::Best { .. })));
        // A better path from another peer for the same (RD, prefix) takes over.
        let ev = rib.update(ip([10, 0, 0, 2]), k, entry(200, [10, 0, 0, 2], 17, &[]));
        let Some(VpnRibEvent::Best { entry: best, .. }) = ev else {
            panic!("expected a new best");
        };
        assert_eq!(best.label, 17);
        // The same prefix under another RD is a separate route.
        rib.update(
            ip([10, 0, 0, 1]),
            key("65002:2", "10.99.0.0/24"),
            entry(100, [10, 0, 0, 1], 16, &[]),
        );
        assert_eq!(rib.len(), 2);
        // Re-offering an identical path changes nothing.
        assert_eq!(
            rib.update(ip([10, 0, 0, 2]), k, entry(200, [10, 0, 0, 2], 17, &[])),
            None
        );
    }

    #[test]
    fn withdraw_falls_back_then_empties() {
        let mut rib = VpnRib::new();
        let k = key("65002:1", "10.99.0.0/24");
        rib.update(ip([10, 0, 0, 1]), k, entry(100, [10, 0, 0, 1], 16, &[]));
        rib.update(ip([10, 0, 0, 2]), k, entry(200, [10, 0, 0, 2], 17, &[]));
        let ev = rib.withdraw(ip([10, 0, 0, 2]), k);
        assert!(matches!(ev, Some(VpnRibEvent::Best { entry: e, .. }) if e.label == 16));
        assert_eq!(
            rib.withdraw(ip([10, 0, 0, 1]), k),
            Some(VpnRibEvent::Withdrawn(k))
        );
        assert!(rib.is_empty());
        // Withdrawing what is not there is a no-op.
        assert_eq!(rib.withdraw(ip([10, 0, 0, 1]), k), None);
    }

    #[test]
    fn withdraw_peer_reports_every_route_it_held() {
        let mut rib = VpnRib::new();
        let a = key("65002:1", "10.99.0.0/24");
        let b = key("65002:1", "10.98.0.0/24");
        rib.update(ip([10, 0, 0, 1]), a, entry(100, [10, 0, 0, 1], 16, &[]));
        rib.update(ip([10, 0, 0, 1]), b, entry(100, [10, 0, 0, 1], 16, &[]));
        rib.update(ip([10, 0, 0, 2]), b, entry(50, [10, 0, 0, 2], 18, &[]));
        let evs = rib.withdraw_peer(ip([10, 0, 0, 1]));
        assert_eq!(evs.len(), 2);
        assert!(evs.contains(&VpnRibEvent::Withdrawn(a)));
        assert!(evs.iter().any(
            |e| matches!(e, VpnRibEvent::Best { key: k, entry: e } if *k == b && e.label == 18)
        ));
    }

    #[test]
    fn import_admits_only_matching_route_targets() {
        let mut blue = VrfImportTable::new(vec![rt("rt:65000:100")]);
        let mut red = VrfImportTable::new(vec![rt("rt:65000:200")]);
        let k = key("65002:1", "10.99.0.0/24");
        let ev = VpnRibEvent::Best {
            key: k,
            entry: entry(100, [10, 0, 0, 2], 16, &["rt:65000:100"]),
        };
        let change = blue.apply(&ev);
        assert!(matches!(
            change,
            Some(ImportChange::Selected { prefix, ref route })
                if prefix == k.prefix && route.rd == k.rd && route.entry.label == 16
        ));
        assert_eq!(red.apply(&ev), None);
        assert!(red.is_empty());
        // The withdrawal removes it from the VRF that had it, and is a no-op in
        // the one that never did.
        let gone = VpnRibEvent::Withdrawn(k);
        assert_eq!(
            blue.apply(&gone),
            Some(ImportChange::Gone { prefix: k.prefix })
        );
        assert_eq!(red.apply(&gone), None);
    }

    #[test]
    fn a_route_target_change_moves_the_route_out() {
        let mut blue = VrfImportTable::new(vec![rt("rt:65000:100")]);
        let k = key("65002:1", "10.99.0.0/24");
        blue.apply(&VpnRibEvent::Best {
            key: k,
            entry: entry(100, [10, 0, 0, 2], 16, &["rt:65000:100"]),
        });
        // Re-advertised with another RT only: no longer admitted here.
        let change = blue.apply(&VpnRibEvent::Best {
            key: k,
            entry: entry(100, [10, 0, 0, 2], 16, &["rt:65000:999"]),
        });
        assert_eq!(change, Some(ImportChange::Gone { prefix: k.prefix }));
    }

    #[test]
    fn one_selection_per_prefix_across_rds() {
        let mut blue = VrfImportTable::new(vec![rt("rt:65000:100")]);
        let a = key("65002:1", "10.99.0.0/24");
        let b = key("65003:1", "10.99.0.0/24");
        blue.apply(&VpnRibEvent::Best {
            key: a,
            entry: entry(100, [10, 0, 0, 2], 16, &["rt:65000:100"]),
        });
        // A better path for the same prefix under another RD wins the VRF.
        let change = blue.apply(&VpnRibEvent::Best {
            key: b,
            entry: entry(200, [10, 0, 0, 3], 30, &["rt:65000:100"]),
        });
        assert!(matches!(
            change,
            Some(ImportChange::Selected { ref route, .. }) if route.rd == b.rd && route.entry.label == 30
        ));
        assert_eq!(blue.len(), 1);
        // Losing it falls back to the first RD's route rather than to nothing.
        let change = blue.apply(&VpnRibEvent::Withdrawn(b));
        assert!(matches!(
            change,
            Some(ImportChange::Selected { ref route, .. }) if route.rd == a.rd
        ));
    }

    #[test]
    fn rt_intersection_is_exact() {
        let import = [rt("rt:65000:100")];
        assert!(rt_intersects(&[rt("rt:65000:100")], &import));
        assert!(!rt_intersects(&[rt("ro:65000:100")], &import));
        assert!(!rt_intersects(&[], &import));
    }
}
