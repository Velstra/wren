//! The EVPN multihoming view (RFC 7432 §8, RFC 8365 §8): what the Ethernet A-D
//! (type 1) and Ethernet Segment (type 4) routes mean for forwarding.
//!
//! [`MhTable`] is fed the same [`EvpnRibEvent`]s as the per-EVI views and keeps:
//!
//! - **Segment peers.** A type-4 route is imported only when its ES-Import Route
//!   Target and its ESI both name a locally attached segment (§8.1.1). Its
//!   originating IP joins that segment's redundancy group. The group is the
//!   split-horizon set: under VXLAN a PE drops BUM traffic arriving from a group
//!   member instead of sending it back onto the shared segment ("local bias",
//!   RFC 8365 §8.3.1).
//! - **The Designated Forwarder.** Per `(segment, VNI)`, by the default modulus
//!   algorithm of §8.5: order the group's originating IPs (this PE included)
//!   numerically and pick ordinal `VNI mod N`. Wren advertises the RFC 8584 DF
//!   Election community with that algorithm; any other algorithm a peer asks for
//!   is reported but never used, which is what RFC 8584 §2.2 prescribes when the
//!   group does not agree.
//! - **Per-ES A-D routes** (Ethernet Tag `MAX-ET`, §8.2): which PEs currently
//!   reach a segment, in which redundancy mode, with which ESI label. Losing a
//!   PE's last per-ES route is **mass withdrawal**: that PE drops out of every MAC
//!   on the segment at once.
//! - **Per-EVI A-D routes** (§8.4): which PEs reach a segment inside one EVI.
//!   Together with the per-ES route of the same PE this is **aliasing** (All-Active)
//!   or the **backup path** (Single-Active): a MAC advertised with a non-zero ESI
//!   is reachable through every such PE, not only through the PE that learned it.
//!
//! Forwarding stays with the consumer. The table only computes the sets and
//! reports what changed ([`MhChange`]).
//!
//! Everything is kept per backing route and recomputed by scanning; the sets are
//! small (PEs × segments × EVIs), and scanning keeps withdrawals exact when the
//! same PE advertises a segment under several RDs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use crate::decision::Path;
use crate::evpn::{EvpnKey, EvpnNlri, ETH_TAG_MAX};
use crate::evpn_es::{parse_es_import, DfElection, Esi, EsiLabel};
use crate::evpn_rib::EvpnRibEvent;
use crate::srv6::Srv6Sid;

/// A segment this PE is attached to, from configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSegment {
    /// The segment's ESI (never reserved; configuration refuses 0 and `MAX-ESI`).
    pub esi: Esi,
    /// Single-Active (`true`) or All-Active (`false`) redundancy.
    pub single_active: bool,
    /// The L2 VNIs (EVIs) the segment serves; a DF is elected for each.
    pub vnis: Vec<u32>,
}

/// One local EVI as the multihoming view needs it: its VNI and import Route
/// Targets, which decide whether an A-D route belongs to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MhEvi {
    /// The EVI's L2 VNI.
    pub vni: u32,
    /// The Route Targets the EVI imports.
    pub import_rts: Vec<[u8; 8]>,
}

/// The PEs through which MACs behind one segment are reachable in one EVI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasSet {
    /// Every PE that advertised both a per-EVI and a per-ES A-D route for the
    /// segment, in ascending order. All-Active: load-balance across them.
    /// Single-Active: the MAC's own advertiser is primary, the others are backups.
    pub pes: Vec<IpAddr>,
    /// Whether any of those PEs runs the segment Single-Active.
    pub single_active: bool,
}

/// Where traffic for a remote multihomed MAC goes once aliasing and mass
/// withdrawal are taken into account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacTarget {
    /// The PE to tunnel to.
    pub vtep: IpAddr,
    /// That PE's End.DT2U service SID, when the route that names it carries one.
    pub srv6_sid: Option<Srv6Sid>,
}

/// A change to the multihoming state, for the `monitor evpn` stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MhChange {
    /// A remote PE joined (`present`) or left a local segment's redundancy group.
    EsPeer {
        /// The local segment.
        esi: Esi,
        /// The remote PE (the type-4 route's originating IP).
        pe: IpAddr,
        /// Whether it is now in the group.
        present: bool,
    },
    /// The Designated Forwarder for `(esi, vni)` changed.
    Df {
        /// The local segment.
        esi: Esi,
        /// The VNI the election is for.
        vni: u32,
        /// The elected PE; this router when it equals the local IP.
        df: IpAddr,
    },
    /// A PE's per-ES A-D state for a segment changed: `Some` with its ESI label
    /// when it reaches the segment, `None` when its last per-ES route was
    /// withdrawn (mass withdrawal).
    Ad {
        /// The segment.
        esi: Esi,
        /// The advertising PE (the route's next hop).
        pe: IpAddr,
        /// The redundancy mode and ESI label, or `None` once withdrawn.
        label: Option<EsiLabel>,
    },
    /// The alias set of `(vni, esi)` changed; `None` when no PE is left in it.
    Alias {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The segment.
        esi: Esi,
        /// The new set.
        set: Option<AliasSet>,
    },
    /// A remote multihomed MAC must now be forwarded to `target`, or (`None`)
    /// nowhere: every PE that reached its segment withdrew.
    MacRepoint {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The MAC's Ethernet Tag.
        eth_tag: u32,
        /// The MAC.
        mac: [u8; 6],
        /// The new forwarding target.
        target: Option<MacTarget>,
    },
}

/// A received type-4 route a local segment imported.
#[derive(Clone, Debug)]
struct EsMember {
    esi: Esi,
    pe: IpAddr,
    df_election: DfElection,
}

/// A received per-ES A-D route.
#[derive(Clone, Debug)]
struct PerEs {
    esi: Esi,
    pe: IpAddr,
    label: EsiLabel,
}

/// A received per-EVI A-D route and the local EVIs that import it.
#[derive(Clone, Debug)]
struct PerEvi {
    esi: Esi,
    pe: IpAddr,
    vnis: Vec<u32>,
    srv6_sid: Option<Srv6Sid>,
}

/// A remote MAC with a non-zero ESI, as the per-EVI view selected it.
#[derive(Clone, Debug)]
struct MhMac {
    esi: Esi,
    advertiser: MacTarget,
    resolved: Option<MacTarget>,
}

/// The multihoming view. See the [module documentation](self).
#[derive(Clone, Debug)]
pub struct MhTable {
    local_ip: IpAddr,
    segments: BTreeMap<Esi, LocalSegment>,
    evis: Vec<MhEvi>,
    members: BTreeMap<EvpnKey, EsMember>,
    per_es: BTreeMap<EvpnKey, PerEs>,
    per_evi: BTreeMap<EvpnKey, PerEvi>,
    /// `(segment, PE)` pairs whose per-ES routes were all withdrawn. A MAC whose
    /// advertiser is listed here is no longer forwarded to that advertiser.
    withdrawn: BTreeSet<(Esi, IpAddr)>,
    macs: BTreeMap<(u32, u32, [u8; 6]), MhMac>,
    /// What was last reported, so only real changes are: each local segment's
    /// redundancy group (remote PEs only), each election, each PE's per-ES state
    /// and each alias set.
    groups: BTreeMap<Esi, BTreeSet<IpAddr>>,
    df: BTreeMap<(Esi, u32), IpAddr>,
    ad: BTreeMap<(Esi, IpAddr), EsiLabel>,
    aliases: BTreeMap<(u32, Esi), AliasSet>,
}

impl MhTable {
    /// A view for a PE whose originating IP (its VTEP) is `local_ip`, attached to
    /// `segments`, with the local EVIs `evis`. The initial DF of every local
    /// `(segment, VNI)` is this PE: it is alone until a peer's type-4 arrives.
    pub fn new(local_ip: IpAddr, segments: Vec<LocalSegment>, evis: Vec<MhEvi>) -> Self {
        let mut t = MhTable {
            local_ip,
            segments: segments.into_iter().map(|s| (s.esi, s)).collect(),
            evis,
            members: BTreeMap::new(),
            per_es: BTreeMap::new(),
            per_evi: BTreeMap::new(),
            withdrawn: BTreeSet::new(),
            macs: BTreeMap::new(),
            groups: BTreeMap::new(),
            df: BTreeMap::new(),
            ad: BTreeMap::new(),
            aliases: BTreeMap::new(),
        };
        let esis: Vec<Esi> = t.segments.keys().copied().collect();
        let mut ignored = Vec::new();
        for esi in esis {
            t.elect(esi, &mut ignored);
        }
        t
    }

    /// This PE's originating IP.
    pub fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    /// The local segments, in ESI order.
    pub fn segments(&self) -> impl Iterator<Item = &LocalSegment> {
        self.segments.values()
    }

    /// The remote PEs in a local segment's redundancy group, each with the DF
    /// election it asked for, in address order.
    pub fn peers(&self, esi: &Esi) -> Vec<(IpAddr, DfElection)> {
        // A PE that advertises the segment under several RDs is listed once.
        let mut out: BTreeMap<IpAddr, DfElection> = BTreeMap::new();
        for m in self.members.values().filter(|m| m.esi == *esi) {
            out.insert(m.pe, m.df_election);
        }
        out.into_iter().collect()
    }

    /// Every `(segment, VNI) → DF` election, in order.
    pub fn iter_df(&self) -> impl Iterator<Item = (&(Esi, u32), &IpAddr)> {
        self.df.iter()
    }

    /// Every PE currently reaching a segment by a per-ES A-D route, with its label.
    pub fn iter_ad(&self) -> impl Iterator<Item = (&(Esi, IpAddr), &EsiLabel)> {
        self.ad.iter()
    }

    /// Every non-empty alias set, keyed by `(vni, esi)`.
    pub fn iter_aliases(&self) -> impl Iterator<Item = (&(u32, Esi), &AliasSet)> {
        self.aliases.iter()
    }

    /// The segment and current target of a remote multihomed MAC, if it is one.
    pub fn mac(&self, vni: u32, eth_tag: u32, mac: [u8; 6]) -> Option<(Esi, Option<MacTarget>)> {
        self.macs
            .get(&(vni, eth_tag, mac))
            .map(|m| (m.esi, m.resolved))
    }

    /// Apply one EVPN table change. Type-1 and type-4 routes update the view;
    /// every other route type is ignored here (the per-EVI views handle them).
    pub fn apply(&mut self, ev: &EvpnRibEvent) -> Vec<MhChange> {
        let mut out = Vec::new();
        let (nlri, path) = match ev {
            EvpnRibEvent::Best { nlri, path } => (nlri, Some(path)),
            EvpnRibEvent::Withdrawn(nlri) => (nlri, None),
        };
        match nlri {
            EvpnNlri::EthernetSegment { esi, orig_ip, .. } => {
                // A route that stops qualifying (say its ES-Import RT changed) is
                // dropped like a withdrawal.
                let member = path.and_then(|p| self.import_member(*esi, *orig_ip, p));
                match member {
                    Some(m) => {
                        self.members.insert(nlri.key(), m);
                    }
                    None => {
                        self.members.remove(&nlri.key());
                    }
                }
                self.group_changed(*esi, &mut out);
            }
            EvpnNlri::EthernetAd { esi, eth_tag, .. } if *eth_tag == ETH_TAG_MAX => {
                let entry = path.and_then(|p| self.import_per_es(*esi, p));
                match entry {
                    Some(e) => {
                        self.per_es.insert(nlri.key(), e);
                    }
                    None => {
                        self.per_es.remove(&nlri.key());
                    }
                }
                self.ad_changed(*esi, &mut out);
            }
            EvpnNlri::EthernetAd { esi, .. } => {
                let entry = path.and_then(|p| self.import_per_evi(*esi, p));
                match entry {
                    Some(e) => {
                        self.per_evi.insert(nlri.key(), e);
                    }
                    None => {
                        self.per_evi.remove(&nlri.key());
                    }
                }
                self.aliases_changed(*esi, &mut out);
            }
            _ => {}
        }
        out
    }

    /// Record the per-EVI view's choice for a remote MAC (`None` once it is
    /// forgotten) and return where to forward it. A single-homed MAC (ESI 0) is
    /// not tracked and always goes to its advertiser.
    pub fn mac_learned(
        &mut self,
        vni: u32,
        eth_tag: u32,
        mac: [u8; 6],
        esi: Esi,
        advertiser: MacTarget,
    ) -> Option<MacTarget> {
        let key = (vni, eth_tag, mac);
        if esi.is_zero() {
            self.macs.remove(&key);
            return Some(advertiser);
        }
        let resolved = self.resolve(vni, esi, advertiser);
        self.macs.insert(
            key,
            MhMac {
                esi,
                advertiser,
                resolved,
            },
        );
        resolved
    }

    /// Forget a remote MAC the per-EVI view withdrew.
    pub fn mac_forgotten(&mut self, vni: u32, eth_tag: u32, mac: [u8; 6]) {
        self.macs.remove(&(vni, eth_tag, mac));
    }

    // -- import rules -------------------------------------------------------

    /// §8.1.1: a type-4 route joins a local segment's group only when its ESI is
    /// that segment's and it carries the segment's ES-Import Route Target. Our own
    /// route, reflected back, is not a peer.
    fn import_member(&self, esi: Esi, orig_ip: IpAddr, path: &Path) -> Option<EsMember> {
        if orig_ip == self.local_ip || !self.segments.contains_key(&esi) {
            return None;
        }
        let want = esi.es_import();
        path.ext_communities
            .iter()
            .any(|ec| parse_es_import(ec) == Some(want))
            .then(|| EsMember {
                esi,
                pe: orig_ip,
                df_election: DfElection::of_route(&path.ext_communities),
            })
    }

    /// §8.3: a per-ES route is imported by the PEs on the segment and by those
    /// sharing an EVI with it (one of its Route Targets).
    fn import_per_es(&self, esi: Esi, path: &Path) -> Option<PerEs> {
        if path.next_hop == self.local_ip || esi.is_reserved() {
            return None;
        }
        let relevant = self.segments.contains_key(&esi) || !self.evis_importing(path).is_empty();
        relevant.then(|| PerEs {
            esi,
            pe: path.next_hop,
            // §8.2.1 makes the community mandatory; a route without one is read as
            // All-Active rather than dropped.
            label: EsiLabel::find(&path.ext_communities).unwrap_or_default(),
        })
    }

    /// §8.4.1: a per-EVI route belongs to the EVIs whose import Route Targets it
    /// carries.
    fn import_per_evi(&self, esi: Esi, path: &Path) -> Option<PerEvi> {
        if path.next_hop == self.local_ip || esi.is_reserved() {
            return None;
        }
        let vnis = self.evis_importing(path);
        (!vnis.is_empty()).then(|| PerEvi {
            esi,
            pe: path.next_hop,
            vnis,
            srv6_sid: path.srv6_sid.map(|s| s.sid),
        })
    }

    fn evis_importing(&self, path: &Path) -> Vec<u32> {
        self.evis
            .iter()
            .filter(|e| {
                path.ext_communities
                    .iter()
                    .any(|c| e.import_rts.contains(c))
            })
            .map(|e| e.vni)
            .collect()
    }

    // -- recomputation ------------------------------------------------------

    /// Re-derive `esi`'s redundancy group from the imported type-4 routes, report
    /// who joined or left, and re-run the DF election.
    fn group_changed(&mut self, esi: Esi, out: &mut Vec<MhChange>) {
        if !self.segments.contains_key(&esi) {
            return;
        }
        let now: BTreeSet<IpAddr> = self
            .members
            .values()
            .filter(|m| m.esi == esi)
            .map(|m| m.pe)
            .collect();
        let before = self.groups.get(&esi).cloned().unwrap_or_default();
        for pe in before.difference(&now) {
            out.push(MhChange::EsPeer {
                esi,
                pe: *pe,
                present: false,
            });
        }
        for pe in now.difference(&before) {
            out.push(MhChange::EsPeer {
                esi,
                pe: *pe,
                present: true,
            });
        }
        self.groups.insert(esi, now);
        self.elect(esi, out);
    }

    /// §8.5 service carving, for every VNI of local segment `esi`: the group's
    /// originating IPs and our own in ascending order, the DF is ordinal
    /// `VNI mod N`.
    fn elect(&mut self, esi: Esi, out: &mut Vec<MhChange>) {
        let Some(seg) = self.segments.get(&esi) else {
            return;
        };
        let mut group: BTreeSet<IpAddr> = self.groups.get(&esi).cloned().unwrap_or_default();
        group.insert(self.local_ip);
        let ordered: Vec<IpAddr> = group.into_iter().collect();
        for vni in seg.vnis.clone() {
            let df = df_modulus(&ordered, vni);
            if self.df.insert((esi, vni), df) != Some(df) {
                out.push(MhChange::Df { esi, vni, df });
            }
        }
    }

    /// Re-derive which PEs reach `esi` by a per-ES route, report arrivals,
    /// label changes and mass withdrawals, then follow through to the alias sets.
    fn ad_changed(&mut self, esi: Esi, out: &mut Vec<MhChange>) {
        let mut now: BTreeMap<IpAddr, EsiLabel> = BTreeMap::new();
        for e in self.per_es.values().filter(|e| e.esi == esi) {
            now.entry(e.pe).or_insert(e.label);
        }
        let before: Vec<(IpAddr, EsiLabel)> = self
            .ad
            .range((esi, IpAddr::from([0u8; 4]))..)
            .take_while(|((e, _), _)| *e == esi)
            .map(|((_, pe), l)| (*pe, *l))
            .collect();
        for (pe, _) in &before {
            if !now.contains_key(pe) {
                self.ad.remove(&(esi, *pe));
                // Mass withdrawal (§8.2): this PE no longer reaches the segment.
                self.withdrawn.insert((esi, *pe));
                out.push(MhChange::Ad {
                    esi,
                    pe: *pe,
                    label: None,
                });
            }
        }
        for (pe, label) in now {
            self.withdrawn.remove(&(esi, pe));
            if self.ad.insert((esi, pe), label) != Some(label) {
                out.push(MhChange::Ad {
                    esi,
                    pe,
                    label: Some(label),
                });
            }
        }
        self.aliases_changed(esi, out);
    }

    /// Recompute the alias set of `esi` in every local EVI, report the changes,
    /// then re-resolve the MACs behind `esi`.
    fn aliases_changed(&mut self, esi: Esi, out: &mut Vec<MhChange>) {
        let vnis: Vec<u32> = self.evis.iter().map(|e| e.vni).collect();
        for vni in vnis {
            let set = self.alias_set(vni, esi);
            let key = (vni, esi);
            let changed = match &set {
                Some(s) => self.aliases.insert(key, s.clone()).as_ref() != Some(s),
                None => self.aliases.remove(&key).is_some(),
            };
            if changed {
                out.push(MhChange::Alias { vni, esi, set });
            }
        }
        let keys: Vec<(u32, u32, [u8; 6])> = self
            .macs
            .iter()
            .filter(|(_, m)| m.esi == esi)
            .map(|(k, _)| *k)
            .collect();
        for key in keys {
            let (vni, eth_tag, mac) = key;
            let (advertiser, before) = match self.macs.get(&key) {
                Some(m) => (m.advertiser, m.resolved),
                None => continue,
            };
            let now = self.resolve(vni, esi, advertiser);
            if now != before {
                if let Some(m) = self.macs.get_mut(&key) {
                    m.resolved = now;
                }
                out.push(MhChange::MacRepoint {
                    vni,
                    eth_tag,
                    mac,
                    target: now,
                });
            }
        }
    }

    /// §8.4: the PEs that advertised a per-EVI route for `esi` into `vni` *and* a
    /// per-ES route for `esi` — the per-EVI route alone "MUST NOT be used for
    /// traffic forwarding".
    fn alias_set(&self, vni: u32, esi: Esi) -> Option<AliasSet> {
        let pes: BTreeSet<IpAddr> = self
            .per_evi
            .values()
            .filter(|e| e.esi == esi && e.vnis.contains(&vni) && self.ad.contains_key(&(esi, e.pe)))
            .map(|e| e.pe)
            .collect();
        if pes.is_empty() {
            return None;
        }
        let single_active = pes
            .iter()
            .any(|pe| self.ad.get(&(esi, *pe)).is_some_and(|l| l.single_active));
        Some(AliasSet {
            pes: pes.into_iter().collect(),
            single_active,
        })
    }

    /// Where a MAC behind `esi` goes: to its advertiser unless that PE's per-ES
    /// routes were withdrawn (§8.2), otherwise to the lowest-addressed PE left in
    /// the alias set, otherwise nowhere.
    fn resolve(&self, vni: u32, esi: Esi, advertiser: MacTarget) -> Option<MacTarget> {
        if !self.withdrawn.contains(&(esi, advertiser.vtep)) {
            return Some(advertiser);
        }
        let set = self.aliases.get(&(vni, esi))?;
        let pe = *set.pes.first()?;
        let srv6_sid = self
            .per_evi
            .values()
            .find(|e| e.esi == esi && e.pe == pe && e.vnis.contains(&vni))
            .and_then(|e| e.srv6_sid);
        Some(MacTarget { vtep: pe, srv6_sid })
    }
}

/// The default DF election (RFC 7432 §8.5): with the group's addresses in
/// ascending order, the PE with ordinal `vni mod N` is the DF. `ordered` must be
/// sorted and non-empty.
pub fn df_modulus(ordered: &[IpAddr], vni: u32) -> IpAddr {
    ordered[vni as usize % ordered.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr::{AsPathSegment, Origin};
    use crate::evpn::Rd;
    use crate::evpn_es::es_import_route_target;
    use crate::evpn_rib::auto_route_target;
    use std::net::Ipv4Addr;

    const ESI: Esi = Esi([0x03, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01]);
    const RT: [u8; 8] = [0x00, 0x02, 0xfd, 0xea, 0x00, 0x00, 0x27, 0x74]; // rt:65002:10100

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    fn path(nh: IpAddr, ext: Vec<[u8; 8]>) -> Path {
        Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![])],
            next_hop: nh,
            next_hop_iface: None,
            local_pref: 100,
            med: 0,
            from_ebgp: false,
            from_confed: false,
            peer_as: 65002,
            igp_metric: 0,
            peer_id: Ipv4Addr::new(10, 0, 0, 254),
            peer_addr: ip(254),
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![],
            large_communities: vec![],
            ext_communities: ext,
            srv6_sid: None,
            otc: None,
            pass_through: vec![],
        }
    }

    fn rd(pe: u8, v: u16) -> Rd {
        Rd::from_ip(Ipv4Addr::new(10, 0, 0, pe), v)
    }

    /// PE `pe`'s type-4 route for `esi`, carrying `es_import` as its ES-Import RT.
    fn es_route(pe: u8, esi: Esi, es_import: Esi) -> EvpnRibEvent {
        EvpnRibEvent::Best {
            nlri: EvpnNlri::EthernetSegment {
                rd: rd(pe, 0),
                esi,
                orig_ip: ip(pe),
            },
            path: path(
                ip(pe),
                vec![
                    es_import_route_target(&es_import),
                    DfElection::MODULUS.to_ext_community(),
                ],
            ),
        }
    }

    fn per_es_nlri(pe: u8) -> EvpnNlri {
        EvpnNlri::EthernetAd {
            rd: rd(pe, 0),
            esi: ESI,
            eth_tag: ETH_TAG_MAX,
            label: 0,
        }
    }

    fn per_es(pe: u8, single_active: bool) -> EvpnRibEvent {
        let label = EsiLabel {
            single_active,
            label: 0,
        };
        EvpnRibEvent::Best {
            nlri: per_es_nlri(pe),
            path: path(ip(pe), vec![RT, label.to_ext_community()]),
        }
    }

    fn per_evi(pe: u8) -> EvpnRibEvent {
        EvpnRibEvent::Best {
            nlri: EvpnNlri::EthernetAd {
                rd: rd(pe, 100),
                esi: ESI,
                eth_tag: 0,
                label: 10100,
            },
            path: path(ip(pe), vec![RT]),
        }
    }

    fn segment(vnis: Vec<u32>) -> LocalSegment {
        LocalSegment {
            esi: ESI,
            single_active: false,
            vnis,
        }
    }

    fn evi() -> MhEvi {
        MhEvi {
            vni: 10100,
            import_rts: vec![RT],
        }
    }

    fn target(pe: u8) -> MacTarget {
        MacTarget {
            vtep: ip(pe),
            srv6_sid: None,
        }
    }

    const MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x01, 0x01];

    #[test]
    fn df_modulus_picks_ordinal_vni_mod_n() {
        let group = [ip(1), ip(2), ip(3)];
        assert_eq!(df_modulus(&group, 10100), ip(3)); // 10100 mod 3 = 2
        assert_eq!(df_modulus(&group, 10101), ip(1)); // 0
        assert_eq!(df_modulus(&group, 10102), ip(2)); // 1
        assert_eq!(df_modulus(&[ip(9)], 7), ip(9));
    }

    #[test]
    fn a_lone_pe_is_df_for_every_vni() {
        let t = MhTable::new(ip(1), vec![segment(vec![10100, 10101])], vec![evi()]);
        let df: Vec<_> = t.iter_df().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(df, vec![((ESI, 10100), ip(1)), ((ESI, 10101), ip(1))]);
    }

    /// Both PEs on the segment import each other's type-4 route and elect the same
    /// DF per VNI: 10100 is even and goes to the lower address, 10101 to the
    /// higher.
    #[test]
    fn two_pes_elect_the_same_df_from_either_side() {
        let mut pe1 = MhTable::new(ip(1), vec![segment(vec![10100, 10101])], vec![evi()]);
        let mut pe2 = MhTable::new(ip(2), vec![segment(vec![10100, 10101])], vec![evi()]);

        let c1 = pe1.apply(&es_route(2, ESI, ESI));
        assert_eq!(
            c1,
            vec![
                MhChange::EsPeer {
                    esi: ESI,
                    pe: ip(2),
                    present: true
                },
                MhChange::Df {
                    esi: ESI,
                    vni: 10101,
                    df: ip(2)
                },
            ]
        );
        let c2 = pe2.apply(&es_route(1, ESI, ESI));
        assert!(c2.contains(&MhChange::Df {
            esi: ESI,
            vni: 10100,
            df: ip(1)
        }));
        let d1: Vec<_> = pe1.iter_df().collect();
        let d2: Vec<_> = pe2.iter_df().collect();
        assert_eq!(d1, d2);
        assert_eq!(pe1.peers(&ESI), vec![(ip(2), DfElection::MODULUS)]);

        // The peer leaves: PE1 is DF for everything again.
        let gone = pe1.apply(&EvpnRibEvent::Withdrawn(EvpnNlri::EthernetSegment {
            rd: rd(2, 0),
            esi: ESI,
            orig_ip: ip(2),
        }));
        assert!(gone.contains(&MhChange::EsPeer {
            esi: ESI,
            pe: ip(2),
            present: false
        }));
        assert!(gone.contains(&MhChange::Df {
            esi: ESI,
            vni: 10101,
            df: ip(1)
        }));
        assert!(pe1.peers(&ESI).is_empty());
    }

    /// §8.1.1: a type-4 route is imported only with the segment's ES-Import RT,
    /// and only for a segment this PE is on.
    #[test]
    fn type4_needs_a_matching_es_import_rt_and_a_local_segment() {
        let mut pe1 = MhTable::new(ip(1), vec![segment(vec![10100])], vec![evi()]);
        let other = Esi([0x03, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x09, 0x00, 0x00, 0x01]);
        // Right ESI, wrong ES-Import RT.
        assert!(pe1.apply(&es_route(2, ESI, other)).is_empty());
        // A segment we are not on, with its own (matching) RT.
        assert!(pe1.apply(&es_route(3, other, other)).is_empty());
        assert!(pe1.peers(&ESI).is_empty());
        assert_eq!(pe1.iter_df().next(), Some((&(ESI, 10100), &ip(1))));
        // Our own route, reflected back, is not a peer either.
        assert!(pe1.apply(&es_route(1, ESI, ESI)).is_empty());
    }

    /// A route reflector-style view with no segment: a remote PE resolves a MAC
    /// learned by one PE of an All-Active pair to both (aliasing), and only once
    /// each PE has both A-D routes.
    #[test]
    fn aliasing_needs_per_evi_and_per_es_routes() {
        let mut remote = MhTable::new(ip(3), vec![], vec![evi()]);
        // Per-EVI alone is not enough (§8.4).
        assert!(remote.apply(&per_evi(1)).is_empty());
        let c = remote.apply(&per_es(1, false));
        assert!(c.contains(&MhChange::Alias {
            vni: 10100,
            esi: ESI,
            set: Some(AliasSet {
                pes: vec![ip(1)],
                single_active: false
            })
        }));
        remote.apply(&per_evi(2));
        let c = remote.apply(&per_es(2, false));
        assert!(c.contains(&MhChange::Alias {
            vni: 10100,
            esi: ESI,
            set: Some(AliasSet {
                pes: vec![ip(1), ip(2)],
                single_active: false
            })
        }));
        // The MAC is learned only from PE1, but its segment reaches both.
        assert_eq!(
            remote.mac_learned(10100, 0, MAC, ESI, target(1)),
            Some(target(1))
        );
        let aliases: Vec<_> = remote.iter_aliases().collect();
        assert_eq!(aliases.len(), 1);
        assert_eq!(aliases[0].1.pes, vec![ip(1), ip(2)]);
    }

    /// §8.2: PE1 withdrawing its per-ES route moves every MAC it advertised on the
    /// segment to PE2 at once; PE2 withdrawing too leaves them unreachable; PE1
    /// coming back restores them.
    #[test]
    fn mass_withdrawal_repoints_then_invalidates_then_restores() {
        let mut remote = MhTable::new(ip(3), vec![], vec![evi()]);
        for ev in [per_evi(1), per_es(1, false), per_evi(2), per_es(2, false)] {
            remote.apply(&ev);
        }
        let mac2 = [0x02, 0x00, 0x5e, 0x00, 0x01, 0x02];
        remote.mac_learned(10100, 0, MAC, ESI, target(1));
        remote.mac_learned(10100, 0, mac2, ESI, target(1));
        // A single-homed MAC from PE1 is not tracked and never repointed.
        remote.mac_learned(10100, 0, [2, 0, 0, 0, 0, 9], Esi::ZERO, target(1));

        let c = remote.apply(&EvpnRibEvent::Withdrawn(per_es_nlri(1)));
        assert_eq!(
            c,
            vec![
                MhChange::Ad {
                    esi: ESI,
                    pe: ip(1),
                    label: None
                },
                MhChange::Alias {
                    vni: 10100,
                    esi: ESI,
                    set: Some(AliasSet {
                        pes: vec![ip(2)],
                        single_active: false
                    })
                },
                MhChange::MacRepoint {
                    vni: 10100,
                    eth_tag: 0,
                    mac: MAC,
                    target: Some(target(2))
                },
                MhChange::MacRepoint {
                    vni: 10100,
                    eth_tag: 0,
                    mac: mac2,
                    target: Some(target(2))
                },
            ]
        );
        assert_eq!(remote.mac(10100, 0, MAC), Some((ESI, Some(target(2)))));

        let c = remote.apply(&EvpnRibEvent::Withdrawn(per_es_nlri(2)));
        assert!(c.contains(&MhChange::Alias {
            vni: 10100,
            esi: ESI,
            set: None
        }));
        assert!(c.contains(&MhChange::MacRepoint {
            vni: 10100,
            eth_tag: 0,
            mac: MAC,
            target: None
        }));

        let c = remote.apply(&per_es(1, false));
        assert!(c.contains(&MhChange::MacRepoint {
            vni: 10100,
            eth_tag: 0,
            mac: MAC,
            target: Some(target(1))
        }));
        remote.mac_forgotten(10100, 0, MAC);
        assert_eq!(remote.mac(10100, 0, MAC), None);
    }

    /// A MAC learned from a PE whose per-ES route is already gone goes straight to
    /// the surviving PE.
    #[test]
    fn a_mac_from_a_withdrawn_pe_resolves_to_the_survivor() {
        let mut remote = MhTable::new(ip(3), vec![], vec![evi()]);
        for ev in [per_evi(1), per_es(1, false), per_evi(2), per_es(2, false)] {
            remote.apply(&ev);
        }
        remote.apply(&EvpnRibEvent::Withdrawn(per_es_nlri(1)));
        assert_eq!(
            remote.mac_learned(10100, 0, MAC, ESI, target(1)),
            Some(target(2))
        );
    }

    #[test]
    fn single_active_flag_marks_the_alias_set_as_backup() {
        let mut remote = MhTable::new(ip(3), vec![], vec![evi()]);
        for ev in [per_evi(1), per_es(1, true), per_evi(2), per_es(2, true)] {
            remote.apply(&ev);
        }
        let (_, set) = remote.iter_aliases().next().unwrap();
        assert!(set.single_active);
        let ad: Vec<_> = remote
            .iter_ad()
            .map(|(k, l)| (*k, l.single_active))
            .collect();
        assert_eq!(ad, vec![((ESI, ip(1)), true), ((ESI, ip(2)), true)]);
    }

    /// A-D routes for EVIs we do not import, or from ourselves, are ignored.
    #[test]
    fn foreign_and_own_ad_routes_are_ignored() {
        let mut remote = MhTable::new(
            ip(3),
            vec![],
            vec![MhEvi {
                vni: 20200,
                import_rts: vec![auto_route_target(65002, 20200)],
            }],
        );
        assert!(remote.apply(&per_evi(1)).is_empty());
        assert!(remote.apply(&per_es(1, false)).is_empty());
        let mut pe1 = MhTable::new(ip(1), vec![segment(vec![10100])], vec![evi()]);
        assert!(pe1.apply(&per_es(1, false)).is_empty());
        assert!(pe1.apply(&per_evi(1)).is_empty());
    }

    /// A PE advertising the segment under two RDs stays until both are gone.
    #[test]
    fn per_es_routes_under_several_rds_withdraw_only_when_all_are_gone() {
        let mut remote = MhTable::new(ip(3), vec![], vec![evi()]);
        remote.apply(&per_evi(1));
        remote.apply(&per_es(1, false));
        let second = EvpnNlri::EthernetAd {
            rd: rd(1, 7),
            esi: ESI,
            eth_tag: ETH_TAG_MAX,
            label: 0,
        };
        remote.apply(&EvpnRibEvent::Best {
            nlri: second.clone(),
            path: path(ip(1), vec![RT]),
        });
        assert!(remote
            .apply(&EvpnRibEvent::Withdrawn(per_es_nlri(1)))
            .is_empty());
        let c = remote.apply(&EvpnRibEvent::Withdrawn(second));
        assert!(c.contains(&MhChange::Ad {
            esi: ESI,
            pe: ip(1),
            label: None
        }));
    }
}
