//! EVPN multihoming in the BGP task (RFC 7432 §8, RFC 8365 §8).
//!
//! The protocol state lives in [`wren_bgp::evpn_mh::MhTable`]; this module binds it
//! to the daemon:
//!
//! - **Configuration.** `[[bgp.evpn.segment]]` becomes an [`EvpnSegmentCfg`]
//!   ([`resolve_segments`] is what `wren check` runs).
//! - **Origination.** Per segment: the Ethernet Segment route (type 4) with the
//!   ES-Import Route Target and the RFC 8584 DF Election community (modulus), the
//!   per-ES Ethernet A-D route with the ESI Label community and every Route Target
//!   of the segment's EVIs, and one per-EVI A-D route per VNI ([`mh_origination`]).
//!   A MAC the fabric reports on a segment interface is advertised with the
//!   segment's ESI ([`segment_esi`]).
//! - **Streaming.** Multihoming changes become new `monitor evpn` line kinds, and a
//!   remote multihomed MAC's existing `vni … mac` line names the PE it should be
//!   forwarded to after aliasing and mass withdrawal, so a consumer that only
//!   knows the old lines still converges ([`evi_change_events`],
//!   [`mh_change_events`]).
//! - **`show bgp evpn es`** ([`render_evpn_es`]).
//!
//! Control plane only: wren computes the DF, the split-horizon peers and the alias
//! sets; blocking BUM traffic on a non-DF and filtering it from segment peers is
//! the forwarding plane's job.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;

use anyhow::{bail, Context, Result};
use wren_bgp::evpn::{encap_ext_community, Esi, EvpnNlri, Rd, ETH_TAG_MAX, TUNNEL_TYPE_VXLAN};
use wren_bgp::evpn_es::{es_import_route_target, DfElection, EsiLabel};
use wren_bgp::evpn_mh::{LocalSegment, MacTarget, MhChange, MhEvi, MhTable};
use wren_bgp::evpn_rib::{EviChange, EviTable};

use super::{
    evpn_event_for, evpn_srv6_tlvs, vtep_next_hop_octets, EvpnConfig, EvpnEvent, EvpnInstanceCfg,
    EvpnOriginRoute,
};

/// One resolved `[[bgp.evpn.segment]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvpnSegmentCfg {
    /// The operator's name for the segment.
    pub name: String,
    /// Its Ethernet Segment Identifier (never reserved).
    pub esi: Esi,
    /// Single-Active (`true`) or All-Active redundancy.
    pub single_active: bool,
    /// The L2 VNIs it carries, each a configured instance.
    pub vnis: Vec<u32>,
    /// The local interfaces attached to it.
    pub interfaces: Vec<String>,
}

/// The highest ESI type RFC 7432 §5 defines.
const MAX_ESI_TYPE: u8 = 5;

/// Resolve and check `[[bgp.evpn.segment]]` against the resolved instances: a
/// valid, unreserved, unique ESI of a defined type; a unique name without spaces
/// (it appears in `monitor evpn` lines); at least one VNI, each a configured
/// instance and listed once; and no interface claimed by two segments.
pub(crate) fn resolve_segments(
    segments: &[wren_config::BgpEvpnSegment],
    instances: &[EvpnInstanceCfg],
) -> Result<Vec<EvpnSegmentCfg>> {
    let mut out: Vec<EvpnSegmentCfg> = Vec::with_capacity(segments.len());
    let mut names = HashSet::new();
    let mut esis = HashSet::new();
    let mut interfaces: BTreeMap<&str, &str> = BTreeMap::new();
    for s in segments {
        let name = s.name.as_str();
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            bail!("bgp evpn segment name {name:?} must be non-empty and contain no spaces");
        }
        if !names.insert(name) {
            bail!("bgp evpn segment {name}: the name is used twice");
        }
        let esi: Esi = s.esi.parse().with_context(|| {
            format!(
                "bgp evpn segment {name}: esi {:?} is not ten colon-separated hex octets",
                s.esi
            )
        })?;
        if esi.is_reserved() {
            bail!("bgp evpn segment {name}: esi {esi} is reserved (RFC 7432 §5)");
        }
        if esi.esi_type() > MAX_ESI_TYPE {
            bail!(
                "bgp evpn segment {name}: esi {esi} has type {}, RFC 7432 §5 defines 0 to 5",
                esi.esi_type()
            );
        }
        if !esis.insert(esi) {
            bail!("bgp evpn segment {name}: esi {esi} is configured twice");
        }
        if s.vnis.is_empty() {
            bail!("bgp evpn segment {name}: vnis must list at least one instance VNI");
        }
        let mut seen = HashSet::new();
        for vni in &s.vnis {
            if !instances.iter().any(|i| i.vni == *vni) {
                bail!(
                    "bgp evpn segment {name}: vni {vni} is not a configured [[bgp.evpn.instance]]"
                );
            }
            if !seen.insert(*vni) {
                bail!("bgp evpn segment {name}: vni {vni} is listed twice");
            }
        }
        for ifname in &s.interfaces {
            if ifname.is_empty() || ifname.chars().any(char::is_whitespace) {
                bail!("bgp evpn segment {name}: interface {ifname:?} is not an interface name");
            }
            if let Some(other) = interfaces.insert(ifname, name) {
                bail!("bgp evpn segment {name}: interface {ifname} already belongs to segment {other}");
            }
        }
        out.push(EvpnSegmentCfg {
            name: name.to_string(),
            esi,
            single_active: s.mode == wren_config::EvpnRedundancyMode::SingleActive,
            vnis: s.vnis.clone(),
            interfaces: s.interfaces.clone(),
        });
    }
    Ok(out)
}

/// The multihoming view for `evpn`: this VTEP, its segments and its EVIs. Without
/// EVPN (a pure route reflector) the view is empty and ignores every route.
pub(super) fn mh_table(evpn: Option<&EvpnConfig>) -> MhTable {
    let Some(evpn) = evpn else {
        return MhTable::new(IpAddr::from([0u8; 4]), Vec::new(), Vec::new());
    };
    let segments = evpn
        .segments
        .iter()
        .map(|s| LocalSegment {
            esi: s.esi,
            single_active: s.single_active,
            vnis: s.vnis.clone(),
        })
        .collect();
    let evis = evpn
        .instances
        .iter()
        .map(|i| MhEvi {
            vni: i.vni,
            import_rts: i.rt_import.clone(),
        })
        .collect();
    MhTable::new(evpn.vtep_ip, segments, evis)
}

/// The routes this PE originates for its segments (RFC 7432 §8.1.1, §8.2.1,
/// §8.4.1). Every route has this VTEP as next hop; the type-4 and per-ES routes
/// share the PE-wide `es_rd`, a per-EVI route uses its EVI's RD.
pub(super) fn mh_origination(evpn: &EvpnConfig) -> Vec<EvpnOriginRoute> {
    let nh = vtep_next_hop_octets(evpn.vtep_ip);
    let vxlan = encap_ext_community(TUNNEL_TYPE_VXLAN);
    let mut out = Vec::new();
    for seg in &evpn.segments {
        let evis: Vec<&EvpnInstanceCfg> = seg
            .vnis
            .iter()
            .filter_map(|v| evpn.instances.iter().find(|i| i.vni == *v))
            .collect();
        // Type 4: imported only by the PEs on this segment (ES-Import RT); asks
        // for the default DF algorithm explicitly (RFC 8584 §2.2).
        out.push(EvpnOriginRoute {
            nlri: EvpnNlri::EthernetSegment {
                rd: evpn.es_rd,
                esi: seg.esi,
                orig_ip: evpn.vtep_ip,
            },
            ext_communities: vec![
                es_import_route_target(&seg.esi),
                DfElection::MODULUS.to_ext_community(),
            ],
            next_hop: nh.clone(),
            srv6: None,
            pmsi_vni: None,
        });
        // Per-ES A-D: MAX-ET, label 0, the redundancy mode in the ESI Label
        // community (label 0: VXLAN filters by source VTEP, RFC 8365 §8.3.1), and
        // the Route Targets of every EVI on the segment (§8.2.1.1).
        let mut ext: Vec<[u8; 8]> = Vec::new();
        for rt in evis.iter().flat_map(|i| i.rt_export.iter()) {
            if !ext.contains(rt) {
                ext.push(*rt);
            }
        }
        ext.push(
            EsiLabel {
                single_active: seg.single_active,
                label: 0,
            }
            .to_ext_community(),
        );
        ext.push(vxlan);
        out.push(EvpnOriginRoute {
            nlri: EvpnNlri::EthernetAd {
                rd: evpn.es_rd,
                esi: seg.esi,
                eth_tag: ETH_TAG_MAX,
                label: 0,
            },
            ext_communities: ext,
            next_hop: nh.clone(),
            srv6: None,
            pmsi_vni: None,
        });
        // Per-EVI A-D: Ethernet Tag 0 and the VNI as label (RFC 8365 §5.1.3), the
        // EVI's RD and Route Targets; under SRv6 the same End.DT2U SID as the
        // EVI's MAC routes, so an aliased MAC can be sent to this PE.
        for inst in evis {
            let mut ext = inst.rt_export.clone();
            ext.push(vxlan);
            out.push(EvpnOriginRoute {
                nlri: EvpnNlri::EthernetAd {
                    rd: inst.rd,
                    esi: seg.esi,
                    eth_tag: 0,
                    label: inst.vni,
                },
                ext_communities: ext,
                next_hop: nh.clone(),
                srv6: evpn_srv6_tlvs(evpn, inst.vni, false),
                pmsi_vni: None,
            });
        }
    }
    out
}

/// The ESI to advertise a MAC with that the fabric learned on `interface` in
/// `vni`: the segment's ESI when the interface belongs to one, else ESI 0. An
/// interface whose segment does not carry `vni` is refused (the MAC would name a
/// segment no other PE advertises in that EVI).
pub(super) fn segment_esi(
    evpn: &EvpnConfig,
    interface: Option<&str>,
    vni: u32,
) -> Result<Esi, String> {
    let Some(ifname) = interface else {
        return Ok(Esi::ZERO);
    };
    match evpn
        .segments
        .iter()
        .find(|s| s.interfaces.iter().any(|i| i == ifname))
    {
        None => Ok(Esi::ZERO),
        Some(s) if s.vnis.contains(&vni) => Ok(s.esi),
        Some(s) => Err(format!(
            "interface {ifname} is on segment {} which does not carry vni {vni}\n",
            s.name
        )),
    }
}

/// The type-2 route for a runtime `evpn advertise|withdraw`, in EVI `inst`.
pub(super) fn runtime_mac_nlri(
    inst: &EvpnInstanceCfg,
    mac: [u8; 6],
    ip: Option<IpAddr>,
    esi: Esi,
) -> EvpnNlri {
    EvpnNlri::MacIp {
        rd: inst.rd,
        esi,
        eth_tag: 0,
        mac,
        ip,
        label1: inst.vni,
        label2: None,
    }
}

/// Whether `route` is a type-2 origination of `mac`/`ip` in `rd`, under any ESI —
/// so a MAC that moved onto (or off) a segment replaces its old route, and a
/// withdrawal finds it without being told the interface.
pub(super) fn same_mac_route(route: &EvpnNlri, rd: Rd, mac: [u8; 6], ip: Option<IpAddr>) -> bool {
    matches!(route, EvpnNlri::MacIp { rd: r, mac: m, ip: i, .. } if *r == rd && *m == mac && *i == ip)
}

/// The `monitor evpn` events for one per-EVI change, with multihoming applied: a
/// remote MAC behind a segment is reported toward the PE it should go to (or
/// withdrawn when no PE reaches the segment any more), plus a `mac-es` line binding
/// it to its ESI.
pub(super) fn evi_change_events(vni: u32, change: &EviChange, mh: &mut MhTable) -> Vec<EvpnEvent> {
    match change {
        EviChange::MacLearned {
            eth_tag,
            mac,
            entry,
        } => {
            let before = mh.mac(vni, *eth_tag, *mac).map(|(esi, _)| esi);
            let advertiser = MacTarget {
                vtep: entry.vtep,
                srv6_sid: entry.srv6_sid,
            };
            let target = mh.mac_learned(vni, *eth_tag, *mac, entry.esi, advertiser);
            let mut out = vec![mac_event(vni, *mac, entry.ip, target)];
            if entry.esi.is_zero() {
                if before.is_some() {
                    out.push(EvpnEvent::MacEsWithdraw { vni, mac: *mac });
                }
            } else if before != Some(entry.esi) {
                out.push(EvpnEvent::MacEsUpdate {
                    vni,
                    mac: *mac,
                    esi: entry.esi,
                });
            }
            out
        }
        EviChange::MacForgotten { eth_tag, mac } => {
            let known = mh.mac(vni, *eth_tag, *mac);
            mh.mac_forgotten(vni, *eth_tag, *mac);
            match known {
                // Single-homed: the plain withdrawal.
                None => vec![EvpnEvent::MacWithdraw { vni, mac: *mac }],
                // Already withdrawn when its segment became unreachable; only the
                // binding is left to remove.
                Some((_, None)) => vec![EvpnEvent::MacEsWithdraw { vni, mac: *mac }],
                Some((_, Some(_))) => vec![
                    EvpnEvent::MacWithdraw { vni, mac: *mac },
                    EvpnEvent::MacEsWithdraw { vni, mac: *mac },
                ],
            }
        }
        other => vec![evpn_event_for(vni, other)],
    }
}

/// A MAC update toward `target`, or its withdrawal when there is none.
fn mac_event(vni: u32, mac: [u8; 6], ip: Option<IpAddr>, target: Option<MacTarget>) -> EvpnEvent {
    match target {
        Some(t) => EvpnEvent::MacUpdate {
            vni,
            mac,
            ip,
            vtep: t.vtep,
            srv6_sid: t.srv6_sid,
        },
        None => EvpnEvent::MacWithdraw { vni, mac },
    }
}

/// The `monitor evpn` events for one multihoming change.
pub(super) fn mh_change_events(
    change: &MhChange,
    local_ip: IpAddr,
    evis: &[(EvpnInstanceCfg, EviTable)],
) -> Vec<EvpnEvent> {
    let ev = match change {
        MhChange::EsPeer { esi, pe, present } => {
            if *present {
                EvpnEvent::EsPeerUpdate { esi: *esi, pe: *pe }
            } else {
                EvpnEvent::EsPeerWithdraw { esi: *esi, pe: *pe }
            }
        }
        MhChange::Df { esi, vni, df } => EvpnEvent::DfUpdate {
            esi: *esi,
            vni: *vni,
            df: *df,
            local: *df == local_ip,
        },
        MhChange::Ad { esi, pe, label } => match label {
            Some(l) => EvpnEvent::AdUpdate {
                esi: *esi,
                pe: *pe,
                single_active: l.single_active,
                label: l.label,
            },
            None => EvpnEvent::AdWithdraw { esi: *esi, pe: *pe },
        },
        MhChange::Alias { vni, esi, set } => match set {
            Some(s) => EvpnEvent::AliasUpdate {
                vni: *vni,
                esi: *esi,
                vteps: s.pes.clone(),
                single_active: s.single_active,
            },
            None => EvpnEvent::AliasWithdraw {
                vni: *vni,
                esi: *esi,
            },
        },
        MhChange::MacRepoint {
            vni,
            eth_tag,
            mac,
            target,
        } => {
            // The IP bound to the MAC comes from the per-EVI view, which still
            // holds the route.
            let ip = evis
                .iter()
                .find(|(i, _)| i.vni == *vni)
                .and_then(|(_, t)| t.lookup_mac(*eth_tag, *mac))
                .and_then(|m| m.ip);
            mac_event(*vni, *mac, ip, *target)
        }
    };
    vec![ev]
}

/// The multihoming part of a `monitor evpn` snapshot: the local segments (from
/// configuration), their peers and DFs, then every PE's per-ES state and every
/// alias set.
pub(super) fn mh_snapshot(evpn: Option<&EvpnConfig>, mh: &MhTable) -> Vec<EvpnEvent> {
    let mut out = Vec::new();
    for seg in evpn.map(|e| e.segments.as_slice()).unwrap_or_default() {
        out.push(EvpnEvent::EsLocal {
            esi: seg.esi,
            name: seg.name.clone(),
            single_active: seg.single_active,
            vnis: seg.vnis.clone(),
            interfaces: seg.interfaces.clone(),
        });
        for (pe, _) in mh.peers(&seg.esi) {
            out.push(EvpnEvent::EsPeerUpdate { esi: seg.esi, pe });
        }
    }
    for ((esi, vni), df) in mh.iter_df() {
        out.push(EvpnEvent::DfUpdate {
            esi: *esi,
            vni: *vni,
            df: *df,
            local: *df == mh.local_ip(),
        });
    }
    for ((esi, pe), l) in mh.iter_ad() {
        out.push(EvpnEvent::AdUpdate {
            esi: *esi,
            pe: *pe,
            single_active: l.single_active,
            label: l.label,
        });
    }
    for ((vni, esi), s) in mh.iter_aliases() {
        out.push(EvpnEvent::AliasUpdate {
            vni: *vni,
            esi: *esi,
            vteps: s.pes.clone(),
            single_active: s.single_active,
        });
    }
    out
}

/// The snapshot events for one imported remote MAC: its update toward the PE it
/// resolves to (nothing when no PE reaches its segment), and its `mac-es` binding.
pub(super) fn mac_snapshot(
    vni: u32,
    eth_tag: u32,
    mac: [u8; 6],
    rm: &wren_bgp::evpn_rib::RemoteMac,
    mh: &MhTable,
) -> Vec<EvpnEvent> {
    let advertiser = MacTarget {
        vtep: rm.vtep,
        srv6_sid: rm.srv6_sid,
    };
    match mh.mac(vni, eth_tag, mac) {
        None => vec![mac_event(vni, mac, rm.ip, Some(advertiser))],
        Some((esi, target)) => {
            let mut out = Vec::new();
            if target.is_some() {
                out.push(mac_event(vni, mac, rm.ip, target));
            }
            out.push(EvpnEvent::MacEsUpdate { vni, mac, esi });
            out
        }
    }
}

fn mode(single_active: bool) -> &'static str {
    if single_active {
        "single-active"
    } else {
        "all-active"
    }
}

fn join<T: std::fmt::Display>(items: &[T]) -> String {
    items
        .iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Render `show bgp evpn es`: every local segment (mode, VNIs, interfaces, the
/// remote PEs sharing it with the DF algorithm each asked for, the DF per VNI),
/// then every segment some PE reaches by an A-D route (per-ES state per PE and
/// the alias set per VNI). DF election is always the RFC 7432 modulus.
pub(super) fn render_evpn_es(evpn: Option<&EvpnConfig>, mh: &MhTable) -> String {
    let local: &[EvpnSegmentCfg] = evpn.map(|e| e.segments.as_slice()).unwrap_or_default();
    let mut esis: BTreeSet<Esi> = local.iter().map(|s| s.esi).collect();
    esis.extend(mh.iter_ad().map(|((esi, _), _)| *esi));
    esis.extend(mh.iter_aliases().map(|((_, esi), _)| *esi));
    if esis.is_empty() {
        return "no evpn segments\n".to_string();
    }
    let mut out = String::new();
    for esi in esis {
        match local.iter().find(|s| s.esi == esi) {
            Some(seg) => {
                let _ = write!(
                    out,
                    "ES {esi} local name {} mode {} vnis {}",
                    seg.name,
                    mode(seg.single_active),
                    join(&seg.vnis)
                );
                if !seg.interfaces.is_empty() {
                    let _ = write!(out, " interfaces {}", seg.interfaces.join(","));
                }
                out.push('\n');
                for (pe, df) in mh.peers(&esi) {
                    let _ = writeln!(out, "  peer {pe} df-election {df}");
                }
                for ((e, vni), df) in mh.iter_df() {
                    if *e == esi {
                        let me = if *df == mh.local_ip() {
                            " (this router)"
                        } else {
                            ""
                        };
                        let _ = writeln!(out, "  df vni {vni} {df}{me} modulus");
                    }
                }
            }
            None => {
                let _ = writeln!(out, "ES {esi} remote");
            }
        }
        for ((e, pe), l) in mh.iter_ad() {
            if *e == esi {
                let _ = writeln!(out, "  ad {pe} {} label {}", mode(l.single_active), l.label);
            }
        }
        for ((vni, e), s) in mh.iter_aliases() {
            if *e == esi {
                let _ = writeln!(
                    out,
                    "  alias vni {vni} -> {} {}",
                    join(&s.pes),
                    mode(s.single_active)
                );
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "evpn_mh_tests.rs"]
mod tests;
