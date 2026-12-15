//! Tests for the daemon's EVPN multihoming: configuration checks, what two PEs on
//! one segment originate, and what a remote PE makes of it — fed the routes the
//! origination code really produces, as the BGP task would receive them.

use std::net::{IpAddr, Ipv4Addr};

use wren_bgp::attr::{AsPathSegment, Origin};
use wren_bgp::decision::Path;
use wren_bgp::evpn::{Esi, EvpnNlri, Rd, ETH_TAG_MAX};
use wren_bgp::evpn_es::{es_import_route_target, parse_es_import, DfElection, EsiLabel};
use wren_bgp::evpn_mh::MhTable;
use wren_bgp::evpn_rib::{auto_route_target, EviTable, EvpnRibEvent};

use super::super::{
    evpn_next_hop_ip, evpn_origination, EvpnConfig, EvpnEvent, EvpnInstanceCfg, EvpnOriginRoute,
};
use super::*;

const ESI: Esi = Esi([0x03, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01]);
const MAC: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x01, 0x01];

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
}

fn instance(pe: u8, vni: u32) -> EvpnInstanceCfg {
    let rt = auto_route_target(65010, vni);
    EvpnInstanceCfg {
        evi: (vni - 10000) as u16,
        vni,
        rd: Rd::from_ip(Ipv4Addr::new(10, 0, 0, pe), (vni - 10000) as u16),
        rt_import: vec![rt],
        rt_export: vec![rt],
        macs: vec![],
    }
}

/// PE `pe` (VTEP 10.0.0.`pe`) with EVIs 10100 and 10101, attached to [`ESI`] when
/// `on_segment` is set.
fn pe_cfg(pe: u8, on_segment: bool, single_active: bool) -> EvpnConfig {
    let segments = if on_segment {
        vec![EvpnSegmentCfg {
            name: "server-a".into(),
            esi: ESI,
            single_active,
            vnis: vec![10100, 10101],
            interfaces: vec!["bond0".into()],
        }]
    } else {
        vec![]
    };
    EvpnConfig {
        vtep_ip: ip(pe),
        srv6_locator: None,
        instances: vec![instance(pe, 10100), instance(pe, 10101)],
        ip_vrfs: vec![],
        segments,
        es_rd: Rd::from_ip(Ipv4Addr::new(10, 0, 0, pe), 0),
    }
}

/// `route` as a receiving PE's BGP table reports it: the advertising VTEP as next
/// hop, the ext-communities as sent.
fn received(route: &EvpnOriginRoute) -> EvpnRibEvent {
    let nh = evpn_next_hop_ip(&route.next_hop).expect("a 4- or 16-octet next hop");
    EvpnRibEvent::Best {
        nlri: route.nlri.clone(),
        path: Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![])],
            next_hop: nh,
            next_hop_iface: None,
            local_pref: 100,
            med: 0,
            from_ebgp: false,
            from_confed: false,
            peer_as: 65010,
            igp_metric: 0,
            peer_id: Ipv4Addr::new(10, 0, 0, 254),
            peer_addr: ip(254),
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![],
            large_communities: vec![],
            ext_communities: route.ext_communities.clone(),
            srv6_sid: route
                .srv6
                .as_ref()
                .and_then(|t| t.first())
                .and_then(|t| t.sids.first().cloned()),
            otc: None,
            pass_through: vec![],
        },
    }
}

/// Feed every multihoming route `cfg` originates into `mh`.
fn learn_all(mh: &mut MhTable, cfg: &EvpnConfig) -> Vec<MhChange> {
    evpn_origination(cfg)
        .iter()
        .flat_map(|r| mh.apply(&received(r)))
        .collect()
}

fn seg(name: &str, esi: &str, vnis: Vec<u32>, interfaces: &[&str]) -> wren_config::BgpEvpnSegment {
    wren_config::BgpEvpnSegment {
        name: name.into(),
        esi: esi.into(),
        mode: wren_config::EvpnRedundancyMode::AllActive,
        vnis,
        interfaces: interfaces.iter().map(|i| i.to_string()).collect(),
    }
}

#[test]
fn resolve_segments_accepts_a_valid_segment() {
    let instances = [instance(1, 10100), instance(1, 10101)];
    let mut s = seg(
        "server-a",
        "03:02:00:5e:00:00:01:00:00:01",
        vec![10100, 10101],
        &["bond0"],
    );
    s.mode = wren_config::EvpnRedundancyMode::SingleActive;
    let out = resolve_segments(&[s], &instances).unwrap();
    assert_eq!(
        out,
        vec![EvpnSegmentCfg {
            name: "server-a".into(),
            esi: ESI,
            single_active: true,
            vnis: vec![10100, 10101],
            interfaces: vec!["bond0".into()],
        }]
    );
}

#[test]
fn resolve_segments_refuses_what_wren_check_must_catch() {
    let instances = [instance(1, 10100)];
    let ok = "03:02:00:5e:00:00:01:00:00:01";
    let cases: Vec<(Vec<wren_config::BgpEvpnSegment>, &str)> = vec![
        (vec![seg("a", "03:02:00", vec![10100], &[])], "hex octets"),
        (
            vec![seg("a", "00:00:00:00:00:00:00:00:00:00", vec![10100], &[])],
            "reserved",
        ),
        (
            vec![seg("a", "ff:ff:ff:ff:ff:ff:ff:ff:ff:ff", vec![10100], &[])],
            "reserved",
        ),
        (
            vec![seg("a", "06:00:00:00:00:00:00:00:00:01", vec![10100], &[])],
            "type 6",
        ),
        (vec![seg("a b", ok, vec![10100], &[])], "no spaces"),
        (vec![seg("a", ok, vec![], &[])], "at least one"),
        (vec![seg("a", ok, vec![20200], &[])], "not a configured"),
        (vec![seg("a", ok, vec![10100, 10100], &[])], "listed twice"),
        (
            vec![
                seg("a", ok, vec![10100], &[]),
                seg("a", "00:00:00:00:00:00:00:00:00:02", vec![10100], &[]),
            ],
            "used twice",
        ),
        (
            vec![
                seg("a", ok, vec![10100], &[]),
                seg("b", ok, vec![10100], &[]),
            ],
            "configured twice",
        ),
        (
            vec![
                seg("a", ok, vec![10100], &["bond0"]),
                seg(
                    "b",
                    "00:00:00:00:00:00:00:00:00:02",
                    vec![10100],
                    &["bond0"],
                ),
            ],
            "already belongs",
        ),
    ];
    for (segments, why) in cases {
        let err = resolve_segments(&segments, &instances).expect_err(why);
        let text = format!("{err:#}");
        assert!(text.contains(why), "{text:?} should mention {why:?}");
    }
}

/// Per segment: one type-4 route, one per-ES A-D route and a per-EVI A-D route per
/// VNI, each carrying what the receiving side imports and elects on.
#[test]
fn a_segment_originates_type4_per_es_and_per_evi_routes() {
    let cfg = pe_cfg(1, true, false);
    let routes = mh_origination(&cfg);
    assert_eq!(routes.len(), 4);

    let es = &routes[0];
    assert_eq!(
        es.nlri,
        EvpnNlri::EthernetSegment {
            rd: cfg.es_rd,
            esi: ESI,
            orig_ip: ip(1),
        }
    );
    assert_eq!(
        es.ext_communities,
        vec![
            es_import_route_target(&ESI),
            DfElection::MODULUS.to_ext_community()
        ]
    );
    assert_eq!(
        parse_es_import(&es.ext_communities[0]),
        Some(ESI.es_import())
    );

    let per_es = &routes[1];
    assert_eq!(
        per_es.nlri,
        EvpnNlri::EthernetAd {
            rd: cfg.es_rd,
            esi: ESI,
            eth_tag: ETH_TAG_MAX,
            label: 0,
        }
    );
    // The Route Targets of both EVIs (§8.2.1.1), the ESI Label, VXLAN.
    let rts = [
        auto_route_target(65010, 10100),
        auto_route_target(65010, 10101),
    ];
    assert_eq!(&per_es.ext_communities[..2], &rts);
    assert_eq!(
        EsiLabel::find(&per_es.ext_communities),
        Some(EsiLabel {
            single_active: false,
            label: 0
        })
    );

    for (route, vni) in routes[2..].iter().zip([10100, 10101]) {
        let inst = cfg.instances.iter().find(|i| i.vni == vni).unwrap();
        assert_eq!(
            route.nlri,
            EvpnNlri::EthernetAd {
                rd: inst.rd,
                esi: ESI,
                eth_tag: 0,
                label: vni,
            }
        );
        assert!(route.ext_communities.contains(&inst.rt_export[0]));
        assert_eq!(route.next_hop, vec![10, 0, 0, 1]);
    }

    // Single-Active sets the flag; a PE without segments originates none of this.
    let single = mh_origination(&pe_cfg(1, true, true));
    assert!(
        EsiLabel::find(&single[1].ext_communities)
            .unwrap()
            .single_active
    );
    assert!(mh_origination(&pe_cfg(3, false, false)).is_empty());
}

/// The PMSI Tunnel attribute (RFC 7432 §11.2) belongs on the IMET alone: every
/// VXLAN IMET names its VNI for ingress replication, while the type-1, type-2 and
/// type-4 routes of a multihomed PE carry none.
#[test]
fn only_imets_carry_a_pmsi_tunnel_even_on_a_multihomed_pe() {
    let mut cfg = pe_cfg(1, true, false);
    cfg.instances[0].macs = vec![(MAC, None)];
    let routes = evpn_origination(&cfg);
    let mut imets = Vec::new();
    for r in &routes {
        match &r.nlri {
            EvpnNlri::Imet { .. } => imets.push(r.pmsi_vni),
            other => assert_eq!(r.pmsi_vni, None, "{other:?} carries a PMSI"),
        }
    }
    assert_eq!(imets, vec![Some(10100), Some(10101)]);
    // The multihoming routes are all there too: type 4, per-ES and per-EVI A-D.
    assert!(routes
        .iter()
        .any(|r| matches!(r.nlri, EvpnNlri::EthernetSegment { .. })));
    assert!(routes
        .iter()
        .any(|r| matches!(r.nlri, EvpnNlri::EthernetAd { .. })));
    assert!(routes
        .iter()
        .any(|r| matches!(r.nlri, EvpnNlri::MacIp { .. })));
}

/// Both PEs on the segment import each other's type-4 route and arrive at the same
/// DF per VNI, whichever order the routes come in: 10100 is even and goes to the
/// lower address, 10101 to the higher.
#[test]
fn two_pes_on_one_segment_elect_the_same_df() {
    let (c1, c2) = (pe_cfg(1, true, false), pe_cfg(2, true, false));
    let mut pe1 = mh_table(Some(&c1));
    let mut pe2 = mh_table(Some(&c2));
    let changes = learn_all(&mut pe1, &c2);
    learn_all(&mut pe2, &c1);

    assert!(changes.contains(&MhChange::EsPeer {
        esi: ESI,
        pe: ip(2),
        present: true
    }));
    let df1: Vec<_> = pe1.iter_df().map(|(k, v)| (*k, *v)).collect();
    let df2: Vec<_> = pe2.iter_df().map(|(k, v)| (*k, *v)).collect();
    assert_eq!(df1, vec![((ESI, 10100), ip(1)), ((ESI, 10101), ip(2))]);
    assert_eq!(df1, df2);

    // The DF lines as each PE streams them: same DF, opposite roles.
    let line = |mh: &MhTable| -> Vec<String> {
        mh_snapshot(None, mh)
            .iter()
            .filter(|e| matches!(e, EvpnEvent::DfUpdate { .. }))
            .map(crate::control::format_evpn_event)
            .collect()
    };
    let esi = ESI.to_string();
    assert_eq!(
        line(&pe1),
        vec![
            format!("+ evpn df {esi} vni 10100 pe 10.0.0.1 role df\n"),
            format!("+ evpn df {esi} vni 10101 pe 10.0.0.2 role non-df\n"),
        ]
    );
    assert_eq!(
        line(&pe2),
        vec![
            format!("+ evpn df {esi} vni 10100 pe 10.0.0.1 role non-df\n"),
            format!("+ evpn df {esi} vni 10101 pe 10.0.0.2 role df\n"),
        ]
    );

    let show = render_evpn_es(Some(&c1), &pe1);
    assert!(show.contains(&format!(
        "ES {esi} local name server-a mode all-active vnis 10100,10101 interfaces bond0"
    )));
    assert!(show.contains("  peer 10.0.0.2 df-election modulus"));
    assert!(show.contains("  df vni 10100 10.0.0.1 (this router) modulus"));
    assert!(show.contains("  df vni 10101 10.0.0.2 modulus"));
}

/// A type-4 route whose ES-Import RT names another segment is not imported, even
/// with the right ESI: no peer, and this PE stays DF for everything.
#[test]
fn type4_with_a_foreign_es_import_rt_is_not_imported() {
    let c1 = pe_cfg(1, true, false);
    let mut pe1 = mh_table(Some(&c1));
    let mut routes = mh_origination(&pe_cfg(2, true, false));
    let other = Esi([0x03, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x09, 0x00, 0x00, 0x01]);
    routes[0].ext_communities[0] = es_import_route_target(&other);
    assert!(pe1.apply(&received(&routes[0])).is_empty());
    assert!(pe1.peers(&ESI).is_empty());
    assert!(pe1.iter_df().all(|(_, df)| *df == ip(1)));
}

/// The remote PE: PE1 learned the MAC on the segment, PE2 did not, yet the MAC
/// resolves to both (aliasing). PE1 losing the segment moves it to PE2 without a
/// type-2 withdrawal (mass withdrawal); PE2 losing it too withdraws the MAC.
#[test]
fn a_remote_pe_aliases_then_mass_withdraws_a_multihomed_mac() {
    let (c1, c2, c3) = (
        pe_cfg(1, true, false),
        pe_cfg(2, true, false),
        pe_cfg(3, false, false),
    );
    let mut mh = mh_table(Some(&c3));
    let mut evis: Vec<(EvpnInstanceCfg, EviTable)> = c3
        .instances
        .iter()
        .map(|i| (i.clone(), EviTable::new(i.rt_import.clone())))
        .collect();
    learn_all(&mut mh, &c1);
    let changes = learn_all(&mut mh, &c2);
    let set = |vteps: Vec<IpAddr>| MhChange::Alias {
        vni: 10100,
        esi: ESI,
        set: Some(wren_bgp::evpn_mh::AliasSet {
            pes: vteps,
            single_active: false,
        }),
    };
    assert!(changes.contains(&set(vec![ip(1), ip(2)])));

    // PE1 advertises the MAC with the segment's ESI (as `evpn advertise … interface
    // bond0` does).
    let inst1 = &c1.instances[0];
    let esi = segment_esi(&c1, Some("bond0"), 10100).unwrap();
    assert_eq!(esi, ESI);
    let mac_route = EvpnOriginRoute {
        nlri: runtime_mac_nlri(inst1, MAC, None, esi),
        ext_communities: inst1.rt_export.clone(),
        next_hop: vec![10, 0, 0, 1],
        srv6: None,
        pmsi_vni: None,
    };
    let ev = received(&mac_route);
    let change = evis[0].1.apply(&ev).expect("imported");
    let events = evi_change_events(10100, &change, &mut mh);
    let lines: Vec<String> = events
        .iter()
        .map(crate::control::format_evpn_event)
        .collect();
    assert_eq!(
        lines,
        vec![
            "+ evpn vni 10100 mac 02:00:5e:00:01:01 vtep 10.0.0.1\n".to_string(),
            format!("+ evpn mac-es vni 10100 mac 02:00:5e:00:01:01 esi {ESI}\n"),
        ]
    );
    let show = super::super::render_evpn_vnis(&evis, &[], &mh);
    assert!(show.contains(&format!("mac 02:00:5e:00:01:01 -> vtep 10.0.0.1 esi {ESI}")));
    let es = render_evpn_es(Some(&c3), &mh);
    assert!(es.contains(&format!("ES {ESI} remote")));
    assert!(es.contains("  ad 10.0.0.1 all-active label 0"));
    assert!(es.contains("  alias vni 10100 -> 10.0.0.1,10.0.0.2 all-active"));

    // PE1 withdraws its per-ES route.
    let per_es_1 = mh_origination(&c1)[1].nlri.clone();
    let stream = |mh: &mut MhTable, evis: &[(EvpnInstanceCfg, EviTable)], nlri: EvpnNlri| {
        mh.apply(&EvpnRibEvent::Withdrawn(nlri))
            .iter()
            .flat_map(|c| mh_change_events(c, ip(3), evis))
            .map(|e| crate::control::format_evpn_event(&e))
            .collect::<Vec<String>>()
    };
    let lines = stream(&mut mh, &evis, per_es_1);
    assert_eq!(
        lines,
        vec![
            format!("- evpn ad {ESI} pe 10.0.0.1\n"),
            format!("+ evpn alias {ESI} vni 10100 vteps 10.0.0.2 mode all-active\n"),
            format!("+ evpn alias {ESI} vni 10101 vteps 10.0.0.2 mode all-active\n"),
            "+ evpn vni 10100 mac 02:00:5e:00:01:01 vtep 10.0.0.2\n".to_string(),
        ]
    );

    // PE2 withdraws too: nobody reaches the segment, the MAC is withdrawn.
    let per_es_2 = mh_origination(&c2)[1].nlri.clone();
    let lines = stream(&mut mh, &evis, per_es_2);
    assert!(lines.contains(&"- evpn vni 10100 mac 02:00:5e:00:01:01\n".to_string()));
    assert!(lines.contains(&format!("- evpn alias {ESI} vni 10100\n")));
    let show = super::super::render_evpn_vnis(&evis, &[], &mh);
    assert!(show.contains(" unreachable"), "{show}");

    // The type-2 withdrawal finally arrives: the MAC was withdrawn already, so
    // only its binding goes — no second `- evpn vni … mac` line.
    let gone = evis[0]
        .1
        .apply(&EvpnRibEvent::Withdrawn(mac_route.nlri.clone()))
        .expect("forgotten");
    let lines: Vec<String> = evi_change_events(10100, &gone, &mut mh)
        .iter()
        .map(crate::control::format_evpn_event)
        .collect();
    assert_eq!(
        lines,
        vec!["- evpn mac-es vni 10100 mac 02:00:5e:00:01:01\n".to_string()]
    );
    assert!(mh.mac(10100, 0, MAC).is_none());
}

/// A multihomed MAC still reachable when its type-2 route is withdrawn goes like
/// any other, followed by its binding.
#[test]
fn withdrawing_a_reachable_multihomed_mac_withdraws_mac_and_binding() {
    let (c1, c3) = (pe_cfg(1, true, false), pe_cfg(3, false, false));
    let mut mh = mh_table(Some(&c3));
    learn_all(&mut mh, &c1);
    let inst = &c3.instances[0];
    let mut evi = EviTable::new(inst.rt_import.clone());
    let route = EvpnOriginRoute {
        nlri: runtime_mac_nlri(&c1.instances[0], MAC, None, ESI),
        ext_communities: c1.instances[0].rt_export.clone(),
        next_hop: vec![10, 0, 0, 1],
        srv6: None,
        pmsi_vni: None,
    };
    let learned = evi.apply(&received(&route)).expect("imported");
    evi_change_events(10100, &learned, &mut mh);
    let gone = evi
        .apply(&EvpnRibEvent::Withdrawn(route.nlri.clone()))
        .expect("forgotten");
    let lines: Vec<String> = evi_change_events(10100, &gone, &mut mh)
        .iter()
        .map(crate::control::format_evpn_event)
        .collect();
    assert_eq!(
        lines,
        vec![
            "- evpn vni 10100 mac 02:00:5e:00:01:01\n".to_string(),
            "- evpn mac-es vni 10100 mac 02:00:5e:00:01:01\n".to_string(),
        ]
    );
}

#[test]
fn segment_esi_maps_interfaces_and_refuses_a_vni_off_the_segment() {
    let mut cfg = pe_cfg(1, true, false);
    assert_eq!(segment_esi(&cfg, None, 10100), Ok(Esi::ZERO));
    assert_eq!(segment_esi(&cfg, Some("eth9"), 10100), Ok(Esi::ZERO));
    assert_eq!(segment_esi(&cfg, Some("bond0"), 10101), Ok(ESI));
    cfg.segments[0].vnis = vec![10100];
    let err = segment_esi(&cfg, Some("bond0"), 10101).unwrap_err();
    assert!(err.contains("does not carry vni 10101"), "{err}");
}

#[test]
fn same_mac_route_ignores_the_esi_only() {
    let inst = instance(1, 10100);
    let a = runtime_mac_nlri(&inst, MAC, None, Esi::ZERO);
    let b = runtime_mac_nlri(&inst, MAC, None, ESI);
    assert!(same_mac_route(&a, inst.rd, MAC, None));
    assert!(same_mac_route(&b, inst.rd, MAC, None));
    assert!(!same_mac_route(&b, inst.rd, MAC, Some(ip(5))));
    assert!(!same_mac_route(&b, inst.rd, [0; 6], None));
}

/// The snapshot a new `monitor evpn` client gets starts with the local segment
/// from configuration; a box without segments adds nothing.
#[test]
fn the_snapshot_lists_the_local_segment() {
    let c1 = pe_cfg(1, true, true);
    let mh = mh_table(Some(&c1));
    let lines: Vec<String> = mh_snapshot(Some(&c1), &mh)
        .iter()
        .map(crate::control::format_evpn_event)
        .collect();
    assert_eq!(
        lines[0],
        format!(
            "+ evpn es {ESI} local name server-a mode single-active vnis 10100,10101 interfaces bond0\n"
        )
    );
    let none = pe_cfg(3, false, false);
    assert!(mh_snapshot(Some(&none), &mh_table(Some(&none))).is_empty());
    assert_eq!(render_evpn_es(None, &mh_table(None)), "no evpn segments\n");
}
