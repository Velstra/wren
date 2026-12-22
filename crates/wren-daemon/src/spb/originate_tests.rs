use super::*;
use wren_config::spb::{SpbBvidSettings, SpbPortSettings, SpbServiceSettings, SpbvMacSettings};
use wren_isis::lsdb::Lsdb;
use wren_isis::pdu::{Lsp, Pdu, PduBody};
use wren_isis::{IsLevel, LspId};
use wren_spb::SpbTopology;

const ME: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01];

fn settings(mt_id: u16) -> SpbSettings {
    SpbSettings {
        system_id: ME,
        bridge_priority: 0x1000,
        sp_source_id: 0x12345,
        sp_source_id_auto: false,
        mt_id,
        area: vec![0],
        hello_interval: 1,
        hello_multiplier: 3,
        max_lsps: 4096,
        auth: None,
        interfaces: vec![SpbPortSettings {
            name: "eth1".into(),
            metric: 10,
            port_id: 0x8001,
        }],
        bvids: vec![
            SpbBvidSettings {
                vid: 100,
                mode: SpbMode::Spbv,
                ect: 2,
                spvid: Some(101),
                spvid_auto: false,
            },
            SpbBvidSettings {
                vid: 4051,
                mode: SpbMode::Spbm,
                ect: 1,
                spvid: None,
                spvid_auto: false,
            },
        ],
        services: vec![],
        spbv_macs: vec![],
        region: Default::default(),
    }
}

fn adj(n: u8) -> AdjAdvert {
    AdjAdvert {
        neighbor: SystemId([0x02, 0, 0x5e, 0, 1, n]),
        metric: 10 + u32::from(n),
        port_id: 0x8000 | u16::from(n),
    }
}

/// Encode each fragment as a PDU, check its size, decode it again — the wire
/// round trip every fragment takes — and install it into a database.
fn wire_lsdb(cfg: &SpbSettings, frags: &[Vec<Tlv>]) -> Lsdb {
    let mut db = Lsdb::new();
    for (i, tlvs) in frags.iter().enumerate() {
        for t in tlvs {
            let mut v = Vec::new();
            t.encode(&mut v);
            assert!(v.len() - 2 <= 255, "a TLV value of {} bytes", v.len() - 2);
        }
        let bytes = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(Lsp {
                level: IsLevel::L1,
                remaining_lifetime: 1200,
                lsp_id: LspId::new(SystemId(cfg.system_id), 0, i as u8),
                sequence_number: 1,
                checksum: 0,
                partition: false,
                attached: 0,
                overload: false,
                is_type: IsLevel::L1,
                tlvs: tlvs.clone(),
            }),
        }
        .encode();
        assert!(
            bytes.len() <= LSP_MAX_LEN,
            "fragment {i} is {} bytes",
            bytes.len()
        );
        let Ok(Pdu {
            body: PduBody::Lsp(back),
            ..
        }) = Pdu::decode(&bytes)
        else {
            panic!("fragment {i} does not decode");
        };
        assert_eq!(&back.tlvs, tlvs, "fragment {i} does not round-trip");
        db.install(back);
    }
    db
}

fn all_isids(topo: &SpbTopology) -> Vec<(u16, u32, bool, bool)> {
    let mut v: Vec<_> = topo.nodes()[0]
        .services
        .iter()
        .flat_map(|si| {
            assert_eq!(si.b_mac, ME);
            si.isids
                .iter()
                .map(move |e| (si.base_vid, e.isid, e.transmit, e.receive))
        })
        .collect();
    v.sort();
    v
}

#[test]
fn fragment_zero_leads_with_spb_inst() {
    let cfg = settings(0);
    let frags = lsp_fragments(&cfg, &[adj(2)]).unwrap();
    assert_eq!(frags.len(), 1);
    let f0 = &frags[0];
    assert_eq!(f0[0], Tlv::AreaAddresses(vec![AreaAddress(vec![0])]));
    assert_eq!(f0[1], Tlv::ProtocolsSupported(vec![0xc1]));
    let Tlv::MtCapability(cap) = &f0[2] else {
        panic!("MT-Capability third, got {:?}", f0[2]);
    };
    let MtCapSubTlv::SpbInstance(inst) = &cap.sub_tlvs[0] else {
        panic!("SPB-Inst first")
    };
    assert_eq!(inst.sp_source_id, 0x12345);
    assert_eq!(inst.bridge_priority, 0x1000);
    assert_eq!(inst.cist_root_id, [0x10, 0x00, 2, 0, 0x5e, 0, 0, 1]);
    assert_eq!(inst.trees.len(), 2);
    assert_eq!(
        (
            inst.trees[0].base_vid,
            inst.trees[0].spvid,
            inst.trees[0].spbm
        ),
        (100, 101, false)
    );
    assert_eq!(inst.trees[0].ect_algorithm, 0x0080_c202);
    // No service on the B-VID, so U is clear; the SPBV Base VID always has it.
    assert!(inst.trees[0].use_flag && !inst.trees[1].use_flag);
    // MT 0: the SPB-Metric rides in TLV 22.
    let Tlv::ExtendedIsReachability(r) = &f0[3] else {
        panic!("TLV 22 fourth")
    };
    assert_eq!(
        r[0].spb_link_metric(),
        Some(SpbLinkMetric {
            metric: 12,
            num_ports: 1,
            port_id: 0x8002,
        })
    );
}

#[test]
fn a_nonzero_mt_uses_tlv_222_and_229() {
    let cfg = settings(42);
    let frags = lsp_fragments(&cfg, &[adj(2), adj(3)]).unwrap();
    let f0 = &frags[0];
    assert!(f0.contains(&Tlv::MultiTopology(vec![MtField::new(42)])));
    assert!(!f0
        .iter()
        .any(|t| matches!(t, Tlv::ExtendedIsReachability(_))));
    let reach: Vec<&MtIsReach> = f0
        .iter()
        .filter_map(|t| match t {
            Tlv::MtIsReachability(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(reach.len(), 1);
    assert_eq!(reach[0].mt.mt_id, 42);
    assert_eq!(reach[0].reaches.len(), 2);
    // And wren-spb reads it back as instance 42.
    let db = wire_lsdb(&cfg, &frags);
    let topo = SpbTopology::from_lsdb(&db, 42);
    assert_eq!(topo.len(), 1);
    assert!(SpbTopology::from_lsdb(&db, 0).is_empty());
}

#[test]
fn two_hundred_isids_split_across_sub_tlvs_and_none_is_lost() {
    let mut cfg = settings(0);
    cfg.services = (1..=200u32)
        .map(|i| SpbServiceSettings {
            isid: 1000 + i,
            bvid: 4051,
            transmit: i % 2 == 0,
            receive: i % 3 != 0,
        })
        .collect();
    let frags = lsp_fragments(&cfg, &[adj(2)]).unwrap();
    let si_subs: Vec<&SpbmServiceId> = frags
        .iter()
        .flatten()
        .filter_map(|t| match t {
            Tlv::MtCapability(c) => Some(&c.sub_tlvs),
            _ => None,
        })
        .flatten()
        .filter_map(|s| match s {
            MtCapSubTlv::SpbmServiceId(si) => Some(si),
            _ => None,
        })
        .collect();
    // 60 + 60 + 60 + 20.
    let sizes: Vec<usize> = si_subs.iter().map(|s| s.isids.len()).collect();
    assert_eq!(sizes, vec![60, 60, 60, 20]);
    assert_eq!(MAX_ISIDS_PER_SI, 60);

    let db = wire_lsdb(&cfg, &frags);
    let topo = SpbTopology::from_lsdb(&db, 0);
    let got = all_isids(&topo);
    let want: Vec<_> = cfg
        .services
        .iter()
        .map(|s| (s.bvid, s.isid, s.transmit, s.receive))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn twenty_nine_bvids_fill_spb_inst_exactly_and_thousands_of_isids_take_more_fragments() {
    let mut cfg = settings(0);
    cfg.bvids = (1..=29u16)
        .map(|vid| SpbBvidSettings {
            vid: 2000 + vid,
            mode: SpbMode::Spbm,
            ect: 1 + (vid % 16) as u8,
            spvid: None,
            spvid_auto: false,
        })
        .collect();
    // 100 I-SIDs on each of the 29 B-VIDs: 2900 entries, ~12 KB.
    cfg.services = cfg
        .bvids
        .iter()
        .flat_map(|b| {
            (0..100u32).map(move |i| SpbServiceSettings {
                isid: u32::from(b.vid) * 1000 + i,
                bvid: b.vid,
                transmit: true,
                receive: i % 2 == 0,
            })
        })
        .collect();
    let adjs: Vec<AdjAdvert> = (2..=40).map(adj).collect();
    let frags = lsp_fragments(&cfg, &adjs).unwrap();
    assert!(frags.len() > 5, "{} fragments", frags.len());
    // SPB-Inst with 29 tuples is a 255-byte TLV value, in fragment zero.
    let Tlv::MtCapability(cap) = &frags[0][2] else {
        panic!()
    };
    let mut v = Vec::new();
    frags[0][2].encode(&mut v);
    assert_eq!(v.len() - 2, 255);
    assert!(matches!(&cap.sub_tlvs[0], MtCapSubTlv::SpbInstance(i) if i.trees.len() == 29));

    let db = wire_lsdb(&cfg, &frags);
    let topo = SpbTopology::from_lsdb(&db, 0);
    assert_eq!(topo.nodes()[0].instance.trees.len(), 29);
    assert_eq!(all_isids(&topo).len(), 2900);
    // All 39 adjacencies are in the database (13 per TLV 22).
    let reaches: usize = db
        .iter()
        .flat_map(|l| &l.tlvs)
        .map(|t| match t {
            Tlv::ExtendedIsReachability(r) => r.len(),
            _ => 0,
        })
        .sum();
    assert_eq!(reaches, 39);
}

#[test]
fn spbv_macs_split_at_35_per_sub_tlv() {
    let mut cfg = settings(0);
    cfg.spbv_macs = (0..80u8)
        .map(|i| SpbvMacSettings {
            vid: 100,
            mac: [0x01, 0x00, 0x5e, 0x00, 0x01, i],
            transmit: i % 2 == 0,
            receive: true,
        })
        .collect();
    let frags = lsp_fragments(&cfg, &[]).unwrap();
    let addrs: Vec<&SpbvAddr> = frags
        .iter()
        .flatten()
        .filter_map(|t| match t {
            Tlv::MtCapability(c) => Some(&c.sub_tlvs),
            _ => None,
        })
        .flatten()
        .filter_map(|s| match s {
            MtCapSubTlv::SpbvAddr(a) => Some(a),
            _ => None,
        })
        .collect();
    let sizes: Vec<usize> = addrs.iter().map(|a| a.macs.len()).collect();
    assert_eq!(sizes, vec![35, 35, 10]);
    assert!(addrs.iter().all(|a| a.spvid == 101));
    let db = wire_lsdb(&cfg, &frags);
    let topo = SpbTopology::from_lsdb(&db, 0);
    let macs: usize = topo.nodes()[0]
        .spbv_addrs
        .iter()
        .map(|a| a.macs.len())
        .sum();
    assert_eq!(macs, 80);
}

#[test]
fn too_much_content_is_refused_not_cut() {
    let mut cfg = settings(0);
    // A fragment holds five SPBM-SI TLVs of 60 I-SIDs: 300 per fragment,
    // 76 800 in 256 fragments. 80 000 do not fit.
    cfg.services = (1..=80_000u32)
        .map(|i| SpbServiceSettings {
            isid: 0x10000 + i,
            bvid: 4051,
            transmit: true,
            receive: true,
        })
        .collect();
    let e = lsp_fragments(&cfg, &[]).unwrap_err();
    assert!(e.contains("at most 256"), "{e}");
}

/// Thousands of I-SIDs on two B-VIDs, enough for several fragments.
fn many_services(cfg: &mut SpbSettings) {
    cfg.services = (0..3000u32)
        .map(|i| SpbServiceSettings {
            isid: 1000 + i,
            bvid: 4051,
            transmit: true,
            receive: i % 2 == 0,
        })
        .collect();
}

#[test]
fn full_fragments_leave_room_for_the_authentication_tlv() {
    for auth in [
        SpbAuth::Text(vec![b'k'; 254]),
        SpbAuth::HmacMd5(b"key".to_vec()),
        SpbAuth::HmacSha256 {
            key: b"key".to_vec(),
            key_id: 1,
        },
    ] {
        let mut cfg = settings(0);
        many_services(&mut cfg);
        cfg.auth = Some(auth.clone());
        let isis_auth = super::super::isis_auth(&auth);
        let frags = lsp_fragments(&cfg, &[adj(1), adj(2)]).unwrap();
        assert!(frags.len() > 2);
        for (i, tlvs) in frags.into_iter().enumerate() {
            let mut tlvs = tlvs;
            tlvs.insert(0, crate::isis::auth_tlv(&isis_auth));
            let bytes = Pdu {
                max_area_addresses: 0,
                body: PduBody::Lsp(Lsp {
                    level: IsLevel::L1,
                    remaining_lifetime: 1200,
                    lsp_id: LspId::new(SystemId(cfg.system_id), 0, i as u8),
                    sequence_number: 1,
                    checksum: 0,
                    partition: false,
                    attached: 0,
                    overload: false,
                    is_type: IsLevel::L1,
                    tlvs,
                }),
            }
            .encode();
            assert!(
                bytes.len() <= LSP_MAX_LEN,
                "{auth:?}: fragment {i} is {} bytes",
                bytes.len()
            );
        }
    }
}

#[test]
fn an_adjacency_change_leaves_the_service_fragments_alone() {
    let mut cfg = settings(0);
    many_services(&mut cfg);
    let before = lsp_fragments(&cfg, &[adj(1)]).unwrap();
    let after = lsp_fragments(&cfg, &[adj(1), adj(2), adj(3)]).unwrap();
    let last = before.len() - 1;
    assert_eq!(before[..last], after[..last], "only the tail changes");
    assert_ne!(before[last..], after[last..]);
}
