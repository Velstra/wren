//! Tests for the RFC 6329 SPB sub-TLVs and the multi-topology TLVs carrying
//! them. The byte vectors are written by hand from the RFC figures (field by
//! field, commented), not produced by the encoder, so an encoder and decoder
//! that agree on a wrong layout cannot pass them.

use super::*;
use crate::mt::{MtCap, MtField, MtIsReach, MtPortCap, MT_FLAG_ATTACHED, MT_FLAG_OVERLOAD};
use crate::tlv::{decode_all, encode_all, Tlv};
use crate::NLPID_SPB;

/// Decode `buf` as exactly one TLV.
fn one(buf: &[u8]) -> Tlv {
    let mut tlvs = decode_all(buf).expect("TLV stream decodes");
    assert_eq!(tlvs.len(), 1, "{tlvs:?}");
    tlvs.pop().unwrap()
}

/// Encode `tlv` alone.
fn bytes(tlv: &Tlv) -> Vec<u8> {
    let mut out = Vec::new();
    tlv.encode(&mut out);
    out
}

/// `buf` decodes and re-encodes to exactly `buf`.
fn assert_exact(buf: &[u8]) {
    let tlvs = decode_all(buf).expect("decodes");
    let mut again = Vec::new();
    encode_all(&tlvs, &mut again);
    assert_eq!(again, buf, "not byte-exact: {tlvs:?}");
}

const B_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

// --- MT-Capability (144), RFC 6329 §14 / §16 ---------------------------------

/// An MT-Capability TLV with every SPB sub-TLV plus a TRILL one.
fn mt_cap_vector() -> Vec<u8> {
    let mut v = vec![
        144, 84, // type, length
        0x00, 0x00, // O=0 R R R, MT ID 0
        // SPB-Inst (§14.1), 19 + 2 * 8 = 35 bytes.
        1, 35, //
        0x80, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // CIST Root Identifier
        0x00, 0x00, 0x00, 0x14, // CIST External Root Path Cost = 20
        0x80, 0x00, // Bridge Priority
        0x00, 0x11, 0x23, 0x45, // R(11)=0, V=1, SPSourceID=0x12345
        2,    // Num of Trees
        0xc0, 0x00, 0x80, 0xc2, 0x01, 0xfd, 0x30, 0x00, // U M, ECT 01, Base VID 4051, SPVID 0
        0x20, 0x00, 0x80, 0xc2, 0x02, 0x06, 0x40, 0x65, // A, ECT 02, Base VID 100, SPVID 101
        // SPBM-SI (§16.1), 8 + 2 * 4 = 16 bytes.
        3, 16, //
    ];
    v.extend_from_slice(&B_MAC);
    v.extend_from_slice(&[
        0x0f, 0xd3, // Res=0, Base VID 4051
        0xc0, 0x00, 0x27, 0x10, // T R, I-SID 10000
        0x40, 0x01, 0xe2, 0x41, // R, I-SID 123457
        // SPBV-ADDR (§16.2), 2 + 7 = 9 bytes.
        4, 9, //
        0x10, 0x65, // R R=0, SR=1, SPVID 101
        0xc0, 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01, // T R, group MAC
        // SPB-I-OALG (§14.1.1), 4 + 3 = 7 bytes.
        2, 7, //
        0x00, 0x11, 0x22, 0x33, 0xaa, 0xbb, 0xcc, //
        // TRILL NICKNAME (RFC 7176, sub-TLV 6): not SPB, kept raw.
        6, 5, 0x40, 0x00, 0x01, 0x00, 0x02,
    ]);
    assert_eq!(v.len(), 2 + 84);
    v
}

fn mt_cap_expected() -> Tlv {
    Tlv::MtCapability(MtCap {
        mt: MtField::new(0),
        sub_tlvs: vec![
            MtCapSubTlv::SpbInstance(SpbInstance {
                cist_root_id: [0x80, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                cist_external_root_path_cost: 20,
                bridge_priority: 0x8000,
                reserved: 0,
                auto_sp_source_id: true,
                sp_source_id: 0x12345,
                trees: vec![
                    VlanIdTuple {
                        use_flag: true,
                        spbm: true,
                        auto_spvid: false,
                        reserved: 0,
                        ect_algorithm: ECT_ALGORITHM_DEFAULT,
                        base_vid: 4051,
                        spvid: 0,
                    },
                    VlanIdTuple {
                        use_flag: false,
                        spbm: false,
                        auto_spvid: true,
                        reserved: 0,
                        ect_algorithm: ect_algorithm(2),
                        base_vid: 100,
                        spvid: 101,
                    },
                ],
            }),
            MtCapSubTlv::SpbmServiceId(SpbmServiceId {
                b_mac: B_MAC,
                reserved: 0,
                base_vid: 4051,
                isids: vec![
                    IsidEntry {
                        transmit: true,
                        receive: true,
                        reserved: 0,
                        isid: 10_000,
                    },
                    IsidEntry {
                        transmit: false,
                        receive: true,
                        reserved: 0,
                        isid: 123_457,
                    },
                ],
            }),
            MtCapSubTlv::SpbvAddr(SpbvAddr {
                reserved: 0,
                sr: 1,
                spvid: 101,
                macs: vec![SpbvMac {
                    transmit: true,
                    receive: true,
                    reserved: 0,
                    mac: [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
                }],
            }),
            MtCapSubTlv::SpbInstanceOpaqueAlg(OpaqueEctAlgorithm {
                ect_algorithm: 0x0011_2233,
                info: vec![0xaa, 0xbb, 0xcc],
            }),
            MtCapSubTlv::Unknown {
                typ: 6,
                value: vec![0x40, 0x00, 0x01, 0x00, 0x02],
            },
        ],
    })
}

#[test]
fn mt_capability_decodes_the_rfc_layout() {
    assert_eq!(one(&mt_cap_vector()), mt_cap_expected());
}

#[test]
fn mt_capability_encodes_the_rfc_layout() {
    assert_eq!(bytes(&mt_cap_expected()), mt_cap_vector());
}

#[test]
fn mt_capability_overload_bit_is_the_top_bit() {
    // RFC 6329 §14: `O R R R | MT ID`; O is the first bit of the 2-byte field.
    let t = one(&[144, 2, 0x80, 0x05]);
    let Tlv::MtCapability(c) = &t else {
        panic!("{t:?}")
    };
    assert!(c.mt.overload());
    assert_eq!(c.mt.mt_id, 5);
    assert!(c.sub_tlvs.is_empty());
    assert_eq!(bytes(&t), [144, 2, 0x80, 0x05]);
}

#[test]
fn spb_instance_tree_count_mismatch_is_kept_raw() {
    // Num of Trees says 3, only 2 tuples follow: the sub-TLV is malformed, the
    // TLV around it is not.
    let mut v = mt_cap_vector();
    v[2 + 2 + 2 + 18] = 3;
    let t = one(&v);
    let Tlv::MtCapability(c) = &t else {
        panic!("{t:?}")
    };
    assert!(matches!(c.sub_tlvs[0], MtCapSubTlv::Unknown { typ: 1, .. }));
    assert!(matches!(c.sub_tlvs[1], MtCapSubTlv::SpbmServiceId(_)));
    assert_exact(&v);
}

#[test]
fn malformed_mt_cap_sub_tlvs_are_kept_raw() {
    let cases: [(u8, &[u8]); 7] = [
        (SUB_SPB_INST, &[0; 18]),              // shorter than the fixed part
        (SUB_SPB_INST, &[0; 20]),              // 0 trees but a trailing byte
        (SUB_SPBM_SI, &[0; 7]),                // no room for B-MAC + Base VID
        (SUB_SPBM_SI, &[0; 9]),                // a partial I-SID entry
        (SUB_SPBV_ADDR, &[0]),                 // no SPVID
        (SUB_SPBV_ADDR, &[0; 8]),              // a partial MAC entry
        (SUB_SPB_I_OALG, &[0x00, 0x80, 0xc2]), // no full ECT-ALGORITHM
    ];
    for (typ, val) in cases {
        let mut v = vec![
            144,
            (2 + 2 + val.len()) as u8,
            0x00,
            0x00,
            typ,
            val.len() as u8,
        ];
        v.extend_from_slice(val);
        let t = one(&v);
        let Tlv::MtCapability(c) = &t else {
            panic!("{t:?}")
        };
        assert_eq!(
            c.sub_tlvs,
            vec![MtCapSubTlv::Unknown {
                typ,
                value: val.to_vec()
            }],
            "type {typ} len {}",
            val.len()
        );
        assert_exact(&v);
    }
}

#[test]
fn broken_sub_tlv_framing_keeps_the_whole_tlv_raw() {
    // The SPBM-SI sub-TLV claims 9 bytes, one follows. The PDU must still
    // decode (the TLV was passed through raw before it was typed).
    let v = [144, 5, 0x00, 0x00, 3, 9, 0xff];
    assert_eq!(
        one(&v),
        Tlv::Unknown {
            typ: 144,
            value: v[2..].to_vec()
        }
    );
    // No room for the MT field.
    assert_eq!(
        one(&[144, 1, 0x00]),
        Tlv::Unknown {
            typ: 144,
            value: vec![0x00]
        }
    );
}

#[test]
fn reserved_bits_survive_a_round_trip() {
    // Every reserved bit RFC 6329 defines in SPBM-SI and SPB-Inst set to one,
    // plus the reserved MT-field bits: still typed, still byte-exact.
    let mut v = vec![144, 2 + 2 + 19 + 8 + 2 + 12, 0x70, 0x00]; // O=0 R R R=1
    v.extend_from_slice(&[1, 19 + 8]);
    v.extend_from_slice(&[0; 14]); // root id, cost, priority
    v.extend_from_slice(&[0xff, 0xef, 0xff, 0xff, 1]); // R(11) all set, V=0, max SPSourceID
    v.extend_from_slice(&[0x1f, 0, 0x80, 0xc2, 0x01, 0xff, 0xff, 0xff]); // reserved flag bits
    v.extend_from_slice(&[3, 12]);
    v.extend_from_slice(&B_MAC);
    v.extend_from_slice(&[0xf0, 0x01, 0x3f, 0xff, 0xff, 0xff]);
    let t = one(&v);
    let Tlv::MtCapability(c) = &t else {
        panic!("{t:?}")
    };
    assert_eq!(c.mt.flags, 0x7);
    let MtCapSubTlv::SpbInstance(i) = &c.sub_tlvs[0] else {
        panic!("{c:?}")
    };
    assert_eq!(i.reserved, 0x07ff);
    assert!(!i.auto_sp_source_id);
    assert_eq!(i.sp_source_id, 0xfffff);
    assert_eq!(i.trees[0].reserved, 0x1f);
    assert_eq!((i.trees[0].base_vid, i.trees[0].spvid), (0xfff, 0xfff));
    let MtCapSubTlv::SpbmServiceId(s) = &c.sub_tlvs[1] else {
        panic!("{c:?}")
    };
    assert_eq!((s.reserved, s.base_vid), (0xf, 1));
    assert_eq!(s.isids[0].reserved, 0x3f);
    assert_eq!(s.isids[0].isid, 0x00ff_ffff);
    assert_eq!(bytes(&t), v);
}

#[test]
fn encoder_masks_out_of_range_fields() {
    let t = Tlv::MtCapability(MtCap {
        mt: MtField {
            flags: 0xff,
            mt_id: 0xffff,
        },
        sub_tlvs: vec![MtCapSubTlv::SpbmServiceId(SpbmServiceId {
            b_mac: B_MAC,
            reserved: 0xff,
            base_vid: 0x1fff,
            isids: vec![IsidEntry {
                transmit: true,
                receive: false,
                reserved: 0xff,
                isid: 0x0100_0001,
            }],
        })],
    });
    let b = bytes(&t);
    assert_eq!(&b[2..4], &[0xff, 0xff]);
    assert_eq!(&b[12..14], &[0xff, 0xff]); // reserved nibble + VID, both masked
    assert_eq!(&b[14..18], &[0xbf, 0x00, 0x00, 0x01]);
    let Tlv::MtCapability(c) = one(&b) else {
        panic!()
    };
    let MtCapSubTlv::SpbmServiceId(s) = &c.sub_tlvs[0] else {
        panic!()
    };
    assert_eq!((c.mt.mt_id, s.base_vid, s.isids[0].isid), (0xfff, 0xfff, 1));
}

#[test]
fn an_oversized_sub_tlv_value_is_cut_to_a_consistent_frame() {
    let mut out = Vec::new();
    MtCapSubTlv::Unknown {
        typ: 200,
        value: vec![7; 300],
    }
    .encode(&mut out);
    assert_eq!(out.len(), 2 + 255);
    assert_eq!(out[1], 255);
    let block = encode_is_reach_sub_tlvs(&[IsReachSubTlv::Unknown {
        typ: 9,
        value: vec![1; 256],
    }]);
    assert_eq!(block.len(), 257);
    assert!(decode_is_reach_sub_tlvs(&block).is_some());
}

// --- MT-Port-Cap (143) in the IIH, RFC 6329 §13 ------------------------------

fn region_mcid() -> Mcid {
    let mut name = [0u8; 32];
    name[..10].copy_from_slice(b"spb-region");
    Mcid {
        format_selector: 0,
        name,
        revision: 1,
        digest: [0x11; 16],
    }
}

fn port_cap_vector() -> Vec<u8> {
    let mut v = vec![143, 155, 0x00, 0x00]; // R R R R, MT ID 0
                                            // SPB-MCID (§13.1): MCID then Aux MCID, 51 bytes each.
    v.extend_from_slice(&[4, 102, 0x00]); // format selector
    let mut name = [0u8; 32];
    name[..10].copy_from_slice(b"spb-region");
    v.extend_from_slice(&name);
    v.extend_from_slice(&[0x00, 0x01]); // revision level
    v.extend_from_slice(&[0x11; 16]); // configuration digest
    v.extend_from_slice(&[0; 51]); // Aux MCID
                                   // SPB-Digest (§13.2): Res(3)=0 V=1 A=3 D=1, then a 32-byte digest.
    #[allow(clippy::unusual_byte_groupings)] // grouped as Res(3) V A(2) D(2)
    v.extend_from_slice(&[5, 33, 0b000_1_11_01]);
    v.extend_from_slice(&[0xa5; 32]);
    // SPB-B-VID (§13.3): ECT-ALGORITHM, then Base VID(12) U M RES(2).
    v.extend_from_slice(&[6, 12]);
    v.extend_from_slice(&[0x00, 0x80, 0xc2, 0x01, 0xfd, 0x3c]); // 4051, U=1, M=1
    v.extend_from_slice(&[0x00, 0x80, 0xc2, 0x02, 0xfd, 0x44]); // 4052, U=0, M=1
    assert_eq!(v.len(), 2 + 155);
    v
}

fn port_cap_expected() -> Tlv {
    let zero = Mcid {
        format_selector: 0,
        name: [0; 32],
        revision: 0,
        digest: [0; 16],
    };
    Tlv::MtPortCap(MtPortCap {
        mt: MtField::new(0),
        sub_tlvs: vec![
            PortCapSubTlv::SpbMcid {
                mcid: region_mcid(),
                aux_mcid: zero,
            },
            PortCapSubTlv::SpbDigest(SpbDigest {
                reserved: 0,
                valid: true,
                agreement_number: 3,
                discarded_agreement_number: 1,
                digest: vec![0xa5; 32],
            }),
            PortCapSubTlv::SpbBvid(vec![
                BvidTuple {
                    ect_algorithm: ECT_ALGORITHM_DEFAULT,
                    base_vid: 4051,
                    use_flag: true,
                    spbm: true,
                    reserved: 0,
                },
                BvidTuple {
                    ect_algorithm: ect_algorithm(2),
                    base_vid: 4052,
                    use_flag: false,
                    spbm: true,
                    reserved: 0,
                },
            ]),
        ],
    })
}

#[test]
fn mt_port_cap_decodes_the_rfc_layout() {
    assert_eq!(one(&port_cap_vector()), port_cap_expected());
}

#[test]
fn mt_port_cap_encodes_the_rfc_layout() {
    assert_eq!(bytes(&port_cap_expected()), port_cap_vector());
}

#[test]
fn malformed_port_cap_sub_tlvs_are_kept_raw() {
    let cases: [(u8, Vec<u8>); 4] = [
        (SUB_SPB_MCID, vec![0; 101]),
        (SUB_SPB_MCID, vec![0; 103]),
        (SUB_SPB_DIGEST, vec![]),
        (SUB_SPB_B_VID, vec![0; 7]),
    ];
    for (typ, val) in cases {
        let mut v = vec![143, (4 + val.len()) as u8, 0x00, 0x00, typ, val.len() as u8];
        v.extend_from_slice(&val);
        let Tlv::MtPortCap(c) = one(&v) else {
            panic!("type {typ}")
        };
        assert_eq!(c.sub_tlvs, vec![PortCapSubTlv::Unknown { typ, value: val }]);
        assert_exact(&v);
    }
}

// --- MT IS Reachability (222), TLV 22 and SPB-Metric, RFC 6329 §15 -----------

fn mt_is_reach_vector() -> Vec<u8> {
    vec![
        222, 29, //
        0x0f, 0xa0, // R R R R, MT ID 4000
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, // neighbour ID
        0x00, 0x00, 0x0a, // TLV 22 metric 10
        16,   // sub-TLV length
        29, 6, 0x00, 0x00, 0x14, 0x01, 0x80, 0x01, // SPB-Metric 20, 1 port, port 0x8001
        30, 6, 0x00, 0x80, 0xc2, 0x11, 0x01, 0x02, // SPB-A-OALG
    ]
}

#[test]
fn mt_is_reach_decodes_the_rfc_layout_with_its_spb_metric() {
    let t = one(&mt_is_reach_vector());
    let Tlv::MtIsReachability(MtIsReach { mt, reaches }) = &t else {
        panic!("{t:?}")
    };
    assert_eq!(*mt, MtField::new(4000));
    assert_eq!(reaches.len(), 1);
    assert_eq!(reaches[0].neighbor_id, [2, 0, 0, 0, 0, 2, 0]);
    assert_eq!(reaches[0].metric, 10);
    assert_eq!(
        reaches[0].typed_sub_tlvs().unwrap(),
        vec![
            IsReachSubTlv::SpbMetric(SpbLinkMetric {
                metric: 20,
                num_ports: 1,
                port_id: 0x8001,
            }),
            IsReachSubTlv::SpbAdjOpaqueAlg(OpaqueEctAlgorithm {
                ect_algorithm: 0x0080_c211,
                info: vec![1, 2],
            }),
        ]
    );
    assert_eq!(bytes(&t), mt_is_reach_vector());
}

#[test]
fn mt_is_reach_encodes_the_rfc_layout() {
    let sub = encode_is_reach_sub_tlvs(&[
        IsReachSubTlv::SpbMetric(SpbLinkMetric {
            metric: 20,
            num_ports: 1,
            port_id: 0x8001,
        }),
        IsReachSubTlv::SpbAdjOpaqueAlg(OpaqueEctAlgorithm {
            ect_algorithm: 0x0080_c211,
            info: vec![1, 2],
        }),
    ]);
    let t = Tlv::MtIsReachability(MtIsReach {
        mt: MtField::new(4000),
        reaches: vec![ExtIsReach {
            neighbor_id: [2, 0, 0, 0, 0, 2, 0],
            metric: 10,
            sub_tlvs: sub,
        }],
    });
    assert_eq!(bytes(&t), mt_is_reach_vector());
}

#[test]
fn spb_metric_in_tlv_22_next_to_te_sub_tlvs() {
    // RFC 6329 §18: SPB-Metric MAY travel in TLV 22 (MT ID 0 implied).
    let v = [
        22, 25, //
        0x02, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, // neighbour ID
        0x00, 0x00, 0x0a, // metric 10
        14,   // sub-TLV length
        6, 4, 10, 0, 0, 1, // RFC 5305 IPv4 interface address
        29, 6, 0xff, 0xff, 0xff, 0x02, 0x80, 0x02, // SPB-Metric "do not use"
    ];
    let Tlv::ExtendedIsReachability(r) = one(&v) else {
        panic!()
    };
    let m = r[0].spb_link_metric().expect("SPB-Metric present");
    assert_eq!(m.metric, SPB_MAX_LINK_METRIC);
    assert_eq!((m.num_ports, m.port_id), (2, 0x8002));
    assert_eq!(
        r[0].typed_sub_tlvs().unwrap()[0],
        IsReachSubTlv::Unknown {
            typ: 6,
            value: vec![10, 0, 0, 1]
        }
    );
    assert_eq!(
        encode_is_reach_sub_tlvs(&r[0].typed_sub_tlvs().unwrap()),
        r[0].sub_tlvs
    );
    assert_exact(&v);
}

#[test]
fn spb_metric_of_the_wrong_length_is_not_a_metric() {
    for len in [5usize, 7] {
        let mut block = vec![29, len as u8];
        block.extend(std::iter::repeat_n(1u8, len));
        let r = ExtIsReach {
            neighbor_id: [0; 7],
            metric: 1,
            sub_tlvs: block.clone(),
        };
        assert_eq!(r.spb_link_metric(), None);
        assert!(matches!(
            r.typed_sub_tlvs().unwrap()[0],
            IsReachSubTlv::Unknown { typ: 29, .. }
        ));
        assert_eq!(
            encode_is_reach_sub_tlvs(&r.typed_sub_tlvs().unwrap()),
            block
        );
    }
    // Broken framing: no typed view at all.
    let r = ExtIsReach {
        neighbor_id: [0; 7],
        metric: 1,
        sub_tlvs: vec![29, 6, 0],
    };
    assert_eq!(r.typed_sub_tlvs(), None);
    assert_eq!(r.spb_link_metric(), None);
}

#[test]
fn a_truncated_mt_is_reach_entry_is_kept_raw() {
    let mut v = mt_is_reach_vector();
    v.truncate(v.len() - 3);
    v[1] -= 3;
    assert!(matches!(one(&v), Tlv::Unknown { typ: 222, .. }));
    assert_exact(&v);
}

// --- Multi-Topology (229), RFC 5120 §7.1 -------------------------------------

#[test]
fn multi_topology_flags_and_ids() {
    let v = [229, 6, 0x00, 0x00, 0x8f, 0xa0, 0x40, 0x02];
    let t = one(&v);
    let Tlv::MultiTopology(e) = &t else {
        panic!("{t:?}")
    };
    assert_eq!(e[0], MtField::new(0));
    assert_eq!(
        e[1],
        MtField {
            flags: MT_FLAG_OVERLOAD,
            mt_id: 4000
        }
    );
    assert!(e[1].overload() && !e[1].attached());
    assert_eq!(
        e[2],
        MtField {
            flags: MT_FLAG_ATTACHED,
            mt_id: 2
        }
    );
    assert!(e[2].attached() && !e[2].overload());
    assert_eq!(bytes(&t), v);
}

#[test]
fn multi_topology_of_odd_length_is_kept_raw() {
    let v = [229, 3, 0x00, 0x02, 0x00];
    assert!(matches!(one(&v), Tlv::Unknown { typ: 229, .. }));
    assert_exact(&v);
}

// --- NLPID and ECT constants --------------------------------------------------

#[test]
fn protocols_supported_with_the_spb_nlpid() {
    // RFC 6329 §13: NLPID 0xC1 in TLV 129.
    let t = Tlv::ProtocolsSupported(vec![crate::NLPID_IPV4, NLPID_SPB]);
    assert_eq!(bytes(&t), [129, 2, 0xcc, 0xc1]);
}

#[test]
fn ect_algorithm_values() {
    assert_eq!(ECT_ALGORITHM_DEFAULT, 0x0080_c201);
    assert_eq!(ect_algorithm(0x10), 0x0080_c210);
    assert_eq!(ect_algorithm_index(0x0080_c200), Some(0));
    assert_eq!(ect_algorithm_index(0x0080_c210), Some(0x10));
    assert_eq!(ect_algorithm_index(0x0080_c211), None);
    assert_eq!(ect_algorithm_index(0x0011_2201), None);
}

// --- Whole PDUs ----------------------------------------------------------------

#[test]
fn spb_iih_and_lsp_round_trip_as_pdus() {
    use crate::pdu::{Lsp, P2pHello, Pdu, PduBody};
    use crate::{IsLevel, LspId, SystemId};
    let sys = SystemId::new(B_MAC);
    let iih = Pdu {
        max_area_addresses: 0,
        body: PduBody::P2pHello(P2pHello {
            circuit_type: IsLevel::L1,
            source_id: sys,
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![
                Tlv::ProtocolsSupported(vec![NLPID_SPB]),
                Tlv::MultiTopology(vec![MtField::new(0)]),
                port_cap_expected(),
            ],
        }),
    };
    let mut lsp_tlvs = decode_all(&mt_cap_vector()).unwrap();
    lsp_tlvs.extend(decode_all(&mt_is_reach_vector()).unwrap());
    let lsp = Pdu {
        max_area_addresses: 0,
        body: PduBody::Lsp(Lsp {
            level: IsLevel::L1,
            remaining_lifetime: 1200,
            lsp_id: LspId::new(sys, 0, 0),
            sequence_number: 1,
            checksum: 0,
            partition: false,
            attached: 0,
            overload: false,
            is_type: IsLevel::L1,
            tlvs: lsp_tlvs,
        }),
    };
    for pdu in [iih, lsp] {
        let wire = pdu.encode();
        let back = Pdu::decode(&wire).expect("decodes");
        assert_eq!(back.encode(), wire, "re-encode differs");
    }
}

// --- No-panic sweeps -------------------------------------------------------------

/// Every prefix of every vector, both as-is (broken outer framing) and with the
/// TLV length patched to the prefix (well framed, truncated content): never a
/// panic, and whatever decodes re-encodes byte-exact.
#[test]
fn truncations_never_panic_and_stay_byte_exact() {
    let mut tlv22 = vec![22, 19, 2, 0, 0, 0, 0, 3, 0, 0, 0, 10, 8];
    tlv22.extend_from_slice(&[29, 6, 0, 0, 20, 1, 0x80, 1]);
    for v in [
        mt_cap_vector(),
        port_cap_vector(),
        mt_is_reach_vector(),
        vec![229, 4, 0x80, 0x00, 0x40, 0x02],
        tlv22,
    ] {
        for cut in 0..v.len() {
            let _ = decode_all(&v[..cut]);
            if cut >= 2 {
                let mut framed = v[..cut].to_vec();
                framed[1] = (cut - 2) as u8;
                if let Some(tlvs) = decode_all(&framed) {
                    let mut again = Vec::new();
                    encode_all(&tlvs, &mut again);
                    assert_eq!(again, framed);
                }
            }
        }
    }
}

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A random but mostly well-framed sub-TLV block, biased towards the SPB type
/// codes and towards the lengths their layouts accept.
fn random_sub_tlvs(rng: &mut XorShift, budget: usize) -> Vec<u8> {
    const TYPES: [u8; 9] = [1, 2, 3, 4, 5, 6, 29, 30, 250];
    const LENS: [usize; 12] = [0, 1, 2, 6, 7, 9, 12, 16, 19, 27, 33, 102];
    let mut out = Vec::new();
    while out.len() + 2 < budget && rng.below(4) != 0 {
        let typ = TYPES[rng.below(TYPES.len())];
        let mut len = if rng.below(3) == 0 {
            rng.below(40)
        } else {
            LENS[rng.below(LENS.len())]
        };
        len = len.min(budget - out.len() - 2);
        out.push(typ);
        out.push(len as u8);
        for _ in 0..len {
            out.push(rng.next() as u8);
        }
        if typ == 1 && len >= 19 {
            // Make the tree count agree with the length half the time.
            let at = out.len() - len + 18;
            if rng.below(2) == 0 {
                out[at] = ((len - 19) / 8) as u8;
            }
        }
    }
    // Sometimes break the framing on purpose.
    if !out.is_empty() && rng.below(8) == 0 {
        let at = rng.below(out.len());
        out[at] = rng.next() as u8;
    }
    out
}

#[test]
fn random_mt_tlvs_never_panic_and_stay_byte_exact() {
    let mut rng = XorShift(0x5eed_6329_0000_0001);
    for _ in 0..20_000 {
        let typ = [143u8, 144, 222, 229, 22][rng.below(5)];
        let mut value = Vec::new();
        value.extend_from_slice(&(rng.next() as u16).to_be_bytes());
        match typ {
            143 | 144 => value.extend(random_sub_tlvs(&mut rng, 253)),
            222 | 22 => {
                if typ == 22 {
                    value.clear();
                }
                for _ in 0..rng.below(3) {
                    value.extend_from_slice(&rng.next().to_be_bytes()[..7]);
                    value.extend_from_slice(&rng.next().to_be_bytes()[..3]);
                    let sub = random_sub_tlvs(&mut rng, 60);
                    value.push(sub.len() as u8);
                    value.extend(sub);
                }
            }
            _ => {
                for _ in 0..rng.below(6) {
                    value.push(rng.next() as u8);
                }
            }
        }
        if rng.below(10) == 0 && !value.is_empty() {
            value.truncate(rng.below(value.len()));
        }
        value.truncate(255);
        let mut buf = vec![typ, value.len() as u8];
        buf.extend_from_slice(&value);
        let tlvs = decode_all(&buf);
        if typ == 22 {
            // TLV 22 keeps its old strictness; only check its sub-TLV view.
            if let Some(Tlv::ExtendedIsReachability(r)) = tlvs.as_ref().map(|t| &t[0]) {
                for e in r {
                    if let Some(subs) = e.typed_sub_tlvs() {
                        assert_eq!(encode_is_reach_sub_tlvs(&subs), e.sub_tlvs);
                    }
                }
            }
            continue;
        }
        let tlvs = tlvs.expect("an MT TLV never fails the stream");
        let mut again = Vec::new();
        encode_all(&tlvs, &mut again);
        assert_eq!(again, buf, "{tlvs:?}");
    }
}
