//! Write an SPB IIH and an SPB LSP, as wren encodes them, into a pcap file so a
//! foreign dissector can check the RFC 6329 wire format:
//!
//! ```sh
//! cargo run -p wren-isis --example spb_pcap -- /tmp/spb.pcap
//! tshark -V -r /tmp/spb.pcap
//! ```
//!
//! `scripts/isis-spb-wireshark-check.sh` runs this and asserts every SPB field
//! Wireshark decodes against the values below. Keep the two in step.
//!
//! Frame 1 is a point-to-point IIH (SPB runs on p2p adjacencies only, RFC 6329
//! §7) with NLPID 0xC1, the MT TLV and an MT-Port-Cap TLV carrying SPB-MCID,
//! SPB-Digest and SPB-B-VID. Frame 2 is a Level-1 LSP with an MT-Capability
//! TLV (SPB-Inst, SPBM-SI, SPBV-ADDR, SPB-I-OALG), an SPB-Metric in TLV 22 and
//! one in TLV 222.

use std::io::Write;

use wren_isis::mt::{MtCap, MtField, MtIsReach, MtPortCap, MT_FLAG_OVERLOAD};
use wren_isis::pdu::{Lsp, P2pHello, Pdu, PduBody};
use wren_isis::spb::{
    ect_algorithm, encode_is_reach_sub_tlvs, BvidTuple, IsReachSubTlv, IsidEntry, Mcid,
    MtCapSubTlv, OpaqueEctAlgorithm, PortCapSubTlv, SpbDigest, SpbInstance, SpbLinkMetric,
    SpbmServiceId, SpbvAddr, SpbvMac, VlanIdTuple, ECT_ALGORITHM_DEFAULT,
};
use wren_isis::tlv::{ExtIsReach, Tlv};
use wren_isis::{AreaAddress, IsLevel, LspId, SystemId, LLC_CONTROL, LLC_SAP, NLPID_SPB};

const BRIDGE: [u8; 6] = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01];
const PEER: [u8; 7] = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x02, 0x00];
/// AllISs (ISO 9542), the usual destination of a point-to-point IIH.
const ALL_ISS: [u8; 6] = [0x09, 0x00, 0x2b, 0x00, 0x00, 0x05];

fn iih() -> Pdu {
    let mut name = [0u8; 32];
    name[..10].copy_from_slice(b"spb-region");
    let mcid = Mcid {
        format_selector: 0,
        name,
        revision: 1,
        digest: [0x11; 16],
    };
    let aux_mcid = Mcid {
        digest: [0x22; 16],
        ..mcid
    };
    Pdu {
        max_area_addresses: 0,
        body: PduBody::P2pHello(P2pHello {
            circuit_type: IsLevel::L1,
            source_id: SystemId::new(BRIDGE),
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![
                Tlv::AreaAddresses(vec![AreaAddress(vec![0x49, 0x00, 0x01])]),
                Tlv::ProtocolsSupported(vec![NLPID_SPB]),
                Tlv::MultiTopology(vec![MtField::new(0)]),
                Tlv::MtPortCap(MtPortCap {
                    mt: MtField::new(0),
                    sub_tlvs: vec![
                        PortCapSubTlv::SpbMcid { mcid, aux_mcid },
                        PortCapSubTlv::SpbDigest(SpbDigest {
                            reserved: 0,
                            valid: true,
                            agreement_number: 2,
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
                }),
                Tlv::P2pThreeWay {
                    adj_state: 0,
                    ext_local_circuit_id: 1,
                    neighbor: Some(([0x02, 0x00, 0x5e, 0x00, 0x00, 0x02], 1)),
                },
            ],
        }),
    }
}

fn spb_metric(metric: u32, port_id: u16) -> Vec<u8> {
    encode_is_reach_sub_tlvs(&[IsReachSubTlv::SpbMetric(SpbLinkMetric {
        metric,
        num_ports: 1,
        port_id,
    })])
}

fn lsp() -> Pdu {
    let instance = SpbInstance {
        cist_root_id: [0x80, 0x00, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x09],
        cist_external_root_path_cost: 20,
        bridge_priority: 0x1000,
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
    };
    let service = SpbmServiceId {
        b_mac: BRIDGE,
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
                isid: 0x00ab_cdef,
            },
        ],
    };
    let spbv = SpbvAddr {
        reserved: 0,
        sr: 1,
        spvid: 101,
        macs: vec![SpbvMac {
            transmit: true,
            receive: false,
            reserved: 0,
            mac: [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
        }],
    };
    Pdu {
        max_area_addresses: 0,
        body: PduBody::Lsp(Lsp {
            level: IsLevel::L1,
            remaining_lifetime: 1200,
            lsp_id: LspId::new(SystemId::new(BRIDGE), 0, 0),
            sequence_number: 1,
            checksum: 0,
            partition: false,
            attached: 0,
            overload: false,
            is_type: IsLevel::L1,
            tlvs: vec![
                Tlv::AreaAddresses(vec![AreaAddress(vec![0x49, 0x00, 0x01])]),
                Tlv::ProtocolsSupported(vec![NLPID_SPB]),
                Tlv::MultiTopology(vec![MtField::new(0)]),
                Tlv::MtCapability(MtCap {
                    mt: MtField {
                        flags: MT_FLAG_OVERLOAD,
                        mt_id: 0,
                    },
                    sub_tlvs: vec![
                        MtCapSubTlv::SpbInstance(instance),
                        MtCapSubTlv::SpbmServiceId(service),
                        MtCapSubTlv::SpbvAddr(spbv),
                        MtCapSubTlv::SpbInstanceOpaqueAlg(OpaqueEctAlgorithm {
                            ect_algorithm: 0x0080_c211,
                            info: vec![0xaa, 0xbb],
                        }),
                    ],
                }),
                Tlv::ExtendedIsReachability(vec![ExtIsReach {
                    neighbor_id: PEER,
                    metric: 10,
                    sub_tlvs: spb_metric(20, 0x8001),
                }]),
                Tlv::MtIsReachability(MtIsReach {
                    mt: MtField::new(4000),
                    reaches: vec![ExtIsReach {
                        neighbor_id: PEER,
                        metric: 10,
                        sub_tlvs: spb_metric(30, 0x8002),
                    }],
                }),
            ],
        }),
    }
}

/// An IEEE 802.3 frame with an 802.2 LLC header (DSAP = SSAP = 0xFE, UI).
fn frame(pdu: &Pdu) -> Vec<u8> {
    let body = pdu.encode();
    let mut f = Vec::with_capacity(17 + body.len());
    f.extend_from_slice(&ALL_ISS);
    f.extend_from_slice(&BRIDGE);
    f.extend_from_slice(&((3 + body.len()) as u16).to_be_bytes()); // 802.3 length
    f.extend_from_slice(&[LLC_SAP, LLC_SAP, LLC_CONTROL]);
    f.extend_from_slice(&body);
    f
}

/// A classic pcap file (microsecond timestamps, LINKTYPE_ETHERNET).
fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&[0; 8]); // thiszone, sigfigs
    out.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
    for (i, f) in frames.iter().enumerate() {
        out.extend_from_slice(&(i as u32).to_le_bytes()); // ts_sec
        out.extend_from_slice(&0u32.to_le_bytes()); // ts_usec
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn main() -> std::io::Result<()> {
    let Some(path) = std::env::args_os().nth(1) else {
        eprintln!("usage: spb_pcap <output.pcap>");
        std::process::exit(2);
    };
    let bytes = pcap(&[frame(&iih()), frame(&lsp())]);
    std::fs::File::create(path)?.write_all(&bytes)
}
