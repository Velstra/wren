//! The SPB point-to-point IIH (RFC 6329 §13): what this bridge puts in its
//! Hellos, and whether a neighbour's Hello may form an SPB adjacency.
//!
//! An SPB IIH carries, besides the ordinary Area Addresses and the RFC 5303
//! three-way TLV, NLPID `0xC1` in Protocols Supported and an MT-Port-Cap TLV
//! (143) for the SPB instance's MT ID with two sub-TLVs: SPB-MCID and SPB-B-VID
//! (the ECT-ALGORITHM / Base VID mappings in use).
//!
//! # Until the agreement protocol (phase 5)
//!
//! The MCID (IEEE 802.1Q §13.8: an HMAC-MD5 digest over the VID-to-MSTID
//! table) is not computed yet. MCID and Aux MCID are sent all zero, as at
//! least one deployed vendor implementation sends them, and are not compared
//! on receipt. Region
//! membership is decided by the B-VID tuples instead: an adjacency forms only
//! when both bridges list exactly the same (ECT-ALGORITHM, Base VID, M) set,
//! which is the configuration the MCID would summarise.
//!
//! The SPB-Digest sub-TLV (the Agreement Digest of 802.1Q §28.4, loop
//! prevention) is not sent at all, and a received one is ignored. RFC 6329
//! §13.2: "When one peer supports this TLV and the other does not, loop
//! prevention by Agreement Digest Must Not be done by either side." A
//! placeholder digest would tell a digest-capable neighbour that this bridge
//! takes part, and the digests would then never agree, so that neighbour could
//! block unsafe forwarding on the link indefinitely. Leaving the sub-TLV out
//! turns digest loop prevention off on both ends, which is what the RFC asks
//! of a bridge without the agreement protocol.

use std::collections::BTreeSet;

use wren_config::spb::{SpbMode, SpbSettings};
use wren_isis::mt::{MtField, MtPortCap};
use wren_isis::spb::{ect_algorithm, BvidTuple, Mcid, PortCapSubTlv, MCID_LEN};
use wren_isis::tlv::Tlv;
use wren_isis::{AreaAddress, NLPID_SPB};

/// The largest value of one TLV.
const TLV_MAX: usize = u8::MAX as usize;
/// One encoded ECT-VID tuple.
const BVID_TUPLE_LEN: usize = 6;

/// The (ECT-ALGORITHM, Base VID, M) triple two bridges must agree on.
pub(crate) type BvidKey = (u32, u16, bool);

/// The ECT-VID tuples this bridge advertises, one per configured VID, in VID
/// order. U is set on every tuple: this bridge uses each VID it configures.
pub(crate) fn local_bvid_tuples(cfg: &SpbSettings) -> Vec<BvidTuple> {
    cfg.bvids
        .iter()
        .map(|b| BvidTuple {
            ect_algorithm: ect_algorithm(b.ect),
            base_vid: b.vid,
            use_flag: true,
            spbm: b.mode == SpbMode::Spbm,
            reserved: 0,
        })
        .collect()
}

/// The comparison key of a set of tuples (U and the reserved bits ignored).
pub(crate) fn bvid_keys(tuples: &[BvidTuple]) -> BTreeSet<BvidKey> {
    tuples
        .iter()
        .map(|t| (t.ect_algorithm, t.base_vid, t.spbm))
        .collect()
}

/// The placeholder MCID (see the module docs).
fn placeholder_mcid() -> Mcid {
    Mcid {
        format_selector: 0,
        name: [0; 32],
        revision: 0,
        digest: [0; 16],
    }
}

/// The MT-Port-Cap TLV(s) of this bridge's IIH. The first carries SPB-MCID
/// and as many ECT-VID tuples as still fit in its 255 bytes; the rest of the
/// tuples follow in further MT-Port-Cap TLVs for the same MT ID, never cut.
/// No SPB-Digest (see the module docs).
pub(crate) fn port_cap_tlvs(mt_id: u16, tuples: &[BvidTuple]) -> Vec<Tlv> {
    let mt = MtField::new(mt_id);
    // MT field (2) + SPB-MCID (2 + 102).
    let first_fixed = 2 + (2 + 2 * MCID_LEN);
    let first_room = (TLV_MAX - first_fixed - 2) / BVID_TUPLE_LEN;
    // MT field (2) + sub-TLV header (2).
    let later_room = (TLV_MAX - 4) / BVID_TUPLE_LEN;

    let split = first_room.min(tuples.len());
    let mut subs = vec![PortCapSubTlv::SpbMcid {
        mcid: placeholder_mcid(),
        aux_mcid: placeholder_mcid(),
    }];
    if split > 0 {
        subs.push(PortCapSubTlv::SpbBvid(tuples[..split].to_vec()));
    }
    let mut out = vec![Tlv::MtPortCap(MtPortCap { mt, sub_tlvs: subs })];
    for chunk in tuples[split..].chunks(later_room) {
        out.push(Tlv::MtPortCap(MtPortCap {
            mt,
            sub_tlvs: vec![PortCapSubTlv::SpbBvid(chunk.to_vec())],
        }));
    }
    out
}

/// Every TLV of this bridge's IIH except the three-way TLV, which the runner
/// appends per port.
pub(crate) fn hello_tlvs(cfg: &SpbSettings, tuples: &[BvidTuple]) -> Vec<Tlv> {
    let mut tlvs = vec![
        Tlv::AreaAddresses(vec![AreaAddress(cfg.area.clone())]),
        Tlv::ProtocolsSupported(vec![NLPID_SPB]),
    ];
    if cfg.mt_id != 0 {
        tlvs.push(Tlv::MultiTopology(vec![MtField::new(cfg.mt_id)]));
    }
    tlvs.extend(port_cap_tlvs(cfg.mt_id, tuples));
    tlvs
}

/// Whether a neighbour's Hello may form (or keep) an SPB adjacency. `Err`
/// names the reason, for the log and `show spb adjacency`.
pub(crate) fn check_hello(
    cfg: &SpbSettings,
    ours: &BTreeSet<BvidKey>,
    tlvs: &[Tlv],
) -> Result<(), String> {
    let nlpids: Vec<u8> = tlvs
        .iter()
        .filter_map(|t| match t {
            Tlv::ProtocolsSupported(p) => Some(p.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    if !nlpids.contains(&NLPID_SPB) {
        return Err("no NLPID 0xC1 (not an SPB bridge)".into());
    }
    let ours_area = AreaAddress(cfg.area.clone());
    let area_match = tlvs.iter().any(|t| match t {
        Tlv::AreaAddresses(a) => a.contains(&ours_area),
        _ => false,
    });
    if !area_match {
        return Err("no common area address".into());
    }
    if cfg.mt_id != 0 {
        let lists_mt = tlvs.iter().any(|t| match t {
            Tlv::MultiTopology(m) => m.iter().any(|f| f.mt_id == cfg.mt_id),
            _ => false,
        });
        if !lists_mt {
            return Err(format!("MT {} not in the Multi-Topology TLV", cfg.mt_id));
        }
    }
    let theirs: Vec<BvidTuple> = tlvs
        .iter()
        .filter_map(|t| match t {
            Tlv::MtPortCap(c) if c.mt.mt_id == cfg.mt_id => Some(&c.sub_tlvs),
            _ => None,
        })
        .flatten()
        .filter_map(|s| match s {
            PortCapSubTlv::SpbBvid(t) => Some(t.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    if theirs.is_empty() {
        return Err(format!("no SPB-B-VID for MT {}", cfg.mt_id));
    }
    let theirs = bvid_keys(&theirs);
    if &theirs != ours {
        return Err(format!(
            "B-VID/ECT sets differ: ours {}, theirs {}",
            fmt_keys(ours),
            fmt_keys(&theirs)
        ));
    }
    Ok(())
}

/// `vid/ect/mode,…`, e.g. `4051/01/m,100/02/v`.
/// The most tuples a refusal reason lists: a neighbour chooses its set, and
/// the reason is kept for `show spb adjacency`.
const MAX_LISTED_KEYS: usize = 8;

fn fmt_keys(keys: &BTreeSet<BvidKey>) -> String {
    let mut out = keys
        .iter()
        .take(MAX_LISTED_KEYS)
        .map(|(ect, vid, m)| format!("{vid}/{:02x}/{}", ect & 0xff, if *m { "m" } else { "v" }))
        .collect::<Vec<_>>()
        .join(",");
    if keys.len() > MAX_LISTED_KEYS {
        out.push_str(&format!(",… ({} in all)", keys.len()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_config::spb::{SpbBvidSettings, SpbPortSettings};

    fn settings(bvids: &[(u16, SpbMode, u8)]) -> SpbSettings {
        SpbSettings {
            system_id: [2, 0, 0x5e, 0, 0, 1],
            bridge_priority: 0x8000,
            sp_source_id: 1,
            mt_id: 0,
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
            bvids: bvids
                .iter()
                .map(|&(vid, mode, ect)| SpbBvidSettings {
                    vid,
                    mode,
                    ect,
                    spvid: (mode == SpbMode::Spbv).then_some(vid + 1),
                })
                .collect(),
            services: vec![],
            spbv_macs: vec![],
            region: Default::default(),
        }
    }

    fn encoded_len(t: &Tlv) -> usize {
        let mut v = Vec::new();
        t.encode(&mut v);
        v.len() - 2
    }

    fn tuples_of(tlvs: &[Tlv]) -> Vec<BvidTuple> {
        tlvs.iter()
            .filter_map(|t| match t {
                Tlv::MtPortCap(c) => Some(c.sub_tlvs.clone()),
                _ => None,
            })
            .flatten()
            .filter_map(|s| match s {
                PortCapSubTlv::SpbBvid(t) => Some(t),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[test]
    fn hello_lists_nlpid_c1_and_one_tuple_per_vid() {
        let cfg = settings(&[(4051, SpbMode::Spbm, 1), (100, SpbMode::Spbv, 2)]);
        let tuples = local_bvid_tuples(&cfg);
        let tlvs = hello_tlvs(&cfg, &tuples);
        assert!(tlvs.contains(&Tlv::ProtocolsSupported(vec![0xc1])));
        assert!(tlvs.contains(&Tlv::AreaAddresses(vec![AreaAddress(vec![0])])));
        // MT 0: no Multi-Topology TLV.
        assert!(!tlvs.iter().any(|t| matches!(t, Tlv::MultiTopology(_))));
        let got = tuples_of(&tlvs);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].ect_algorithm, 0x0080_c201);
        assert!(got[0].spbm && got[0].use_flag);
        assert_eq!((got[1].base_vid, got[1].spbm), (100, false));
        assert_eq!(got[1].ect_algorithm, 0x0080_c202);
        // The all-zero MCID is there; no SPB-Digest is sent (RFC 6329 §13.2:
        // a bridge without the agreement protocol must not look as if it had
        // one).
        let Tlv::MtPortCap(cap) = &tlvs[2] else {
            panic!("MT-Port-Cap third")
        };
        assert_eq!(
            cap.sub_tlvs[0],
            PortCapSubTlv::SpbMcid {
                mcid: placeholder_mcid(),
                aux_mcid: placeholder_mcid(),
            }
        );
        assert!(matches!(&cap.sub_tlvs[1], PortCapSubTlv::SpbBvid(_)));
        assert_eq!(cap.sub_tlvs.len(), 2);
        assert!(!tlvs
            .iter()
            .filter_map(|t| match t {
                Tlv::MtPortCap(c) => Some(&c.sub_tlvs),
                _ => None,
            })
            .flatten()
            .any(|s| matches!(s, PortCapSubTlv::SpbDigest(_))));
    }

    #[test]
    fn many_tuples_spill_into_further_port_cap_tlvs_without_loss() {
        // 40 tuples: 24 fit beside the MCID, 16 go to a second TLV. The first
        // TLV's value holds the MT field (2) and SPB-MCID (2 + 2 * 51 = 104),
        // 106 bytes, plus the SPB-B-VID sub-TLV header (2): that leaves
        // 255 - 108 = 147 bytes, room for 147 / 6 = 24 tuples (3 bytes spare).
        let tuples: Vec<BvidTuple> = (1..=40)
            .map(|vid| BvidTuple {
                ect_algorithm: ect_algorithm(1 + (vid % 16) as u8),
                base_vid: vid,
                use_flag: true,
                spbm: true,
                reserved: 0,
            })
            .collect();
        let tlvs = port_cap_tlvs(7, &tuples);
        assert_eq!(tlvs.len(), 2);
        for t in &tlvs {
            assert!(encoded_len(t) <= 255, "{} bytes", encoded_len(t));
            let Tlv::MtPortCap(c) = t else { panic!() };
            assert_eq!(c.mt.mt_id, 7);
        }
        assert_eq!(tuples_of(&tlvs), tuples);
        // And the wire form decodes back to the same 40.
        let mut wire = Vec::new();
        for t in &tlvs {
            t.encode(&mut wire);
        }
        let back = wren_isis::tlv::decode_all(&wire).expect("decodes");
        assert_eq!(tuples_of(&back), tuples);
        assert_eq!(tuples_of(&tlvs[..1]).len(), 24);
        assert_eq!(tuples_of(&tlvs[1..]).len(), 16);
        // 24 exactly fill the first TLV (108 + 24 * 6 = 252 bytes); a 25th
        // starts a second one.
        assert_eq!(port_cap_tlvs(0, &tuples[..24]).len(), 1);
        assert_eq!(port_cap_tlvs(0, &tuples[..25]).len(), 2);
        assert_eq!(encoded_len(&port_cap_tlvs(0, &tuples[..24])[0]), 252);
    }

    #[test]
    fn adjacency_needs_nlpid_c1_area_and_the_same_bvid_set() {
        let cfg = settings(&[(4051, SpbMode::Spbm, 1), (4052, SpbMode::Spbm, 2)]);
        let tuples = local_bvid_tuples(&cfg);
        let ours = bvid_keys(&tuples);
        let good = hello_tlvs(&cfg, &tuples);
        assert_eq!(check_hello(&cfg, &ours, &good), Ok(()));

        // An IP-only IS-IS router.
        let mut ip = good.clone();
        ip[1] = Tlv::ProtocolsSupported(vec![0xcc, 0x8e]);
        assert!(check_hello(&cfg, &ours, &ip)
            .unwrap_err()
            .contains("NLPID 0xC1"));

        // Another area.
        let mut area = good.clone();
        area[0] = Tlv::AreaAddresses(vec![AreaAddress(vec![0x49, 0, 1])]);
        assert!(check_hello(&cfg, &ours, &area)
            .unwrap_err()
            .contains("area"));

        // The same VIDs under another ECT algorithm.
        let other = settings(&[(4051, SpbMode::Spbm, 1), (4052, SpbMode::Spbm, 3)]);
        let theirs = hello_tlvs(&other, &local_bvid_tuples(&other));
        let e = check_hello(&cfg, &ours, &theirs).unwrap_err();
        assert!(e.contains("B-VID/ECT sets differ"), "{e}");
        assert!(e.contains("4052/03/m"), "{e}");

        // One VID fewer.
        let fewer = settings(&[(4051, SpbMode::Spbm, 1)]);
        let theirs = hello_tlvs(&fewer, &local_bvid_tuples(&fewer));
        assert!(check_hello(&cfg, &ours, &theirs).is_err());

        // SPBM vs SPBV on the same VID.
        let mode = settings(&[(4051, SpbMode::Spbm, 1), (4052, SpbMode::Spbv, 2)]);
        let theirs = hello_tlvs(&mode, &local_bvid_tuples(&mode));
        assert!(check_hello(&cfg, &ours, &theirs).is_err());

        // No MT-Port-Cap at all.
        let bare: Vec<Tlv> = good[..2].to_vec();
        assert!(check_hello(&cfg, &ours, &bare)
            .unwrap_err()
            .contains("SPB-B-VID"));

        // The U bit is not part of the agreement.
        let mut no_u = local_bvid_tuples(&cfg);
        no_u[0].use_flag = false;
        let theirs = hello_tlvs(&cfg, &no_u);
        assert_eq!(check_hello(&cfg, &ours, &theirs), Ok(()));

        // A neighbour that sends an SPB-Digest is neither refused nor
        // compared: the digest is ignored.
        let mut with_digest = good.clone();
        let Tlv::MtPortCap(cap) = &mut with_digest[2] else {
            panic!("MT-Port-Cap third")
        };
        cap.sub_tlvs.insert(
            1,
            PortCapSubTlv::SpbDigest(wren_isis::spb::SpbDigest {
                reserved: 0,
                valid: true,
                agreement_number: 2,
                discarded_agreement_number: 1,
                digest: vec![0xa5; 32],
            }),
        );
        assert_eq!(check_hello(&cfg, &ours, &with_digest), Ok(()));
    }

    #[test]
    fn a_nonzero_mt_needs_the_multi_topology_tlv_and_its_own_port_cap() {
        let mut cfg = settings(&[(4051, SpbMode::Spbm, 1)]);
        cfg.mt_id = 9;
        let tuples = local_bvid_tuples(&cfg);
        let ours = bvid_keys(&tuples);
        let good = hello_tlvs(&cfg, &tuples);
        assert!(good.contains(&Tlv::MultiTopology(vec![MtField::new(9)])));
        assert_eq!(check_hello(&cfg, &ours, &good), Ok(()));
        let no_mt: Vec<Tlv> = good
            .iter()
            .filter(|t| !matches!(t, Tlv::MultiTopology(_)))
            .cloned()
            .collect();
        assert!(check_hello(&cfg, &ours, &no_mt)
            .unwrap_err()
            .contains("MT 9"));
        // Tuples for another MT do not count.
        let mut zero = cfg.clone();
        zero.mt_id = 0;
        let mut other_mt = hello_tlvs(&zero, &tuples);
        other_mt.push(Tlv::MultiTopology(vec![MtField::new(9)]));
        assert!(check_hello(&cfg, &ours, &other_mt)
            .unwrap_err()
            .contains("no SPB-B-VID for MT 9"));
    }
}
