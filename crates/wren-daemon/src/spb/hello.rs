//! The SPB point-to-point IIH (RFC 6329 §13, IEEE 802.1Q-2022 §28.2, §28.12):
//! what this bridge puts in its Hellos, whether a neighbour's Hello may form an
//! IS-IS adjacency, and what it says about the neighbour's SPT Region.
//!
//! An SPB IIH carries, besides the ordinary Area Addresses and the RFC 5303
//! three-way TLV, NLPID `0xC1` in Protocols Supported and MT-Port-Cap TLVs
//! (143) with two sub-TLVs:
//!
//! * SPB-MCID, always in the MT-Port-Cap of **MTID 0**, whatever the SPB
//!   instance's own MT ID (802.1Q §28.12.2): this bridge's MCID
//!   ([`wren_spb::mcid`]) and, as Aux MCID, the same value again — wren does
//!   not migrate MCIDs hitlessly, and outside a migration the Aux MCID equals
//!   the MCID (§27.4.1).
//! * SPB-B-VID, in the MT-Port-Cap of the instance's MT ID (§28.12.4): one
//!   ECT-VID tuple per configured Base VID, whose Use-Flag is the OR of the U
//!   bits every bridge in the database advertises for that (Base VID,
//!   ECT-ALGORITHM), this bridge's own included (§28.12.4 e).
//!
//! # Adjacency, and SPB use of the link
//!
//! The IS-IS adjacency forms by the IS-IS rules only (§27.4.1): NLPID `0xC1`,
//! a common area, level 1, the MT listed when it is not 0, the three-way
//! handshake. Whether the link may carry SPB traffic is decided separately
//! ([`wren_spb::region`]): a link whose MCIDs or in-use Base VIDs disagree is
//! "SPB Operationally down", advertised with SPB-Metric `2^24 - 1`, and left out
//! of every bridge's path computation, while LSPs still flood over it.
//!
//! # SPB-Digest
//!
//! The SPB-Digest sub-TLV (802.1Q §28.12.3) goes in the same MTID-0
//! MT-Port-Cap TLV as SPB-MCID, after it: the Agreement Digest of §28.4 with
//! the agreement protocol's V, A and D fields. [`hello_tlvs`] reserves it with
//! the values of a port that has heard nobody yet; the runner fills it in per
//! port when it sends ([`set_digest`], [`super::agree`]). A neighbour's digest
//! never decides the IS-IS adjacency or the SPB use of the link: it only
//! decides, through the agreement protocol, when forwarding may follow a new
//! computation.

use std::collections::BTreeSet;

use wren_config::spb::{SpbMode, SpbSettings};
use wren_isis::mt::{MtField, MtPortCap};
use wren_isis::spb::{ect_algorithm, BvidTuple, Mcid, PortCapSubTlv, SpbDigest, MCID_LEN};
use wren_isis::tlv::Tlv;
use wren_isis::{AreaAddress, NLPID_SPB};
use wren_spb::digest::AGREEMENT_DIGEST_LEN;
use wren_spb::mcid::{self, VidTable};
use wren_spb::region::HelloSpb;

use super::originate;

/// The largest value of one TLV.
const TLV_MAX: usize = u8::MAX as usize;
/// One encoded ECT-VID tuple.
const BVID_TUPLE_LEN: usize = 6;

/// The (Base VID, ECT-ALGORITHM) pairs marked in use somewhere in the region.
pub(crate) type UseFlags = BTreeSet<(u16, u32)>;

/// The (Base VID, ECT-ALGORITHM) pairs this bridge itself uses: the U bits of
/// its own SPB-Inst sub-TLV.
pub(crate) fn own_use_flags(cfg: &SpbSettings) -> UseFlags {
    originate::spb_instance(cfg)
        .trees
        .iter()
        .filter(|t| t.use_flag)
        .map(|t| (t.base_vid, t.ect_algorithm))
        .collect()
}

/// The ECT-VID tuples this bridge advertises, one per configured VID, in VID
/// order. The Use-Flag of each is set if the pair is in `in_use` (the
/// region's U bits) or this bridge uses it.
pub(crate) fn local_bvid_tuples(cfg: &SpbSettings, in_use: &UseFlags) -> Vec<BvidTuple> {
    let own = own_use_flags(cfg);
    cfg.bvids
        .iter()
        .map(|b| {
            let pair = (b.vid, ect_algorithm(b.ect));
            BvidTuple {
                ect_algorithm: pair.1,
                base_vid: b.vid,
                use_flag: own.contains(&pair) || in_use.contains(&pair),
                spbm: b.mode == SpbMode::Spbm,
                reserved: 0,
            }
        })
        .collect()
}

/// This bridge's MCID (IEEE 802.1Q-2022 §13.8): the configured name and
/// revision over the table of its B-VIDs, Base VIDs and SPVID pool. The name
/// was checked to fit when the configuration was loaded.
pub(crate) fn local_mcid(cfg: &SpbSettings) -> Mcid {
    let table = VidTable::spb(
        cfg.bvids.iter().map(|b| (b.vid, b.mode == SpbMode::Spbm)),
        &cfg.region.spvid_pool,
    );
    mcid::mcid(&cfg.region.mcid_name, cfg.region.mcid_revision, &table).unwrap_or(Mcid {
        format_selector: 0,
        name: [0; 32],
        revision: cfg.region.mcid_revision,
        digest: table.digest(),
    })
}

/// Pack `tuples` into SPB-B-VID sub-TLVs of MT-Port-Cap TLVs for `mt`, the
/// first of which already holds `first` (and `first_used` bytes of value);
/// never cut a tuple.
fn bvid_tlvs(
    mt: MtField,
    mut first: Vec<PortCapSubTlv>,
    first_used: usize,
    tuples: &[BvidTuple],
) -> Vec<Tlv> {
    let first_room = (TLV_MAX - first_used - 2) / BVID_TUPLE_LEN;
    // MT field (2) + sub-TLV header (2).
    let later_room = (TLV_MAX - 4) / BVID_TUPLE_LEN;
    let split = first_room.min(tuples.len());
    if split > 0 {
        first.push(PortCapSubTlv::SpbBvid(tuples[..split].to_vec()));
    }
    let mut out = Vec::new();
    if !first.is_empty() {
        out.push(Tlv::MtPortCap(MtPortCap {
            mt,
            sub_tlvs: first,
        }));
    }
    for chunk in tuples[split..].chunks(later_room) {
        out.push(Tlv::MtPortCap(MtPortCap {
            mt,
            sub_tlvs: vec![PortCapSubTlv::SpbBvid(chunk.to_vec())],
        }));
    }
    out
}

/// The SPB-Digest sub-TLV of a port that has heard nobody yet (802.1Q
/// Figure 13-16: AN 1, DAN 0, V clear), with an all-zero digest; the runner
/// replaces it per port ([`set_digest`]).
pub(crate) fn initial_digest() -> SpbDigest {
    SpbDigest {
        reserved: 0,
        valid: false,
        agreement_number: 1,
        discarded_agreement_number: 0,
        digest: vec![0; AGREEMENT_DIGEST_LEN],
    }
}

/// The MT-Port-Cap TLV(s) of this bridge's IIH. SPB-MCID (MCID = Aux MCID)
/// and SPB-Digest go in MTID 0 (802.1Q §28.12.2, §28.12.3); the ECT-VID
/// tuples in `mt_id`'s. With `mt_id` 0 the first TLV carries SPB-MCID,
/// SPB-Digest and as many tuples as still fit in its 255 bytes; the rest of
/// the tuples follow in further MT-Port-Cap TLVs for the same MT ID.
pub(crate) fn port_cap_tlvs(mt_id: u16, mcid: &Mcid, tuples: &[BvidTuple]) -> Vec<Tlv> {
    let mcid_sub = PortCapSubTlv::SpbMcid {
        mcid: *mcid,
        aux_mcid: *mcid,
    };
    let digest_sub = PortCapSubTlv::SpbDigest(initial_digest());
    // MT field (2) + SPB-MCID (2 + 102) + SPB-Digest (2 + 33).
    let with_mcid = 2 + (2 + 2 * MCID_LEN) + (2 + 1 + AGREEMENT_DIGEST_LEN);
    if mt_id == 0 {
        return bvid_tlvs(
            MtField::new(0),
            vec![mcid_sub, digest_sub],
            with_mcid,
            tuples,
        );
    }
    let mut out = vec![Tlv::MtPortCap(MtPortCap {
        mt: MtField::new(0),
        sub_tlvs: vec![mcid_sub, digest_sub],
    })];
    out.extend(bvid_tlvs(MtField::new(mt_id), Vec::new(), 2, tuples));
    out
}

/// Every TLV of this bridge's IIH except the three-way TLV, which the runner
/// appends per port.
pub(crate) fn hello_tlvs(cfg: &SpbSettings, mcid: &Mcid, tuples: &[BvidTuple]) -> Vec<Tlv> {
    let mut tlvs = vec![
        Tlv::AreaAddresses(vec![AreaAddress(cfg.area.clone())]),
        Tlv::ProtocolsSupported(vec![NLPID_SPB]),
    ];
    if cfg.mt_id != 0 {
        tlvs.push(Tlv::MultiTopology(vec![MtField::new(cfg.mt_id)]));
    }
    tlvs.extend(port_cap_tlvs(cfg.mt_id, mcid, tuples));
    tlvs
}

/// Put `digest` in the SPB-Digest sub-TLV [`hello_tlvs`] reserved.
pub(crate) fn set_digest(tlvs: &mut [Tlv], digest: SpbDigest) {
    let slot = tlvs
        .iter_mut()
        .filter_map(|t| match t {
            Tlv::MtPortCap(c) if c.mt.mt_id == 0 => Some(&mut c.sub_tlvs),
            _ => None,
        })
        .flatten()
        .find(|s| matches!(s, PortCapSubTlv::SpbDigest(_)));
    if let Some(slot) = slot {
        *slot = PortCapSubTlv::SpbDigest(digest);
    }
}

/// The SPB-Digest sub-TLV of a neighbour's Hello: the first one in an
/// MT-Port-Cap TLV of MTID 0 (802.1Q §28.12.3). `None` if there is none (an
/// empty one decodes as an unknown sub-TLV and counts as none).
pub(crate) fn hello_digest(tlvs: &[Tlv]) -> Option<&SpbDigest> {
    port_cap_subs(tlvs, 0).find_map(|s| match s {
        PortCapSubTlv::SpbDigest(d) => Some(d),
        _ => None,
    })
}

/// The SPB sub-TLVs of the MT-Port-Cap TLVs of `mt_id` in `tlvs`.
fn port_cap_subs(tlvs: &[Tlv], mt_id: u16) -> impl Iterator<Item = &PortCapSubTlv> {
    tlvs.iter()
        .filter_map(move |t| match t {
            Tlv::MtPortCap(c) if c.mt.mt_id == mt_id => Some(&c.sub_tlvs),
            _ => None,
        })
        .flatten()
}

/// What a Hello says about the neighbour's region: SPB-MCID from MTID 0
/// (802.1Q §28.12.2), the ECT-VID tuples from the instance's MT ID.
pub(crate) fn hello_spb(mt_id: u16, tlvs: &[Tlv]) -> HelloSpb {
    HelloSpb {
        mcids: port_cap_subs(tlvs, 0).find_map(|s| match s {
            PortCapSubTlv::SpbMcid { mcid, aux_mcid } => Some((*mcid, *aux_mcid)),
            _ => None,
        }),
        tuples: port_cap_subs(tlvs, mt_id)
            .filter_map(|s| match s {
                PortCapSubTlv::SpbBvid(t) => Some(t.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect(),
    }
}

/// Whether a neighbour's Hello may form (or keep) an IS-IS adjacency, by the
/// IS-IS rules only (802.1Q §27.4.1): NLPID `0xC1`, a common area, and the MT
/// ID listed when it is not 0. `Ok` carries what the Hello says about SPB,
/// which decides whether the link may carry SPB traffic; `Err` names the
/// reason, for the log and `show spb adjacency`.
pub(crate) fn check_hello(cfg: &SpbSettings, tlvs: &[Tlv]) -> Result<HelloSpb, String> {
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
    Ok(hello_spb(cfg.mt_id, tlvs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_config::spb::{SpbBvidSettings, SpbPortSettings, SpbServiceSettings};
    use wren_spb::region::check_base_vids;

    fn settings(bvids: &[(u16, SpbMode, u8)]) -> SpbSettings {
        SpbSettings {
            system_id: [2, 0, 0x5e, 0, 0, 1],
            bridge_priority: 0x8000,
            sp_source_id: 1,
            sp_source_id_auto: false,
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
                    spvid_auto: false,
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

    fn hello_of(cfg: &SpbSettings) -> Vec<Tlv> {
        let tuples = local_bvid_tuples(cfg, &UseFlags::new());
        hello_tlvs(cfg, &local_mcid(cfg), &tuples)
    }

    #[test]
    fn hello_lists_nlpid_c1_the_mcid_and_one_tuple_per_vid() {
        let mut cfg = settings(&[(4051, SpbMode::Spbm, 1), (100, SpbMode::Spbv, 2)]);
        cfg.services = vec![SpbServiceSettings {
            isid: 10000,
            bvid: 4051,
            transmit: true,
            receive: true,
        }];
        let tlvs = hello_of(&cfg);
        assert!(tlvs.contains(&Tlv::ProtocolsSupported(vec![0xc1])));
        assert!(tlvs.contains(&Tlv::AreaAddresses(vec![AreaAddress(vec![0])])));
        // MT 0: no Multi-Topology TLV.
        assert!(!tlvs.iter().any(|t| matches!(t, Tlv::MultiTopology(_))));
        // In configuration order (the configuration sorts by VID).
        let got = tuples_of(&tlvs);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].base_vid, got[0].ect_algorithm), (4051, 0x0080_c201));
        assert!(got[0].spbm && got[0].use_flag, "a service: in use");
        assert_eq!((got[1].base_vid, got[1].ect_algorithm), (100, 0x0080_c202));
        assert!(!got[1].spbm && got[1].use_flag, "SPBV: in use");
        // The real MCID, sent again as the Aux MCID, then the SPB-Digest of
        // a port that heard nobody yet.
        let Tlv::MtPortCap(cap) = &tlvs[2] else {
            panic!("MT-Port-Cap third")
        };
        let PortCapSubTlv::SpbMcid { mcid, aux_mcid } = &cap.sub_tlvs[0] else {
            panic!("SPB-MCID first")
        };
        assert_eq!(mcid, aux_mcid);
        assert_eq!(mcid::name_text(mcid), "IEEE802.1 SPB Default");
        let table = VidTable::spb([(4051, true), (100, false)], &[]);
        assert_eq!(mcid.digest, table.digest());
        assert_ne!(mcid.digest, [0; 16]);
        assert_eq!(cap.sub_tlvs[1], PortCapSubTlv::SpbDigest(initial_digest()));
        assert!(matches!(&cap.sub_tlvs[2], PortCapSubTlv::SpbBvid(_)));
        assert_eq!(cap.sub_tlvs.len(), 3);
        assert_eq!(hello_digest(&tlvs), Some(&initial_digest()));
    }

    #[test]
    fn the_digest_is_filled_in_per_port_and_read_back() {
        let cfg = settings(&[(4051, SpbMode::Spbm, 1)]);
        let mut tlvs = hello_of(&cfg);
        let mine = SpbDigest {
            reserved: 0,
            valid: true,
            agreement_number: 3,
            discarded_agreement_number: 0,
            digest: (0..32).collect(),
        };
        set_digest(&mut tlvs, mine.clone());
        assert_eq!(hello_digest(&tlvs), Some(&mine));
        // On the wire: type 5, length 33, then V|A|D in one byte.
        let mut wire = Vec::new();
        for t in &tlvs {
            t.encode(&mut wire);
        }
        let at = wire
            .windows(3)
            .position(|w| w == [5, 33, 0x1c])
            .expect("SPB-Digest on the wire");
        assert_eq!(&wire[at + 3..at + 35], mine.digest.as_slice());
        let back = wren_isis::tlv::decode_all(&wire).expect("decodes");
        assert_eq!(hello_digest(&back), Some(&mine));
        // Only MTID 0 counts, and a Hello without one has none.
        let mut moved = cfg.clone();
        moved.mt_id = 9;
        let mut other = hello_of(&moved);
        for t in &mut other {
            if let Tlv::MtPortCap(c) = t {
                c.mt = MtField::new(c.mt.mt_id ^ 9);
            }
        }
        assert_eq!(hello_digest(&other), None);
        assert_eq!(hello_digest(&tlvs[..2]), None);
    }

    #[test]
    fn the_mcid_covers_bvids_base_vids_and_the_spvid_pool() {
        let mut cfg = settings(&[(4051, SpbMode::Spbm, 1), (1, SpbMode::Spbv, 1)]);
        cfg.region.spvid_pool = vec![(3600, 3999)];
        let m = local_mcid(&cfg);
        assert_eq!(
            m.digest,
            VidTable::spb([(4051, true), (1, false)], &[(3600, 3999)]).digest()
        );
        // Without the B-VID it is exactly the 802.1Q §13.8 SPB default.
        let mut default = settings(&[(1, SpbMode::Spbv, 1)]);
        default.region.spvid_pool = vec![(3600, 3999)];
        assert_eq!(
            mcid::hex(&local_mcid(&default).digest),
            "fa485b494c7cc1b396a6edb82140d7f6"
        );
        // Name and revision come from the configuration.
        cfg.region.mcid_name = "campus".into();
        cfg.region.mcid_revision = 3;
        let m = local_mcid(&cfg);
        assert_eq!((mcid::name_text(&m).as_str(), m.revision), ("campus", 3));
        // The SPVIDs in use are not part of it (802.1Q §27.4.1): another
        // bridge of the region with another SPVID has the same MCID.
        let mut other = cfg.clone();
        other.bvids[0].spvid = Some(3999);
        assert_eq!(local_mcid(&other), local_mcid(&cfg));
    }

    #[test]
    fn the_use_flag_is_the_region_or_of_u_bits() {
        let mut cfg = settings(&[
            (4051, SpbMode::Spbm, 1),
            (4052, SpbMode::Spbm, 2),
            (100, SpbMode::Spbv, 1),
        ]);
        cfg.services = vec![SpbServiceSettings {
            isid: 10000,
            bvid: 4051,
            transmit: true,
            receive: true,
        }];
        // Alone: our own U bits — a B-VID with a service, every SPBV Base VID.
        let alone = local_bvid_tuples(&cfg, &UseFlags::new());
        let flags: Vec<(u16, bool)> = alone.iter().map(|t| (t.base_vid, t.use_flag)).collect();
        assert_eq!(flags, vec![(4051, true), (4052, false), (100, true)]);
        // Another bridge uses 4052 under ECT 2: our flag is set too; one using
        // it under ECT 3 is another pair and does not set it.
        let region = UseFlags::from([(4052, ect_algorithm(3))]);
        assert!(!local_bvid_tuples(&cfg, &region)[1].use_flag);
        let region = UseFlags::from([(4052, ect_algorithm(2))]);
        assert!(local_bvid_tuples(&cfg, &region)[1].use_flag);
    }

    #[test]
    fn many_tuples_spill_into_further_port_cap_tlvs_without_loss() {
        // 40 tuples: 18 fit beside the MCID and the digest, 22 go to a second
        // TLV. The first TLV's value holds the MT field (2), SPB-MCID (2 + 2 *
        // 51 = 104) and SPB-Digest (2 + 33), 141 bytes, plus the SPB-B-VID
        // sub-TLV header (2): that leaves 255 - 143 = 112 bytes, room for
        // 112 / 6 = 18 tuples (4 bytes spare).
        let tuples: Vec<BvidTuple> = (1..=40)
            .map(|vid| BvidTuple {
                ect_algorithm: ect_algorithm(1 + (vid % 16) as u8),
                base_vid: vid,
                use_flag: true,
                spbm: true,
                reserved: 0,
            })
            .collect();
        let mcid = local_mcid(&settings(&[(4051, SpbMode::Spbm, 1)]));
        let tlvs = port_cap_tlvs(0, &mcid, &tuples);
        assert_eq!(tlvs.len(), 2);
        for t in &tlvs {
            assert!(encoded_len(t) <= 255, "{} bytes", encoded_len(t));
            let Tlv::MtPortCap(c) = t else { panic!() };
            assert_eq!(c.mt.mt_id, 0);
        }
        assert_eq!(tuples_of(&tlvs), tuples);
        // And the wire form decodes back to the same 40.
        let mut wire = Vec::new();
        for t in &tlvs {
            t.encode(&mut wire);
        }
        let back = wren_isis::tlv::decode_all(&wire).expect("decodes");
        assert_eq!(tuples_of(&back), tuples);
        assert_eq!(tuples_of(&tlvs[..1]).len(), 18);
        assert_eq!(tuples_of(&tlvs[1..]).len(), 22);
        // 18 exactly fill the first TLV (143 + 18 * 6 = 251 bytes); a 19th
        // starts a second one.
        assert_eq!(port_cap_tlvs(0, &mcid, &tuples[..18]).len(), 1);
        assert_eq!(port_cap_tlvs(0, &mcid, &tuples[..19]).len(), 2);
        assert_eq!(encoded_len(&port_cap_tlvs(0, &mcid, &tuples[..18])[0]), 251);
        // In MT 7 the MCID and the digest have a TLV of their own in MTID 0,
        // and the 40 tuples
        // share 41-tuple TLVs of MT 7: one.
        let mt7 = port_cap_tlvs(7, &mcid, &tuples);
        assert_eq!(mt7.len(), 2);
        assert_eq!(tuples_of(&mt7), tuples);
        for t in &mt7 {
            assert!(encoded_len(t) <= 255, "{} bytes", encoded_len(t));
        }
    }

    #[test]
    fn the_mcid_goes_in_mtid_0_whatever_the_instance_mt() {
        // 802.1Q §28.12.2: SPB-MCID in the MT-Port-Cap with MTID 0; the
        // ECT-VID tuples in the topology's own (§28.12.4).
        let mut cfg = settings(&[(4051, SpbMode::Spbm, 1)]);
        cfg.mt_id = 9;
        let tlvs = hello_of(&cfg);
        assert!(tlvs.contains(&Tlv::MultiTopology(vec![MtField::new(9)])));
        let caps: Vec<&MtPortCap> = tlvs
            .iter()
            .filter_map(|t| match t {
                Tlv::MtPortCap(c) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0].mt.mt_id, 0);
        assert!(matches!(
            caps[0].sub_tlvs.as_slice(),
            [PortCapSubTlv::SpbMcid { .. }, PortCapSubTlv::SpbDigest(_)]
        ));
        assert_eq!(caps[1].mt.mt_id, 9);
        assert!(matches!(
            caps[1].sub_tlvs.as_slice(),
            [PortCapSubTlv::SpbBvid(_)]
        ));
        // And it is read from there.
        let got = check_hello(&cfg, &tlvs).expect("an IS-IS adjacency");
        assert_eq!(got.mcids.map(|m| m.0), Some(local_mcid(&cfg)));
        assert_eq!(got.tuples.len(), 1);
        // An MCID in the instance's own MT does not count.
        let mut misplaced = tlvs.clone();
        misplaced.retain(|t| !matches!(t, Tlv::MtPortCap(c) if c.mt.mt_id == 0));
        let Some(Tlv::MtPortCap(c)) = misplaced
            .iter_mut()
            .find(|t| matches!(t, Tlv::MtPortCap(_)))
        else {
            panic!()
        };
        let m = local_mcid(&cfg);
        c.sub_tlvs.insert(
            0,
            PortCapSubTlv::SpbMcid {
                mcid: m,
                aux_mcid: m,
            },
        );
        assert_eq!(check_hello(&cfg, &misplaced).unwrap().mcids, None);
    }

    #[test]
    fn the_isis_adjacency_needs_only_nlpid_c1_and_the_area() {
        let cfg = settings(&[(4051, SpbMode::Spbm, 1), (4052, SpbMode::Spbm, 2)]);
        let good = hello_of(&cfg);
        let spb = check_hello(&cfg, &good).expect("adjacency");
        assert_eq!(spb.mcids, Some((local_mcid(&cfg), local_mcid(&cfg))));

        // An IP-only IS-IS router.
        let mut ip = good.clone();
        ip[1] = Tlv::ProtocolsSupported(vec![0xcc, 0x8e]);
        assert!(check_hello(&cfg, &ip).unwrap_err().contains("NLPID 0xC1"));

        // Another area.
        let mut area = good.clone();
        area[0] = Tlv::AreaAddresses(vec![AreaAddress(vec![0x49, 0, 1])]);
        assert!(check_hello(&cfg, &area).unwrap_err().contains("area"));

        // The same VIDs under another ECT algorithm, one VID fewer, SPBM vs
        // SPBV, no MT-Port-Cap at all: the IS-IS adjacency forms all the same
        // (802.1Q §27.4.1); what the SPB use of the link makes of it is
        // wren_spb::region's to decide, from what check_hello returns.
        for other in [
            settings(&[(4051, SpbMode::Spbm, 1), (4052, SpbMode::Spbm, 3)]),
            settings(&[(4051, SpbMode::Spbm, 1)]),
            settings(&[(4051, SpbMode::Spbm, 1), (4052, SpbMode::Spbv, 2)]),
        ] {
            let theirs = check_hello(&cfg, &hello_of(&other)).expect("adjacency");
            assert_eq!(theirs.tuples, local_bvid_tuples(&other, &UseFlags::new()));
        }
        let bare = check_hello(&cfg, &good[..2]).expect("adjacency");
        assert_eq!(bare, HelloSpb::default());

        // With a Use-Flag set the ECT difference makes the link SPB-down.
        let mut used = local_bvid_tuples(&cfg, &UseFlags::new());
        used[1].use_flag = true;
        let other = settings(&[(4051, SpbMode::Spbm, 1), (4052, SpbMode::Spbm, 3)]);
        let theirs = check_hello(&cfg, &hello_of(&other)).unwrap();
        assert!(check_base_vids(&used, &theirs.tuples).is_err());

        // Whatever SPB-Digest a neighbour sends, or none, the adjacency and
        // the SPB use of the link do not depend on it.
        let mut with_digest = good.clone();
        set_digest(
            &mut with_digest,
            SpbDigest {
                reserved: 7,
                valid: true,
                agreement_number: 2,
                discarded_agreement_number: 1,
                digest: vec![0xa5; 31],
            },
        );
        assert_eq!(check_hello(&cfg, &with_digest), Ok(spb.clone()));
        let mut without = good.clone();
        let Tlv::MtPortCap(cap) = &mut without[2] else {
            panic!("MT-Port-Cap third")
        };
        cap.sub_tlvs
            .retain(|s| !matches!(s, PortCapSubTlv::SpbDigest(_)));
        assert_eq!(check_hello(&cfg, &without), Ok(spb));
    }

    #[test]
    fn a_nonzero_mt_needs_the_multi_topology_tlv() {
        let mut cfg = settings(&[(4051, SpbMode::Spbm, 1)]);
        cfg.mt_id = 9;
        let good = hello_of(&cfg);
        assert!(check_hello(&cfg, &good).is_ok());
        let no_mt: Vec<Tlv> = good
            .iter()
            .filter(|t| !matches!(t, Tlv::MultiTopology(_)))
            .cloned()
            .collect();
        assert!(check_hello(&cfg, &no_mt).unwrap_err().contains("MT 9"));
        // Tuples for another MT do not count.
        let mut zero = cfg.clone();
        zero.mt_id = 0;
        let mut other_mt = hello_of(&zero);
        other_mt.push(Tlv::MultiTopology(vec![MtField::new(9)]));
        assert!(check_hello(&cfg, &other_mt).unwrap().tuples.is_empty());
    }
}
