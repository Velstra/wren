//! What this bridge says about itself in its SPB LSPs (RFC 6329 §14-16), cut
//! into TLVs and LSP fragments that fit.
//!
//! Fragment zero leads with Area Addresses, Protocols Supported (NLPID `0xC1`),
//! the Multi-Topology TLV (MT ID other than 0) and the MT-Capability TLV with
//! SPB-Inst, which RFC 6329 §14.1 requires in fragment zero. Then follow, in
//! as many TLVs and fragments as they need:
//!
//! * one IS-reachability entry per up adjacency with an SPB-Metric sub-TLV
//!   (§15.1): Extended IS Reachability (22) for MT 0, MT IS Reachability (222)
//!   for any other MT ID (RFC 5120 §7.2 ignores a 222 for MT 0);
//! * SPBM-SI sub-TLVs (§16.1), one B-MAC (the System ID) and Base VID each,
//!   at most [`MAX_ISIDS_PER_SI`] I-SIDs per sub-TLV — "repeated with the same
//!   B-MAC but with different I-SID values" when there are more;
//! * SPBV-ADDR sub-TLVs (§16.2), at most [`MAX_MACS_PER_ADDR`] MACs each.
//!
//! The service sub-TLVs are packed into MT-Capability TLVs of at most 255
//! bytes (§14: "there can be multiple MT-Capability TLVs"), and TLVs into
//! fragments of at most [`LSP_MAX_LEN`] bytes. Nothing is ever cut: the codec
//! below truncates a value over 255 bytes, so every split happens here.

use wren_config::spb::{SpbAuth, SpbMode, SpbSettings};
use wren_isis::mt::{MtCap, MtField, MtIsReach};
use wren_isis::spb::{
    ect_algorithm, encode_is_reach_sub_tlvs, IsReachSubTlv, IsidEntry, MtCapSubTlv, SpbInstance,
    SpbLinkMetric, SpbmServiceId, SpbvAddr, SpbvMac, VlanIdTuple,
};
use wren_isis::tlv::{ExtIsReach, Tlv};
use wren_isis::{AreaAddress, SystemId, NLPID_SPB};

/// The largest LSP this bridge originates (ISO 10589 originatingLSPBufferSize
/// default, an untagged 1500-byte frame less the 802.2 LLC header and margin).
pub(crate) const LSP_MAX_LEN: usize = 1492;
/// An LSP's fixed header: common header (8) + PDU length, lifetime, LSP ID,
/// sequence number, checksum and flags (19).
const LSP_HEADER_LEN: usize = 27;
/// The largest TLV value.
const TLV_MAX: usize = u8::MAX as usize;
/// The largest value of a sub-TLV that must fit, alone, in one MT-Capability
/// TLV: 255 less the MT field (2) and the sub-TLV's own type and length (2).
const MTCAP_SUB_MAX: usize = TLV_MAX - 4;
/// I-SIDs per SPBM-SI sub-TLV: B-MAC and Base VID (8), then 4 bytes each.
pub(crate) const MAX_ISIDS_PER_SI: usize = (MTCAP_SUB_MAX - 8) / 4;
/// MACs per SPBV-ADDR sub-TLV: SPVID word (2), then 7 bytes each.
pub(crate) const MAX_MACS_PER_ADDR: usize = (MTCAP_SUB_MAX - 2) / 7;
/// LSP fragment numbers are one byte.
const MAX_FRAGMENTS: usize = 256;

/// One up SPB adjacency as it goes into the LSP.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct AdjAdvert {
    pub neighbor: SystemId,
    /// The SPB-LINK-METRIC of the port, or `2^24 - 1` while the link is SPB
    /// operationally down (IEEE 802.1Q-2022 §28.2 b).
    pub metric: u32,
    /// The IEEE port identifier of the port.
    pub port_id: u16,
}

/// The encoded length of a TLV (type and length bytes included).
fn tlv_len(t: &Tlv) -> usize {
    let mut v = Vec::new();
    t.encode(&mut v);
    v.len()
}

/// The encoded length of an MT-Capability sub-TLV.
fn mtcap_sub_len(s: &MtCapSubTlv) -> usize {
    tlv_len(&Tlv::MtCapability(MtCap {
        mt: MtField::new(0),
        sub_tlvs: vec![s.clone()],
    })) - 4
}

/// The SPB-Inst sub-TLV: CIST root = this bridge's own Bridge ID and cost 0
/// (no spanning tree outside the region is imported), the SPSourceID with the
/// V bit when auto-allocated, and one VLAN-ID tuple per configured VID with
/// the A bit on an auto-allocated SPVID (0 until allocated). U is set on an SPBM B-VID with a local
/// service and on every SPBV Base VID.
pub(crate) fn spb_instance(cfg: &SpbSettings) -> SpbInstance {
    let mut cist_root_id = [0u8; 8];
    cist_root_id[..2].copy_from_slice(&cfg.bridge_priority.to_be_bytes());
    cist_root_id[2..].copy_from_slice(&cfg.system_id);
    SpbInstance {
        cist_root_id,
        cist_external_root_path_cost: 0,
        bridge_priority: cfg.bridge_priority,
        reserved: 0,
        auto_sp_source_id: cfg.sp_source_id_auto,
        sp_source_id: cfg.sp_source_id,
        trees: cfg
            .bvids
            .iter()
            .map(|b| VlanIdTuple {
                use_flag: match b.mode {
                    SpbMode::Spbm => cfg.services.iter().any(|s| s.bvid == b.vid),
                    SpbMode::Spbv => true,
                },
                spbm: b.mode == SpbMode::Spbm,
                auto_spvid: b.spvid_auto,
                reserved: 0,
                ect_algorithm: ect_algorithm(b.ect),
                base_vid: b.vid,
                spvid: b.spvid.unwrap_or(0),
            })
            .collect(),
    }
}

/// The SPBM-SI and SPBV-ADDR sub-TLVs, each within the 255-byte limit.
fn service_sub_tlvs(cfg: &SpbSettings) -> Vec<MtCapSubTlv> {
    let mut out = Vec::new();
    for b in cfg.bvids.iter().filter(|b| b.mode == SpbMode::Spbm) {
        let isids: Vec<IsidEntry> = cfg
            .services
            .iter()
            .filter(|s| s.bvid == b.vid)
            .map(|s| IsidEntry {
                transmit: s.transmit,
                receive: s.receive,
                reserved: 0,
                isid: s.isid,
            })
            .collect();
        for chunk in isids.chunks(MAX_ISIDS_PER_SI) {
            out.push(MtCapSubTlv::SpbmServiceId(SpbmServiceId {
                b_mac: cfg.system_id,
                reserved: 0,
                base_vid: b.vid,
                isids: chunk.to_vec(),
            }));
        }
    }
    // An auto SPVID not allocated yet has no SPBV-ADDR: under SPVID 0 no
    // bridge could tie it to the Base VID.
    for b in cfg
        .bvids
        .iter()
        .filter(|b| b.mode == SpbMode::Spbv && b.spvid.is_some())
    {
        let macs: Vec<SpbvMac> = cfg
            .spbv_macs
            .iter()
            .filter(|m| m.vid == b.vid)
            .map(|m| SpbvMac {
                transmit: m.transmit,
                receive: m.receive,
                reserved: 0,
                mac: m.mac,
            })
            .collect();
        for chunk in macs.chunks(MAX_MACS_PER_ADDR) {
            out.push(MtCapSubTlv::SpbvAddr(SpbvAddr {
                reserved: 0,
                sr: 0,
                spvid: b.spvid.unwrap_or(0),
                macs: chunk.to_vec(),
            }));
        }
    }
    out
}

/// Pack sub-TLVs into MT-Capability TLVs of at most 255 bytes of value.
fn mtcap_tlvs(mt_id: u16, subs: Vec<MtCapSubTlv>) -> Vec<Tlv> {
    let mut out = Vec::new();
    let mut cur: Vec<MtCapSubTlv> = Vec::new();
    let mut used = 2; // the MT field
    for s in subs {
        let len = mtcap_sub_len(&s);
        if used + len > TLV_MAX && !cur.is_empty() {
            out.push(Tlv::MtCapability(MtCap {
                mt: MtField::new(mt_id),
                sub_tlvs: std::mem::take(&mut cur),
            }));
            used = 2;
        }
        used += len;
        cur.push(s);
    }
    if !cur.is_empty() {
        out.push(Tlv::MtCapability(MtCap {
            mt: MtField::new(mt_id),
            sub_tlvs: cur,
        }));
    }
    out
}

/// The IS-reachability TLVs for the up adjacencies, each within 255 bytes.
fn reach_tlvs(mt_id: u16, adjs: &[AdjAdvert]) -> Vec<Tlv> {
    let entries: Vec<ExtIsReach> = adjs
        .iter()
        .map(|a| {
            let mut neighbor_id = [0u8; 7];
            neighbor_id[..6].copy_from_slice(&a.neighbor.0);
            ExtIsReach {
                neighbor_id,
                // The wide metric is not used by SPB; the same cost keeps an
                // IS-IS-only reader of this LSP consistent.
                metric: a.metric,
                sub_tlvs: encode_is_reach_sub_tlvs(&[IsReachSubTlv::SpbMetric(SpbLinkMetric {
                    metric: a.metric,
                    num_ports: 1,
                    port_id: a.port_id,
                })]),
            }
        })
        .collect();
    // 7 (neighbour) + 3 (metric) + 1 (sub-TLV length) + the sub-TLVs.
    let entry_len = |e: &ExtIsReach| 11 + e.sub_tlvs.len();
    let room = if mt_id == 0 { TLV_MAX } else { TLV_MAX - 2 };
    let mut out = Vec::new();
    let mut cur: Vec<ExtIsReach> = Vec::new();
    let mut used = 0;
    let flush = |cur: Vec<ExtIsReach>, out: &mut Vec<Tlv>| {
        out.push(if mt_id == 0 {
            Tlv::ExtendedIsReachability(cur)
        } else {
            Tlv::MtIsReachability(MtIsReach {
                mt: MtField::new(mt_id),
                reaches: cur,
            })
        });
    };
    for e in entries {
        let len = entry_len(&e);
        if used + len > room && !cur.is_empty() {
            flush(std::mem::take(&mut cur), &mut out);
            used = 0;
        }
        used += len;
        cur.push(e);
    }
    if !cur.is_empty() {
        flush(cur, &mut out);
    }
    out
}

/// The encoded length of the Authentication TLV every PDU carries under
/// `cfg.auth` (0 without authentication): type, length, auth type, then the
/// password, the HMAC-MD5 digest, or the RFC 5310 Key ID and SHA-256 digest.
pub(crate) fn auth_tlv_len(cfg: &SpbSettings) -> usize {
    match &cfg.auth {
        None => 0,
        Some(SpbAuth::Text(pw)) => 3 + pw.len(),
        Some(SpbAuth::HmacMd5(_)) => 3 + 16,
        Some(SpbAuth::HmacSha256 { .. }) => 3 + 2 + 32,
    }
}

/// This bridge's LSP fragments: the TLVs of fragment 0, 1, … in order. Fails
/// only if the content needs more than 256 fragments.
pub(crate) fn lsp_fragments(
    cfg: &SpbSettings,
    adjs: &[AdjAdvert],
) -> Result<Vec<Vec<Tlv>>, String> {
    let mut head = vec![
        Tlv::AreaAddresses(vec![AreaAddress(cfg.area.clone())]),
        Tlv::ProtocolsSupported(vec![NLPID_SPB]),
    ];
    if cfg.mt_id != 0 {
        head.push(Tlv::MultiTopology(vec![MtField::new(cfg.mt_id)]));
    }
    head.push(Tlv::MtCapability(MtCap {
        mt: MtField::new(cfg.mt_id),
        sub_tlvs: vec![MtCapSubTlv::SpbInstance(spb_instance(cfg))],
    }));
    // Services before the adjacencies: the services change only with the
    // configuration, the adjacencies with every link event, and packed in this
    // order an adjacency change re-originates the last fragment(s) only.
    let mut rest = mtcap_tlvs(cfg.mt_id, service_sub_tlvs(cfg));
    rest.extend(reach_tlvs(cfg.mt_id, adjs));

    let room = LSP_MAX_LEN - LSP_HEADER_LEN - auth_tlv_len(cfg);
    let mut frags: Vec<Vec<Tlv>> = vec![head];
    let mut used: usize = frags[0].iter().map(tlv_len).sum();
    for t in rest {
        let len = tlv_len(&t);
        if used + len > room {
            frags.push(Vec::new());
            used = 0;
        }
        used += len;
        frags.last_mut().expect("never empty").push(t);
    }
    if frags.len() > MAX_FRAGMENTS {
        return Err(format!(
            "the SPB services need {} LSP fragments; at most {MAX_FRAGMENTS} exist",
            frags.len()
        ));
    }
    Ok(frags)
}

#[cfg(test)]
#[path = "originate_tests.rs"]
mod tests;
