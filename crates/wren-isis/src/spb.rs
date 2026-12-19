//! IEEE 802.1aq Shortest Path Bridging (SPBM and SPBV) in IS-IS: the sub-TLVs of
//! RFC 6329, wire codec only.
//!
//! RFC 6329 adds no top-level TLVs of its own except MT-Capability (144). Its
//! data rides in three multi-topology containers (RFC 6329 §18):
//!
//! | Container | PDU | SPB sub-TLVs |
//! |---|---|---|
//! | MT-Port-Cap, TLV 143 (RFC 6165) | IIH | SPB-MCID (4), SPB-Digest (5), SPB-B-VID (6) — [`PortCapSubTlv`] |
//! | MT-Capability, TLV 144 | LSP | SPB-Inst (1), SPB-I-OALG (2), SPBM-SI (3), SPBV-ADDR (4) — [`MtCapSubTlv`] |
//! | MT-ISN TLV 222, or Extended IS Reachability TLV 22 | LSP | SPB-Metric (29), SPB-A-OALG (30) — [`IsReachSubTlv`] |
//!
//! An SPB bridge also lists NLPID [`crate::NLPID_SPB`] (`0xC1`) in the Protocols
//! Supported TLV of its IIHs (RFC 6329 §13).
//!
//! A sub-TLV whose type is not one of the above, or whose value does not have
//! the layout its type requires, decodes to the `Unknown` variant of its enum
//! with the value kept verbatim: one bad sub-TLV neither drops the PDU nor
//! changes a byte of it when wren floods it on. Every typed form also keeps the
//! reserved bits it arrived with, for the same reason.
//!
//! Field widths, bit positions and type codes are from RFC 6329 §13-16 and the
//! IANA "IS-IS TLV Codepoints" registry. Where RFC 6329 defers to IEEE 802.1aq
//! (now IEEE 802.1Q clauses 27/28), that is noted on the item.

use crate::mt::{put_sub_tlv, split_sub_tlvs};
use crate::tlv::ExtIsReach;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// The IEEE 802.1 OUI, `00-80-C2`: the top 24 bits of every standard
/// ECT-ALGORITHM (RFC 6329 §12, §13.3).
pub const IEEE_802_1_OUI: u32 = 0x00_80_c2;

/// The highest index of the predefined IEEE ECT-ALGORITHMs. RFC 6329 §13.3 and
/// §14.1 count 17 of them, indexes `0x00..=0x10`; §12 defines the tie-breaking
/// masks of `0x01..=0x10`. What index `0x00` selects is defined in IEEE 802.1Q,
/// not in RFC 6329.
pub const ECT_ALGORITHM_MAX_INDEX: u8 = 0x10;

/// The default ECT-ALGORITHM, `00-80-C2-01` (RFC 6329 §11): lowest Bridge ID wins
/// a tie.
pub const ECT_ALGORITHM_DEFAULT: u32 = ect_algorithm(0x01);

/// The ECT-ALGORITHM value `00-80-C2-<index>` (RFC 6329 §12).
pub const fn ect_algorithm(index: u8) -> u32 {
    (IEEE_802_1_OUI << 8) | index as u32
}

/// The index of `alg` if it is one of the 17 predefined IEEE ECT-ALGORITHMs
/// (`00-80-C2-00` to `00-80-C2-10`), else `None` (an opaque algorithm).
pub fn ect_algorithm_index(alg: u32) -> Option<u8> {
    let index = (alg & 0xff) as u8;
    (alg >> 8 == IEEE_802_1_OUI && index <= ECT_ALGORITHM_MAX_INDEX).then_some(index)
}

/// The SPB-LINK-METRIC value meaning "adjacency up, but SPB parameters are
/// incompatible: carry no SPB traffic" (RFC 6329 §15.1).
pub const SPB_MAX_LINK_METRIC: u32 = 0x00ff_ffff;

/// The length of one MCID (RFC 6329 §13.1): format selector (1), configuration
/// name (32), revision level (2), configuration digest (16).
pub const MCID_LEN: usize = 51;

// Sub-TLV type codes of MT-Port-Cap, TLV 143 (RFC 6329 §13, IANA "IS-IS Sub-TLVs
// for MT-Port-Cap-TLV").

/// SPB-MCID, in MT-Port-Cap (RFC 6329 §13.1).
pub const SUB_SPB_MCID: u8 = 4;
/// SPB-Digest, in MT-Port-Cap (RFC 6329 §13.2).
pub const SUB_SPB_DIGEST: u8 = 5;
/// SPB-B-VID, in MT-Port-Cap (RFC 6329 §13.3). The figure in §13.3 prints
/// "= 68"; the text, the §18 table and the IANA registry all say 6.
pub const SUB_SPB_B_VID: u8 = 6;

// Sub-TLV type codes of MT-Capability, TLV 144 (RFC 6329 §14, §16; IANA "IS-IS
// Sub-TLVs for MT-Capability TLV").

/// SPB-Inst, in MT-Capability (RFC 6329 §14.1).
pub const SUB_SPB_INST: u8 = 1;
/// SPB-I-OALG, in MT-Capability (RFC 6329 §14.1.1).
pub const SUB_SPB_I_OALG: u8 = 2;
/// SPBM-SI, in MT-Capability (RFC 6329 §16.1).
pub const SUB_SPBM_SI: u8 = 3;
/// SPBV-ADDR, in MT-Capability (RFC 6329 §16.2).
pub const SUB_SPBV_ADDR: u8 = 4;

// Sub-TLV type codes of TLV 22 / 222 (RFC 6329 §15; IANA "IS-IS Sub-TLVs for
// TLVs Advertising Neighbor Information").

/// SPB-Metric, in TLV 22 or 222 (RFC 6329 §15.1).
pub const SUB_SPB_METRIC: u8 = 29;
/// SPB-A-OALG, in TLV 22 or 222 (RFC 6329 §15.1.1).
pub const SUB_SPB_A_OALG: u8 = 30;

const VID_MASK: u16 = 0x0fff;
const ISID_MASK: u32 = 0x00ff_ffff;
const SP_SOURCE_ID_MASK: u32 = 0x000f_ffff;

// ---------------------------------------------------------------------------
// MT-Port-Cap (TLV 143) sub-TLVs — IIH
// ---------------------------------------------------------------------------

/// One MCID (RFC 6329 §13.1; the format and digest procedure are IEEE 802.1Q
/// §13.8): it names an SPT Region by its VID-to-control-regime assignment.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Mcid {
    /// The configuration identifier format selector.
    pub format_selector: u8,
    /// The configuration name.
    pub name: [u8; 32],
    /// The revision level.
    pub revision: u16,
    /// The 16-byte HMAC-MD5 configuration digest over the VID allocation table.
    pub digest: [u8; 16],
}

impl Mcid {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.format_selector);
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&self.revision.to_be_bytes());
        out.extend_from_slice(&self.digest);
    }

    /// Read an MCID from exactly [`MCID_LEN`] bytes.
    fn decode(b: &[u8]) -> Self {
        let mut name = [0u8; 32];
        name.copy_from_slice(&b[1..33]);
        let mut digest = [0u8; 16];
        digest.copy_from_slice(&b[35..51]);
        Mcid {
            format_selector: b[0],
            name,
            revision: u16::from_be_bytes([b[33], b[34]]),
            digest,
        }
    }
}

/// The SPB-Digest sub-TLV (RFC 6329 §13.2): agreement state for loop prevention.
/// One byte `Res(3) V(1) A(2) D(2)`, then the Agreement Digest, whose size
/// RFC 6329 leaves to IEEE 802.1aq §28.2 (Wireshark expects 32 bytes).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpbDigest {
    /// The three reserved high bits, as received.
    pub reserved: u8,
    /// V: the agreed digest is valid.
    pub valid: bool,
    /// A: the Agreement Number, `0..=3`.
    pub agreement_number: u8,
    /// D: the Discarded Agreement Number, `0..=3`.
    pub discarded_agreement_number: u8,
    /// The Agreement Digest.
    pub digest: Vec<u8>,
}

/// One ECT-VID tuple of the SPB-B-VID sub-TLV (RFC 6329 §13.3), 6 bytes:
/// ECT-ALGORITHM (32 bits), then `Base VID(12) U(1) M(1) RES(2)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BvidTuple {
    /// The ECT-ALGORITHM (OUI in the top 24 bits, index in the low 8).
    pub ect_algorithm: u32,
    /// The Base VID of the SPT Set (12 bits).
    pub base_vid: u16,
    /// U (Use-Flag): this bridge, or any bridge in the LSDB, uses this tuple.
    pub use_flag: bool,
    /// M: the Base VID runs SPBM (`true`) or SPBV (`false`).
    pub spbm: bool,
    /// The two reserved low bits, as received.
    pub reserved: u8,
}

/// A sub-TLV of the MT-Port-Cap TLV (143) in an IIH.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PortCapSubTlv {
    /// SPB-MCID (type 4, RFC 6329 §13.1): exactly 102 bytes, the MCID and the
    /// Aux MCID.
    SpbMcid {
        /// The region's MCID.
        mcid: Mcid,
        /// The auxiliary MCID used while migrating VID allocations.
        aux_mcid: Mcid,
    },
    /// SPB-Digest (type 5, RFC 6329 §13.2).
    SpbDigest(SpbDigest),
    /// SPB-B-VID (type 6, RFC 6329 §13.3): the ECT-ALGORITHM to Base VID
    /// mappings in use.
    SpbBvid(Vec<BvidTuple>),
    /// A sub-TLV of another type (e.g. TRILL's, RFC 7176) or a malformed SPB
    /// one, kept verbatim.
    Unknown { typ: u8, value: Vec<u8> },
}

impl PortCapSubTlv {
    /// The sub-TLV type code.
    pub fn type_code(&self) -> u8 {
        match self {
            PortCapSubTlv::SpbMcid { .. } => SUB_SPB_MCID,
            PortCapSubTlv::SpbDigest(_) => SUB_SPB_DIGEST,
            PortCapSubTlv::SpbBvid(_) => SUB_SPB_B_VID,
            PortCapSubTlv::Unknown { typ, .. } => *typ,
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let mut v = Vec::new();
        match self {
            PortCapSubTlv::SpbMcid { mcid, aux_mcid } => {
                mcid.encode(&mut v);
                aux_mcid.encode(&mut v);
            }
            PortCapSubTlv::SpbDigest(d) => {
                v.push(
                    ((d.reserved & 0x07) << 5)
                        | (u8::from(d.valid) << 4)
                        | ((d.agreement_number & 0x03) << 2)
                        | (d.discarded_agreement_number & 0x03),
                );
                v.extend_from_slice(&d.digest);
            }
            PortCapSubTlv::SpbBvid(tuples) => {
                for t in tuples {
                    v.extend_from_slice(&t.ect_algorithm.to_be_bytes());
                    let w = ((t.base_vid & VID_MASK) << 4)
                        | (u16::from(t.use_flag) << 3)
                        | (u16::from(t.spbm) << 2)
                        | u16::from(t.reserved & 0x03);
                    v.extend_from_slice(&w.to_be_bytes());
                }
            }
            PortCapSubTlv::Unknown { value, .. } => v.extend_from_slice(value),
        }
        put_sub_tlv(out, self.type_code(), &v);
    }

    /// Decode one sub-TLV value; never fails (a malformed SPB value is kept as
    /// [`PortCapSubTlv::Unknown`]).
    pub(crate) fn decode(typ: u8, v: &[u8]) -> Self {
        let typed = match typ {
            SUB_SPB_MCID if v.len() == 2 * MCID_LEN => Some(PortCapSubTlv::SpbMcid {
                mcid: Mcid::decode(&v[..MCID_LEN]),
                aux_mcid: Mcid::decode(&v[MCID_LEN..]),
            }),
            SUB_SPB_DIGEST if !v.is_empty() => Some(PortCapSubTlv::SpbDigest(SpbDigest {
                reserved: v[0] >> 5,
                valid: v[0] & 0x10 != 0,
                agreement_number: (v[0] >> 2) & 0x03,
                discarded_agreement_number: v[0] & 0x03,
                digest: v[1..].to_vec(),
            })),
            SUB_SPB_B_VID if v.len() % 6 == 0 => Some(PortCapSubTlv::SpbBvid(
                v.chunks_exact(6)
                    .map(|c| {
                        let w = u16::from_be_bytes([c[4], c[5]]);
                        BvidTuple {
                            ect_algorithm: u32::from_be_bytes([c[0], c[1], c[2], c[3]]),
                            base_vid: w >> 4,
                            use_flag: w & 0x8 != 0,
                            spbm: w & 0x4 != 0,
                            reserved: (w & 0x3) as u8,
                        }
                    })
                    .collect(),
            )),
            _ => None,
        };
        typed.unwrap_or_else(|| PortCapSubTlv::Unknown {
            typ,
            value: v.to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// MT-Capability (TLV 144) sub-TLVs — LSP
// ---------------------------------------------------------------------------

/// One VLAN-ID tuple of the SPB-Inst sub-TLV (RFC 6329 §14.1), 8 bytes:
/// `U M A Res(5)`, ECT-ALGORITHM (32 bits), `Base VID(12) SPVID(12)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct VlanIdTuple {
    /// U: this bridge uses this ECT-ALGORITHM for I-SIDs it sources or sinks.
    pub use_flag: bool,
    /// M: SPBM (`true`) or SPBV (`false`).
    pub spbm: bool,
    /// A: the SPVID is auto-allocated (SPBV).
    pub auto_spvid: bool,
    /// The five reserved low bits of the flags byte, as received.
    pub reserved: u8,
    /// The ECT-ALGORITHM.
    pub ect_algorithm: u32,
    /// The Base VID (12 bits).
    pub base_vid: u16,
    /// The SPVID (12 bits); 0 for SPBM, and 0 while an SPBV bridge is still
    /// auto-allocating.
    pub spvid: u16,
}

/// The SPB-Inst sub-TLV (RFC 6329 §14.1): this node's SPB instance parameters.
/// Carried in the MT-Capability TLV of LSP fragment zero.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpbInstance {
    /// The CIST Root Identifier (8 bytes), imported from a spanning tree at the
    /// region boundary.
    pub cist_root_id: [u8; 8],
    /// The CIST External Root Path Cost.
    pub cist_external_root_path_cost: u32,
    /// The Bridge Priority: with the 6-byte System ID it forms the 8-byte Bridge
    /// Identifier the ECT tie-breakers work on (RFC 6329 §11).
    pub bridge_priority: u16,
    /// The 11 reserved bits in front of V, as received.
    pub reserved: u16,
    /// V: the SPSourceID was auto-allocated (SPBM).
    pub auto_sp_source_id: bool,
    /// The 20-bit SPSourceID used to form this node's multicast DAs.
    pub sp_source_id: u32,
    /// The VLAN-ID tuples; "Num of Trees" on the wire is their count. RFC 6329
    /// says at least the `00-80-C2-01` tuple MUST be present; the codec does not
    /// enforce that.
    pub trees: Vec<VlanIdTuple>,
}

/// Length of the fixed part of SPB-Inst: CIST root (8), cost (4), priority (2),
/// `R V SPSourceID` (4), Num of Trees (1).
const SPB_INST_FIXED_LEN: usize = 19;
const VLAN_ID_TUPLE_LEN: usize = 8;

/// An opaque ECT-ALGORITHM sub-TLV: SPB-I-OALG (type 2 in TLV 144, RFC 6329
/// §14.1.1) or SPB-A-OALG (type 30 in TLV 22/222, §15.1.1). Four bytes of
/// ECT-ALGORITHM, then opaque parameters.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OpaqueEctAlgorithm {
    /// The ECT-ALGORITHM the parameters are for.
    pub ect_algorithm: u32,
    /// The algorithm's parameters, uninterpreted.
    pub info: Vec<u8>,
}

impl OpaqueEctAlgorithm {
    fn encode(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.ect_algorithm.to_be_bytes());
        v.extend_from_slice(&self.info);
    }

    fn decode(v: &[u8]) -> Option<Self> {
        let alg = v.get(..4)?;
        Some(OpaqueEctAlgorithm {
            ect_algorithm: u32::from_be_bytes([alg[0], alg[1], alg[2], alg[3]]),
            info: v[4..].to_vec(),
        })
    }
}

/// One I-SID entry of the SPBM-SI sub-TLV (RFC 6329 §16.1), 4 bytes:
/// `T R Reserved(6)`, I-SID (24 bits).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct IsidEntry {
    /// T: this node transmits on the I-SID.
    pub transmit: bool,
    /// R: this node receives on the I-SID.
    pub receive: bool,
    /// The six reserved bits, as received.
    pub reserved: u8,
    /// The 24-bit I-SID (service instance identifier).
    pub isid: u32,
}

/// The SPBM-SI sub-TLV (RFC 6329 §16.1): a B-MAC of this node, its Base VID and
/// the I-SIDs it is a member of. Repeated for more B-MACs or more I-SIDs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpbmServiceId {
    /// The unicast B-MAC address (normally the System ID).
    pub b_mac: [u8; 6],
    /// The four reserved bits in front of the Base VID, as received.
    pub reserved: u8,
    /// The Base VID (12 bits) linking the B-MAC to an SPT Set.
    pub base_vid: u16,
    /// The I-SID memberships, possibly none.
    pub isids: Vec<IsidEntry>,
}

/// One group MAC entry of the SPBV-ADDR sub-TLV (RFC 6329 §16.2), 7 bytes:
/// `T R Reserved(6)`, MAC (48 bits).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SpbvMac {
    /// T: transmit allowed.
    pub transmit: bool,
    /// R: receive allowed.
    pub receive: bool,
    /// The six reserved bits, as received.
    pub reserved: u8,
    /// The MAC address.
    pub mac: [u8; 6],
}

/// The SPBV-ADDR sub-TLV (RFC 6329 §16.2): `R R SR(2) SPVID(12)`, then 7-byte
/// MAC entries.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpbvAddr {
    /// The two reserved high bits, as received.
    pub reserved: u8,
    /// SR: 0 not declared, 1 Forward All Groups, 2 Forward All Unregistered
    /// Groups.
    pub sr: u8,
    /// The SPVID (12 bits); 0 if not allocated.
    pub spvid: u16,
    /// The MAC entries.
    pub macs: Vec<SpbvMac>,
}

/// A sub-TLV of the MT-Capability TLV (144) in an LSP.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum MtCapSubTlv {
    /// SPB-Inst (type 1, RFC 6329 §14.1).
    SpbInstance(SpbInstance),
    /// SPB-I-OALG (type 2, RFC 6329 §14.1.1).
    SpbInstanceOpaqueAlg(OpaqueEctAlgorithm),
    /// SPBM-SI (type 3, RFC 6329 §16.1).
    SpbmServiceId(SpbmServiceId),
    /// SPBV-ADDR (type 4, RFC 6329 §16.2).
    SpbvAddr(SpbvAddr),
    /// A sub-TLV of another type (TRILL's, RFC 7176, share this TLV) or a
    /// malformed SPB one, kept verbatim.
    Unknown { typ: u8, value: Vec<u8> },
}

impl MtCapSubTlv {
    /// The sub-TLV type code.
    pub fn type_code(&self) -> u8 {
        match self {
            MtCapSubTlv::SpbInstance(_) => SUB_SPB_INST,
            MtCapSubTlv::SpbInstanceOpaqueAlg(_) => SUB_SPB_I_OALG,
            MtCapSubTlv::SpbmServiceId(_) => SUB_SPBM_SI,
            MtCapSubTlv::SpbvAddr(_) => SUB_SPBV_ADDR,
            MtCapSubTlv::Unknown { typ, .. } => *typ,
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        let mut v = Vec::new();
        match self {
            MtCapSubTlv::SpbInstance(i) => encode_spb_instance(i, &mut v),
            MtCapSubTlv::SpbInstanceOpaqueAlg(o) => o.encode(&mut v),
            MtCapSubTlv::SpbmServiceId(s) => {
                v.extend_from_slice(&s.b_mac);
                let w = (u16::from(s.reserved & 0x0f) << 12) | (s.base_vid & VID_MASK);
                v.extend_from_slice(&w.to_be_bytes());
                for e in &s.isids {
                    v.push(tr_byte(e.transmit, e.receive, e.reserved));
                    put_u24(&mut v, e.isid & ISID_MASK);
                }
            }
            MtCapSubTlv::SpbvAddr(a) => {
                let w = (u16::from(a.reserved & 0x03) << 14)
                    | (u16::from(a.sr & 0x03) << 12)
                    | (a.spvid & VID_MASK);
                v.extend_from_slice(&w.to_be_bytes());
                for m in &a.macs {
                    v.push(tr_byte(m.transmit, m.receive, m.reserved));
                    v.extend_from_slice(&m.mac);
                }
            }
            MtCapSubTlv::Unknown { value, .. } => v.extend_from_slice(value),
        }
        put_sub_tlv(out, self.type_code(), &v);
    }

    /// Decode one sub-TLV value; never fails (a malformed SPB value is kept as
    /// [`MtCapSubTlv::Unknown`]).
    pub(crate) fn decode(typ: u8, v: &[u8]) -> Self {
        let typed = match typ {
            SUB_SPB_INST => decode_spb_instance(v).map(MtCapSubTlv::SpbInstance),
            SUB_SPB_I_OALG => OpaqueEctAlgorithm::decode(v).map(MtCapSubTlv::SpbInstanceOpaqueAlg),
            SUB_SPBM_SI => decode_spbm_si(v).map(MtCapSubTlv::SpbmServiceId),
            SUB_SPBV_ADDR => decode_spbv_addr(v).map(MtCapSubTlv::SpbvAddr),
            _ => None,
        };
        typed.unwrap_or_else(|| MtCapSubTlv::Unknown {
            typ,
            value: v.to_vec(),
        })
    }
}

fn encode_spb_instance(i: &SpbInstance, v: &mut Vec<u8>) {
    v.extend_from_slice(&i.cist_root_id);
    v.extend_from_slice(&i.cist_external_root_path_cost.to_be_bytes());
    v.extend_from_slice(&i.bridge_priority.to_be_bytes());
    let w = (u32::from(i.reserved & 0x07ff) << 21)
        | (u32::from(i.auto_sp_source_id) << 20)
        | (i.sp_source_id & SP_SOURCE_ID_MASK);
    v.extend_from_slice(&w.to_be_bytes());
    // More than 29 tuples cannot fit a sub-TLV anyway; the count saturates and
    // the value is cut at 255 bytes by `put_sub_tlv`.
    v.push(i.trees.len().min(u8::MAX as usize) as u8);
    for t in &i.trees {
        let flags = (u8::from(t.use_flag) << 7)
            | (u8::from(t.spbm) << 6)
            | (u8::from(t.auto_spvid) << 5)
            | (t.reserved & 0x1f);
        v.push(flags);
        v.extend_from_slice(&t.ect_algorithm.to_be_bytes());
        put_u24(
            v,
            (u32::from(t.base_vid & VID_MASK) << 12) | u32::from(t.spvid & VID_MASK),
        );
    }
}

/// SPB-Inst: the fixed 19 bytes, then exactly "Num of Trees" 8-byte tuples.
fn decode_spb_instance(v: &[u8]) -> Option<SpbInstance> {
    let fixed = v.get(..SPB_INST_FIXED_LEN)?;
    let num_trees = fixed[18] as usize;
    let tuples = &v[SPB_INST_FIXED_LEN..];
    if tuples.len() != num_trees * VLAN_ID_TUPLE_LEN {
        return None;
    }
    let mut cist_root_id = [0u8; 8];
    cist_root_id.copy_from_slice(&fixed[..8]);
    let w = u32::from_be_bytes([fixed[14], fixed[15], fixed[16], fixed[17]]);
    let trees = tuples
        .chunks_exact(VLAN_ID_TUPLE_LEN)
        .map(|c| {
            let vids = get_u24(&c[5..8]);
            VlanIdTuple {
                use_flag: c[0] & 0x80 != 0,
                spbm: c[0] & 0x40 != 0,
                auto_spvid: c[0] & 0x20 != 0,
                reserved: c[0] & 0x1f,
                ect_algorithm: u32::from_be_bytes([c[1], c[2], c[3], c[4]]),
                base_vid: (vids >> 12) as u16,
                spvid: (vids & 0x0fff) as u16,
            }
        })
        .collect();
    Some(SpbInstance {
        cist_root_id,
        cist_external_root_path_cost: u32::from_be_bytes([
            fixed[8], fixed[9], fixed[10], fixed[11],
        ]),
        bridge_priority: u16::from_be_bytes([fixed[12], fixed[13]]),
        reserved: (w >> 21) as u16,
        auto_sp_source_id: w & 0x0010_0000 != 0,
        sp_source_id: w & SP_SOURCE_ID_MASK,
        trees,
    })
}

/// SPBM-SI: B-MAC (6), `Res(4) Base VID(12)`, then 4-byte I-SID entries.
fn decode_spbm_si(v: &[u8]) -> Option<SpbmServiceId> {
    let fixed = v.get(..8)?;
    let entries = &v[8..];
    if entries.len() % 4 != 0 {
        return None;
    }
    let mut b_mac = [0u8; 6];
    b_mac.copy_from_slice(&fixed[..6]);
    let w = u16::from_be_bytes([fixed[6], fixed[7]]);
    let isids = entries
        .chunks_exact(4)
        .map(|c| {
            let (transmit, receive, reserved) = split_tr_byte(c[0]);
            IsidEntry {
                transmit,
                receive,
                reserved,
                isid: get_u24(&c[1..4]),
            }
        })
        .collect();
    Some(SpbmServiceId {
        b_mac,
        reserved: (w >> 12) as u8,
        base_vid: w & VID_MASK,
        isids,
    })
}

/// SPBV-ADDR: `R R SR(2) SPVID(12)`, then 7-byte MAC entries ("(Length - 2)/7").
fn decode_spbv_addr(v: &[u8]) -> Option<SpbvAddr> {
    let head = v.get(..2)?;
    let entries = &v[2..];
    if entries.len() % 7 != 0 {
        return None;
    }
    let w = u16::from_be_bytes([head[0], head[1]]);
    let macs = entries
        .chunks_exact(7)
        .map(|c| {
            let (transmit, receive, reserved) = split_tr_byte(c[0]);
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&c[1..7]);
            SpbvMac {
                transmit,
                receive,
                reserved,
                mac,
            }
        })
        .collect();
    Some(SpbvAddr {
        reserved: (w >> 14) as u8,
        sr: ((w >> 12) & 0x03) as u8,
        spvid: w & VID_MASK,
        macs,
    })
}

// ---------------------------------------------------------------------------
// Extended IS Reachability (TLV 22) / MT-ISN (TLV 222) sub-TLVs
// ---------------------------------------------------------------------------

/// The SPB-Metric sub-TLV (type 29, RFC 6329 §15.1), exactly 6 bytes:
/// SPB-LINK-METRIC (24 bits), Num of Ports (8), Port Identifier (16). Without
/// it an adjacency carries no SPB traffic for the topology.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct SpbLinkMetric {
    /// The 24-bit SPB link metric; [`SPB_MAX_LINK_METRIC`] means "do not use".
    pub metric: u32,
    /// The number of ports associated with the link.
    pub num_ports: u8,
    /// The IEEE port identifier used to build a spanning tree on the link.
    pub port_id: u16,
}

/// A sub-TLV of an Extended IS Reachability entry (TLV 22 or 222). Only the
/// RFC 6329 ones are typed; everything else (TE, adjacency SIDs, …) is kept
/// verbatim.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum IsReachSubTlv {
    /// SPB-Metric (type 29, RFC 6329 §15.1).
    SpbMetric(SpbLinkMetric),
    /// SPB-A-OALG (type 30, RFC 6329 §15.1.1).
    SpbAdjOpaqueAlg(OpaqueEctAlgorithm),
    /// Any other sub-TLV, or a malformed SPB one, kept verbatim.
    Unknown { typ: u8, value: Vec<u8> },
}

impl IsReachSubTlv {
    /// The sub-TLV type code.
    pub fn type_code(&self) -> u8 {
        match self {
            IsReachSubTlv::SpbMetric(_) => SUB_SPB_METRIC,
            IsReachSubTlv::SpbAdjOpaqueAlg(_) => SUB_SPB_A_OALG,
            IsReachSubTlv::Unknown { typ, .. } => *typ,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let mut v = Vec::new();
        match self {
            IsReachSubTlv::SpbMetric(m) => {
                put_u24(&mut v, m.metric & SPB_MAX_LINK_METRIC);
                v.push(m.num_ports);
                v.extend_from_slice(&m.port_id.to_be_bytes());
            }
            IsReachSubTlv::SpbAdjOpaqueAlg(o) => o.encode(&mut v),
            IsReachSubTlv::Unknown { value, .. } => v.extend_from_slice(value),
        }
        put_sub_tlv(out, self.type_code(), &v);
    }

    fn decode(typ: u8, v: &[u8]) -> Self {
        let typed = match typ {
            SUB_SPB_METRIC if v.len() == 6 => Some(IsReachSubTlv::SpbMetric(SpbLinkMetric {
                metric: get_u24(&v[..3]),
                num_ports: v[3],
                port_id: u16::from_be_bytes([v[4], v[5]]),
            })),
            SUB_SPB_A_OALG => OpaqueEctAlgorithm::decode(v).map(IsReachSubTlv::SpbAdjOpaqueAlg),
            _ => None,
        };
        typed.unwrap_or_else(|| IsReachSubTlv::Unknown {
            typ,
            value: v.to_vec(),
        })
    }
}

/// Serialize a list of IS-reachability sub-TLVs into the raw block that goes
/// in [`ExtIsReach::sub_tlvs`].
pub fn encode_is_reach_sub_tlvs(subs: &[IsReachSubTlv]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in subs {
        s.encode(&mut out);
    }
    out
}

/// Parse a raw IS-reachability sub-TLV block. `None` if the framing is broken
/// (a length runs past the block); a well-framed but malformed SPB sub-TLV comes
/// back as [`IsReachSubTlv::Unknown`].
pub fn decode_is_reach_sub_tlvs(block: &[u8]) -> Option<Vec<IsReachSubTlv>> {
    Some(
        split_sub_tlvs(block)?
            .into_iter()
            .map(|(typ, v)| IsReachSubTlv::decode(typ, v))
            .collect(),
    )
}

impl ExtIsReach {
    /// This entry's sub-TLVs, typed (see [`decode_is_reach_sub_tlvs`]).
    pub fn typed_sub_tlvs(&self) -> Option<Vec<IsReachSubTlv>> {
        decode_is_reach_sub_tlvs(&self.sub_tlvs)
    }

    /// The SPB-Metric sub-TLV, if the entry carries a well-formed one (the
    /// first, if several).
    pub fn spb_link_metric(&self) -> Option<SpbLinkMetric> {
        self.typed_sub_tlvs()?.into_iter().find_map(|s| match s {
            IsReachSubTlv::SpbMetric(m) => Some(m),
            _ => None,
        })
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The `T R Reserved(6)` byte of SPBM-SI and SPBV-ADDR entries.
fn tr_byte(transmit: bool, receive: bool, reserved: u8) -> u8 {
    (u8::from(transmit) << 7) | (u8::from(receive) << 6) | (reserved & 0x3f)
}

fn split_tr_byte(b: u8) -> (bool, bool, u8) {
    (b & 0x80 != 0, b & 0x40 != 0, b & 0x3f)
}

fn put_u24(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes()[1..]);
}

/// Read a big-endian 24-bit value from the first three bytes of `b`.
fn get_u24(b: &[u8]) -> u32 {
    (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2])
}

#[cfg(test)]
#[path = "spb_tests.rs"]
mod tests;
