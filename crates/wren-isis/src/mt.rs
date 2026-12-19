//! Multi-topology framing: the 2-byte MT field shared by the MT TLVs, the
//! Multi-Topology TLV (229) and MT IS Reachability TLV (222) of RFC 5120, the
//! MT-Port-Cap TLV (143) of RFC 6165 and the MT-Capability TLV (144) of RFC 6329.
//!
//! The SPB sub-TLVs these containers carry live in [`crate::spb`].
//!
//! Every type here keeps the reserved bits it was decoded with, and the TLV
//! decoder in [`crate::tlv`] only accepts a typed form whose re-encoding is
//! byte-identical to what arrived (otherwise the TLV stays
//! [`Tlv::Unknown`](crate::tlv::Tlv::Unknown)). wren re-encodes the LSPs it
//! floods, so a lossy decode here would change a neighbour's LSP in flight.

use crate::spb::{MtCapSubTlv, PortCapSubTlv};
use crate::tlv::ExtIsReach;

/// The O (overload) bit of an MT field: bit 0 of the 4 flag bits (RFC 5120 §7.1
/// for TLV 229; RFC 6329 §14 for TLV 144, "in the context of SPB adjacencies
/// only").
pub const MT_FLAG_OVERLOAD: u8 = 0x8;

/// The A (attach) bit of an MT field: bit 1 of the 4 flag bits. Defined for TLV
/// 229 only (RFC 5120 §7.1); reserved in TLV 143, 144 and 222.
pub const MT_FLAG_ATTACHED: u8 = 0x4;

/// The largest MT ID (a 12-bit field).
pub const MAX_MT_ID: u16 = 0x0fff;

/// A 2-byte MT field: four flag bits and a 12-bit MT ID.
///
/// Which flag bits mean something depends on the TLV: `O A R R` in TLV 229
/// (RFC 5120 §7.1), `O R R R` in TLV 144 (RFC 6329 §14), all reserved in TLV
/// 222 (RFC 5120 §7.2) and TLV 143 (RFC 6165 §2.1). `flags` holds all four as
/// received, so a TLV with reserved bits set still re-encodes byte-exact;
/// originators set only the defined ones.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct MtField {
    /// The four high-order flag bits, in the low nibble (`0..=15`).
    pub flags: u8,
    /// The MT ID (`0..=4095`). MT ID 0 is the standard topology.
    pub mt_id: u16,
}

impl MtField {
    /// An MT field for `mt_id` with no flags set.
    pub const fn new(mt_id: u16) -> Self {
        MtField { flags: 0, mt_id }
    }

    /// The O (overload) bit.
    pub fn overload(&self) -> bool {
        self.flags & MT_FLAG_OVERLOAD != 0
    }

    /// The A (attach) bit (meaningful in TLV 229 only).
    pub fn attached(&self) -> bool {
        self.flags & MT_FLAG_ATTACHED != 0
    }

    /// The 16-bit wire form. Out-of-range values are masked to their field.
    pub fn to_u16(self) -> u16 {
        (u16::from(self.flags & 0x0f) << 12) | (self.mt_id & MAX_MT_ID)
    }

    /// Parse the 16-bit wire form.
    pub fn from_u16(w: u16) -> Self {
        MtField {
            flags: (w >> 12) as u8,
            mt_id: w & MAX_MT_ID,
        }
    }

    pub(crate) fn encode(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_u16().to_be_bytes());
    }

    /// Read an MT field from the first two bytes of `v`.
    pub(crate) fn decode(v: &[u8]) -> Option<Self> {
        let b = v.get(..2)?;
        Some(MtField::from_u16(u16::from_be_bytes([b[0], b[1]])))
    }
}

/// The value of an MT IS Reachability TLV (type 222, RFC 5120 §7.2): an MT field
/// (all four flag bits reserved) followed by entries in the Extended IS
/// Reachability (TLV 22) format.
///
/// RFC 5120 says a TLV 222 with MT ID 0 MUST be ignored; RFC 6329 runs SPB in
/// MT ID 0 by default and lets its SPB-Metric ride in TLV 22 instead. The codec
/// decodes any MT ID and leaves that policy to the consumer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtIsReach {
    /// The MT field (MT ID plus reserved bits).
    pub mt: MtField,
    /// The neighbours, each with its raw sub-TLV block (see
    /// [`ExtIsReach::typed_sub_tlvs`]).
    pub reaches: Vec<ExtIsReach>,
}

/// The value of an MT-Port-Cap TLV (type 143, RFC 6165 §2.1), carried in IIHs:
/// an MT field (all four flag bits reserved) and sub-TLVs. RFC 6329 §13 puts the
/// SPB-MCID, SPB-Digest and SPB-B-VID sub-TLVs here.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtPortCap {
    /// The MT field.
    pub mt: MtField,
    /// The sub-TLVs, in wire order.
    pub sub_tlvs: Vec<PortCapSubTlv>,
}

/// The value of an MT-Capability TLV (type 144, RFC 6329 §14), carried in LSPs:
/// an MT field (`O R R R | MT ID`) and sub-TLVs. RFC 6329 defines sub-TLVs 1-4
/// (SPB); TRILL (RFC 7176) uses the same TLV for its own sub-TLVs, which are
/// kept raw.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MtCap {
    /// The MT field; its O bit is the SPB overload bit.
    pub mt: MtField,
    /// The sub-TLVs, in wire order.
    pub sub_tlvs: Vec<MtCapSubTlv>,
}

impl MtIsReach {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        self.mt.encode(out);
        crate::tlv::encode_ext_is_reaches(&self.reaches, out);
    }

    pub(crate) fn decode(v: &[u8]) -> Option<Self> {
        Some(MtIsReach {
            mt: MtField::decode(v)?,
            reaches: crate::tlv::decode_ext_is_reaches(&v[2..])?,
        })
    }
}

impl MtPortCap {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        self.mt.encode(out);
        for s in &self.sub_tlvs {
            s.encode(out);
        }
    }

    pub(crate) fn decode(v: &[u8]) -> Option<Self> {
        let mt = MtField::decode(v)?;
        let sub_tlvs = split_sub_tlvs(&v[2..])?
            .into_iter()
            .map(|(typ, val)| PortCapSubTlv::decode(typ, val))
            .collect();
        Some(MtPortCap { mt, sub_tlvs })
    }
}

impl MtCap {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        self.mt.encode(out);
        for s in &self.sub_tlvs {
            s.encode(out);
        }
    }

    pub(crate) fn decode(v: &[u8]) -> Option<Self> {
        let mt = MtField::decode(v)?;
        let sub_tlvs = split_sub_tlvs(&v[2..])?
            .into_iter()
            .map(|(typ, val)| MtCapSubTlv::decode(typ, val))
            .collect();
        Some(MtCap { mt, sub_tlvs })
    }
}

/// Encode the entries of a Multi-Topology TLV (type 229).
pub(crate) fn encode_mt_entries(entries: &[MtField], out: &mut Vec<u8>) {
    for e in entries {
        e.encode(out);
    }
}

/// Decode the entries of a Multi-Topology TLV (type 229, RFC 5120 §7.1): 2-byte
/// MT fields, so the length must be even.
pub(crate) fn decode_mt_entries(v: &[u8]) -> Option<Vec<MtField>> {
    if v.len() % 2 != 0 {
        return None;
    }
    Some(
        v.chunks_exact(2)
            .map(|c| MtField::from_u16(u16::from_be_bytes([c[0], c[1]])))
            .collect(),
    )
}

/// Split a sub-TLV block (1-byte type, 1-byte length, value; RFC 5305 §2) into
/// `(type, value)` pairs. `None` if a length runs past the block.
pub(crate) fn split_sub_tlvs(v: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < v.len() {
        let typ = v[p];
        let len = *v.get(p + 1)? as usize;
        p += 2;
        let val = v.get(p..p + len)?;
        out.push((typ, val));
        p += len;
    }
    Some(out)
}

/// Append one sub-TLV. A value over 255 bytes cannot be framed; it is cut to
/// 255 so the length byte and the bytes that follow it agree (callers split
/// long content across several sub-TLVs, as RFC 6329 §16.1 allows for SPBM-SI).
pub(crate) fn put_sub_tlv(out: &mut Vec<u8>, typ: u8, value: &[u8]) {
    let len = value.len().min(u8::MAX as usize);
    out.push(typ);
    out.push(len as u8);
    out.extend_from_slice(&value[..len]);
}
