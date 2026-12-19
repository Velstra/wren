#![no_main]
//! Fuzz the IS-IS multi-topology TLVs and the RFC 6329 SPB sub-TLVs inside
//! them: MT-Port-Cap (143), MT-Capability (144), MT IS Reachability (222) and
//! Multi-Topology (229), plus the IS-reachability sub-TLV block (SPB-Metric).
//!
//! The first byte picks the TLV type, the rest (up to 255 bytes) is its value.
//! These TLVs are never refused, and whatever decodes must re-encode to the
//! exact input bytes: wren re-encodes the LSPs it floods, so a lossy decode
//! would alter a neighbour's LSP in flight.
use libfuzzer_sys::fuzz_target;
use wren_isis::spb::{decode_is_reach_sub_tlvs, encode_is_reach_sub_tlvs};
use wren_isis::tlv::{decode_all, encode_all, Tlv};

const TYPES: [u8; 4] = [143, 144, 222, 229];

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let value = &rest[..rest.len().min(255)];
    let mut buf = vec![TYPES[sel as usize % TYPES.len()], value.len() as u8];
    buf.extend_from_slice(value);

    let tlvs = decode_all(&buf).expect("an MT TLV never fails the TLV stream");
    let mut again = Vec::new();
    encode_all(&tlvs, &mut again);
    assert_eq!(again, buf, "MT TLV did not re-encode byte-exact");

    if let [Tlv::MtIsReachability(r)] = tlvs.as_slice() {
        for e in &r.reaches {
            if let Some(subs) = e.typed_sub_tlvs() {
                assert_eq!(encode_is_reach_sub_tlvs(&subs), e.sub_tlvs);
            }
        }
    }
    if let Some(subs) = decode_is_reach_sub_tlvs(value) {
        assert_eq!(encode_is_reach_sub_tlvs(&subs), value);
    }
});
