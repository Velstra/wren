//! The MST Configuration Identifier (MCID) of an SPT Region (IEEE 802.1Q-2022
//! §13.8), as SPB uses it (§27.4, §28.12.2).
//!
//! Every bridge of a region must allocate VIDs to the same control regimes.
//! The MCID summarises that allocation: a format selector (0), a 32-byte
//! configuration name, a 16-bit revision level and a 16-byte HMAC-MD5 digest of
//! the VID-to-MSTID table. Two bridges whose MCIDs differ are in different
//! regions, and the SPB link between them carries no SPB traffic (§28.2 c).
//!
//! # The table
//!
//! The digest covers 4096 big-endian 16-bit elements, one per VID; the first
//! (VID 0) and the last (VID 4095) are always 0 (§13.8 d). SPB uses four
//! reserved MSTIDs (§8.9.3, §27.4):
//!
//! | MSTID | VIDs |
//! |---|---|
//! | [`SPBM_MSTID`] `0xFFC` | SPBM B-VIDs |
//! | [`SPBV_MSTID`] `0xFFD` | SPBV Base VIDs |
//! | [`TE_MSTID`] `0xFFE` | PBB-TE (not used by wren) |
//! | [`SPVID_POOL_MSTID`] `0xFFF` | the SPVID pool: every VID that may be allocated as an SPVID, whether it is allocated now or not |
//!
//! Every other VID maps to 0, the CIST. The SPVIDs a bridge actually uses are
//! deliberately not in the table (§27.4.1, §27.11): they differ per bridge,
//! while the MCID must be the same on all of them. What the table holds is the
//! region-wide pool they are drawn from.
//!
//! # Defaults
//!
//! §13.8 recommends an SPB default configuration named
//! [`SPB_DEFAULT_NAME`], revision 0, with VID 1 in SPBV mode and the SPVID pool
//! [`SPB_DEFAULT_SPVID_POOL`]. Its digest is a golden vector below, beside the
//! three of Table 13-2.

use wren_core::hmac::hmac_md5;
use wren_isis::spb::Mcid;

/// The MSTID of SPBM B-VIDs (IEEE 802.1Q-2022 §8.9.3, §27.4).
pub const SPBM_MSTID: u16 = 0xffc;
/// The MSTID of SPBV Base VIDs (§8.9.3, §27.4).
pub const SPBV_MSTID: u16 = 0xffd;
/// The MSTID of PBB-TE VIDs (§8.9.3). wren never assigns it.
pub const TE_MSTID: u16 = 0xffe;
/// The MSTID of the SPVID pool (§8.9.3, §27.4).
pub const SPVID_POOL_MSTID: u16 = 0xfff;

/// The Configuration Digest Signature Key (IEEE 802.1Q-2022 §13.8, Table 13-1).
pub const DIGEST_KEY: [u8; 16] = [
    0x13, 0xac, 0x06, 0xa6, 0x2e, 0x47, 0xfd, 0x51, 0xf9, 0x5d, 0x2b, 0xa2, 0x43, 0xcd, 0x03, 0x46,
];

/// The Configuration Name of the SPB default configuration (§13.8).
pub const SPB_DEFAULT_NAME: &str = "IEEE802.1 SPB Default";
/// The SPVID pool of the SPB default configuration (§13.8, §27.10: 400 SPVIDs).
pub const SPB_DEFAULT_SPVID_POOL: (u16, u16) = (3600, 3999);
/// The longest Configuration Name, in bytes (§13.8 b).
pub const NAME_LEN: usize = 32;
/// The number of elements of the VID-to-MSTID table.
pub const TABLE_LEN: usize = 4096;

/// A VID-to-MSTID table (IEEE 802.1Q-2022 §8.9.1, §13.8 d). Starts with every
/// VID on the CIST (0).
#[derive(Clone, PartialEq, Eq)]
pub struct VidTable(Box<[u16; TABLE_LEN]>);

impl std::fmt::Debug for VidTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mapped = self.0.iter().filter(|&&m| m != 0).count();
        write!(f, "VidTable {{ {mapped} VIDs off the CIST }}")
    }
}

impl Default for VidTable {
    fn default() -> Self {
        VidTable(Box::new([0; TABLE_LEN]))
    }
}

impl VidTable {
    /// Map `vid` to `mstid`. VID 0 and 4095 are not VIDs and stay 0 (§13.8 d);
    /// an MSTID is 12 bits.
    pub fn set(&mut self, vid: u16, mstid: u16) {
        if (1..=4094).contains(&vid) {
            self.0[usize::from(vid)] = mstid & 0x0fff;
        }
    }

    /// The MSTID `vid` maps to.
    pub fn get(&self, vid: u16) -> u16 {
        self.0.get(usize::from(vid)).copied().unwrap_or(0)
    }

    /// The table of an SPB configuration: `pool` (inclusive VID ranges) maps to
    /// [`SPVID_POOL_MSTID`], then each `(vid, spbm)` Base VID to
    /// [`SPBM_MSTID`] or [`SPBV_MSTID`]. A Base VID inside the pool therefore
    /// stays a Base VID; configuration validation keeps the two apart anyway.
    pub fn spb(base_vids: impl IntoIterator<Item = (u16, bool)>, pool: &[(u16, u16)]) -> Self {
        let mut t = VidTable::default();
        for &(lo, hi) in pool {
            for vid in lo..=hi {
                t.set(vid, SPVID_POOL_MSTID);
            }
        }
        for (vid, spbm) in base_vids {
            t.set(vid, if spbm { SPBM_MSTID } else { SPBV_MSTID });
        }
        t
    }

    /// The Configuration Digest: HMAC-MD5 (RFC 2104) under [`DIGEST_KEY`] of
    /// the 4096 elements, each two bytes, most significant first (§13.8 d).
    pub fn digest(&self) -> [u8; 16] {
        let mut msg = Vec::with_capacity(TABLE_LEN * 2);
        for (i, &m) in self.0.iter().enumerate() {
            let m = if i == 0 || i == TABLE_LEN - 1 { 0 } else { m };
            msg.extend_from_slice(&m.to_be_bytes());
        }
        hmac_md5(&DIGEST_KEY, &msg)
    }
}

/// The 32-byte Configuration Name field (§13.8 b): the text, then NUL padding
/// when it is shorter than 32 bytes (no terminator at exactly 32). `None` if
/// the text is longer than 32 bytes or contains a NUL.
pub fn encode_name(name: &str) -> Option<[u8; NAME_LEN]> {
    let bytes = name.as_bytes();
    if bytes.len() > NAME_LEN || bytes.contains(&0) {
        return None;
    }
    let mut out = [0u8; NAME_LEN];
    out[..bytes.len()].copy_from_slice(bytes);
    Some(out)
}

/// The name of an MCID as text, up to the first NUL; bytes that are not UTF-8
/// are replaced (for display only).
pub fn name_text(mcid: &Mcid) -> String {
    let end = mcid.name.iter().position(|&b| b == 0).unwrap_or(NAME_LEN);
    String::from_utf8_lossy(&mcid.name[..end]).into_owned()
}

/// The MCID (format selector 0) of a configuration name, revision level and
/// table. `None` if the name does not fit (see [`encode_name`]).
pub fn mcid(name: &str, revision: u16, table: &VidTable) -> Option<Mcid> {
    Some(Mcid {
        format_selector: 0,
        name: encode_name(name)?,
        revision,
        digest: table.digest(),
    })
}

/// The 51 bytes of an MCID as they go on the wire.
pub fn to_bytes(m: &Mcid) -> [u8; 51] {
    let mut out = [0u8; 51];
    out[0] = m.format_selector;
    out[1..33].copy_from_slice(&m.name);
    out[33..35].copy_from_slice(&m.revision.to_be_bytes());
    out[35..].copy_from_slice(&m.digest);
    out
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(f: impl Fn(u16) -> u16) -> VidTable {
        let mut t = VidTable::default();
        for vid in 1..=4094 {
            t.set(vid, f(vid));
        }
        t
    }

    // IEEE 802.1Q-2022 §13.8, Table 13-2: the three sample digests.

    #[test]
    fn table_13_2_all_vids_on_the_cist() {
        assert_eq!(
            hex(&table(|_| 0).digest()),
            "ac36177f50283cd4b83821d8ab26de62"
        );
    }

    #[test]
    fn table_13_2_all_vids_on_mstid_1() {
        assert_eq!(
            hex(&table(|_| 1).digest()),
            "e13a80f11ed0856acd4ee3476941c73b"
        );
    }

    #[test]
    fn table_13_2_vid_mod_32_plus_1() {
        assert_eq!(
            hex(&table(|v| (v % 32) + 1).digest()),
            "9d145c267dbe9fb5d893441be3ba08ce"
        );
    }

    /// §13.8: the recommended SPB default — VID 1 in SPBV mode, the SPVID pool
    /// 3600-3999, everything else on the CIST. No published digest; derived
    /// from the §13.8 procedure, which the Table 13-2 vectors pin down.
    const SPB_DEFAULT_DIGEST: &str = "fa485b494c7cc1b396a6edb82140d7f6";

    #[test]
    fn the_spb_default_configuration_digest() {
        let t = VidTable::spb([(1, false)], &[SPB_DEFAULT_SPVID_POOL]);
        assert_eq!(hex(&t.digest()), SPB_DEFAULT_DIGEST);
        // The same table built element by element.
        let by_hand = table(|v| match v {
            1 => 0xffd,
            3600..=3999 => 0xfff,
            _ => 0,
        });
        assert_eq!(t, by_hand);
    }

    #[test]
    fn the_full_51_byte_spb_default_mcid() {
        let t = VidTable::spb([(1, false)], &[SPB_DEFAULT_SPVID_POOL]);
        let m = mcid(SPB_DEFAULT_NAME, 0, &t).expect("the default name fits");
        let mut want = String::from("00");
        want.push_str(&hex(b"IEEE802.1 SPB Default"));
        want.push_str(&"00".repeat(32 - 21));
        want.push_str("0000");
        want.push_str(SPB_DEFAULT_DIGEST);
        assert_eq!(hex(&to_bytes(&m)), want);
        assert_eq!(name_text(&m), SPB_DEFAULT_NAME);
    }

    #[test]
    fn an_spbm_base_vid_maps_to_0xffc_instead() {
        // The default pool with VID 1 as an SPBM B-VID: a different region.
        let t = VidTable::spb([(1, true)], &[SPB_DEFAULT_SPVID_POOL]);
        assert_eq!(hex(&t.digest()), "49e78aba076b657eb8761717537819cd");
    }

    #[test]
    fn the_table_of_an_spb_configuration() {
        let t = VidTable::spb(
            [(4051, true), (4052, true), (100, false)],
            &[(101, 105), (3600, 3601)],
        );
        assert_eq!(t.get(4051), SPBM_MSTID);
        assert_eq!(t.get(4052), SPBM_MSTID);
        assert_eq!(t.get(100), SPBV_MSTID);
        for v in [101, 103, 105, 3600, 3601] {
            assert_eq!(t.get(v), SPVID_POOL_MSTID, "vid {v}");
        }
        for v in [0, 1, 99, 106, 3599, 3602, 4050, 4094, 4095] {
            assert_eq!(t.get(v), 0, "vid {v}");
        }
        // The table of the scripts/spb-smoke fixtures (B-VIDs 4051 and 4052,
        // Base VID 100, spvid-pool 101-110); the smoke compares the MCID
        // Wireshark reads off the wire with this digest.
        let smoke = VidTable::spb([(4051, true), (4052, true), (100, false)], &[(101, 110)]);
        assert_eq!(hex(&smoke.digest()), "0060a6c59a9396d70bf88bfd7a2963f4");
    }

    #[test]
    fn elements_0_and_4095_are_always_0() {
        let mut t = VidTable::default();
        t.set(0, 0xfff);
        t.set(4095, 0xfff);
        assert_eq!((t.get(0), t.get(4095)), (0, 0));
        // A pool that runs over the ends does not reach them either.
        let wide = VidTable::spb([], &[(0, 4095)]);
        assert_eq!((wide.get(0), wide.get(4095)), (0, 0));
        assert_eq!(wide.digest(), table(|_| 0xfff).digest());
    }

    #[test]
    fn a_base_vid_inside_the_pool_stays_a_base_vid() {
        let t = VidTable::spb([(3700, true)], &[SPB_DEFAULT_SPVID_POOL]);
        assert_eq!(t.get(3700), SPBM_MSTID);
        assert_eq!(t.get(3701), SPVID_POOL_MSTID);
    }

    #[test]
    fn names_are_nul_padded_and_at_most_32_bytes() {
        let n = encode_name("r1").unwrap();
        assert_eq!(&n[..2], b"r1");
        assert!(n[2..].iter().all(|&b| b == 0));
        let full = "x".repeat(32);
        assert_eq!(encode_name(&full).unwrap(), [b'x'; 32], "no terminator");
        assert!(encode_name(&"x".repeat(33)).is_none());
        assert!(encode_name("a\0b").is_none());
        assert_eq!(encode_name("").unwrap(), [0; 32]);
        let m = mcid(&full, 7, &VidTable::default()).unwrap();
        assert_eq!(name_text(&m), full);
        assert_eq!(m.revision, 7);
    }

    /// Decode the MT-Port-Cap TLV(s) in `wire`, check they re-encode byte for
    /// byte, and return the (MCID, Aux MCID) pair they carry.
    fn port_cap_mcids(wire: &[u8]) -> (Mcid, Mcid) {
        use wren_isis::spb::PortCapSubTlv;
        use wren_isis::tlv::{decode_all, encode_all, Tlv};
        let tlvs = decode_all(wire).expect("decodes");
        let mut back = Vec::new();
        encode_all(&tlvs, &mut back);
        assert_eq!(hex(&back), hex(wire), "re-encodes byte for byte");
        tlvs.iter()
            .filter_map(|t| match t {
                Tlv::MtPortCap(c) if c.mt.mt_id == 0 => Some(&c.sub_tlvs),
                _ => None,
            })
            .flatten()
            .find_map(|s| match s {
                PortCapSubTlv::SpbMcid { mcid, aux_mcid } => Some((*mcid, *aux_mcid)),
                _ => None,
            })
            .expect("an SPB-MCID in MT-Port-Cap MTID 0")
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_mcid_of_a_public_capture_round_trips_through_the_codec() {
        // The MT-Port-Cap TLV of the SPB IIH in tcpdump's test suite
        // (tests/spb.pcap): SPB-MCID with name "IEEE802.1 SPB Default",
        // revision 0 and the same MCID as Aux, then an SPB-Digest. Its table
        // is not the §13.8 default (no published configuration explains the
        // digest), so it is a codec vector only.
        let wire = unhex(concat!(
            "8f8d0000046600494545453830322e31205350422044656661756c7400000000",
            "000000000000000000b905db76317009923cbc933ca050389a00494545453830",
            "322e31205350422044656661756c7400000000000000000000000000b905db76",
            "317009923cbc933ca050389a0521000020001800000000000000000000000a0b",
            "9eecca01aea1491d5b2aa388dda090",
        ));
        let (m, aux) = port_cap_mcids(&wire);
        assert_eq!(m, aux, "steady state: Aux MCID = MCID");
        assert_eq!(m.format_selector, 0);
        assert_eq!(name_text(&m), SPB_DEFAULT_NAME);
        assert_eq!(m.revision, 0);
        assert_eq!(hex(&m.digest), "b905db76317009923cbc933ca050389a");
        let default = VidTable::spb([(1, false)], &[SPB_DEFAULT_SPVID_POOL]);
        assert_ne!(m.digest, default.digest());
    }

    #[test]
    fn a_non_zero_revision_is_big_endian_on_the_wire() {
        // §13.8: format selector (1 octet), name (32), revision (2, most
        // significant octet first), digest (16). Revision 0x0102 must read
        // 01 02, not 02 01, in both the MCID and the Aux MCID.
        let m = mcid("region-r", 0x0102, &VidTable::default()).unwrap();
        let bytes = to_bytes(&m);
        assert_eq!(bytes[0], 0);
        assert_eq!(&bytes[1..9], b"region-r");
        assert_eq!(&bytes[9..33], &[0; 24]);
        assert_eq!(&bytes[33..35], &[0x01, 0x02]);
        assert_eq!(&bytes[35..], &m.digest);
        // Built by hand, not by the codec: MT-Port-Cap (143), MTID 0, one
        // SPB-MCID sub-TLV (type 4, length 102) holding MCID and Aux MCID.
        let mut wire = vec![143u8, 2 + 2 + 102, 0, 0, 4, 102];
        wire.extend_from_slice(&bytes);
        wire.extend_from_slice(&bytes);
        assert_eq!(&wire[6 + 33..6 + 35], &[0x01, 0x02]);
        assert_eq!(&wire[6 + 51 + 33..6 + 51 + 35], &[0x01, 0x02]);
        // The codec reads it as 0x0102 and writes the same bytes back.
        let (back, aux) = port_cap_mcids(&wire);
        assert_eq!(back.revision, 0x0102);
        assert_eq!(back, m);
        assert_eq!(aux, m);
    }

    #[test]
    fn an_all_zero_mcid_round_trips_and_names_no_region_of_ours() {
        // Some deployed bridges send an all-zero MCID and Aux MCID.
        let mut wire = vec![143u8, 2 + 2 + 102, 0, 0, 4, 102];
        wire.extend_from_slice(&[0; 102]);
        let (m, aux) = port_cap_mcids(&wire);
        assert_eq!(to_bytes(&m), [0; 51]);
        assert_eq!(m, aux);
        let ours = mcid(SPB_DEFAULT_NAME, 0, &VidTable::default()).unwrap();
        assert_ne!(m, ours);
    }
}
