//! Bridge Identifiers and the 16 standard Equal Cost Tree (ECT) algorithms.
//!
//! RFC 6329 §11 forms the 8-byte **Bridge Identifier** from the 16-bit Bridge
//! Priority of the SPB-Inst sub-TLV (upper two bytes) and the 6-byte System ID
//! (lower six bytes). §12 derives the sixteen standard ECT-ALGORITHMs
//! `00-80-C2-01` to `00-80-C2-10` from one tie-breaker by XOR-ing every byte of
//! the Bridge Identifier with a per-algorithm mask byte before comparing:
//!
//! ```text
//! ECT-MASK{17} = { 0x00, 0x00, 0xFF, 0x88, 0x77, 0x44, 0x33, 0xCC, 0xBB,
//!                  0x22, 0x11, 0x66, 0x55, 0xAA, 0x99, 0xDD, 0xEE }
//! ```
//!
//! Index `0x01` (mask `0x00`) is the default "Low PATH ID" algorithm, index
//! `0x02` (mask `0xFF`) inverts the Bridge ID and so picks the highest PATH ID.
//!
//! Index `0x00` is not a shortest-path algorithm: the IEEE 802.1aq ECT framework
//! proposal (IEEE 802.1 document aq-ashwood-ECT-framework-1109) lists it as
//! "0=STP", the common spanning tree, and Wikipedia's 802.1aq article says
//! "ECT-MASK\[0\] is reserved for a common spanning tree algorithm". RFC 6329
//! itself only says 17 algorithms exist. [`EctAlgorithm`] therefore accepts the
//! indexes `0x01..=0x10` only; a VID mapped to index 0 or to an opaque algorithm
//! is reported by the caller, not computed.

use wren_isis::spb::{ect_algorithm, ect_algorithm_index};
use wren_isis::SystemId;

/// The ECT masks of RFC 6329 §12, indexed by the ECT-ALGORITHM index
/// (`0x00..=0x10`). Entry 0 is listed by the RFC but belongs to the common
/// spanning tree, which this crate does not compute.
pub const ECT_MASKS: [u8; 17] = [
    0x00, 0x00, 0xFF, 0x88, 0x77, 0x44, 0x33, 0xCC, 0xBB, 0x22, 0x11, 0x66, 0x55, 0xAA, 0x99, 0xDD,
    0xEE,
];

/// The lowest and highest index of the shortest-path ECT-ALGORITHMs.
const FIRST_SPT_INDEX: u8 = 0x01;
const LAST_SPT_INDEX: u8 = 0x10;

/// An 8-byte Bridge Identifier: Bridge Priority (2 bytes) then System ID (6
/// bytes), RFC 6329 §11 and §14.1. Ordered as a big-endian number, which is
/// the byte-wise order the tie-breakers compare in.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct BridgeId(pub [u8; 8]);

impl BridgeId {
    /// The Bridge Identifier of a bridge with `priority` and `system_id`.
    pub fn new(priority: u16, system_id: SystemId) -> Self {
        let mut b = [0u8; 8];
        b[..2].copy_from_slice(&priority.to_be_bytes());
        b[2..].copy_from_slice(&system_id.0);
        BridgeId(b)
    }

    /// The Bridge Priority (upper two bytes).
    pub fn priority(&self) -> u16 {
        u16::from_be_bytes([self.0[0], self.0[1]])
    }

    /// The System ID (lower six bytes).
    pub fn system_id(&self) -> SystemId {
        let mut s = [0u8; 6];
        s.copy_from_slice(&self.0[2..]);
        SystemId(s)
    }

    /// The Bridge Identifier XOR-ed byte by byte with `ect`'s mask, as a
    /// big-endian number: the value the tie-breaker of `ect` minimises.
    pub fn masked(&self, ect: EctAlgorithm) -> u64 {
        u64::from_be_bytes(self.0) ^ ect.mask_u64()
    }
}

/// One of the sixteen standard shortest-path ECT-ALGORITHMs, `00-80-C2-01` to
/// `00-80-C2-10` (RFC 6329 §12).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct EctAlgorithm(u8);

impl EctAlgorithm {
    /// `00-80-C2-01`, the default: lowest PATH ID wins a tie.
    pub const LOW_PATH_ID: EctAlgorithm = EctAlgorithm(FIRST_SPT_INDEX);
    /// `00-80-C2-02`: every Bridge ID inverted, so the highest PATH ID wins.
    pub const HIGH_PATH_ID: EctAlgorithm = EctAlgorithm(0x02);

    /// The algorithm with index `index`, if it is one of `0x01..=0x10`.
    pub fn from_index(index: u8) -> Option<Self> {
        (FIRST_SPT_INDEX..=LAST_SPT_INDEX)
            .contains(&index)
            .then_some(EctAlgorithm(index))
    }

    /// The algorithm a 32-bit ECT-ALGORITHM value names, if it is one of the
    /// sixteen standard shortest-path ones. `None` for `00-80-C2-00` (the
    /// common spanning tree) and for any opaque (non-IEEE) algorithm.
    pub fn from_u32(alg: u32) -> Option<Self> {
        ect_algorithm_index(alg).and_then(Self::from_index)
    }

    /// All sixteen algorithms, in index order.
    pub fn all() -> impl Iterator<Item = EctAlgorithm> {
        (FIRST_SPT_INDEX..=LAST_SPT_INDEX).map(EctAlgorithm)
    }

    /// The index (`0x01..=0x10`).
    pub fn index(self) -> u8 {
        self.0
    }

    /// The 32-bit ECT-ALGORITHM value, `00-80-C2-<index>`.
    pub fn to_u32(self) -> u32 {
        ect_algorithm(self.0)
    }

    /// The mask byte XOR-ed onto every Bridge ID byte.
    pub fn mask(self) -> u8 {
        ECT_MASKS[usize::from(self.0)]
    }

    /// The mask byte repeated over all eight bytes.
    fn mask_u64(self) -> u64 {
        u64::from(self.mask()) * 0x0101_0101_0101_0101
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_isis::spb::ECT_ALGORITHM_DEFAULT;

    #[test]
    fn bridge_id_is_priority_then_system_id() {
        let sys = SystemId::new([0x44, 0x55, 0x66, 0x77, 0x00, 0x01]);
        let id = BridgeId::new(0x8000, sys);
        assert_eq!(id.0, [0x80, 0x00, 0x44, 0x55, 0x66, 0x77, 0x00, 0x01]);
        assert_eq!(id.priority(), 0x8000);
        assert_eq!(id.system_id(), sys);
        // The priority dominates the order: a lower priority beats any System ID.
        let low = BridgeId::new(0x1000, SystemId::new([0xff; 6]));
        assert!(low < id);
    }

    #[test]
    fn only_indexes_1_to_16_are_shortest_path_algorithms() {
        assert_eq!(EctAlgorithm::from_index(0), None);
        assert_eq!(EctAlgorithm::from_index(17), None);
        assert_eq!(EctAlgorithm::all().count(), 16);
        assert_eq!(
            EctAlgorithm::from_u32(ECT_ALGORITHM_DEFAULT),
            Some(EctAlgorithm::LOW_PATH_ID)
        );
        assert_eq!(EctAlgorithm::from_u32(0x0080_c200), None);
        assert_eq!(EctAlgorithm::from_u32(0x0080_c211), None);
        assert_eq!(EctAlgorithm::from_u32(0x00ab_cd01), None);
        for alg in EctAlgorithm::all() {
            assert_eq!(EctAlgorithm::from_u32(alg.to_u32()), Some(alg));
        }
    }

    #[test]
    fn masks_match_rfc6329_section_12() {
        let masks: Vec<u8> = EctAlgorithm::all().map(EctAlgorithm::mask).collect();
        assert_eq!(
            masks,
            [
                0x00, 0xFF, 0x88, 0x77, 0x44, 0x33, 0xCC, 0xBB, 0x22, 0x11, 0x66, 0x55, 0xAA, 0x99,
                0xDD, 0xEE
            ]
        );
    }

    #[test]
    fn masking_xors_every_byte() {
        let id = BridgeId([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        assert_eq!(id.masked(EctAlgorithm::LOW_PATH_ID), 0x0001_0203_0405_0607);
        assert_eq!(id.masked(EctAlgorithm::HIGH_PATH_ID), 0xfffe_fdfc_fbfa_f9f8);
        let ect3 = EctAlgorithm::from_index(3).unwrap();
        assert_eq!(id.masked(ect3), 0x8889_8a8b_8c8d_8e8f);
    }
}
