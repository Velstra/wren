//! The forwarding state one bridge computes: plain data, ordered maps, so two
//! computations over the same database are equal value for value and
//! [`crate::diff`] can turn two of them into add/replace/remove updates.
//!
//! Adjacencies are named by the neighbour's System ID; the runner maps a
//! neighbour to the port its point-to-point adjacency lives on.

use std::collections::{BTreeMap, BTreeSet};

use wren_isis::SystemId;

/// A 48-bit MAC address.
pub type Mac = [u8; 6];

/// The SPBM group address of the source-specific tree for (`sp_source_id`,
/// `isid`) — RFC 6329 §4.4, Figure 1: first byte `SPSourceID[19:16] << 4 |
/// TYP(00) << 2 | L(1) << 1 | M(1)`, then `SPSourceID[15:0]`, then the 24-bit
/// I-SID. RFC 6329 §5 shows `7300-0100-0001` for SPSourceID `0x70001`, I-SID 1.
pub fn spbm_multicast_da(sp_source_id: u32, isid: u32) -> Mac {
    let src = sp_source_id & 0x000f_ffff;
    let isid = isid & 0x00ff_ffff;
    [
        (((src >> 16) as u8) << 4) | 0x03,
        (src >> 8) as u8,
        src as u8,
        (isid >> 16) as u8,
        (isid >> 8) as u8,
        isid as u8,
    ]
}

/// Whether `mac` is a group (multicast) address: the I/G bit, the least
/// significant bit of the first byte.
pub fn is_group(mac: &Mac) -> bool {
    mac[0] & 0x01 != 0
}

/// A unicast FDB key: a VID (the B-VID in SPBM, the Base VID in SPBV, whose
/// SPVIDs share one learning table) and a MAC.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct UnicastKey {
    /// The B-VID (SPBM) or Base VID (SPBV).
    pub vid: u16,
    /// The destination MAC (a B-MAC in SPBM).
    pub mac: Mac,
}

/// Where a unicast MAC is forwarded.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct UnicastEntry {
    /// The neighbour to send to.
    pub next_hop: SystemId,
    /// The bridge that advertised the MAC.
    pub owner: SystemId,
}

/// An SPBM multicast FDB key: the (S, G) tree of one transmitter for one
/// I-SID on one B-VID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SpbmMulticastKey {
    /// The B-VID.
    pub bvid: u16,
    /// The 24-bit I-SID.
    pub isid: u32,
    /// The transmitting bridge, the root of the tree.
    pub source: SystemId,
}

/// What this bridge does with frames of one SPBM (S, G) tree.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct SpbmMulticastEntry {
    /// The source's SPSourceID.
    pub sp_source_id: u32,
    /// The group B-DA built from it and the I-SID ([`spbm_multicast_da`]).
    pub da: Mac,
    /// The neighbour frames must arrive from (the ingress check); `None` when
    /// this bridge is the source.
    pub incoming: Option<SystemId>,
    /// The neighbours to replicate to.
    pub outgoing: BTreeSet<SystemId>,
    /// This bridge is a receiver of the I-SID: deliver a copy locally.
    pub local: bool,
}

/// What this bridge does with frames carrying one SPVID (SPBV): the
/// source-specific tree of the bridge that owns the SPVID. Every bridge of the
/// tree also delivers locally.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct SpvidEntry {
    /// The Base VID the SPVID belongs to.
    pub base_vid: u16,
    /// The bridge that owns the SPVID, the root of the tree.
    pub source: SystemId,
    /// The neighbour frames must arrive from; `None` when this bridge is the
    /// source (frames enter from its own edge ports).
    pub incoming: Option<SystemId>,
    /// The neighbours to forward to.
    pub outgoing: BTreeSet<SystemId>,
}

/// An SPBV group FDB key: a group MAC on the tree of one source's SPVID.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SpbvMulticastKey {
    /// The transmitting bridge's SPVID.
    pub spvid: u16,
    /// The group MAC address.
    pub group: Mac,
}

/// What this bridge does with one SPBV group on one source's tree.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct SpbvMulticastEntry {
    /// The Base VID the SPVID belongs to.
    pub base_vid: u16,
    /// The transmitting bridge.
    pub source: SystemId,
    /// The neighbour frames must arrive from; `None` at the source.
    pub incoming: Option<SystemId>,
    /// The neighbours to replicate to.
    pub outgoing: BTreeSet<SystemId>,
    /// This bridge is a receiver of the group.
    pub local: bool,
}

/// Something in the database that kept part of the state from being computed.
/// Reported, never fatal: the rest is computed.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Issue {
    /// This bridge maps `vid` to an ECT-ALGORITHM that is not one of the
    /// sixteen shortest-path ones (`00-80-C2-00` is the common spanning tree;
    /// anything else is opaque). The VID gets no state.
    UnsupportedEct { vid: u16, ect_algorithm: u32 },
    /// This bridge lists `vid` in more than one VLAN-ID tuple; the first wins.
    DuplicateVid { vid: u16 },
    /// Two bridges advertise the same unicast MAC on one VID; the one with the
    /// lower System ID keeps it.
    MacConflict {
        vid: u16,
        mac: Mac,
        kept: SystemId,
        dropped: SystemId,
    },
    /// Two bridges advertise one SPSourceID. IEEE 802.1Q-2022 §27.10 grants it
    /// to the least Bridge ID (`kept`); `dropped` gets no SPBM multicast trees
    /// until it advertises another one. A bridge whose value was auto-allocated
    /// (`*_auto`, the V bit) picks a new one by itself; when both were
    /// configured, the operator must resolve the clash. One issue per loser.
    SpSourceIdConflict {
        sp_source_id: u32,
        kept: SystemId,
        kept_auto: bool,
        dropped: SystemId,
        dropped_auto: bool,
    },
    /// A bridge advertises SPSourceID 0 with the V bit set or with SPBM
    /// VLANs: it is still acquiring the database or has no SPSourceID
    /// (§27.10, §28.12.5 g). It is left out of the
    /// computation altogether, transit included, until it advertises one.
    SpSourceIdUnassigned { bridge: SystemId },
    /// An SPBV-ADDR sub-TLV whose SPVID is not one its advertiser owns: it
    /// cannot be tied to a Base VID, so its MACs are skipped. One with SPVID 0
    /// (not allocated yet, §28.12.9 d) is skipped without an issue.
    SpbvAddrUnplaced { bridge: SystemId, spvid: u16 },
    /// Two bridges advertise one SPVID; the least Bridge ID keeps it (§27.10),
    /// the other roots no tree with it. The flags are the A bits, as for
    /// [`Issue::SpSourceIdConflict`]. One issue per loser.
    SpvidConflict {
        spvid: u16,
        kept: SystemId,
        kept_auto: bool,
        dropped: SystemId,
        dropped_auto: bool,
    },
    /// A bridge lists an SPBV Base VID with SPVID 0 (allocation pending, or
    /// no SPVID free): it roots no tree for the VLAN (§28.12.5 h3), but stays
    /// on the other bridges' trees.
    SpvidUnassigned { bridge: SystemId, base_vid: u16 },
}

/// One shortest-path tree of one VID: the B-VID (SPBM) or Base VID (SPBV)
/// and the bridge it is rooted at. SPBM multicast trees of all I-SIDs of a
/// source share one, as do an SPBV bridge's SPVID tree and its group trees;
/// unicast to a bridge's MACs follows the same tree backwards.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct TreeKey {
    /// The B-VID or Base VID.
    pub vid: u16,
    /// The root bridge.
    pub root: SystemId,
}

/// Where the computing bridge sits on one tree: what the agreement protocol
/// (IEEE 802.1Q-2022 §13.17) compares between topologies.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreePosition {
    /// The path cost from the root to this bridge (its distance).
    pub cost: u64,
    /// The neighbour towards the root (the Root Port's); `None` at the root.
    pub parent: Option<SystemId>,
    /// The neighbours this bridge is the parent of on the tree (its
    /// Designated Ports' that lead on), each with its own path cost. Empty
    /// for a tree known from unicast only (the children are not computed).
    pub children: BTreeMap<SystemId, u64>,
}

/// Every tree this bridge has an FDB entry for, by [`TreeKey`].
pub type TreePositions = BTreeMap<TreeKey, TreePosition>;

/// Everything one bridge installs for one SPB instance.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ForwardingState {
    /// SPBM unicast: (B-VID, B-MAC) → next hop, for every reachable remote
    /// B-MAC (nodal System IDs and SPBM-SI B-MACs).
    pub spbm_unicast: BTreeMap<UnicastKey, UnicastEntry>,
    /// SPBM multicast: one entry per (B-VID, I-SID, transmitter) tree this
    /// bridge is on.
    pub spbm_multicast: BTreeMap<SpbmMulticastKey, SpbmMulticastEntry>,
    /// SPBV: one entry per SPVID whose tree reaches this bridge.
    pub spbv_spvid: BTreeMap<u16, SpvidEntry>,
    /// SPBV group MACs: one entry per (SPVID, group) tree this bridge is on.
    pub spbv_multicast: BTreeMap<SpbvMulticastKey, SpbvMulticastEntry>,
    /// SPBV unicast MACs advertised in SPBV-ADDR: (Base VID, MAC) → next hop.
    pub spbv_unicast: BTreeMap<UnicastKey, UnicastEntry>,
    /// Diagnostics; not forwarding state and not part of a diff.
    pub issues: Vec<Issue>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multicast_da_matches_rfc6329_figures_3_and_4() {
        // Node :1 has B-MAC 4455-6677-0001; its SPSourceID is the last 20 bits.
        assert_eq!(
            spbm_multicast_da(0x7_0001, 1),
            [0x73, 0x00, 0x01, 0x00, 0x00, 0x01]
        );
        assert_eq!(
            spbm_multicast_da(0x7_0005, 1),
            [0x73, 0x00, 0x05, 0x00, 0x00, 0x01]
        );
        // Every field at its maximum: the TYP bits stay 00, M and L set.
        assert_eq!(
            spbm_multicast_da(0xf_ffff, 0xff_ffff),
            [0xf3, 0xff, 0xff, 0xff, 0xff, 0xff]
        );
        assert!(is_group(&spbm_multicast_da(0, 0)));
    }
}
