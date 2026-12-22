//! # wren-spb — IEEE 802.1aq Shortest Path Bridging, the computation
//!
//! Shortest Path Bridging replaces the spanning tree of an Ethernet network
//! with IS-IS: every bridge floods its links and services (RFC 6329 TLVs,
//! decoded by [`wren_isis::spb`]), and every bridge independently computes the
//! same set of **symmetric, congruent** shortest-path trees from the same
//! database. Symmetric: the path from A to B is the path from B to A reversed.
//! Congruent: unicast and multicast follow the same trees, and every bridge on
//! a path agrees with every other about it. Ethernet forwards hop by hop on
//! destination (and learns from the source), so both properties are what makes
//! the result loop-free and lets a bridge drop a frame that arrives on any port
//! but the one towards its source (the ingress check).
//!
//! This crate is the pure core, with no sockets and no clock:
//!
//! 1. [`SpbTopology::from_lsdb`] reads one SPB instance (an MT ID) out of a
//!    level-1 IS-IS database ([`topology`]).
//! 2. [`Spt::compute`] builds one shortest-path tree under one of the sixteen
//!    standard ECT-ALGORITHMs, with the 802.1aq tie-breaking ([`spt`],
//!    [`ect`]).
//! 3. [`compute()`] turns the topology into one bridge's [`ForwardingState`]:
//!    SPBM unicast (B-VID, B-MAC) entries, SPBM (B-VID, I-SID, source)
//!    multicast trees, SPBV per-SPVID trees, SPBV group and unicast MACs
//!    ([`state`]).
//! 4. [`ForwardingDiff::between`] turns two states into ordered add / replace /
//!    remove updates for the data plane ([`diff`]).
//! 5. [`allocation`] holds the SPSourceID and SPVID allocation rules of IEEE
//!    802.1Q-2022 §27.10: the least Bridge ID owns a clashing value, and the
//!    candidate a bridge picks for an auto-allocated one.
//!
//! [`mcid`] computes the MST Configuration Identifier that names a bridge's SPT
//! Region (IEEE 802.1Q-2022 §13.8): the VID-to-MSTID table of the configured
//! B-VIDs, Base VIDs and SPVID pool, and its HMAC-MD5 digest.
//!
//! [`digest`] computes the Agreement Digest of IEEE 802.1Q-2022 §28.4: an
//! edge count and a sum of MD5 edge signatures over the whole SPB database,
//! which neighbours compare to learn they computed from the same topology.
//! [`agreement`] is the per-port agreement protocol of §13.17 that exchanges
//! it (Agreement Number, Discarded Agreement Number, topology match) and the
//! checks that hold a port's forwarding on a tree back until the neighbour
//! agreed; [`compute_with_trees`] supplies where the bridge sits on every
//! tree, the input of those checks.
//!
//! The daemon runner (the SPB IS-IS instance on the network-to-network ports,
//! configuration, show commands, the Hellos that carry the digest) and the
//! data plane (802.1ah encapsulation, SPVID translation) build on this.

#![forbid(unsafe_code)]

pub mod agreement;
pub mod allocation;
pub mod compute;
pub mod diff;
pub mod digest;
pub mod ect;
pub mod mcid;
pub mod region;
pub mod spt;
pub mod state;
pub mod topology;

pub use compute::{compute, compute_with_trees};
pub use diff::{Change, ForwardingDiff};
pub use ect::{BridgeId, EctAlgorithm};
pub use spt::Spt;
pub use state::{
    spbm_multicast_da, ForwardingState, Issue, Mac, SpbmMulticastEntry, SpbmMulticastKey,
    SpbvMulticastEntry, SpbvMulticastKey, SpvidEntry, TreeKey, TreePosition, TreePositions,
    UnicastEntry, UnicastKey,
};
pub use topology::{SpbNode, SpbTopology};

use wren_isis::lsdb::Lsdb;
use wren_isis::SystemId;

/// Read SPB instance `mt_id` out of `db` and compute the forwarding state of
/// bridge `me` in one step.
pub fn compute_from_lsdb(db: &Lsdb, mt_id: u16, me: SystemId) -> ForwardingState {
    compute(&SpbTopology::from_lsdb(db, mt_id), me)
}
