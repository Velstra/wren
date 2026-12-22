//! The Agreement Digest (IEEE 802.1Q-2022 §28.4): a 32-byte summary of the
//! SPB topology that neighbouring bridges exchange in their Hellos (SPB-Digest
//! sub-TLV, §28.12.3) to find out whether they computed from the same
//! database before they forward traffic a topology change made unsafe
//! ([`crate::agreement`]).
//!
//! # The field (§28.4, Figure 28-1)
//!
//! Byte 0 is the most significant ("Byte 1" in the standard), and within a
//! byte the high nibble comes first:
//!
//! | Bytes  | Content |
//! |--------|---------|
//! | 0      | Format Identifier (high nibble, 0 in this release, §28.4.1); Format Capabilities (low nibble, sent as 0, ignored, §28.4.2) |
//! | 1      | Convention Identifier (high nibble, [`Convention`], §28.4.3); Convention Capabilities (low nibble, sent as 0, ignored, §28.4.4) |
//! | 2–3    | Edge Count, big-endian (§28.4.5) |
//! | 4–11   | unused: sent as 0, ignored on receipt (§28.4.6) |
//! | 12–31  | Computed Topology Digest, a big-endian 160-bit number (§28.4.6) |
//!
//! # Edges and their signatures (§28.4.5, §28.4.6)
//!
//! An **Edge** is one SPB-Metric advertisement: bridge X listing neighbour Y
//! with an SPB Link Metric in its LSPs, in one MT topology. A point-to-point
//! link is two Edges, one from each end. The Edge Count is the number of
//! Edges in all declared topologies, modulo 2^16.
//!
//! An Edge's **signature** is the MD5 hash of: the greater Bridge Identifier
//! of the two ends (8 bytes), the lesser one (8 bytes), and per declared MT ID
//! in descending order a 2-byte MT ID followed by the SPB Link Metric the
//! greater end advertises and the one the lesser end advertises (3 bytes
//! each, 0 where that end advertises none in that topology). Both Edges of a
//! link therefore have the same signature (§28.4.6 NOTE 3). The Computed
//! Topology Digest is the sum of the signatures of all Edges, accumulated in
//! 160 bits.
//!
//! Choices where the standard is not explicit (documented in
//! `docs/src/protocols/spb.md`):
//!
//! * **One-way Edges count.** An advertisement whose other end does not (yet)
//!   advertise the link back is one Edge, with metric 0 for the missing
//!   direction: the standard counts advertisements, and excludes none.
//!   Likewise Edges advertised with the "do not use" metric `2^24 - 1`, Edges
//!   of overloaded bridges and of bridges that advertise SPSourceID 0 count
//!   with the metric they advertise.
//! * **Both ends need an SPB-Inst.** The Bridge Identifier is the Bridge
//!   Priority of a bridge's SPB-Inst sub-TLV and its System ID (§28.12.5 e),
//!   so an advertisement to or from a bridge whose fragment zero carries no
//!   SPB-Inst for the topology is left out until it does.
//! * **Parallel links** between the same two bridges are one Edge per
//!   advertisement, as §28.4.5 counts them (each physical link is two
//!   Edges). An LSP entry names only the neighbour, so which advertisement of
//!   one end belongs to which of the other cannot be read from the database:
//!   each end's metrics towards the other are sorted, and the i-th of one end
//!   is paired with the i-th of the other (metric 0 where one end has fewer).
//!   With equal metrics on the parallel links, the usual case, any pairing
//!   gives the same digest. (The path computation reads one link per
//!   neighbour, at the highest metric each end advertises,
//!   [`crate::topology`].)
//! * The sum wraps modulo 2^160 (it cannot reach it below 2^32 Edges).
//!
//! [`DigestBuilder`] maintains the digest incrementally (§28.4.6 NOTE 2):
//! changing one Edge subtracts the old signature of its link and adds the new
//! one, so the result is always the one a full recomputation gives.

use std::collections::BTreeMap;

use wren_core::md5::md5;
use wren_isis::lsdb::Lsdb;

use crate::ect::BridgeId;
use crate::topology;

/// The length of the Agreement Digest field.
pub const AGREEMENT_DIGEST_LEN: usize = 32;
/// The only Agreement Digest Format this release of the standard defines
/// (§28.4.1).
pub const FORMAT_ID: u8 = 0;

/// The loop-free forwarding rules a bridge follows (Convention Identifier,
/// §28.4.3; the wire values are the Clause 17 MIB enumeration).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub enum Convention {
    /// 1: digests are exchanged, but forwarding does not wait for them to
    /// match ("off").
    Off,
    /// 2: multicast and unicast forwarding stay loop-free across changes
    /// ("loopFreeBoth", the default).
    #[default]
    LoopFreeBoth,
    /// 3: multicast stays loop-free; unicast is forwarded unconditionally
    /// ("loopFreeMCastOnly").
    LoopFreeMcastOnly,
}

impl Convention {
    /// The Convention Identifier sent on the wire.
    pub fn wire(self) -> u8 {
        match self {
            Convention::Off => 1,
            Convention::LoopFreeBoth => 2,
            Convention::LoopFreeMcastOnly => 3,
        }
    }

    /// The convention with wire value `v`, if it is one of the three defined.
    pub fn from_wire(v: u8) -> Option<Self> {
        match v {
            1 => Some(Convention::Off),
            2 => Some(Convention::LoopFreeBoth),
            3 => Some(Convention::LoopFreeMcastOnly),
            _ => None,
        }
    }

    /// The configuration spelling (`digest-convention`).
    pub fn name(self) -> &'static str {
        match self {
            Convention::Off => "off",
            Convention::LoopFreeBoth => "loop-free-both",
            Convention::LoopFreeMcastOnly => "loop-free-mcast-only",
        }
    }
}

/// The topology part of an Agreement Digest: what two bridges must agree on.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct TopologyDigest {
    /// The number of Edges, modulo 2^16 (§28.4.5).
    pub edge_count: u16,
    /// The Computed Topology Digest, big-endian (§28.4.6).
    pub computed: [u8; 20],
}

/// One 32-byte Agreement Digest field, as sent or received.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AgreementDigest(pub [u8; AGREEMENT_DIGEST_LEN]);

impl AgreementDigest {
    /// The digest this bridge sends: Format 0, `convention`, both capability
    /// nibbles and the unused bytes 0.
    pub fn new(convention: Convention, topo: &TopologyDigest) -> Self {
        let mut b = [0u8; AGREEMENT_DIGEST_LEN];
        b[0] = FORMAT_ID << 4;
        b[1] = convention.wire() << 4;
        b[2..4].copy_from_slice(&topo.edge_count.to_be_bytes());
        b[12..].copy_from_slice(&topo.computed);
        AgreementDigest(b)
    }

    /// A received field; `None` unless it is exactly 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(AgreementDigest(bytes.try_into().ok()?))
    }

    /// The Format Identifier (§28.4.1).
    pub fn format_id(&self) -> u8 {
        self.0[0] >> 4
    }

    /// The Convention Identifier (§28.4.3), as sent.
    pub fn convention_id(&self) -> u8 {
        self.0[1] >> 4
    }

    /// The Edge Count (§28.4.5).
    pub fn edge_count(&self) -> u16 {
        u16::from_be_bytes([self.0[2], self.0[3]])
    }

    /// The Computed Topology Digest (§28.4.6).
    pub fn computed(&self) -> [u8; 20] {
        let mut c = [0u8; 20];
        c.copy_from_slice(&self.0[12..]);
        c
    }

    /// Whether `self` and `other` describe the same topology, as the
    /// agreement protocol's "agreeDigest equals agreedDigest" (802.1Q-2022
    /// §13.29.32 f) asks. Compared: the Format Identifier (both must be the
    /// Format 0 this bridge understands, §28.4.1), the Edge Count and the
    /// Computed Topology Digest. Not compared: the Convention Identifier,
    /// which may differ between bridges (§28.4.3 NOTE), the capability
    /// nibbles and the unused bytes, which are ignored on receipt.
    pub fn matches(&self, other: &AgreementDigest) -> bool {
        self.format_id() == FORMAT_ID
            && other.format_id() == FORMAT_ID
            && self.edge_count() == other.edge_count()
            && self.computed() == other.computed()
    }

    /// Lower-case hex, for `show` and logs.
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// A 160-bit accumulator, wrapping.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct U160 {
    hi: u32,
    lo: u128,
}

impl U160 {
    fn add(&mut self, x: u128) {
        let (lo, carry) = self.lo.overflowing_add(x);
        self.lo = lo;
        self.hi = self.hi.wrapping_add(u32::from(carry));
    }

    fn sub(&mut self, x: u128) {
        let (lo, borrow) = self.lo.overflowing_sub(x);
        self.lo = lo;
        self.hi = self.hi.wrapping_sub(u32::from(borrow));
    }

    fn to_bytes(self) -> [u8; 20] {
        let mut b = [0u8; 20];
        b[..4].copy_from_slice(&self.hi.to_be_bytes());
        b[4..].copy_from_slice(&self.lo.to_be_bytes());
        b
    }
}

/// The links between two bridges: the SPB Link Metrics the greater Bridge
/// Identifier advertises for the other one, and those the lesser one does,
/// per MT ID. More than one per end means parallel links.
#[derive(Clone, Default, Debug)]
struct Link {
    /// MT ID → (metrics from the greater end, metrics from the lesser end),
    /// each ascending.
    metrics: BTreeMap<u16, (Vec<u32>, Vec<u32>)>,
}

impl Link {
    /// The number of physical links: the most advertisements either end
    /// makes in any topology.
    fn count(&self) -> usize {
        self.metrics
            .values()
            .map(|(hi, lo)| hi.len().max(lo.len()))
            .max()
            .unwrap_or(0)
    }

    /// The number of directions of physical link `i` advertised in any
    /// topology (0, 1 or 2): how many Edges carry its signature.
    fn directions(&self, i: usize) -> u128 {
        let hi = self.metrics.values().any(|m| m.0.len() > i);
        let lo = self.metrics.values().any(|m| m.1.len() > i);
        u128::from(hi) + u128::from(lo)
    }

    /// The number of Edges: advertisements in all topologies.
    fn edges(&self) -> usize {
        self.metrics.values().map(|m| m.0.len() + m.1.len()).sum()
    }
}

/// The Edge signature of physical link `i` between `hi` (the greater Bridge
/// Identifier) and `lo`, over `mt_ids` (descending).
fn signature(hi: BridgeId, lo: BridgeId, mt_ids: &[u16], link: &Link, i: usize) -> u128 {
    let mut msg = Vec::with_capacity(16 + 8 * mt_ids.len());
    msg.extend_from_slice(&hi.0);
    msg.extend_from_slice(&lo.0);
    for &mt in mt_ids {
        let (from_hi, from_lo) = link
            .metrics
            .get(&mt)
            .map(|(h, l)| (h.get(i).copied(), l.get(i).copied()))
            .unwrap_or_default();
        msg.extend_from_slice(&(mt & 0x0fff).to_be_bytes());
        msg.extend_from_slice(&from_hi.unwrap_or(0).to_be_bytes()[1..]);
        msg.extend_from_slice(&from_lo.unwrap_or(0).to_be_bytes()[1..]);
    }
    u128::from_be_bytes(md5(&msg))
}

/// The Edges of SPB topologies, kept with their running digest.
#[derive(Clone, Debug)]
pub struct DigestBuilder {
    /// The declared MT IDs, descending (§28.4.6 c).
    mt_ids: Vec<u16>,
    /// (greater, lesser) Bridge Identifier → the link's Edges.
    links: BTreeMap<(BridgeId, BridgeId), Link>,
    edges: usize,
    sum: U160,
}

impl DigestBuilder {
    /// An empty set of Edges for the topologies `mt_ids` (any order;
    /// duplicates are ignored).
    pub fn new(mt_ids: &[u16]) -> Self {
        let mut mt_ids: Vec<u16> = mt_ids.iter().map(|m| m & 0x0fff).collect();
        mt_ids.sort_unstable_by(|a, b| b.cmp(a));
        mt_ids.dedup();
        DigestBuilder {
            mt_ids,
            links: BTreeMap::new(),
            edges: 0,
            sum: U160::default(),
        }
    }

    /// Set the SPB Link Metrics bridge `from` advertises for neighbour `to`
    /// in topology `mt_id`: one per adjacency, so more than one for parallel
    /// links; empty removes them. Edges of an undeclared MT ID and from a
    /// bridge to itself are ignored.
    pub fn set(&mut self, from: BridgeId, to: BridgeId, mt_id: u16, metrics: &[u32]) {
        let mt_id = mt_id & 0x0fff;
        if from == to || !self.mt_ids.contains(&mt_id) {
            return;
        }
        let from_is_hi = from > to;
        let key = if from_is_hi { (from, to) } else { (to, from) };
        let mut link = self.links.remove(&key).unwrap_or_default();
        self.forget(key, &link);
        let mut metrics: Vec<u32> = metrics.iter().map(|m| m & 0x00ff_ffff).collect();
        metrics.sort_unstable();
        let slot = link.metrics.entry(mt_id).or_default();
        if from_is_hi {
            slot.0 = metrics;
        } else {
            slot.1 = metrics;
        }
        if slot.0.is_empty() && slot.1.is_empty() {
            link.metrics.remove(&mt_id);
        }
        if !link.metrics.is_empty() {
            self.count(key, &link);
            self.links.insert(key, link);
        }
    }

    fn forget(&mut self, (hi, lo): (BridgeId, BridgeId), link: &Link) {
        for i in 0..link.count() {
            let sig = signature(hi, lo, &self.mt_ids, link, i);
            for _ in 0..link.directions(i) {
                self.sum.sub(sig);
            }
        }
        self.edges -= link.edges();
    }

    fn count(&mut self, (hi, lo): (BridgeId, BridgeId), link: &Link) {
        for i in 0..link.count() {
            let sig = signature(hi, lo, &self.mt_ids, link, i);
            for _ in 0..link.directions(i) {
                self.sum.add(sig);
            }
        }
        self.edges += link.edges();
    }

    /// The Edge Count and Computed Topology Digest of the Edges set now.
    pub fn digest(&self) -> TopologyDigest {
        TopologyDigest {
            edge_count: (self.edges % 0x1_0000) as u16,
            computed: self.sum.to_bytes(),
        }
    }
}

/// The topology digest of SPB instance `mt_id` in `db` (one level's
/// database): every SPB-Metric advertisement between bridges that carry an
/// SPB-Inst for the instance.
pub fn topology_digest(db: &Lsdb, mt_id: u16) -> TopologyDigest {
    let adverts = topology::adverts(db, mt_id);
    let ids: BTreeMap<_, _> = adverts
        .iter()
        .map(|a| (a.node.system_id, a.node.bridge_id))
        .collect();
    let mut b = DigestBuilder::new(&[mt_id]);
    for a in &adverts {
        for (nbr, metrics) in &a.all_metrics {
            if let Some(&to) = ids.get(nbr) {
                b.set(a.node.bridge_id, to, mt_id, metrics);
            }
        }
    }
    b.digest()
}

#[cfg(test)]
#[path = "digest_tests.rs"]
mod tests;
