//! The SPB topology of one SPB instance, read out of an IS-IS link-state
//! database.
//!
//! An SPB instance is one multi-topology ID (RFC 6329 §4.1; MT ID 0 unless
//! configured otherwise) in one IS-IS level (RFC 6329 §10: level 1 is
//! mandatory). The rules applied here:
//!
//! * **Nodes** are the bridges whose fragment-zero LSP carries an MT-Capability
//!   TLV (144) for the instance's MT ID with an SPB-Inst sub-TLV — RFC 6329
//!   §14.1 says SPB-Inst MUST be in fragment zero. A bridge without one does not
//!   take part. Its SPBM-SI and SPBV-ADDR sub-TLVs are collected from every
//!   fragment (§16.1/§16.2 allow "any LSP fragment"). NLPID `0xC1` is a Hello
//!   matter (§13) and is not required in the LSP.
//! * **Only point-to-point adjacencies** (RFC 6329 §7): pseudonode LSPs and
//!   reachability entries that point at a pseudonode are ignored.
//! * **Links** come from Extended IS Reachability (TLV 22) for MT ID 0 and from
//!   MT IS Reachability (TLV 222) with the instance's MT ID otherwise (RFC 5120
//!   §7.2 says a TLV 222 for MT ID 0 is ignored). An entry counts only if it
//!   carries an SPB-Metric sub-TLV (§15.1: without it the adjacency "Must not
//!   carry SPB traffic"). A link exists only if **both** ends advertise each
//!   other; its cost is the **maximum** of the two advertised SPB-LINK-METRICs
//!   (§11, §15.1), and a link whose cost is `2^24 - 1` is not used (§15.1).
//!   Parallel entries for the same neighbour (several links between the same
//!   two bridges) cannot be paired across the two ends — an entry names only
//!   the neighbour — so each end counts with its **highest** advertised metric
//!   (an assumption, not RFC text): the bridge pair is never priced below a
//!   link between them, and a "do not use" metric on any parallel entry takes
//!   the pair out. The computation is over bridges; the runner maps a
//!   neighbour to a port.
//! * **Overload**: the O bit of an MT-Capability TLV for the MT ID, in any
//!   fragment (§14, "in the context of SPB adjacencies only"), marks a bridge
//!   that must not be transited. The LSP Database Overload bit of its fragment zero is
//!   honoured the same way (an assumption: RFC 6329 does not say; an IS-IS
//!   overloaded database is incomplete, so transit through it is unsafe).
//! * **SPSourceID 0**: a bridge whose SPB-Inst carries SPSourceID 0 and either
//!   the V bit (an auto-allocated SPSourceID not allocated yet) or any SPBM
//!   VLAN-ID tuple is still acquiring the database, and IEEE 802.1Q-2022
//!   §27.10 keeps such a bridge out of SPF; §28.12.5 g has its information
//!   distributed but not acted upon. It is left out entirely, as a node and
//!   as an end of any link, and listed in [`SpbTopology::left_out`]. An
//!   SPBV-only bridge with SPSourceID 0 and the V bit clear is a normal
//!   bridge: §28.12.5 g allows SPSourceID 0 when no SPBM service is
//!   configured, so it stays in, as transit and as the root of its SPVID
//!   trees.
//! * A purged LSP (Remaining Lifetime 0) is absent.

use std::collections::BTreeMap;

use wren_isis::lsdb::Lsdb;
use wren_isis::mt::MtCap;
use wren_isis::pdu::Lsp;
use wren_isis::spb::{MtCapSubTlv, SpbInstance, SpbmServiceId, SpbvAddr, SPB_MAX_LINK_METRIC};
use wren_isis::tlv::{ExtIsReach, Tlv};
use wren_isis::SystemId;

use crate::allocation::SP_SOURCE_ID_MASK;
use crate::ect::BridgeId;

/// One SPB bridge of the topology.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpbNode {
    /// The bridge's System ID (also its nodal B-MAC, RFC 6329 §4).
    pub system_id: SystemId,
    /// Bridge Priority ++ System ID.
    pub bridge_id: BridgeId,
    /// The bridge must not be transited (SPB O bit or LSP overload bit).
    pub overload: bool,
    /// The SPB-Inst sub-TLV of its fragment zero.
    pub instance: SpbInstance,
    /// Every SPBM-SI sub-TLV it advertises for this MT ID.
    pub services: Vec<SpbmServiceId>,
    /// Every SPBV-ADDR sub-TLV it advertises for this MT ID.
    pub spbv_addrs: Vec<SpbvAddr>,
}

/// The bridges and two-way SPB links of one SPB instance. Nodes are kept in
/// ascending System ID order; a node's index is its position in that order.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SpbTopology {
    mt_id: u16,
    nodes: Vec<SpbNode>,
    /// `links[i]` = `(neighbour index, link cost)`, ascending by neighbour.
    links: Vec<Vec<(usize, u32)>>,
    /// Bridges with an SPB-Inst left out because their SPSourceID is 0.
    left_out: Vec<SystemId>,
}

/// What one bridge's LSP fragments say about it.
pub(crate) struct Advert {
    pub(crate) node: SpbNode,
    /// Advertised SPB metric towards each neighbour (highest of duplicates).
    pub(crate) metrics: BTreeMap<SystemId, u32>,
    /// Every advertised SPB metric towards each neighbour, one per adjacency
    /// (parallel links give several), for the Agreement Digest.
    pub(crate) all_metrics: BTreeMap<SystemId, Vec<u32>>,
}

/// Every bridge of SPB instance `mt_id` in `db` with what it advertises,
/// ascending by System ID: the bridges with an SPB-Inst in their (alive)
/// fragment zero, the ones that advertise SPSourceID 0 included.
pub(crate) fn adverts(db: &Lsdb, mt_id: u16) -> Vec<Advert> {
    let mut by_system: BTreeMap<SystemId, Vec<&Lsp>> = BTreeMap::new();
    for lsp in db.iter() {
        if lsp.remaining_lifetime > 0 && lsp.lsp_id.pseudonode == 0 {
            by_system.entry(lsp.lsp_id.system_id).or_default().push(lsp);
        }
    }
    by_system
        .into_iter()
        .filter_map(|(sys, frags)| advert(sys, &frags, mt_id))
        .collect()
}

impl SpbTopology {
    /// Read the SPB instance with MT ID `mt_id` out of `db` (one level's
    /// database; SPB runs in level 1).
    pub fn from_lsdb(db: &Lsdb, mt_id: u16) -> Self {
        Self::from_adverts(mt_id, adverts(db, mt_id))
    }

    fn from_adverts(mt_id: u16, adverts: Vec<Advert>) -> Self {
        let (adverts, unallocated): (Vec<Advert>, Vec<Advert>) = adverts
            .into_iter()
            .partition(|a| !unallocated(&a.node.instance));
        // `adverts` is in System ID order (it came out of a BTreeMap).
        let index: BTreeMap<SystemId, usize> = adverts
            .iter()
            .enumerate()
            .map(|(i, a)| (a.node.system_id, i))
            .collect();
        let mut links: Vec<Vec<(usize, u32)>> = vec![Vec::new(); adverts.len()];
        for (i, a) in adverts.iter().enumerate() {
            for (nbr, &metric) in &a.metrics {
                let Some(&j) = index.get(nbr) else { continue };
                if j == i {
                    continue;
                }
                // Two-way: the neighbour must advertise us back with SPB-Metric.
                let Some(&back) = adverts[j].metrics.get(&a.node.system_id) else {
                    continue;
                };
                let cost = metric.max(back);
                if cost >= SPB_MAX_LINK_METRIC {
                    continue;
                }
                links[i].push((j, cost));
            }
        }
        SpbTopology {
            mt_id,
            nodes: adverts.into_iter().map(|a| a.node).collect(),
            links,
            left_out: unallocated.iter().map(|a| a.node.system_id).collect(),
        }
    }

    /// The MT ID of this SPB instance.
    pub fn mt_id(&self) -> u16 {
        self.mt_id
    }

    /// The number of bridges.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether there are no bridges.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// All bridges, ascending by System ID.
    pub fn nodes(&self) -> &[SpbNode] {
        &self.nodes
    }

    /// The bridge at `index`.
    pub fn node(&self, index: usize) -> &SpbNode {
        &self.nodes[index]
    }

    /// The index of the bridge with System ID `sys`.
    pub fn index_of(&self, sys: SystemId) -> Option<usize> {
        self.nodes.binary_search_by(|n| n.system_id.cmp(&sys)).ok()
    }

    /// The bridges left out of the topology because they advertise
    /// SPSourceID 0 while auto-allocating it or with SPBM VLANs, ascending
    /// by System ID.
    pub fn left_out(&self) -> &[SystemId] {
        &self.left_out
    }

    /// The usable links of the bridge at `index`: `(neighbour index, cost)`.
    pub fn neighbors(&self, index: usize) -> &[(usize, u32)] {
        &self.links[index]
    }

    /// The cost of the link between two bridges, if it is usable.
    pub fn link_cost(&self, a: SystemId, b: SystemId) -> Option<u32> {
        let (i, j) = (self.index_of(a)?, self.index_of(b)?);
        self.links[i]
            .iter()
            .find(|(n, _)| *n == j)
            .map(|(_, cost)| *cost)
    }
}

/// The MT-Capability TLVs of `lsp` for `mt_id`.
fn mt_caps(lsp: &Lsp, mt_id: u16) -> impl Iterator<Item = &MtCap> {
    lsp.tlvs.iter().filter_map(move |t| match t {
        Tlv::MtCapability(cap) if cap.mt.mt_id == mt_id => Some(cap),
        _ => None,
    })
}

/// The IS-reachability entries of `lsp` that belong to `mt_id`.
fn reaches(lsp: &Lsp, mt_id: u16) -> impl Iterator<Item = &ExtIsReach> {
    lsp.tlvs.iter().flat_map(move |t| {
        let list: &[ExtIsReach] = match t {
            Tlv::ExtendedIsReachability(r) if mt_id == 0 => r,
            Tlv::MtIsReachability(r) if mt_id != 0 && r.mt.mt_id == mt_id => &r.reaches,
            _ => &[],
        };
        list.iter()
    })
}

/// Build one bridge's advertisement from its (alive, non-pseudonode)
/// fragments, or `None` if it does not take part in SPB instance `mt_id`.
fn advert(sys: SystemId, frags: &[&Lsp], mt_id: u16) -> Option<Advert> {
    let zero = frags.iter().find(|l| l.lsp_id.fragment == 0)?;
    let instance = mt_caps(zero, mt_id).find_map(|cap| {
        cap.sub_tlvs.iter().find_map(|s| match s {
            MtCapSubTlv::SpbInstance(inst) => Some(inst.clone()),
            _ => None,
        })
    })?;
    let overload = zero.overload
        || frags
            .iter()
            .any(|frag| mt_caps(frag, mt_id).any(|cap| cap.mt.overload()));

    let mut services = Vec::new();
    let mut spbv_addrs = Vec::new();
    let mut metrics: BTreeMap<SystemId, u32> = BTreeMap::new();
    let mut all_metrics: BTreeMap<SystemId, Vec<u32>> = BTreeMap::new();
    for frag in frags {
        for cap in mt_caps(frag, mt_id) {
            for sub in &cap.sub_tlvs {
                match sub {
                    MtCapSubTlv::SpbmServiceId(si) => services.push(si.clone()),
                    MtCapSubTlv::SpbvAddr(a) => spbv_addrs.push(a.clone()),
                    _ => {}
                }
            }
        }
        for r in reaches(frag, mt_id) {
            if r.neighbor_id[6] != 0 {
                continue; // a pseudonode: SPB uses point-to-point links only
            }
            let Some(m) = r.spb_link_metric() else {
                continue;
            };
            let mut nbr = [0u8; 6];
            nbr.copy_from_slice(&r.neighbor_id[..6]);
            let slot = metrics.entry(SystemId(nbr)).or_insert(m.metric);
            *slot = (*slot).max(m.metric);
            all_metrics.entry(SystemId(nbr)).or_default().push(m.metric);
        }
    }
    Some(Advert {
        node: SpbNode {
            system_id: sys,
            bridge_id: BridgeId::new(instance.bridge_priority, sys),
            overload,
            instance,
            services,
            spbv_addrs,
        },
        metrics,
        all_metrics,
    })
}

/// Whether a bridge's SPB-Inst says it has no SPSourceID yet, so that it is
/// left out of SPF: SPSourceID 0 with the V bit set or with any SPBM VLAN-ID
/// tuple (IEEE 802.1Q-2022 §27.10, §28.12.5 g).
fn unallocated(inst: &SpbInstance) -> bool {
    inst.sp_source_id & SP_SOURCE_ID_MASK == 0
        && (inst.auto_sp_source_id || inst.trees.iter().any(|t| t.spbm))
}
