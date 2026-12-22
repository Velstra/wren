//! From a topology to one bridge's forwarding state.
//!
//! The VIDs to compute are the ones the computing bridge lists in the VLAN-ID
//! tuples of its own SPB-Inst sub-TLV: an M=1 tuple is an SPBM B-VID, an M=0
//! tuple an SPBV Base VID. Each VID is computed over the bridges that list the
//! same VID, mode and ECT-ALGORITHM in their own SPB-Inst (an assumption: a
//! bridge that does not carry the VID cannot forward it; in a correctly
//! configured SPT Region, which the MCID/digest agreement enforces, that is
//! every bridge). Every bridge reads the same database, so they all compute
//! over the same set and stay congruent.
//!
//! * **SPBM unicast** (RFC 6329 §4.2): every remote B-MAC — each bridge's
//!   System ID (its "known" MAC, §4) plus the B-MACs of its SPBM-SI sub-TLVs
//!   for the B-VID — maps to this bridge's first hop towards the owner. SPBM-SI
//!   entries with T=R=0 still install their B-MAC (§16.1).
//! * **SPBM multicast** (§4.4, §16.1): for every I-SID, every bridge that
//!   transmits on it (T) roots a tree; this bridge installs an entry for that
//!   tree if it lies on the tree's path to a receiver (R) or is one: the
//!   children leading to receivers are replicated to, a local receiver gets a
//!   copy, and the parent is the expected ingress. The source needs a usable
//!   SPSourceID to form the DA: its own, unless a bridge with a lesser Bridge
//!   ID claims the same value (IEEE 802.1Q-2022 §27.10).
//! * **SPBV** (§4.5-4.7, §16.2): every bridge with an SPVID for the Base VID
//!   roots a tree, which every bridge forwards on in full (frames with an SPVID
//!   reach the whole VLAN). Group MACs of SPBV-ADDR prune that tree to their
//!   receivers like SPBM I-SIDs; unicast MACs of SPBV-ADDR (§16.2 "not
//!   precluded") map to the first hop towards the advertiser. An SPBV-ADDR is
//!   tied to a Base VID through its SPVID, which must be the advertiser's own
//!   SPVID for that Base VID; one with SPVID 0 cannot be placed and is skipped.
//!   A clashing SPVID belongs to the least Bridge ID (§27.10; RFC 6329 §14.1
//!   says the highest, 802.1Q governs). A bridge with SPVID 0 roots no tree
//!   but stays on the others' (§28.12.5 h3).
//!
//! Bridges advertising SPSourceID 0 with the V bit or SPBM VLANs are not in
//! the topology at all ([`SpbTopology::left_out`]); each is reported as
//! [`Issue::SpSourceIdUnassigned`], and a computing bridge that is one of them
//! gets no state.

use std::collections::{BTreeMap, BTreeSet};

use wren_isis::SystemId;

use crate::allocation::{self, Claim, Claims};
use crate::ect::EctAlgorithm;
use crate::spt::Spt;
use crate::state::{
    is_group, spbm_multicast_da, ForwardingState, Issue, Mac, SpbmMulticastEntry, SpbmMulticastKey,
    SpbvMulticastEntry, SpbvMulticastKey, SpvidEntry, TreeKey, TreePosition, TreePositions,
    UnicastEntry, UnicastKey,
};
use crate::topology::SpbTopology;

/// Compute the forwarding state of the bridge `me` over `topo`. A bridge that
/// is not part of the topology (no SPB-Inst, or no SPSourceID yet, see
/// [`SpbTopology::left_out`]) gets an empty state.
pub fn compute(topo: &SpbTopology, me: SystemId) -> ForwardingState {
    compute_with_trees(topo, me).0
}

/// [`compute()`], and where the bridge sits on every tree it got an entry
/// for: the input of the agreement protocol ([`crate::agreement`]). A tree
/// with a multicast or SPVID entry is described from its root's computation
/// (children included); a tree known only from unicast entries from the
/// bridge's own tree, which by symmetry gives the same distance and the same
/// neighbour towards the root.
pub fn compute_with_trees(topo: &SpbTopology, me: SystemId) -> (ForwardingState, TreePositions) {
    let mut positions = TreePositions::new();
    let mut issues: Vec<Issue> = topo
        .left_out()
        .iter()
        .map(|&bridge| Issue::SpSourceIdUnassigned { bridge })
        .collect();
    let Some(me) = topo.index_of(me) else {
        let state = ForwardingState {
            issues,
            ..ForwardingState::default()
        };
        return (state, positions);
    };
    let sp_source = usable_sp_source_ids(topo, &mut issues);
    let spvid_owner = spvid_owners(topo, &mut issues);
    unplaced_spbv_addrs(topo, &spvid_owner, &mut issues);
    let mut state = ForwardingState::default();
    let mut vids = BTreeSet::new();
    for tuple in &topo.node(me).instance.trees {
        if !vids.insert(tuple.base_vid) {
            issues.push(Issue::DuplicateVid {
                vid: tuple.base_vid,
            });
            continue;
        }
        let Some(ect) = EctAlgorithm::from_u32(tuple.ect_algorithm) else {
            issues.push(Issue::UnsupportedEct {
                vid: tuple.base_vid,
                ect_algorithm: tuple.ect_algorithm,
            });
            continue;
        };
        let mut trees = Trees::new(topo, me, tuple.base_vid, tuple.spbm, ect);
        if tuple.spbm {
            spbm(&mut trees, me, &sp_source, &mut state, &mut issues);
        } else {
            spbv(&mut trees, me, &spvid_owner, &mut state, &mut issues);
        }
        positions.append(&mut trees.positions);
    }
    let mut unique = Vec::with_capacity(issues.len());
    for issue in issues {
        if !unique.contains(&issue) {
            unique.push(issue);
        }
    }
    state.issues = unique;
    (state, positions)
}

/// The trees of one VID, computed on demand and kept for reuse.
struct Trees<'a> {
    topo: &'a SpbTopology,
    /// The computing bridge.
    me: usize,
    vid: u16,
    ect: EctAlgorithm,
    spbm: bool,
    active: Vec<bool>,
    /// Per root: its tree and, for every bridge, the child of the computing
    /// bridge whose subtree holds it (see [`Spt::branches_below`]).
    cache: Vec<Option<(Spt, Vec<Option<usize>>)>>,
    /// Where the computing bridge sits on the trees it got entries for.
    positions: TreePositions,
}

impl<'a> Trees<'a> {
    fn new(topo: &'a SpbTopology, me: usize, vid: u16, spbm: bool, ect: EctAlgorithm) -> Self {
        let active =
            topo.nodes()
                .iter()
                .map(|n| {
                    n.instance.trees.iter().any(|t| {
                        t.base_vid == vid && t.spbm == spbm && t.ect_algorithm == ect.to_u32()
                    })
                })
                .collect();
        Trees {
            topo,
            me,
            vid,
            ect,
            spbm,
            active,
            cache: vec![None; topo.len()],
            positions: TreePositions::new(),
        }
    }

    /// Record where the computing bridge sits on the tree rooted at `root`,
    /// from that tree.
    fn place(&mut self, root: usize) {
        let (topo, me, vid) = (self.topo, self.me, self.vid);
        let tree = self.get(root);
        let Some(cost) = tree.cost(me) else { return };
        let pos = TreePosition {
            cost,
            parent: tree.parent(me).map(|p| topo.node(p).system_id),
            children: tree
                .children(me)
                .iter()
                .filter_map(|&c| Some((topo.node(c).system_id, tree.cost(c)?)))
                .collect(),
        };
        let root = topo.node(root).system_id;
        self.positions.insert(TreeKey { vid, root }, pos);
    }

    /// The tree rooted at `root`, and its branches below the computing bridge.
    fn get_with_branches(&mut self, root: usize) -> (&Spt, &[Option<usize>]) {
        let (topo, active, ect, me) = (self.topo, &self.active, self.ect, self.me);
        let (tree, branch) = self.cache[root].get_or_insert_with(|| {
            let tree = Spt::compute(topo, active, root, ect);
            let branch = tree.branches_below(me);
            (tree, branch)
        });
        (tree, branch)
    }

    /// The tree rooted at `root`.
    fn get(&mut self, root: usize) -> &Spt {
        self.get_with_branches(root).0
    }

    fn sys(&self, i: usize) -> SystemId {
        self.topo.node(i).system_id
    }

    /// The active bridges, ascending.
    fn members(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.topo.len()).filter(|&i| self.active[i])
    }

    /// The SPVID bridge `i` advertises for this (SPBV) Base VID, 0 included.
    fn spvid_claim(&self, i: usize) -> Option<u16> {
        self.topo
            .node(i)
            .instance
            .trees
            .iter()
            .find(|t| {
                t.base_vid == self.vid
                    && t.spbm == self.spbm
                    && t.ect_algorithm == self.ect.to_u32()
            })
            .map(|t| t.spvid)
    }

    /// The SPVID bridge `i` advertises for this (SPBV) Base VID, if it owns it.
    fn spvid_of(&self, i: usize, owner: &BTreeMap<u16, usize>) -> Option<u16> {
        self.spvid_claim(i).filter(|s| owner.get(s) == Some(&i))
    }
}

/// The receivers' side of a tree as seen from `me`: the children of `me`
/// that lead to a receiver, and whether `me` is one. The source itself is
/// never its own receiver.
fn prune(
    tree: &Spt,
    branch: &[Option<usize>],
    me: usize,
    source: usize,
    receivers: &BTreeSet<usize>,
) -> (Vec<usize>, bool) {
    let mut out = BTreeSet::new();
    let mut local = false;
    for &d in receivers {
        if d == source || !tree.reaches(d) {
            continue;
        }
        if d == me {
            local = true;
        } else if let Some(c) = branch[d] {
            out.insert(c);
        }
    }
    (out.into_iter().collect(), local)
}

/// Record `mac` as owned by bridge `i` unless another bridge already owns it.
fn claim(
    owners: &mut BTreeMap<Mac, usize>,
    mac: Mac,
    i: usize,
    vid: u16,
    topo: &SpbTopology,
    issues: &mut Vec<Issue>,
) {
    match owners.get(&mac) {
        None => {
            owners.insert(mac, i);
        }
        Some(&o) if o != i => issues.push(Issue::MacConflict {
            vid,
            mac,
            kept: topo.node(o).system_id,
            dropped: topo.node(i).system_id,
        }),
        Some(_) => {}
    }
}

/// Unicast entries for every MAC owned by a reachable remote bridge.
fn unicast(
    trees: &mut Trees,
    me: usize,
    owners: &BTreeMap<Mac, usize>,
) -> Vec<(UnicastKey, UnicastEntry)> {
    let vid = trees.vid;
    let topo = trees.topo;
    let mine = trees.get(me);
    let entries: Vec<(UnicastKey, UnicastEntry, u64)> = owners
        .iter()
        .filter(|(_, &o)| o != me)
        .filter_map(|(&mac, &o)| {
            let hop = mine.first_hop(o)?;
            let entry = UnicastEntry {
                next_hop: topo.node(hop).system_id,
                owner: topo.node(o).system_id,
            };
            Some((UnicastKey { vid, mac }, entry, mine.cost(o)?))
        })
        .collect();
    // By symmetry the owner's tree reaches this bridge at the same cost, with
    // the first hop towards the owner as the parent. A multicast or SPVID
    // entry of the same tree describes it from the tree itself (children
    // included) and takes precedence.
    entries
        .into_iter()
        .map(|(key, entry, cost)| {
            let tree = TreeKey {
                vid,
                root: entry.owner,
            };
            trees.positions.entry(tree).or_insert_with(|| TreePosition {
                cost,
                parent: Some(entry.next_hop),
                children: BTreeMap::new(),
            });
            (key, entry)
        })
        .collect()
}

fn spbm(
    trees: &mut Trees,
    me: usize,
    sp_source: &[Option<u32>],
    state: &mut ForwardingState,
    issues: &mut Vec<Issue>,
) {
    let (topo, bvid) = (trees.topo, trees.vid);
    let mut owners = BTreeMap::new();
    let mut groups: BTreeMap<u32, (BTreeSet<usize>, BTreeSet<usize>)> = BTreeMap::new();
    for i in trees.members().collect::<Vec<_>>() {
        let node = topo.node(i);
        claim(&mut owners, node.system_id.0, i, bvid, topo, issues);
        for si in node.services.iter().filter(|si| si.base_vid == bvid) {
            claim(&mut owners, si.b_mac, i, bvid, topo, issues);
            for e in &si.isids {
                let (tx, rx) = groups.entry(e.isid).or_default();
                if e.transmit {
                    tx.insert(i);
                }
                if e.receive {
                    rx.insert(i);
                }
            }
        }
    }
    state.spbm_unicast.extend(unicast(trees, me, &owners));

    for (isid, (tx, rx)) in &groups {
        for &s in tx {
            // `None`: another bridge owns its SPSourceID (reported already).
            let Some(sp_source_id) = sp_source[s] else {
                continue;
            };
            let (tree, branch) = trees.get_with_branches(s);
            if !tree.reaches(me) {
                continue;
            }
            let (outgoing, local) = prune(tree, branch, me, s, rx);
            if outgoing.is_empty() && !local {
                continue;
            }
            let incoming = tree.parent(me);
            let key = SpbmMulticastKey {
                bvid,
                isid: *isid,
                source: trees.sys(s),
            };
            let entry = SpbmMulticastEntry {
                sp_source_id,
                da: spbm_multicast_da(sp_source_id, *isid),
                incoming: incoming.map(|p| trees.sys(p)),
                outgoing: outgoing.into_iter().map(|c| trees.sys(c)).collect(),
                local,
            };
            trees.place(s);
            state.spbm_multicast.insert(key, entry);
        }
    }
}

fn spbv(
    trees: &mut Trees,
    me: usize,
    spvid_owner: &BTreeMap<u16, usize>,
    state: &mut ForwardingState,
    issues: &mut Vec<Issue>,
) {
    let (topo, base_vid) = (trees.topo, trees.vid);
    for i in trees.members().collect::<Vec<_>>() {
        if trees.spvid_claim(i) == Some(0) {
            issues.push(Issue::SpvidUnassigned {
                bridge: topo.node(i).system_id,
                base_vid,
            });
        }
    }
    let rooted: Vec<(usize, u16)> = trees
        .members()
        .filter_map(|i| trees.spvid_of(i, spvid_owner).map(|s| (i, s)))
        .collect();

    let mut owners = BTreeMap::new();
    let mut groups: BTreeMap<Mac, (BTreeSet<usize>, BTreeSet<usize>)> = BTreeMap::new();
    for &(i, spvid) in &rooted {
        let tree = trees.get(i);
        if tree.reaches(me) {
            let entry = SpvidEntry {
                base_vid,
                source: topo.node(i).system_id,
                incoming: tree.parent(me).map(|p| topo.node(p).system_id),
                outgoing: tree
                    .children(me)
                    .iter()
                    .map(|&c| topo.node(c).system_id)
                    .collect(),
            };
            state.spbv_spvid.insert(spvid, entry);
            trees.place(i);
        }
        for addr in topo.node(i).spbv_addrs.iter().filter(|a| a.spvid == spvid) {
            for m in &addr.macs {
                if !is_group(&m.mac) {
                    claim(&mut owners, m.mac, i, base_vid, topo, issues);
                    continue;
                }
                let (tx, rx) = groups.entry(m.mac).or_default();
                if m.transmit {
                    tx.insert(i);
                }
                if m.receive {
                    rx.insert(i);
                }
            }
        }
    }
    state.spbv_unicast.extend(unicast(trees, me, &owners));

    let spvid_by_root: BTreeMap<usize, u16> = rooted.into_iter().collect();
    for (group, (tx, rx)) in &groups {
        for &s in tx {
            let (tree, branch) = trees.get_with_branches(s);
            if !tree.reaches(me) {
                continue;
            }
            let (outgoing, local) = prune(tree, branch, me, s, rx);
            if outgoing.is_empty() && !local {
                continue;
            }
            let incoming = tree.parent(me);
            state.spbv_multicast.insert(
                SpbvMulticastKey {
                    spvid: spvid_by_root[&s],
                    group: *group,
                },
                SpbvMulticastEntry {
                    base_vid,
                    source: trees.sys(s),
                    incoming: incoming.map(|p| trees.sys(p)),
                    outgoing: outgoing.into_iter().map(|c| trees.sys(c)).collect(),
                    local,
                },
            );
            trees.place(s);
        }
    }
}

/// Each bridge's SPSourceID if it owns it: every bridge in the topology has
/// a non-zero one, and a value claimed by several is the least Bridge ID's
/// (§27.10). Every SPT bridge allocates one, SPBM or not (§27.10 NOTE 1), so
/// all of them count.
fn usable_sp_source_ids(topo: &SpbTopology, issues: &mut Vec<Issue>) -> Vec<Option<u32>> {
    let claims = node_claims(topo);
    let owners = grant(claims.sp_source_ids, |value, kept, lost| {
        issues.push(Issue::SpSourceIdConflict {
            sp_source_id: value,
            kept: kept.bridge,
            kept_auto: kept.auto,
            dropped: lost.bridge,
            dropped_auto: lost.auto,
        })
    });
    let mut usable = vec![None; topo.len()];
    for (value, owner) in owners {
        if let Some(i) = topo.index_of(owner) {
            usable[i] = Some(value);
        }
    }
    usable
}

/// The claims of every bridge in the topology.
fn node_claims(topo: &SpbTopology) -> Claims {
    let mut claims = Claims::default();
    for node in topo.nodes() {
        claims.add(node.system_id, &node.instance);
    }
    claims
}

/// Grant every claimed value to its owner (§27.10); `conflict(value, kept,
/// lost)` is called once per losing claim of another bridge.
fn grant(
    claims: Vec<Claim>,
    mut conflict: impl FnMut(u32, &Claim, &Claim),
) -> BTreeMap<u32, SystemId> {
    let mut by_value: BTreeMap<u32, Vec<Claim>> = BTreeMap::new();
    for c in claims {
        by_value.entry(c.value).or_default().push(c);
    }
    let mut owners = BTreeMap::new();
    for (value, holders) in by_value {
        let kept = *allocation::owner(&holders).expect("a holder list is never empty");
        for lost in holders.iter().filter(|c| c.bridge != kept.bridge) {
            conflict(value, &kept, lost);
        }
        owners.insert(value, kept.bridge);
    }
    owners
}

/// Report every SPBV-ADDR that cannot be tied to a Base VID because its SPVID
/// is not one its advertiser owns. SPVID 0 is not reported: it is what an
/// SPBV-ADDR carries until the SPVID is allocated (IEEE 802.1Q-2022 §28.12.9
/// d), and the bridge's [`Issue::SpvidUnassigned`] already says so. Neither is
/// acted on.
fn unplaced_spbv_addrs(topo: &SpbTopology, owner: &BTreeMap<u16, usize>, issues: &mut Vec<Issue>) {
    for (i, node) in topo.nodes().iter().enumerate() {
        for addr in &node.spbv_addrs {
            if addr.spvid != 0 && owner.get(&addr.spvid) != Some(&i) {
                issues.push(Issue::SpbvAddrUnplaced {
                    bridge: node.system_id,
                    spvid: addr.spvid,
                });
            }
        }
    }
}

/// Which bridge owns each SPVID: among the bridges advertising it in an M=0
/// VLAN-ID tuple, the one with the least Bridge ID (§27.10).
fn spvid_owners(topo: &SpbTopology, issues: &mut Vec<Issue>) -> BTreeMap<u16, usize> {
    let claims = node_claims(topo);
    grant(claims.spvids, |value, kept, lost| {
        issues.push(Issue::SpvidConflict {
            spvid: value as u16,
            kept: kept.bridge,
            kept_auto: kept.auto,
            dropped: lost.bridge,
            dropped_auto: lost.auto,
        })
    })
    .into_iter()
    .filter_map(|(value, owner)| Some((value as u16, topo.index_of(owner)?)))
    .collect()
}
