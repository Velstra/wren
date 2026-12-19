//! Property tests over seeded random topologies. There is no open-source SPB
//! implementation to compare against on the wire, so these check the
//! properties SPB's correctness rests on, each against something other than
//! the code under test:
//!
//! * the tree path equals the best path of a brute-force enumeration of every
//!   simple path, ordered by (cost, hops, sorted masked Bridge IDs) — the
//!   PATH ID definition, not the backtracking the implementation uses;
//! * symmetry: the path A→B is the reverse of B→A, for every ECT algorithm;
//! * congruence: a unicast frame forwarded hop by hop through every bridge's
//!   *own*, independently computed FDB reaches its destination, without a
//!   loop, at the shortest-path cost, and passes the ingress check at every hop;
//! * multicast and SPBV trees deliver exactly one copy to every receiver (every
//!   bridge, for an SPVID), pass the ingress check, and leave no state on
//!   bridges the frames never reach;
//! * the diff of two states replays one onto the other.

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use common::{all_states, random_bridges, topology, Bridge, Rng};
use wren_isis::SystemId;
use wren_spb::{
    EctAlgorithm, ForwardingDiff, ForwardingState, SpbTopology, SpbmMulticastKey, SpbvMulticastKey,
    Spt, UnicastKey,
};

/// Make some bridges overloaded and some link ends "do not use".
fn sprinkle_faults(rng: &mut Rng, bridges: &mut [Bridge]) {
    for b in bridges.iter_mut() {
        if rng.chance(10) {
            b.mt_overload = true;
        }
        for link in b.links.iter_mut() {
            if rng.chance(3) {
                link.2 = Some(0x00ff_ffff);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Brute force reference
// ---------------------------------------------------------------------------

/// The best path from `a` to `b` by enumerating every simple path: minimum
/// (cost, hops, sorted list of masked Bridge IDs), transit only through
/// bridges that are not overloaded.
fn brute_force(topo: &SpbTopology, a: usize, b: usize, ect: EctAlgorithm) -> Option<Vec<usize>> {
    type Key = (u64, usize, Vec<u64>);
    fn walk(
        topo: &SpbTopology,
        ect: EctAlgorithm,
        b: usize,
        path: &mut Vec<usize>,
        cost: u64,
        best: &mut Option<(Key, Vec<usize>)>,
    ) {
        let x = *path.last().unwrap();
        if x == b {
            let mut ids: Vec<u64> = path
                .iter()
                .map(|&i| topo.node(i).bridge_id.masked(ect))
                .collect();
            ids.sort_unstable();
            let key = (cost, path.len(), ids);
            if best.as_ref().is_none_or(|(k, _)| key < *k) {
                *best = Some((key, path.clone()));
            }
            return;
        }
        if path.len() > 1 && topo.node(x).overload {
            return;
        }
        for &(y, c) in topo.neighbors(x) {
            if !path.contains(&y) {
                path.push(y);
                walk(topo, ect, b, path, cost + u64::from(c), best);
                path.pop();
            }
        }
    }
    let mut best = None;
    walk(topo, ect, b, &mut vec![a], 0, &mut best);
    best.map(|(_, p)| p)
}

#[test]
fn trees_match_a_brute_force_enumeration_of_every_simple_path() {
    let mut rng = Rng::new(0x5eed_0001);
    let mut checked = 0usize;
    for _ in 0..150 {
        let n = 4 + rng.below(5) as usize;
        let extra = rng.below(7) as usize;
        let mut bridges = random_bridges(&mut rng, n, extra, 3, 20);
        // Shift every metric down by one: costs 0..=2, so zero-cost links
        // (where only the hop count orders a parent before its child) occur.
        for b in bridges.iter_mut() {
            for link in b.links.iter_mut() {
                link.2 = link.2.map(|m| m - 1);
            }
        }
        sprinkle_faults(&mut rng, &mut bridges);
        let topo = topology(&bridges);
        let active = vec![true; topo.len()];
        for ect in EctAlgorithm::all() {
            for a in 0..topo.len() {
                let tree = Spt::compute(&topo, &active, a, ect);
                for b in 0..topo.len() {
                    assert_eq!(
                        tree.path(b),
                        brute_force(&topo, a, b, ect),
                        "{a}->{b} under {ect:?} in {topo:?}"
                    );
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 50_000, "{checked}");
}

#[test]
fn paths_are_symmetric_for_every_algorithm() {
    let mut rng = Rng::new(0x5eed_0002);
    for _ in 0..12 {
        let n = 20 + rng.below(30) as usize;
        let mut bridges = random_bridges(&mut rng, n, n, 4, 25);
        sprinkle_faults(&mut rng, &mut bridges);
        let topo = topology(&bridges);
        let active = vec![true; topo.len()];
        for ect in EctAlgorithm::all() {
            let trees: Vec<Spt> = (0..topo.len())
                .map(|r| Spt::compute(&topo, &active, r, ect))
                .collect();
            for a in 0..topo.len() {
                for b in 0..topo.len() {
                    let forward = trees[a].path(b);
                    let mut back = trees[b].path(a);
                    if let Some(p) = back.as_mut() {
                        p.reverse();
                    }
                    assert_eq!(forward, back, "{a}<->{b} under {ect:?}");
                    assert_eq!(trees[a].cost(b), trees[b].cost(a));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// A random SPBM + SPBV network, every bridge computing its own state
// ---------------------------------------------------------------------------

const SPBM_VIDS: [u16; 2] = [100, 101];
const SPBV_BASE: u16 = 200;
const ISIDS: [u32; 4] = [1, 2, 3, 0x00ab_cdef];
const GROUPS: [[u8; 6]; 2] = [[0x01, 0, 0x5e, 0, 0, 1], [0x01, 0, 0x5e, 0, 0, 2]];

struct World {
    topo: SpbTopology,
    states: BTreeMap<SystemId, ForwardingState>,
    /// (B-VID or Base VID, ECT) of each VID, for the reference trees.
    ects: BTreeMap<u16, EctAlgorithm>,
    /// The bridges configured with each VID on that ECT. About one bridge in
    /// eight lacks B-VID 101 or maps it to a different ECT.
    members: BTreeMap<u16, BTreeSet<SystemId>>,
}

impl World {
    fn random(rng: &mut Rng, n: usize) -> World {
        let ects = [
            1 + rng.below(16) as u8,
            1 + rng.below(16) as u8,
            1 + rng.below(16) as u8,
        ];
        let extra = n + rng.below(n as u64) as usize;
        let mut bridges = random_bridges(rng, n, extra, 4, 20);
        sprinkle_faults(rng, &mut bridges);
        let mut members: BTreeMap<u16, BTreeSet<SystemId>> = BTreeMap::new();
        let bridges: Vec<Bridge> = bridges
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                let spvid = 1000 + i as u16;
                let mut b = b
                    .spbm(SPBM_VIDS[0], ects[0])
                    .spbv(SPBV_BASE, ects[2], spvid);
                members.entry(SPBM_VIDS[0]).or_default().insert(b.sys);
                members.entry(SPBV_BASE).or_default().insert(b.sys);
                match rng.below(16) {
                    0 => {}
                    1 => b = b.spbm(SPBM_VIDS[1], ects[1] % 16 + 1),
                    _ => {
                        b = b.spbm(SPBM_VIDS[1], ects[1]);
                        members.entry(SPBM_VIDS[1]).or_default().insert(b.sys);
                    }
                }
                for &bvid in &SPBM_VIDS {
                    for &isid in &ISIDS {
                        if rng.chance(40) {
                            b = b.isid(bvid, isid, rng.chance(50), rng.chance(70));
                        }
                    }
                }
                for g in GROUPS {
                    if rng.chance(40) {
                        b = b.spbv_mac(spvid, g, rng.chance(50), rng.chance(70));
                    }
                }
                b
            })
            .collect();
        let topo = topology(&bridges);
        let states = all_states(&topo);
        let ects = [SPBM_VIDS[0], SPBM_VIDS[1], SPBV_BASE]
            .into_iter()
            .zip(ects.map(|e| EctAlgorithm::from_index(e).unwrap()))
            .collect();
        World {
            topo,
            states,
            ects,
            members,
        }
    }

    fn sys(&self, i: usize) -> SystemId {
        self.topo.node(i).system_id
    }

    fn is_member(&self, vid: u16, i: usize) -> bool {
        self.members[&vid].contains(&self.sys(i))
    }

    fn tree(&self, vid: u16, root: usize) -> Spt {
        let active: Vec<bool> = (0..self.topo.len())
            .map(|i| self.is_member(vid, i))
            .collect();
        Spt::compute(&self.topo, &active, root, self.ects[&vid])
    }

    fn cost(&self, a: SystemId, b: SystemId) -> u64 {
        u64::from(
            self.topo
                .link_cost(a, b)
                .expect("forwarded over a real link"),
        )
    }
}

/// Follow unicast FDBs from `src` to `dst` on `vid`; check every hop.
fn walk_unicast(
    w: &World,
    vid: u16,
    table: impl Fn(&ForwardingState) -> &BTreeMap<UnicastKey, wren_spb::UnicastEntry>,
    src: usize,
    dst: usize,
) {
    let tree = w.tree(vid, src);
    let (s, d) = (w.sys(src), w.sys(dst));
    let to_d = UnicastKey { vid, mac: d.0 };
    let to_s = UnicastKey { vid, mac: s.0 };
    if !tree.reaches(dst) {
        assert!(!table(&w.states[&s]).contains_key(&to_d), "{s:?}->{d:?}");
        return;
    }
    let mut x = s;
    let mut hops = vec![s];
    let mut cost = 0;
    while x != d {
        let next = table(&w.states[&x])[&to_d].next_hop;
        cost += w.cost(x, next);
        // Ingress check (RFC 6329 §4.2): the receiving bridge's entry for the
        // source B-MAC must point back at the port the frame came in on.
        assert_eq!(table(&w.states[&next])[&to_s].next_hop, x, "ingress check");
        assert!(!hops.contains(&next), "loop {hops:?} -> {next:?}");
        hops.push(next);
        x = next;
    }
    assert_eq!(Some(cost), tree.cost(dst));
    let expected: Vec<SystemId> = tree.path(dst).unwrap().iter().map(|&i| w.sys(i)).collect();
    assert_eq!(hops, expected);
}

/// What a flood from one source looks like: per bridge, how often it was
/// reached and how many local copies it delivered.
#[derive(Default)]
struct Flood {
    reached: BTreeMap<SystemId, usize>,
    delivered: BTreeMap<SystemId, usize>,
}

/// Flood a frame from `source` using `lookup(bridge) -> (incoming, outgoing,
/// local)`, checking the ingress port at every bridge.
fn flood<F>(source: SystemId, lookup: F) -> Flood
where
    F: Fn(SystemId) -> Option<(Option<SystemId>, BTreeSet<SystemId>, bool)>,
{
    let mut out = Flood::default();
    let mut queue = VecDeque::from([(source, None)]);
    while let Some((x, from)) = queue.pop_front() {
        let Some((incoming, outgoing, local)) = lookup(x) else {
            panic!("{x:?} got a frame from {from:?} but has no entry");
        };
        assert_eq!(incoming, from, "ingress check at {x:?}");
        *out.reached.entry(x).or_default() += 1;
        assert_eq!(out.reached[&x], 1, "{x:?} reached twice: a loop");
        if local {
            *out.delivered.entry(x).or_default() += 1;
        }
        for o in outgoing {
            queue.push_back((o, Some(x)));
        }
    }
    out
}

#[test]
fn unicast_is_congruent_hop_by_hop() {
    let mut rng = Rng::new(0x5eed_0003);
    for _ in 0..8 {
        let n = 15 + rng.below(25) as usize;
        let w = World::random(&mut rng, n);
        for src in 0..n {
            for dst in 0..n {
                if src == dst {
                    continue;
                }
                for &vid in &SPBM_VIDS {
                    // A bridge on another ECT for the VID computes a
                    // different (consistent) tree set of its own.
                    if w.is_member(vid, src) {
                        walk_unicast(&w, vid, |s| &s.spbm_unicast, src, dst);
                    }
                }
            }
        }
    }
}

#[test]
fn spbm_multicast_delivers_one_copy_to_every_receiver() {
    let mut rng = Rng::new(0x5eed_0004);
    let mut trees = 0;
    for _ in 0..10 {
        let n = 10 + rng.below(30) as usize;
        let w = World::random(&mut rng, n);
        for &bvid in &SPBM_VIDS {
            for &isid in &ISIDS {
                let member = |i: usize, t: bool| {
                    w.topo.node(i).services.iter().any(|si| {
                        si.base_vid == bvid
                            && si
                                .isids
                                .iter()
                                .any(|e| e.isid == isid && if t { e.transmit } else { e.receive })
                    })
                };
                for s in (0..n).filter(|&s| member(s, true) && w.is_member(bvid, s)) {
                    let tree = w.tree(bvid, s);
                    let receivers: BTreeSet<SystemId> = (0..n)
                        .filter(|&r| r != s && member(r, false) && tree.reaches(r))
                        .map(|r| w.sys(r))
                        .collect();
                    let key = SpbmMulticastKey {
                        bvid,
                        isid,
                        source: w.sys(s),
                    };
                    let holders: BTreeSet<SystemId> = w
                        .states
                        .iter()
                        .filter(|(_, st)| st.spbm_multicast.contains_key(&key))
                        .map(|(b, _)| *b)
                        .collect();
                    if receivers.is_empty() {
                        assert!(holders.is_empty(), "state for a tree with no receiver");
                        continue;
                    }
                    let f = flood(w.sys(s), |x| {
                        w.states[&x].spbm_multicast.get(&key).map(|e| {
                            let src_id = w.topo.node(s).instance.sp_source_id;
                            assert_eq!(e.da, wren_spb::spbm_multicast_da(src_id, isid));
                            (e.incoming, e.outgoing.clone(), e.local)
                        })
                    });
                    let delivered: BTreeSet<SystemId> = f.delivered.keys().copied().collect();
                    assert_eq!(delivered, receivers);
                    assert!(f.delivered.values().all(|&c| c == 1));
                    // No stray state: only bridges the frame reaches hold an
                    // entry, and every one of them is on a path to a receiver.
                    let reached: BTreeSet<SystemId> = f.reached.keys().copied().collect();
                    assert_eq!(holders, reached);
                    trees += 1;
                }
            }
        }
    }
    assert!(trees > 100, "{trees}");
}

#[test]
fn spbv_trees_reach_every_bridge_once_and_groups_every_receiver_once() {
    let mut rng = Rng::new(0x5eed_0005);
    for _ in 0..10 {
        let n = 10 + rng.below(30) as usize;
        let w = World::random(&mut rng, n);
        for s in 0..n {
            let tree = w.tree(SPBV_BASE, s);
            // The SPVID tree: every reachable bridge exactly once.
            let f = flood(w.sys(s), |x| {
                let source = w.sys(s);
                w.states[&x]
                    .spbv_spvid
                    .values()
                    .find(|e| e.source == source)
                    .map(|e| (e.incoming, e.outgoing.clone(), true))
            });
            let reachable: BTreeSet<SystemId> = (0..n)
                .filter(|&i| tree.reaches(i))
                .map(|i| w.sys(i))
                .collect();
            let reached: BTreeSet<SystemId> = f.reached.keys().copied().collect();
            assert_eq!(reached, reachable);
            // The random bridges were shuffled, so look the SPVID up.
            let own = w
                .topo
                .node(s)
                .instance
                .trees
                .iter()
                .find(|t| t.base_vid == SPBV_BASE)
                .unwrap()
                .spvid;
            assert!(w.states[&w.sys(s)].spbv_spvid.contains_key(&own));

            // Groups.
            for g in GROUPS {
                let has = |i: usize, t: bool| {
                    w.topo.node(i).spbv_addrs.iter().any(|a| {
                        a.macs
                            .iter()
                            .any(|m| m.mac == g && if t { m.transmit } else { m.receive })
                    })
                };
                if !has(s, true) {
                    continue;
                }
                let receivers: BTreeSet<SystemId> = (0..n)
                    .filter(|&r| r != s && has(r, false) && tree.reaches(r))
                    .map(|r| w.sys(r))
                    .collect();
                let key = SpbvMulticastKey {
                    spvid: own,
                    group: g,
                };
                if receivers.is_empty() {
                    assert!(w
                        .states
                        .values()
                        .all(|st| !st.spbv_multicast.contains_key(&key)));
                    continue;
                }
                let f = flood(w.sys(s), |x| {
                    w.states[&x]
                        .spbv_multicast
                        .get(&key)
                        .map(|e| (e.incoming, e.outgoing.clone(), e.local))
                });
                let delivered: BTreeSet<SystemId> = f.delivered.keys().copied().collect();
                assert_eq!(delivered, receivers);
            }
        }
    }
}

#[test]
fn diffs_replay_old_onto_new() {
    let mut rng = Rng::new(0x5eed_0006);
    let mut changed = 0;
    for round in 0..20 {
        let n = 8 + rng.below(20) as usize;
        let w = World::random(&mut rng, n);
        // The same network with one bridge gone (as if its LSP were purged)
        // and about a third of the links re-weighted.
        let victim = w.sys(round % n);
        let topo = changed_copy(&w.topo, victim);
        for node in topo.nodes() {
            let before = &w.states[&node.system_id];
            let after = wren_spb::compute(&topo, node.system_id);
            let d = ForwardingDiff::between(before, &after);
            changed += d.len();
            let mut replayed = d.apply(before);
            replayed.issues.clone_from(&after.issues);
            assert_eq!(replayed, after);
            assert!(ForwardingDiff::between(&after, &after).is_empty());
        }
    }
    assert!(changed > 100, "{changed}");
}

/// `topo` rebuilt without bridge `gone`, with every link whose two System ID
/// suffixes sum to a multiple of three made one more expensive (a symmetric
/// change: both ends compute the same sum).
fn changed_copy(topo: &SpbTopology, gone: SystemId) -> SpbTopology {
    let bridges: Vec<Bridge> = topo
        .nodes()
        .iter()
        .filter(|n| n.system_id != gone)
        .map(|n| {
            let mut b = Bridge::new(n.system_id);
            b.priority = n.bridge_id.priority();
            b.sp_source_id = n.instance.sp_source_id;
            b.trees = n.instance.trees.clone();
            b.services = n.services.clone();
            b.spbv_addrs = n.spbv_addrs.clone();
            b.mt_overload = n.overload;
            let me = topo.index_of(n.system_id).unwrap();
            b.links = topo
                .neighbors(me)
                .iter()
                .map(|&(j, c)| {
                    let other = topo.node(j).system_id;
                    let sum = u32::from(n.system_id.0[5]) + u32::from(other.0[5]);
                    (other, 0, Some(c + u32::from(sum % 3 == 0)))
                })
                .collect();
            b
        })
        .collect();
    topology(&bridges)
}
