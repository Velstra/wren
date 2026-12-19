//! One shortest-path tree under one ECT-ALGORITHM: Dijkstra with the 802.1aq
//! tie-breaking rule.
//!
//! # The rule
//!
//! Paths are ordered by three keys, in this order:
//!
//! 1. **Sum of link costs**, each link costing the larger of its two ends'
//!    SPB-LINK-METRICs (RFC 6329 §11; applied in [`crate::topology`]).
//! 2. **Fewest hops** "between the fork/join points" (RFC 6329 §11). Two
//!    equal-cost candidates share the path up to their fork, so this equals
//!    fewest hops in total.
//! 3. **Lowest PATH ID** after masking (RFC 6329 §11-12). The IEEE 802.1aq ECT
//!    framework proposal (IEEE 802.1 document aq-ashwood-ECT-framework-1109)
//!    defines the PATH ID as "a lexicographically ordered list of the BridgeIds
//!    forming the Path", and its implementation note: "LowPathId will pick path
//!    with the minimum BridgeId between fork/join points [...] just backtrack
//!    when join occurs [...] LowPathId is the path with the min of the two mins
//!    between fork/join." The algorithm of index `i` XORs every Bridge ID byte
//!    with `ECT-MASK{i}` first (RFC 6329 §12).
//!
//! The implementation backtracks exactly as described: when a vertex `v` is
//! reached at equal cost and equal hops from a second parent, both parents'
//! (settled, final) paths are walked up in lock-step until they meet; the
//! branch holding the smaller masked Bridge ID keeps `v`. Because the two
//! branches are disjoint and of equal length, "min of the two mins" gives the
//! same answer as comparing the two full sorted PATH ID lists
//! lexicographically — the test suite checks that against a brute-force
//! enumeration of every simple path.
//!
//! # Why the result is symmetric and congruent
//!
//! The ordering compares a path only through its cost, its hop count and the
//! *set* of bridges on it, none of which depend on the direction, so the best
//! path from A to B is the reverse of the best path from B to A. Every prefix
//! of a best path is itself a best path (a better prefix would make a better
//! whole, and a repeated bridge always costs at least one extra hop), so the
//! per-root trees agree with one another: a bridge on the best path from S to D
//! forwards towards D exactly as its own tree does. Ties cannot survive the
//! third key: two parents with equal cost and hops whose best paths held the
//! same bridge set would each lie on the other's path, strictly before
//! themselves.
//!
//! A heap ordered by `(cost, hops)` guarantees that every equal-cost parent of
//! `v` is settled before `v` even on zero-cost links (it has one hop fewer).
//!
//! An overloaded bridge other than the root is reached but never expanded: it
//! is never transited, in either direction.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::ect::EctAlgorithm;
use crate::topology::SpbTopology;

/// A shortest-path tree rooted at one bridge, over the bridges an `active`
/// mask admits, under one ECT-ALGORITHM. Vertices are topology indexes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Spt {
    root: usize,
    ect: EctAlgorithm,
    cost: Vec<Option<u64>>,
    hops: Vec<u32>,
    parent: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    first_hop: Vec<Option<usize>>,
    /// Reached vertices in the order they were settled (parents first).
    order: Vec<usize>,
}

impl Spt {
    /// Compute the tree rooted at `root` over the bridges with `active[i]`
    /// set. An inactive root reaches nothing, not even itself.
    pub fn compute(topo: &SpbTopology, active: &[bool], root: usize, ect: EctAlgorithm) -> Spt {
        let n = topo.len();
        let mut spt = Spt {
            root,
            ect,
            cost: vec![None; n],
            hops: vec![0; n],
            parent: vec![None; n],
            children: vec![Vec::new(); n],
            first_hop: vec![None; n],
            order: Vec::new(),
        };
        if !active.get(root).copied().unwrap_or(false) {
            return spt;
        }
        let masked: Vec<u64> = topo
            .nodes()
            .iter()
            .map(|node| node.bridge_id.masked(ect))
            .collect();
        let mut settled = vec![false; n];
        let mut order = Vec::with_capacity(n);
        let mut heap = BinaryHeap::new();
        spt.cost[root] = Some(0);
        heap.push(Reverse((0u64, 0u32, root)));

        while let Some(Reverse((cost, hops, u))) = heap.pop() {
            if settled[u] {
                continue;
            }
            settled[u] = true;
            order.push(u);
            if u != root && topo.node(u).overload {
                continue;
            }
            for &(v, link) in topo.neighbors(u) {
                if !active[v] || settled[v] {
                    continue;
                }
                let key = (cost + u64::from(link), hops + 1);
                let better = match spt.cost[v] {
                    None => true,
                    Some(old) => match key.cmp(&(old, spt.hops[v])) {
                        std::cmp::Ordering::Less => true,
                        std::cmp::Ordering::Equal => {
                            let current = spt.parent[v].expect("a reached non-root has a parent");
                            spt.low_path_id_via(&masked, u, current)
                        }
                        std::cmp::Ordering::Greater => false,
                    },
                };
                if better {
                    let new_key = Some(key.0) != spt.cost[v] || key.1 != spt.hops[v];
                    spt.cost[v] = Some(key.0);
                    spt.hops[v] = key.1;
                    spt.parent[v] = Some(u);
                    if new_key {
                        heap.push(Reverse((key.0, key.1, v)));
                    }
                }
            }
        }

        for &v in &order {
            let Some(p) = spt.parent[v] else { continue };
            spt.children[p].push(v);
            spt.first_hop[v] = if p == root { Some(v) } else { spt.first_hop[p] };
        }
        for c in &mut spt.children {
            c.sort_unstable();
        }
        spt.order = order;
        spt
    }

    /// Whether the path through settled parent `a` has a lower (masked) PATH
    /// ID than the path through settled parent `b`; both have equal hops.
    /// Walks both up to their fork and compares the smallest masked Bridge ID
    /// of each branch (the fork itself is common and excluded).
    fn low_path_id_via(&self, masked: &[u64], mut a: usize, mut b: usize) -> bool {
        let (mut min_a, mut min_b) = (u64::MAX, u64::MAX);
        while a != b {
            min_a = min_a.min(masked[a]);
            min_b = min_b.min(masked[b]);
            a = self.parent[a].expect("equal-hop branches meet at or before the root");
            b = self.parent[b].expect("equal-hop branches meet at or before the root");
        }
        min_a < min_b
    }

    /// The root bridge's index.
    pub fn root(&self) -> usize {
        self.root
    }

    /// The ECT-ALGORITHM the tree was computed with.
    pub fn ect(&self) -> EctAlgorithm {
        self.ect
    }

    /// Whether `v` is reachable from the root (the root itself included).
    pub fn reaches(&self, v: usize) -> bool {
        self.cost[v].is_some()
    }

    /// The path cost from the root to `v`.
    pub fn cost(&self, v: usize) -> Option<u64> {
        self.cost[v]
    }

    /// The hop count from the root to `v`.
    pub fn hops(&self, v: usize) -> Option<u32> {
        self.cost[v].map(|_| self.hops[v])
    }

    /// `v`'s parent: its neighbour towards the root (`None` for the root and
    /// for unreachable bridges).
    pub fn parent(&self, v: usize) -> Option<usize> {
        self.parent[v]
    }

    /// `v`'s children, ascending.
    pub fn children(&self, v: usize) -> &[usize] {
        &self.children[v]
    }

    /// The root's neighbour on the path to `v` (`None` for the root and for
    /// unreachable bridges).
    pub fn first_hop(&self, v: usize) -> Option<usize> {
        self.first_hop[v]
    }

    /// The path from the root to `v`, both ends included.
    pub fn path(&self, v: usize) -> Option<Vec<usize>> {
        self.cost[v]?;
        let mut path = vec![v];
        let mut x = v;
        while let Some(p) = self.parent[x] {
            path.push(p);
            x = p;
        }
        path.reverse();
        Some(path)
    }

    /// For every vertex, the child of `a` whose subtree holds it (`None` for
    /// `a` itself and for vertices outside `a`'s subtree): [`Self::child_toward`]
    /// for all vertices at once, in one pass over the tree.
    pub fn branches_below(&self, a: usize) -> Vec<Option<usize>> {
        let mut branch = vec![None; self.cost.len()];
        for &v in &self.order {
            branch[v] = match self.parent[v] {
                Some(p) if p == a => Some(v),
                Some(p) => branch[p],
                None => None,
            };
        }
        branch
    }

    /// The child of `a` whose subtree holds `d`: the bridge after `a` on the
    /// path from the root to `d`. `None` if `a` is not a proper ancestor of
    /// `d`.
    pub fn child_toward(&self, a: usize, d: usize) -> Option<usize> {
        let mut x = d;
        while let Some(p) = self.parent[x] {
            if p == a {
                return Some(x);
            }
            x = p;
        }
        None
    }
}
