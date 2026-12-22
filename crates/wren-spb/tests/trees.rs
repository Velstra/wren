//! Where the computing bridge sits on each tree ([`compute_with_trees`]): the
//! input of the agreement protocol's forwarding checks.

mod common;

use std::collections::BTreeMap;

use common::{connect2, sid, topology, Bridge};
use wren_spb::{compute, compute_with_trees, TreeKey, TreePosition};

/// :1 -10- :2 -20- :3, B-VID 100 on ECT 01, each bridge set up by `f`.
fn line(f: impl Fn(u8, Bridge) -> Bridge) -> Vec<Bridge> {
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| f(n, Bridge::new(sid(n)).spbm(100, 1)))
        .collect();
    connect2(&mut b, 0, 1, 10, 10);
    connect2(&mut b, 1, 2, 20, 20);
    b
}

fn tree(root: u8) -> TreeKey {
    TreeKey {
        vid: 100,
        root: sid(root),
    }
}

#[test]
fn a_multicast_tree_is_described_with_its_children() {
    let topo = topology(&line(|_, b| b.isid(100, 7, true, true)));
    let (state, trees) = compute_with_trees(&topo, sid(2));
    assert_eq!(state, compute(&topo, sid(2)));
    assert_eq!(
        trees[&tree(1)],
        TreePosition {
            cost: 10,
            parent: Some(sid(1)),
            children: BTreeMap::from([(sid(3), 30)]),
        }
    );
    assert_eq!(
        trees[&tree(3)],
        TreePosition {
            cost: 20,
            parent: Some(sid(3)),
            children: BTreeMap::from([(sid(1), 30)]),
        }
    );
    // The source of a tree is its root.
    let (_, at_root) = compute_with_trees(&topo, sid(1));
    assert_eq!(
        at_root[&tree(1)],
        TreePosition {
            cost: 0,
            parent: None,
            children: BTreeMap::from([(sid(2), 10)]),
        }
    );
}

#[test]
fn a_unicast_only_tree_is_described_from_the_bridge_s_own_tree() {
    // No multicast (neither T nor R): the trees towards the other bridges are
    // known from the unicast entries only.
    let topo = topology(&line(|_, b| b.isid(100, 7, false, false)));
    let (state, trees) = compute_with_trees(&topo, sid(1));
    assert!(state.spbm_multicast.is_empty());
    assert_eq!(
        trees[&tree(3)],
        TreePosition {
            cost: 30,
            parent: Some(sid(2)),
            children: BTreeMap::new(),
        }
    );
    assert_eq!(trees[&tree(2)].cost, 10);
    assert_eq!(
        trees.len(),
        2,
        "no tree of its own: nothing is forwarded on it"
    );
}

#[test]
fn a_bridge_outside_the_topology_sits_on_no_tree() {
    let topo = topology(&line(|_, b| b.isid(100, 7, true, true)));
    let (state, trees) = compute_with_trees(&topo, sid(9));
    assert_eq!(state, compute(&topo, sid(9)));
    assert!(trees.is_empty());
}
