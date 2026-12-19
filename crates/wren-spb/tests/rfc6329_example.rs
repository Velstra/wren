//! The worked examples of RFC 6329 §5 (SPBM), §6 (SPBV) and §11 (tie-breaking),
//! reproduced from the RFC's own figures. The expected tables below are copied
//! from Figures 3, 4, 6 and 7 of the RFC, not derived from this code, so they
//! are a check against a source outside this crate.
//!
//! Figure 2 / Figure 5 network (all links cost 1, Bridge Priority 0, B-MACs
//! 4455-6677-00xx, interface numbers next to each link end):
//!
//! ```text
//!                     +----+           +----+
//!                     | :4 | 2 ------1 | :5 |
//!                     +----+           +----+
//!                    1      3         3      2
//!                   /        \       /        \
//!                  1          4     3          2
//!               +----+        +----+          +----+
//!               | :1 | 2----1 | :2 | 2------1 | :3 |
//!               +----+        +----+          +----+
//!                  3          6     5          3
//!                   \        /       \        /
//!                    3      2         1      2
//!                     +----+           +----+
//!                     | :6 | 1-------3 | :7 |
//!                     +----+           +----+
//! ```

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{sid, topology, Bridge};
use wren_isis::SystemId;
use wren_spb::{EctAlgorithm, SpbTopology, Spt};

/// (bridge, its port, neighbour, the neighbour's port) for every link.
const LINKS: [(u8, u8, u8, u8); 12] = [
    (1, 1, 4, 1),
    (1, 2, 2, 1),
    (1, 3, 6, 3),
    (4, 2, 5, 1),
    (4, 3, 2, 4),
    (5, 3, 2, 3),
    (5, 2, 3, 2),
    (2, 2, 3, 1),
    (2, 6, 6, 2),
    (2, 5, 7, 1),
    (3, 3, 7, 2),
    (6, 1, 7, 3),
];

/// The port of `bridge` that leads to `nbr`.
fn port(bridge: u8, nbr: SystemId) -> u8 {
    LINKS
        .iter()
        .find_map(|&(a, pa, b, pb)| {
            if a == bridge && sid(b) == nbr {
                Some(pa)
            } else if b == bridge && sid(a) == nbr {
                Some(pb)
            } else {
                None
            }
        })
        .expect("a neighbour is on a link")
}

fn ports(bridge: u8, nbrs: &BTreeSet<SystemId>) -> BTreeSet<u8> {
    nbrs.iter().map(|&n| port(bridge, n)).collect()
}

/// The seven bridges, linked, each configured by `f`.
fn network(f: impl Fn(u8, Bridge) -> Bridge) -> Vec<Bridge> {
    let mut bridges: Vec<Bridge> = (1..=7).map(|n| f(n, Bridge::new(sid(n)))).collect();
    for &(a, _, b, _) in &LINKS {
        common::connect(&mut bridges, usize::from(a - 1), usize::from(b - 1), 1);
    }
    bridges
}

/// §5: SPBM, B-VID 100 on ECT 00-80-C2-01; :1, :3, :5, :7 transmit and receive
/// I-SID 1.
fn spbm_network() -> SpbTopology {
    topology(&network(|n, b| {
        let b = b.spbm(100, 1);
        if n % 2 == 1 {
            b.isid(100, 1, true, true)
        } else {
            b
        }
    }))
}

fn mac(n: u8) -> [u8; 6] {
    sid(n).0
}

fn last_byte(s: SystemId) -> u8 {
    s.0[5]
}

#[test]
fn two_hop_paths_are_the_ones_listed_in_section_5() {
    let topo = spbm_network();
    let active = vec![true; topo.len()];
    let mut two_hop = BTreeSet::new();
    for a in 0..topo.len() {
        let tree = Spt::compute(&topo, &active, a, EctAlgorithm::LOW_PATH_ID);
        for b in a + 1..topo.len() {
            let path = tree.path(b).unwrap();
            if path.len() == 3 {
                let p: Vec<u8> = path
                    .iter()
                    .map(|&i| last_byte(topo.node(i).system_id))
                    .collect();
                two_hop.insert((p[0], p[1], p[2]));
            }
        }
    }
    // RFC 6329 §5: { 1-2-3, 1-2-5, 1-2-7, 6-2-5, 4-2-7, 4-1-6, 5-2-7, 6-2-3,
    // 4-2-3 }, each written here from its lower end.
    let expected: BTreeSet<(u8, u8, u8)> = [
        (1, 2, 3),
        (1, 2, 5),
        (1, 2, 7),
        (5, 2, 6),
        (4, 2, 7),
        (4, 1, 6),
        (5, 2, 7),
        (3, 2, 6),
        (3, 2, 4),
    ]
    .into();
    assert_eq!(two_hop, expected);
}

#[test]
fn spbm_fdb_of_node_1_is_figure_3() {
    let topo = spbm_network();
    let state = wren_spb::compute(&topo, sid(1));
    let unicast: BTreeMap<[u8; 6], u8> = state
        .spbm_unicast
        .iter()
        .map(|(k, e)| {
            assert_eq!(k.vid, 100);
            (k.mac, port(1, e.next_hop))
        })
        .collect();
    // Figure 3: :2 if/2, :3 if/2, :4 if/1, :5 if/2, :6 if/3, :7 if/2.
    let expected: BTreeMap<[u8; 6], u8> = [
        (mac(2), 2),
        (mac(3), 2),
        (mac(4), 1),
        (mac(5), 2),
        (mac(6), 3),
        (mac(7), 2),
    ]
    .into();
    assert_eq!(unicast, expected);

    // Figure 3: the one multicast entry, M| if/00 | 7300-0100-0001 | {if/2}.
    let forwarding: Vec<_> = state
        .spbm_multicast
        .iter()
        .filter(|(_, e)| !e.outgoing.is_empty())
        .collect();
    assert_eq!(forwarding.len(), 1);
    let (key, entry) = forwarding[0];
    assert_eq!((key.bvid, key.isid, key.source), (100, 1, sid(1)));
    assert_eq!(entry.da, [0x73, 0x00, 0x01, 0x00, 0x00, 0x01]);
    assert_eq!(entry.incoming, None);
    assert_eq!(ports(1, &entry.outgoing), [2].into());
    assert!(!entry.local);

    // Not in the RFC's figure, which lists network ports only: :1 receives the
    // trees of :3, :5 and :7, all arriving on if/2, and delivers them locally.
    let receiving: BTreeMap<u8, (Option<u8>, bool)> = state
        .spbm_multicast
        .iter()
        .filter(|(_, e)| e.outgoing.is_empty())
        .map(|(k, e)| {
            (
                last_byte(k.source),
                (e.incoming.map(|n| port(1, n)), e.local),
            )
        })
        .collect();
    assert_eq!(
        receiving,
        [
            (3, (Some(2), true)),
            (5, (Some(2), true)),
            (7, (Some(2), true))
        ]
        .into()
    );
}

#[test]
fn spbm_fdb_of_node_2_is_figure_4() {
    let topo = spbm_network();
    let state = wren_spb::compute(&topo, sid(2));
    let unicast: BTreeMap<[u8; 6], u8> = state
        .spbm_unicast
        .iter()
        .map(|(k, e)| (k.mac, port(2, e.next_hop)))
        .collect();
    // Figure 4: :1 if/1, :3 if/2, :4 if/4, :5 if/3, :6 if/6, :7 if/5.
    let expected: BTreeMap<[u8; 6], u8> = [
        (mac(1), 1),
        (mac(3), 2),
        (mac(4), 4),
        (mac(5), 3),
        (mac(6), 6),
        (mac(7), 5),
    ]
    .into();
    assert_eq!(unicast, expected);

    // Figure 4, multicast: (IN/IF, DA, OUT/IFs).
    let multicast: BTreeSet<(u8, [u8; 6], BTreeSet<u8>)> = state
        .spbm_multicast
        .values()
        .map(|e| {
            assert!(!e.local, ":2 is not a member of I-SID 1");
            (port(2, e.incoming.unwrap()), e.da, ports(2, &e.outgoing))
        })
        .collect();
    let expected: BTreeSet<(u8, [u8; 6], BTreeSet<u8>)> = [
        (1, [0x73, 0x00, 0x01, 0x00, 0x00, 0x01], [2, 3, 5].into()),
        (2, [0x73, 0x00, 0x03, 0x00, 0x00, 0x01], [1].into()),
        (3, [0x73, 0x00, 0x05, 0x00, 0x00, 0x01], [1, 5].into()),
        (5, [0x73, 0x00, 0x07, 0x00, 0x00, 0x01], [1, 3].into()),
    ]
    .into();
    assert_eq!(multicast, expected);
}

/// §6: SPBV, Base VID 100 on ECT 00-80-C2-01, SPVID = 100 + node number; :1,
/// :3, :5, :7 transmit and receive group 0300-0000-000f.
fn spbv_network() -> SpbTopology {
    const GROUP: [u8; 6] = [0x03, 0x00, 0x00, 0x00, 0x00, 0x0f];
    topology(&network(|n, b| {
        let spvid = 100 + u16::from(n);
        let b = b.spbv(100, 1, spvid);
        if n % 2 == 1 {
            b.spbv_mac(spvid, GROUP, true, true)
        } else {
            b
        }
    }))
}

#[test]
fn spbv_fdb_of_node_2_is_figure_6() {
    let topo = spbv_network();
    let state = wren_spb::compute(&topo, sid(2));
    let fdb: BTreeMap<u16, (Option<u8>, BTreeSet<u8>)> = state
        .spbv_spvid
        .iter()
        .map(|(&spvid, e)| {
            assert_eq!(e.base_vid, 100);
            (
                spvid,
                (e.incoming.map(|n| port(2, n)), ports(2, &e.outgoing)),
            )
        })
        .collect();
    let expected: BTreeMap<u16, (Option<u8>, BTreeSet<u8>)> = [
        // Figure 6.
        (101, (Some(1), [2, 3, 5].into())),
        (103, (Some(2), [1, 4, 6].into())),
        (104, (Some(4), [2, 5].into())),
        (105, (Some(3), [1, 5, 6].into())),
        (106, (Some(6), [2, 3].into())),
        (107, (Some(5), [1, 3, 4].into())),
        // Not in Figure 6 (frames enter from :2's own edge ports): :2's own
        // SPVID goes to every neighbour.
        (102, (None, [1, 2, 3, 4, 5, 6].into())),
    ]
    .into();
    assert_eq!(fdb, expected);
}

#[test]
fn spbv_group_fdb_of_node_2_is_figure_7() {
    let topo = spbv_network();
    let state = wren_spb::compute(&topo, sid(2));
    let fdb: BTreeMap<u16, (u8, BTreeSet<u8>)> = state
        .spbv_multicast
        .iter()
        .map(|(k, e)| {
            assert_eq!(k.group, [0x03, 0x00, 0x00, 0x00, 0x00, 0x0f]);
            assert!(!e.local);
            (
                k.spvid,
                (port(2, e.incoming.unwrap()), ports(2, &e.outgoing)),
            )
        })
        .collect();
    let expected: BTreeMap<u16, (u8, BTreeSet<u8>)> = [
        (101, (1, [2, 3, 5].into())),
        (103, (2, [1].into())),
        (105, (3, [1, 5].into())),
        (107, (5, [1, 3].into())),
    ]
    .into();
    assert_eq!(fdb, expected);
}

#[test]
fn raising_the_priority_of_node_2_moves_the_path_from_1_to_7_onto_6() {
    // §11: from :1, the paths to :7 via :2 and via :6 tie on cost and hops;
    // :2 has the lower Bridge ID, so the path via :2 is chosen. "The operator
    // may cause the tie-breaking logic to pick the alternate path by raising
    // the Bridge Priority of node :2 above that of node :6."
    let path_1_to_7 = |priority_of_2: u16| {
        let topo = topology(&network(|n, mut b| {
            if n == 2 {
                b.priority = priority_of_2;
            }
            b.spbm(100, 1)
        }));
        let active = vec![true; topo.len()];
        let one = topo.index_of(sid(1)).unwrap();
        let seven = topo.index_of(sid(7)).unwrap();
        let tree = Spt::compute(&topo, &active, one, EctAlgorithm::LOW_PATH_ID);
        tree.path(seven)
            .unwrap()
            .iter()
            .map(|&i| last_byte(topo.node(i).system_id))
            .collect::<Vec<_>>()
    };
    assert_eq!(path_1_to_7(0), [1, 2, 7]);
    assert_eq!(path_1_to_7(0x1000), [1, 6, 7]);
}
