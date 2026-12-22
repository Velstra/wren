//! The topology digest read out of a real LSDB (802.1Q §28.4.6): which
//! adjacencies count as edges, and which bridges take part.

mod common;

use common::{connect, connect2, lsdb, sid, Bridge};
use wren_isis::SystemId;
use wren_spb::digest::{topology_digest, DigestBuilder, TopologyDigest};
use wren_spb::BridgeId;

fn bid(b: &Bridge) -> BridgeId {
    BridgeId::new(b.priority, b.sys)
}

/// The square 1-2-3-4-1, metric 10 on every end.
fn square() -> Vec<Bridge> {
    let mut b: Vec<Bridge> = (1..=4).map(|n| Bridge::new(sid(n))).collect();
    connect(&mut b, 0, 1, 10);
    connect(&mut b, 1, 2, 10);
    connect(&mut b, 2, 3, 10);
    connect(&mut b, 3, 0, 10);
    b
}

/// The digest of `edges` (from, to, metric) built by hand.
fn by_hand(bridges: &[Bridge], edges: &[(usize, usize, u32)]) -> TopologyDigest {
    let mut d = DigestBuilder::new(&[0]);
    for &(from, to, metric) in edges {
        d.set(bid(&bridges[from]), bid(&bridges[to]), 0, &[metric]);
    }
    d.digest()
}

const SQUARE: [(usize, usize, u32); 8] = [
    (0, 1, 10),
    (1, 0, 10),
    (1, 2, 10),
    (2, 1, 10),
    (2, 3, 10),
    (3, 2, 10),
    (3, 0, 10),
    (0, 3, 10),
];

#[test]
fn every_advertised_spb_metric_is_an_edge() {
    let b = square();
    let d = topology_digest(&lsdb(&b, 0), 0);
    assert_eq!(d.edge_count, 8);
    assert_eq!(d, by_hand(&b, &SQUARE));
}

#[test]
fn one_way_and_unusable_links_still_count() {
    // 1 advertises 3 but 3 does not advertise 1, and 2-4 is advertised with
    // the "not usable" metric on both ends: SPF uses neither, the digest
    // counts all three advertisements.
    let mut b = square();
    b[0] = b[0].clone().link(sid(3), 7);
    connect2(&mut b, 1, 3, 0xff_ffff, 0xff_ffff);
    let d = topology_digest(&lsdb(&b, 0), 0);
    assert_eq!(d.edge_count, 11);
    let mut edges = SQUARE.to_vec();
    edges.extend([(0, 2, 7), (1, 3, 0xff_ffff), (3, 1, 0xff_ffff)]);
    assert_eq!(d, by_hand(&b, &edges));
}

#[test]
fn an_adjacency_without_an_spb_metric_is_no_edge() {
    let mut b = square();
    b[0].links.push((sid(3), 0, None));
    assert_eq!(topology_digest(&lsdb(&b, 0), 0), by_hand(&b, &SQUARE));
}

#[test]
fn bridges_outside_the_instance_are_left_out() {
    // Bridge 4 runs SPB under another MT ID: it carries no SPB-Inst for this
    // one, so the edges to and from it are no edges of this instance.
    let b = square();
    let mut db = lsdb(&b[..3], 0);
    db.install(b[3].lsp(5));
    let d = topology_digest(&db, 0);
    assert_eq!(d.edge_count, 4);
    assert_eq!(d, by_hand(&b, &SQUARE[..4]));
}

#[test]
fn a_bridge_still_without_an_sp_source_id_takes_part() {
    // SPF leaves an SPSourceID-0 bridge out (27.10), but its adjacencies are
    // in the database every bridge digests.
    let mut b = square();
    b[2].sp_source_id = 0;
    assert_eq!(topology_digest(&lsdb(&b, 0), 0), by_hand(&b, &SQUARE));
}

#[test]
fn a_purged_lsp_is_left_out() {
    let b = square();
    let mut db = lsdb(&b[..3], 0);
    let mut purged = b[3].lsp(0);
    purged.remaining_lifetime = 0;
    purged.sequence_number = 2;
    db.install(purged);
    assert_eq!(topology_digest(&db, 0), by_hand(&b, &SQUARE[..4]));
}

#[test]
fn the_bridge_priority_is_part_of_the_digest() {
    let mut b = square();
    let before = topology_digest(&lsdb(&b, 0), 0);
    b[1].priority = 0x1000;
    let after = topology_digest(&lsdb(&b, 0), 0);
    assert_ne!(before, after);
    assert_eq!(after, by_hand(&b, &SQUARE));
    assert_eq!(after.edge_count, before.edge_count);
}

#[test]
fn an_unrelated_system_changes_nothing() {
    let mut b = square();
    let before = topology_digest(&lsdb(&b, 0), 0);
    // An adjacency to a system that has no LSP at all.
    b[0] = b[0].clone().link(SystemId::new([2, 0, 0, 0, 0, 9]), 10);
    assert_eq!(topology_digest(&lsdb(&b, 0), 0), before);
}

#[test]
fn parallel_links_are_one_edge_per_adjacency() {
    // Bridges 1 and 2 joined by two links: each LSP lists the other twice,
    // one SPB-Metric per adjacency (§28.4.5: each physical link is two
    // Edges). The path computation sees one link; the digest four Edges.
    let mut b: Vec<Bridge> = (1..=2).map(|n| Bridge::new(sid(n))).collect();
    connect(&mut b, 0, 1, 10);
    connect(&mut b, 0, 1, 10);
    let d = topology_digest(&lsdb(&b, 0), 0);
    assert_eq!(d.edge_count, 4);
    let mut by_hand = DigestBuilder::new(&[0]);
    by_hand.set(bid(&b[0]), bid(&b[1]), 0, &[10, 10]);
    by_hand.set(bid(&b[1]), bid(&b[0]), 0, &[10, 10]);
    assert_eq!(d, by_hand.digest());
    // A third link, advertised by one end only so far: one more Edge.
    b[0] = b[0].clone().link(sid(2), 10);
    assert_eq!(topology_digest(&lsdb(&b, 0), 0).edge_count, 5);
}
