//! Hand-built topologies for each tie-breaking and topology rule. The expected
//! path of every case is derived by hand in its comment, from RFC 6329 §11-12
//! and §15.1, before the code is asked.

mod common;

use common::{connect, connect2, sid, topology, Bridge};
use wren_isis::SystemId;
use wren_spb::{EctAlgorithm, SpbTopology, Spt};

/// The path from `a` to `b` under ECT index `ect`, over every bridge, as the
/// last bytes of the System IDs.
fn path(topo: &SpbTopology, a: SystemId, b: SystemId, ect: u8) -> Vec<u8> {
    let active = vec![true; topo.len()];
    let tree = Spt::compute(
        topo,
        &active,
        topo.index_of(a).unwrap(),
        EctAlgorithm::from_index(ect).unwrap(),
    );
    tree.path(topo.index_of(b).unwrap())
        .unwrap_or_default()
        .iter()
        .map(|&i| topo.node(i).system_id.0[5])
        .collect()
}

/// A = :10 and B = :20 joined by three two-hop paths through X = :01,
/// Y = :ff and Z = :88, every link cost 1, every priority 0.
fn three_way() -> Vec<Bridge> {
    let mut b: Vec<Bridge> = [0x10, 0x20, 0x01, 0xff, 0x88]
        .iter()
        .map(|&n| Bridge::new(sid(n)))
        .collect();
    for mid in 2..5 {
        connect(&mut b, 0, mid, 1);
        connect(&mut b, mid, 1, 1);
    }
    b
}

#[test]
fn every_mask_picks_the_path_derived_by_hand() {
    // The three candidates tie on cost (2) and hops (2), so the masked PATH ID
    // decides. The Bridge IDs of X, Y and Z differ only in the last byte, so
    // the winner is the intermediate with the lowest (last byte XOR mask):
    //
    // idx mask   X=01^m Y=ff^m Z=88^m  winner
    //  1   00      01     ff     88     X
    //  2   ff      fe     00     77     Y
    //  3   88      89     77     00     Z
    //  4   77      76     88     ff     X
    //  5   44      45     bb     cc     X
    //  6   33      32     cc     bb     X
    //  7   cc      cd     33     44     Y
    //  8   bb      ba     44     33     Z
    //  9   22      23     dd     aa     X
    // 10   11      10     ee     99     X
    // 11   66      67     99     ee     X
    // 12   55      54     aa     dd     X
    // 13   aa      ab     55     22     Z
    // 14   99      98     66     11     Z
    // 15   dd      dc     22     55     Y
    // 16   ee      ef     11     66     Y
    let expected = [
        0x01, 0xff, 0x88, 0x01, 0x01, 0x01, 0xff, 0x88, 0x01, 0x01, 0x01, 0x01, 0x88, 0x88, 0xff,
        0xff,
    ];
    let topo = topology(&three_way());
    for (ect, &mid) in (1..=16).zip(expected.iter()) {
        assert_eq!(
            path(&topo, sid(0x10), sid(0x20), ect),
            [0x10, mid, 0x20],
            "ECT index {ect}"
        );
        // Symmetric: the reverse direction picks the same intermediate.
        assert_eq!(
            path(&topo, sid(0x20), sid(0x10), ect),
            [0x20, mid, 0x10],
            "ECT index {ect}, reverse"
        );
    }
}

#[test]
fn three_b_vids_on_three_algorithms_forward_on_three_different_paths() {
    // The same network with B-VIDs 101/102/103 on ECT 01/02/03: A's FDB entry
    // for B's B-MAC points at X, Y and Z respectively (the table above), and
    // B's entry for A's B-MAC points back over the same bridge.
    let bridges: Vec<Bridge> = three_way()
        .into_iter()
        .map(|b| b.spbm(101, 1).spbm(102, 2).spbm(103, 3))
        .collect();
    let topo = topology(&bridges);
    let a = wren_spb::compute(&topo, sid(0x10));
    let b = wren_spb::compute(&topo, sid(0x20));
    for (bvid, mid) in [(101, 0x01), (102, 0xff), (103, 0x88)] {
        let to_b = wren_spb::UnicastKey {
            vid: bvid,
            mac: sid(0x20).0,
        };
        let to_a = wren_spb::UnicastKey {
            vid: bvid,
            mac: sid(0x10).0,
        };
        assert_eq!(a.spbm_unicast[&to_b].next_hop, sid(mid), "B-VID {bvid}");
        assert_eq!(b.spbm_unicast[&to_a].next_hop, sid(mid), "B-VID {bvid}");
    }
}

#[test]
fn fewer_hops_win_an_equal_cost_tie_before_any_bridge_id() {
    // A = :10 to B = :20 at cost 4 either way:
    //   A -2- H(:f0) -2- B             2 hops
    //   A -1- L1(:01) -2- L2(:02) -1- B 3 hops
    // The second path holds the lowest Bridge IDs, but hops are compared first
    // (RFC 6329 §11), so every algorithm takes the path via H.
    let mut b: Vec<Bridge> = [0x10, 0x20, 0xf0, 0x01, 0x02]
        .iter()
        .map(|&n| Bridge::new(sid(n)))
        .collect();
    connect(&mut b, 0, 2, 2);
    connect(&mut b, 2, 1, 2);
    connect(&mut b, 0, 3, 1);
    connect(&mut b, 3, 4, 2);
    connect(&mut b, 4, 1, 1);
    let topo = topology(&b);
    for ect in 1..=16 {
        assert_eq!(path(&topo, sid(0x10), sid(0x20), ect), [0x10, 0xf0, 0x20]);
    }
}

#[test]
fn branches_compare_by_their_smallest_bridge_id_not_their_first() {
    // A = :10 to B = :20 over two three-hop branches, all links cost 1:
    //   P: A - :05 - :01 - B      sorted PATH ID (inner) {01, 05}
    //   Q: A - :03 - :04 - B      sorted PATH ID (inner) {03, 04}
    // ECT 01 compares the lists lexicographically, i.e. the smallest IDs: 01 <
    // 03, so P — although P's first bridge (:05) is higher than Q's (:03).
    // ECT 02 inverts: P {fa, fe} vs Q {fb, fc}; fa < fb, so P again.
    // ECT 03 (mask 88): P {8d, 89} → {89, 8d}; Q {8b, 8c}; 89 < 8b, so P.
    // ECT 04 (mask 77): P {72, 76}; Q {74, 73} → {73, 74}; 72 < 73, so P.
    // ECT 05 (mask 44): P {41, 45}; Q {47, 40} → {40, 47}; 40 < 41, so Q.
    let mut b: Vec<Bridge> = [0x10, 0x20, 0x05, 0x01, 0x03, 0x04]
        .iter()
        .map(|&n| Bridge::new(sid(n)))
        .collect();
    connect(&mut b, 0, 2, 1);
    connect(&mut b, 2, 3, 1);
    connect(&mut b, 3, 1, 1);
    connect(&mut b, 0, 4, 1);
    connect(&mut b, 4, 5, 1);
    connect(&mut b, 5, 1, 1);
    let topo = topology(&b);
    let p = [0x10, 0x05, 0x01, 0x20];
    let q = [0x10, 0x03, 0x04, 0x20];
    for (ect, want) in [(1, p), (2, p), (3, p), (4, p), (5, q)] {
        assert_eq!(path(&topo, sid(0x10), sid(0x20), ect), want, "ECT {ect}");
        let mut back = want;
        back.reverse();
        assert_eq!(path(&topo, sid(0x20), sid(0x10), ect), back, "ECT {ect}");
    }
}

#[test]
fn bridge_priority_outranks_the_system_id() {
    // The three-way network with X (:01) given priority 0x1000: under ECT 01
    // its Bridge ID 1000-..-01 is now above Y's and Z's 0000-..., so the
    // lowest is Z (:88 < :ff).
    let mut b = three_way();
    b[2].priority = 0x1000;
    let topo = topology(&b);
    assert_eq!(path(&topo, sid(0x10), sid(0x20), 1), [0x10, 0x88, 0x20]);
}

#[test]
fn a_link_costs_the_larger_of_its_two_advertised_metrics() {
    // A(:01) advertises the A-B link at 1, B(:02) at 10: it costs 10 (§11,
    // §15.1). The detour A - C(:03) - B costs 3 + 3 = 6 and wins. Had the
    // smaller end counted, the direct link (1) would.
    let mut b: Vec<Bridge> = [1, 2, 3].iter().map(|&n| Bridge::new(sid(n))).collect();
    connect2(&mut b, 0, 1, 1, 10);
    connect(&mut b, 0, 2, 3);
    connect(&mut b, 2, 1, 3);
    let topo = topology(&b);
    assert_eq!(topo.link_cost(sid(1), sid(2)), Some(10));
    assert_eq!(topo.link_cost(sid(2), sid(1)), Some(10));
    assert_eq!(path(&topo, sid(1), sid(2), 1), [1, 3, 2]);
    assert_eq!(path(&topo, sid(2), sid(1), 1), [2, 3, 1]);
}

#[test]
fn only_two_way_spb_links_between_spb_bridges_count() {
    let mut b: Vec<Bridge> = (1..=8).map(|n| Bridge::new(sid(n))).collect();
    // :1-:2 normal.
    connect(&mut b, 0, 1, 5);
    // :1-:3 one way only (:3 does not list :1).
    b[0] = b[0].clone().link(sid(3), 5);
    // :1-:4 with no SPB-Metric sub-TLV at :4's end.
    b[0] = b[0].clone().link(sid(4), 5);
    b[3].links.push((sid(1), 0, None));
    // :1-:5 at the "do not use" metric 2^24 - 1 on one end.
    connect2(&mut b, 0, 4, 5, 0x00ff_ffff);
    // :1-:6 where :6 is not an SPB bridge (no SPB-Inst: dropped below).
    connect(&mut b, 0, 5, 5);
    // :1-:7 listed twice by :1 (parallel links): entries cannot be paired
    // across the ends, so each end counts its highest, then the larger end:
    // max(max(9, 4), 6) = 9.
    connect2(&mut b, 0, 6, 9, 6);
    b[0] = b[0].clone().link(sid(7), 4);
    // :1 lists a pseudonode of :8 (a LAN): SPB ignores pseudonodes (§7).
    b[0].links.push((sid(8), 1, Some(1)));
    b[7].links.push((sid(1), 0, Some(1)));

    let mut db = common::lsdb(&b, 0);
    db.remove(&wren_isis::LspId::new(sid(6), 0, 0));
    let mut not_spb = b[5].lsp(0);
    not_spb
        .tlvs
        .retain(|t| !matches!(t, wren_isis::tlv::Tlv::MtCapability(_)));
    db.install(not_spb);
    let topo = SpbTopology::from_lsdb(&db, 0);

    assert_eq!(topo.len(), 7, ":6 is not an SPB bridge");
    assert_eq!(topo.index_of(sid(6)), None);
    let one = topo.index_of(sid(1)).unwrap();
    let links: Vec<(SystemId, u32)> = topo
        .neighbors(one)
        .iter()
        .map(|&(j, c)| (topo.node(j).system_id, c))
        .collect();
    assert_eq!(links, [(sid(2), 5), (sid(7), 9)]);
}

#[test]
fn purged_lsps_and_pseudonode_lsps_are_not_bridges() {
    let mut b: Vec<Bridge> = (1..=3).map(|n| Bridge::new(sid(n))).collect();
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let mut db = common::lsdb(&b, 0);
    let mut purged = b[2].lsp(0);
    purged.remaining_lifetime = 0;
    purged.sequence_number = 2;
    db.install(purged);
    let mut pseudo = b[0].lsp(0);
    pseudo.lsp_id = wren_isis::LspId::new(sid(9), 1, 0);
    db.install(pseudo);
    let topo = SpbTopology::from_lsdb(&db, 0);
    let ids: Vec<SystemId> = topo.nodes().iter().map(|n| n.system_id).collect();
    assert_eq!(ids, [sid(1), sid(2)]);
}

#[test]
fn an_overloaded_bridge_is_reached_but_never_transited() {
    // A(:01) - O(:02) - B(:03) at cost 1 + 1, and A - C(:04) - D(:05) - B at
    // 1 + 1 + 1. With O overloaded, A reaches B via C and D, B reaches A the
    // same way back, and O itself is still reached directly. O as the root of
    // its own tree is not "transit" and reaches both directly.
    for (mt_bit, lsp_bit) in [(true, false), (false, true)] {
        let mut b: Vec<Bridge> = (1..=5).map(|n| Bridge::new(sid(n))).collect();
        b[1].mt_overload = mt_bit;
        b[1].lsp_overload = lsp_bit;
        connect(&mut b, 0, 1, 1);
        connect(&mut b, 1, 2, 1);
        connect(&mut b, 0, 3, 1);
        connect(&mut b, 3, 4, 1);
        connect(&mut b, 4, 2, 1);
        let topo = topology(&b);
        assert_eq!(path(&topo, sid(1), sid(3), 1), [1, 4, 5, 3]);
        assert_eq!(path(&topo, sid(3), sid(1), 1), [3, 5, 4, 1]);
        assert_eq!(path(&topo, sid(1), sid(2), 1), [1, 2]);
        assert_eq!(path(&topo, sid(2), sid(3), 1), [2, 3]);
        assert_eq!(path(&topo, sid(2), sid(1), 1), [2, 1]);
    }
}

#[test]
fn the_instance_reads_its_own_multi_topology() {
    // The same three bridges advertised in MT 5 (TLV 222 + MT-Capability for
    // MT 5): MT 5 sees them linked; MT 0 sees no bridge at all.
    let mut b: Vec<Bridge> = (1..=3).map(|n| Bridge::new(sid(n))).collect();
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let db = common::lsdb(&b, 5);
    let mt5 = SpbTopology::from_lsdb(&db, 5);
    assert_eq!(mt5.mt_id(), 5);
    assert_eq!(mt5.len(), 3);
    assert_eq!(path(&mt5, sid(1), sid(3), 1), [1, 2, 3]);
    assert!(SpbTopology::from_lsdb(&db, 0).is_empty());
}

#[test]
fn a_bridge_without_the_vid_is_not_transited_on_it() {
    // A(:01) - M(:02) - B(:03) at 1 + 1, and A - C(:04) - D(:05) - B at
    // 1 + 1 + 1. B-VID 100 runs ECT 01 everywhere except at M, which lacks
    // B-VID 100 in the first case and maps it to ECT 02 in the second: the
    // unicast entry for B goes via C either way. On B-VID 200, which M has,
    // the short path via M is used.
    for m_has in [None, Some(2u8)] {
        let mut b: Vec<Bridge> = (1..=5)
            .map(|n| {
                let br = Bridge::new(sid(n)).spbm(200, 1);
                match (n, m_has) {
                    (2, None) => br,
                    (2, Some(ect)) => br.spbm(100, ect),
                    _ => br.spbm(100, 1),
                }
            })
            .collect();
        connect(&mut b, 0, 1, 1);
        connect(&mut b, 1, 2, 1);
        connect(&mut b, 0, 3, 1);
        connect(&mut b, 3, 4, 1);
        connect(&mut b, 4, 2, 1);
        let topo = topology(&b);
        let a = wren_spb::compute(&topo, sid(1));
        let key = |vid| wren_spb::UnicastKey { vid, mac: sid(3).0 };
        assert_eq!(a.spbm_unicast[&key(100)].next_hop, sid(4));
        assert_eq!(a.spbm_unicast[&key(200)].next_hop, sid(2));
        let m_key = wren_spb::UnicastKey {
            vid: 100,
            mac: sid(2).0,
        };
        assert!(
            !a.spbm_unicast.contains_key(&m_key),
            "M is not on B-VID 100"
        );
    }
}

#[test]
fn parallel_links_with_a_do_not_use_entry_take_the_pair_out() {
    // :1 and :2 have two links. :1 advertises them at 5 and 2^24 - 1, :2 at
    // 2^24 - 1 and 5. Which entries belong to the same link cannot be told,
    // and either pairing leaves a link "do not use" at one end, so the pair is
    // not linked; :1 reaches :2 over :3 instead.
    let mut b: Vec<Bridge> = (1..=3).map(|n| Bridge::new(sid(n))).collect();
    connect2(&mut b, 0, 1, 5, 0x00ff_ffff);
    connect2(&mut b, 0, 1, 0x00ff_ffff, 5);
    connect(&mut b, 0, 2, 1);
    connect(&mut b, 2, 1, 1);
    let topo = topology(&b);
    assert_eq!(topo.link_cost(sid(1), sid(2)), None);
    assert_eq!(path(&topo, sid(1), sid(2), 1), [1, 3, 2]);
}

#[test]
fn the_overload_bit_counts_in_any_mt_capability_tlv_of_the_instance() {
    // A(:01) - O(:02) - B(:03) and A - C(:04) - B, all cost 1 except
    // C - B at 2. O sets the O bit not on the TLV carrying SPB-Inst but on a
    // second MT-Capability TLV in fragment 1: A still avoids transiting O.
    let mut b: Vec<Bridge> = (1..=4).map(|n| Bridge::new(sid(n))).collect();
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    connect(&mut b, 0, 3, 1);
    connect(&mut b, 3, 2, 2);
    let mut db = common::lsdb(&b, 0);
    let mut frag1 = b[1].lsp(0);
    frag1.lsp_id = wren_isis::LspId::new(sid(2), 0, 1);
    frag1.tlvs = vec![wren_isis::tlv::Tlv::MtCapability(wren_isis::mt::MtCap {
        mt: wren_isis::mt::MtField {
            flags: wren_isis::mt::MT_FLAG_OVERLOAD,
            mt_id: 0,
        },
        sub_tlvs: vec![],
    })];
    assert_eq!(
        path(&SpbTopology::from_lsdb(&db, 0), sid(1), sid(3), 1),
        [1, 2, 3]
    );
    db.install(frag1);
    let topo = SpbTopology::from_lsdb(&db, 0);
    assert_eq!(path(&topo, sid(1), sid(3), 1), [1, 4, 3]);
}
