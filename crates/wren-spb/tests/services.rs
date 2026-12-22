//! Service membership (SPBM-SI, SPBV-ADDR), identifier conflicts and the
//! state diff, on small hand-built networks.

mod common;

use common::{connect, sid, topology, Bridge};
use wren_isis::spb::ect_algorithm;
use wren_spb::{
    Change, ForwardingDiff, Issue, SpbmMulticastKey, SpbvMulticastKey, UnicastEntry, UnicastKey,
};

/// :1 - :2 - :3 in a line, cost 1, B-VID 100 on ECT 01, each bridge set up by
/// `f`.
fn line(f: impl Fn(u8, Bridge) -> Bridge) -> Vec<Bridge> {
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| f(n, Bridge::new(sid(n)).spbm(100, 1)))
        .collect();
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    b
}

fn ukey(vid: u16, mac: [u8; 6]) -> UnicastKey {
    UnicastKey { vid, mac }
}

#[test]
fn an_isid_without_t_or_r_installs_its_b_mac_but_no_tree() {
    // RFC 6329 §16.1: with T and R both zero the I-SID is ignored for
    // multicast, "but the unicast B-MAC address Must be processed and
    // installed at nodes providing transit". :3 also advertises a second
    // B-MAC with no I-SIDs at all.
    const EXTRA: [u8; 6] = [0x02, 0, 0, 0, 0, 0x33];
    let topo = topology(&line(|n, b| match n {
        1 => b.isid(100, 7, false, false),
        3 => b.isid(100, 7, false, false).b_mac(100, EXTRA),
        _ => b,
    }));
    let s1 = wren_spb::compute(&topo, sid(1));
    assert_eq!(
        s1.spbm_unicast.get(&ukey(100, EXTRA)),
        Some(&UnicastEntry {
            next_hop: sid(2),
            owner: sid(3),
        })
    );
    assert_eq!(s1.spbm_unicast[&ukey(100, sid(3).0)].next_hop, sid(2));
    let s2 = wren_spb::compute(&topo, sid(2));
    assert_eq!(s2.spbm_unicast[&ukey(100, EXTRA)].next_hop, sid(3));
    for s in [&s1, &s2] {
        assert!(s.spbm_multicast.is_empty());
    }
}

#[test]
fn receivers_without_a_transmitter_get_no_tree() {
    // Head-end replication (§4.3): members that set only R build no transit
    // state; the sender replicates as unicast itself.
    let topo = topology(&line(|_, b| b.isid(100, 7, false, true)));
    for n in 1..=3 {
        assert!(wren_spb::compute(&topo, sid(n)).spbm_multicast.is_empty());
    }
}

#[test]
fn a_transmit_only_member_feeds_the_receivers_only() {
    // :1 transmits on I-SID 7, :3 receives, :2 is not a member: :1 sends to
    // :2, :2 relays to :3, :3 delivers. :3's own (non-transmitting) membership
    // roots no tree, and nothing flows back to :1.
    let topo = topology(&line(|n, b| match n {
        1 => b.isid(100, 7, true, false),
        3 => b.isid(100, 7, false, true),
        _ => b,
    }));
    let key = SpbmMulticastKey {
        bvid: 100,
        isid: 7,
        source: sid(1),
    };
    let at = |n| wren_spb::compute(&topo, sid(n)).spbm_multicast;
    let (m1, m2, m3) = (at(1), at(2), at(3));
    assert_eq!(m1.len(), 1);
    assert_eq!(m1[&key].outgoing, [sid(2)].into());
    assert_eq!(m2[&key].incoming, Some(sid(1)));
    assert_eq!(m2[&key].outgoing, [sid(3)].into());
    assert!(!m2[&key].local);
    assert_eq!(m3[&key].incoming, Some(sid(2)));
    assert!(m3[&key].outgoing.is_empty() && m3[&key].local);
    assert_eq!(m3.len(), 1);
}

#[test]
fn a_clashing_sp_source_id_belongs_to_the_least_bridge_id() {
    // IEEE 802.1Q-2022 §27.10: a clash is resolved by granting the value to
    // the bridge with the numerically least Bridge ID. :1 and :3 both claim
    // SPSourceID 0x12345 and transmit; :1 (lesser System ID, same priority)
    // keeps it, so only :3's tree is missing.
    let clash = |p1: u16, p3: u16, auto1: bool, auto3: bool| {
        topology(&line(|n, mut b| {
            if n != 2 {
                b.sp_source_id = 0x12345;
            }
            match n {
                1 => (b.priority, b.auto_sp_source_id) = (p1, auto1),
                3 => (b.priority, b.auto_sp_source_id) = (p3, auto3),
                _ => {}
            }
            b.isid(100, 7, true, true)
        }))
    };
    let sources = |s: &wren_spb::ForwardingState| -> Vec<_> {
        s.spbm_multicast.keys().map(|k| k.source).collect()
    };
    let s2 = wren_spb::compute(&clash(0, 0, false, false), sid(2));
    assert_eq!(sources(&s2), [sid(1), sid(2)], ":3's tree goes, :1's stays");
    assert_eq!(
        s2.spbm_multicast.values().next().unwrap().sp_source_id,
        0x12345
    );
    assert!(s2.issues.contains(&Issue::SpSourceIdConflict {
        sp_source_id: 0x12345,
        kept: sid(1),
        kept_auto: false,
        dropped: sid(3),
        dropped_auto: false,
    }));
    // Unicast is unaffected.
    assert_eq!(s2.spbm_unicast.len(), 2);

    // The Bridge Priority comes first: with :3 at 0x1000 and :1 at 0x2000,
    // :3 keeps it. The flags only describe the claims, they do not rank them.
    let s2 = wren_spb::compute(&clash(0x2000, 0x1000, false, true), sid(2));
    assert_eq!(sources(&s2), [sid(2), sid(3)]);
    assert!(s2.issues.contains(&Issue::SpSourceIdConflict {
        sp_source_id: 0x12345,
        kept: sid(3),
        kept_auto: true,
        dropped: sid(1),
        dropped_auto: false,
    }));
}

#[test]
fn a_bridge_advertising_sp_source_id_0_is_left_out_of_spf() {
    // §27.10: a bridge still acquiring the database advertises SPSourceID 0
    // "to indicate to other Bridges that it shall not be included in Shortest
    // Path First (SPF) calculations" (also §28.12.5 g). In the square
    // :1-:2-:3-:4-:1, :2 does: :1 reaches :3 through :4 only, and nobody has
    // state for :2's B-MAC or trees.
    let mut b: Vec<Bridge> = (1..=4)
        .map(|n| Bridge::new(sid(n)).spbm(100, 1).isid(100, 7, true, true))
        .collect();
    b[1].sp_source_id = 0;
    b[1].auto_sp_source_id = true;
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    connect(&mut b, 2, 3, 1);
    connect(&mut b, 3, 0, 1);
    let topo = topology(&b);
    assert_eq!(topo.index_of(sid(2)), None);
    assert_eq!(topo.left_out(), [sid(2)]);
    let s1 = wren_spb::compute(&topo, sid(1));
    assert_eq!(s1.spbm_unicast[&ukey(100, sid(3).0)].next_hop, sid(4));
    assert!(!s1.spbm_unicast.contains_key(&ukey(100, sid(2).0)));
    assert!(s1.spbm_multicast.keys().all(|k| k.source != sid(2)));
    assert!(s1
        .issues
        .contains(&Issue::SpSourceIdUnassigned { bridge: sid(2) }));
    // :2 itself computes nothing until it has an SPSourceID.
    let s2 = wren_spb::compute(&topo, sid(2));
    assert!(s2.spbm_unicast.is_empty() && s2.spbm_multicast.is_empty());
    assert_eq!(s2.issues, [Issue::SpSourceIdUnassigned { bridge: sid(2) }]);
}

#[test]
fn sp_source_id_0_leaves_out_an_spbm_bridge_even_without_the_v_bit() {
    // A configured SPSourceID 0 on a bridge with SPBM VLANs: still unallocated.
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| Bridge::new(sid(n)).spbm(100, 1).isid(100, 7, true, true))
        .collect();
    b[1].sp_source_id = 0;
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let topo = topology(&b);
    assert_eq!(topo.left_out(), [sid(2)]);
    let s1 = wren_spb::compute(&topo, sid(1));
    assert!(
        !s1.spbm_unicast.contains_key(&ukey(100, sid(3).0)),
        "no transit"
    );
}

#[test]
fn an_spbv_only_bridge_with_sp_source_id_0_and_no_v_bit_is_a_normal_bridge() {
    // §28.12.5 g allows SPSourceID 0 without SPBM: :2 of the line :1-:2-:3 is
    // transit, roots its SPVID tree, and is reported for nothing.
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| Bridge::new(sid(n)).spbv(300, 1, 300 + u16::from(n)))
        .collect();
    b[1].sp_source_id = 0;
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let topo = topology(&b);
    assert!(topo.left_out().is_empty());
    assert!(topo.index_of(sid(2)).is_some());
    let s1 = wren_spb::compute(&topo, sid(1));
    assert_eq!(s1.spbv_spvid[&303].source, sid(3));
    assert_eq!(s1.spbv_spvid[&303].incoming, Some(sid(2)), "through :2");
    assert_eq!(s1.spbv_spvid[&302].source, sid(2));
    assert!(s1.issues.is_empty(), "{:?}", s1.issues);
    let s2 = wren_spb::compute(&topo, sid(2));
    assert_eq!(s2.spbv_spvid.len(), 3);

    // The same bridge auto-allocating (V bit set) is still acquiring: out.
    b[1].auto_sp_source_id = true;
    let topo = topology(&b);
    assert_eq!(topo.left_out(), [sid(2)]);
    let s1 = wren_spb::compute(&topo, sid(1));
    assert!(!s1.spbv_spvid.contains_key(&302));
    assert!(s1
        .issues
        .contains(&Issue::SpSourceIdUnassigned { bridge: sid(2) }));
}

#[test]
fn an_spvid_claimed_twice_belongs_to_the_least_bridge_id() {
    // §27.10 (not RFC 6329 §14.1, which says the highest): :1 and :3 both
    // claim SPVID 301; :1 has the lesser Bridge ID, so the SPVID 301 tree is
    // :1's and :3 roots none.
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| {
            let spvid = if n == 2 { 302 } else { 301 };
            Bridge::new(sid(n)).spbv(300, 1, spvid)
        })
        .collect();
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let s2 = wren_spb::compute(&topology(&b), sid(2));
    assert_eq!(s2.spbv_spvid[&301].source, sid(1));
    assert_eq!(s2.spbv_spvid[&301].incoming, Some(sid(1)));
    assert_eq!(s2.spbv_spvid.len(), 2);
    assert!(s2.issues.contains(&Issue::SpvidConflict {
        spvid: 301,
        kept: sid(1),
        kept_auto: false,
        dropped: sid(3),
        dropped_auto: false,
    }));

    // An auto-allocated claim with a lesser Bridge ID still wins (§27.10
    // ranks by Bridge ID only); the flags are reported.
    b[0] = Bridge::new(sid(1)).spbv(300, 1, 301);
    b[2] = Bridge::new(sid(3)).spbv_auto(300, 1, 301);
    b[2].priority = 0x1000;
    b[0].priority = 0x2000;
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 2, 1, 1);
    let s2 = wren_spb::compute(&topology(&b), sid(2));
    assert_eq!(s2.spbv_spvid[&301].source, sid(3));
    assert!(s2.issues.contains(&Issue::SpvidConflict {
        spvid: 301,
        kept: sid(3),
        kept_auto: true,
        dropped: sid(1),
        dropped_auto: false,
    }));
}

#[test]
fn a_bridge_without_an_spvid_roots_no_tree_and_the_others_keep_theirs() {
    // §28.12.5 h3: no FDB state "for traffic from a Bridge that has an SPVID
    // of 0" (allocation pending, or the pool is exhausted). The others keep
    // their trees, and :3 is still on them.
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| match n {
            3 => Bridge::new(sid(n)).spbv_auto(300, 1, 0),
            _ => Bridge::new(sid(n)).spbv(300, 1, 300 + u16::from(n)),
        })
        .collect();
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let topo = topology(&b);
    let s2 = wren_spb::compute(&topo, sid(2));
    assert_eq!(
        s2.spbv_spvid.keys().copied().collect::<Vec<_>>(),
        [301, 302]
    );
    assert_eq!(s2.spbv_spvid[&301].outgoing, [sid(3)].into());
    assert!(s2.issues.contains(&Issue::SpvidUnassigned {
        bridge: sid(3),
        base_vid: 300,
    }));
    let s3 = wren_spb::compute(&topo, sid(3));
    assert_eq!(s3.spbv_spvid.len(), 2, ":3 still receives on both trees");
}

#[test]
fn spbv_unicast_macs_follow_the_shortest_path_to_their_advertiser() {
    // §16.2: unicast MACs in SPBV-ADDR are "not precluded". :3 advertises one
    // under its SPVID 303; :1 forwards it towards :2 on Base VID 300.
    const HOST: [u8; 6] = [0x02, 0xaa, 0, 0, 0, 0x01];
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| Bridge::new(sid(n)).spbv(300, 1, 300 + u16::from(n)))
        .collect();
    b[2] = b[2].clone().spbv_mac(303, HOST, false, false);
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let topo = topology(&b);
    let s1 = wren_spb::compute(&topo, sid(1));
    assert_eq!(
        s1.spbv_unicast.get(&ukey(300, HOST)),
        Some(&UnicastEntry {
            next_hop: sid(2),
            owner: sid(3),
        })
    );
    assert!(s1.spbv_multicast.is_empty());
    // An SPBV-ADDR under an SPVID that is not the advertiser's own cannot be
    // tied to a Base VID and is skipped.
    let mut b2 = b.clone();
    b2[2] = b2[2]
        .clone()
        .spbv_mac(999, [0x02, 0xbb, 0, 0, 0, 2], false, false);
    let s1 = wren_spb::compute(&topology(&b2), sid(1));
    assert_eq!(s1.spbv_unicast.len(), 1);
    assert_eq!(
        s1.issues,
        [Issue::SpbvAddrUnplaced {
            bridge: sid(3),
            spvid: 999,
        }]
    );
}

#[test]
fn an_spbv_addr_under_spvid_0_waits_for_the_allocation() {
    // §28.12.9 d: until :3 has allocated its SPVID, its SPBV-ADDR carries
    // SPVID 0. Nobody installs state for it, and it is not an issue of its
    // own: :3's missing SPVID is.
    const HOST: [u8; 6] = [0x02, 0xaa, 0, 0, 0, 0x01];
    const GROUP: [u8; 6] = [0x01, 0x00, 0x5e, 0, 0, 9];
    let line = |spvid: u16| {
        let mut b: Vec<Bridge> = (1..=2)
            .map(|n| Bridge::new(sid(n)).spbv(300, 1, 300 + u16::from(n)))
            .collect();
        b.push(
            Bridge::new(sid(3))
                .spbv_auto(300, 1, spvid)
                .spbv_mac(spvid, HOST, false, false)
                .spbv_mac(spvid, GROUP, true, true),
        );
        connect(&mut b, 0, 1, 1);
        connect(&mut b, 1, 2, 1);
        wren_spb::compute(&topology(&b), sid(1))
    };
    let s1 = line(0);
    assert!(s1.spbv_unicast.is_empty());
    assert!(s1.spbv_multicast.keys().all(|k| k.group != GROUP));
    assert_eq!(
        s1.issues,
        [Issue::SpvidUnassigned {
            bridge: sid(3),
            base_vid: 300,
        }]
    );
    // Allocated: the same addresses are placed.
    let s1 = line(303);
    assert_eq!(s1.spbv_unicast[&ukey(300, HOST)].owner, sid(3));
    assert!(s1.issues.is_empty(), "{:?}", s1.issues);
}

#[test]
fn spbv_groups_prune_the_source_tree_to_their_receivers() {
    const GROUP: [u8; 6] = [0x01, 0x00, 0x5e, 0, 0, 9];
    let mut b: Vec<Bridge> = (1..=3)
        .map(|n| Bridge::new(sid(n)).spbv(300, 1, 300 + u16::from(n)))
        .collect();
    b[0] = b[0].clone().spbv_mac(301, GROUP, true, false);
    b[2] = b[2].clone().spbv_mac(303, GROUP, false, true);
    connect(&mut b, 0, 1, 1);
    connect(&mut b, 1, 2, 1);
    let topo = topology(&b);
    let key = SpbvMulticastKey {
        spvid: 301,
        group: GROUP,
    };
    let s2 = wren_spb::compute(&topo, sid(2));
    assert_eq!(s2.spbv_multicast.len(), 1);
    assert_eq!(s2.spbv_multicast[&key].incoming, Some(sid(1)));
    assert_eq!(s2.spbv_multicast[&key].outgoing, [sid(3)].into());
    let s3 = wren_spb::compute(&topo, sid(3));
    assert!(s3.spbv_multicast[&key].local);
}

#[test]
fn unsupported_and_duplicate_vids_are_reported_and_skipped() {
    let mut b = line(|_, b| b);
    let base = b[0].trees[0];
    // :1 maps B-VID 400 to the common spanning tree (00-80-C2-00), 401 to an
    // opaque algorithm, and lists B-VID 100 a second time.
    b[0].trees.push(wren_isis::spb::VlanIdTuple {
        ect_algorithm: ect_algorithm(0),
        base_vid: 400,
        ..base
    });
    b[0].trees.push(wren_isis::spb::VlanIdTuple {
        ect_algorithm: 0x00ab_cd01,
        base_vid: 401,
        ..base
    });
    b[0].trees.push(wren_isis::spb::VlanIdTuple {
        ect_algorithm: ect_algorithm(2),
        ..base
    });
    let s1 = wren_spb::compute(&topology(&b), sid(1));
    assert!(s1.spbm_unicast.keys().all(|k| k.vid == 100));
    assert_eq!(s1.spbm_unicast.len(), 2);
    assert_eq!(
        s1.issues,
        [
            Issue::UnsupportedEct {
                vid: 400,
                ect_algorithm: 0x0080_c200,
            },
            Issue::UnsupportedEct {
                vid: 401,
                ect_algorithm: 0x00ab_cd01,
            },
            Issue::DuplicateVid { vid: 100 },
        ]
    );
}

#[test]
fn a_b_mac_claimed_twice_stays_with_the_lower_system_id() {
    const SHARED: [u8; 6] = [0x02, 0, 0, 0, 0, 0x99];
    let topo = topology(&line(|n, b| if n == 2 { b } else { b.b_mac(100, SHARED) }));
    let s2 = wren_spb::compute(&topo, sid(2));
    assert_eq!(s2.spbm_unicast[&ukey(100, SHARED)].owner, sid(1));
    assert!(s2.issues.contains(&Issue::MacConflict {
        vid: 100,
        mac: SHARED,
        kept: sid(1),
        dropped: sid(3),
    }));
}

#[test]
fn a_bridge_outside_the_topology_computes_nothing() {
    let topo = topology(&line(|_, b| b));
    assert_eq!(
        wren_spb::compute(&topo, sid(9)),
        wren_spb::ForwardingState::default()
    );
}

#[test]
fn a_metric_change_diffs_to_exactly_the_moved_entries() {
    // Square :1-:2-:3-:4-:1, cost 1, B-VID 100. From :1, :3 is reached via :2
    // (path {1,2,3} beats {1,4,3}: 2 < 4). Raising :1-:2 to 5 moves :2's and
    // :3's entries onto :4 (:2 now via :4-:3 at 3 < 5); :4's stays.
    let build = |m12: u32| {
        let mut b: Vec<Bridge> = (1..=4).map(|n| Bridge::new(sid(n)).spbm(100, 1)).collect();
        connect(&mut b, 0, 1, m12);
        connect(&mut b, 1, 2, 1);
        connect(&mut b, 2, 3, 1);
        connect(&mut b, 3, 0, 1);
        wren_spb::compute(&topology(&b), sid(1))
    };
    let (old, new) = (build(1), build(5));
    let d = ForwardingDiff::between(&old, &new);
    let moved = |n| {
        Change::Replace(
            ukey(100, sid(n).0),
            UnicastEntry {
                next_hop: sid(4),
                owner: sid(n),
            },
        )
    };
    assert_eq!(d.spbm_unicast, [moved(2), moved(3)]);
    assert_eq!(d.len(), 2);
    assert_eq!(d.apply(&old), new);
    assert!(ForwardingDiff::between(&new, &new).is_empty());
    // To nothing and back.
    let gone = ForwardingDiff::between(&new, &wren_spb::ForwardingState::default());
    assert!(gone
        .spbm_unicast
        .iter()
        .all(|c| matches!(c, Change::Remove(_))));
    assert_eq!(gone.apply(&new), wren_spb::ForwardingState::default());
}
