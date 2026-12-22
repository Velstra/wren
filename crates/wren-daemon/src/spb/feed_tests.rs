use super::*;
use wren_spb::{spbm_multicast_da, SpbmMulticastEntry, SpbvMulticastEntry, SpvidEntry};

fn sys(n: u8) -> SystemId {
    SystemId([0x02, 0, 0x5e, 0, 0, n])
}

fn ports(list: &[(&str, u8)]) -> BTreeMap<String, SystemId> {
    list.iter().map(|(p, n)| (p.to_string(), sys(*n))).collect()
}

/// Bridge 1's state in a square 1-2-3-4-1: B-MAC 3 via neighbour 2, an I-SID
/// tree rooted at 3 arriving from 2 and copied to 4, SPVID 103 of bridge 3.
fn state() -> ForwardingState {
    let mut s = ForwardingState::default();
    s.spbm_unicast.insert(
        UnicastKey {
            vid: 4051,
            mac: sys(3).0,
        },
        UnicastEntry {
            next_hop: sys(2),
            owner: sys(3),
        },
    );
    s.spbm_multicast.insert(
        SpbmMulticastKey {
            bvid: 4051,
            isid: 10000,
            source: sys(3),
        },
        SpbmMulticastEntry {
            sp_source_id: 3,
            da: spbm_multicast_da(3, 10000),
            incoming: Some(sys(2)),
            outgoing: [sys(4)].into(),
            local: true,
        },
    );
    s.spbv_spvid.insert(
        103,
        SpvidEntry {
            base_vid: 100,
            source: sys(3),
            incoming: Some(sys(2)),
            outgoing: [sys(4)].into(),
        },
    );
    s.spbv_multicast.insert(
        SpbvMulticastKey {
            spvid: 101,
            group: [1, 0, 0x5e, 0, 0, 1],
        },
        SpbvMulticastEntry {
            base_vid: 100,
            source: sys(1),
            incoming: None,
            outgoing: [sys(2), sys(4)].into(),
            local: false,
        },
    );
    s
}

#[test]
fn neighbours_become_ports() {
    let f = resolve(&state(), &ports(&[("ab", 2), ("ad", 4)]));
    let hop = &f.spbm_unicast[&UnicastKey {
        vid: 4051,
        mac: sys(3).0,
    }];
    assert_eq!(hop.port, "ab");
    assert_eq!(hop.next_hop, sys(2));
    let mc = f.spbm_multicast.values().next().unwrap();
    assert_eq!(mc.incoming.as_deref(), Some("ab"));
    assert_eq!(mc.outgoing, ["ad".to_string()].into());
    let spbv = f.spbv_multicast.values().next().unwrap();
    assert_eq!(spbv.incoming, None);
    assert_eq!(spbv.outgoing, ["ab".to_string(), "ad".to_string()].into());
}

#[test]
fn entries_through_a_neighbour_without_a_port_are_left_out() {
    // Neighbour 2 has no up adjacency.
    let f = resolve(&state(), &ports(&[("ad", 4)]));
    assert!(f.spbm_unicast.is_empty());
    // The tree from 3 arrives from 2: no ingress, no entry.
    assert!(f.spbm_multicast.is_empty());
    assert!(f.spbv_spvid.is_empty());
    // The group tree rooted here keeps the one port it can reach.
    let spbv = f.spbv_multicast.values().next().unwrap();
    assert_eq!(spbv.outgoing, ["ad".to_string()].into());
    // Neither: a non-local tree whose every copy goes nowhere.
    let f = resolve(&state(), &ports(&[]));
    assert!(f.spbv_multicast.is_empty());
}

#[test]
fn parallel_links_use_the_first_port_by_name() {
    let f = resolve(&state(), &ports(&[("ab2", 2), ("ab1", 2), ("ad", 4)]));
    assert_eq!(f.spbm_unicast.values().next().unwrap().port, "ab1");
}

fn local(sp_source_id: u32) -> LocalInfo {
    LocalInfo {
        system_id: sys(1),
        sp_source_id,
        mt_id: 0,
    }
}

#[test]
fn a_changed_sp_source_id_leads_the_batch_and_an_unchanged_one_is_silent() {
    let mut before = resolve(&state(), &ports(&[("ab", 2)]));
    before.local = Some(local(0));
    // Allocated: the trees this bridge roots get another DA with it.
    let mut after = resolve(&state(), &ports(&[("ab", 2), ("ad", 4)]));
    after.local = Some(local(0x2183));
    let lines: Vec<String> = events_between(&before, &after)
        .iter()
        .map(format_spb_event)
        .collect();
    assert_eq!(
        lines[0],
        "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x02183 mt 0\n"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("local system-id"))
            .count(),
        1
    );
    before.local = after.local;
    assert!(!events_between(&before, &after)
        .iter()
        .any(|e| matches!(e, SpbEvent::Local(_))));
}

#[test]
fn a_snapshot_lists_everything_between_local_and_end_of_dump() {
    let mut f = resolve(&state(), &ports(&[("ab", 2), ("ad", 4)]));
    f.local = Some(local(1));
    let lines: Vec<String> = snapshot(&f).iter().map(format_spb_event).collect();
    assert_eq!(
        lines,
        vec![
            "+ spb local system-id 02:00:5e:00:00:01 sp-source-id 0x00001 mt 0\n",
            "+ spb port ab neighbor 02:00:5e:00:00:02\n",
            "+ spb port ad neighbor 02:00:5e:00:00:04\n",
            "+ spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:03 da 03:00:03:00:27:10 spsrc 0x00003 in ab out ad local yes\n",
            "+ spb spvid 103 base 100 source 02:00:5e:00:00:03 in ab out ad\n",
            "+ spb spbv-mcast spvid 101 group 01:00:5e:00:00:01 base 100 source 02:00:5e:00:00:01 in local out ab,ad local no\n",
            "+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 port ab nexthop 02:00:5e:00:00:02 owner 02:00:5e:00:00:03\n",
            "% end-of-dump\n",
        ]
    );
}

#[test]
fn a_link_failure_cuts_multicast_before_unicast_and_removes_the_port_last() {
    let before = resolve(&state(), &ports(&[("ab", 2), ("ad", 4)]));
    // Link to 2 gone; the computation now reaches 3 through 4.
    let mut s = state();
    let k = UnicastKey {
        vid: 4051,
        mac: sys(3).0,
    };
    s.spbm_unicast.get_mut(&k).unwrap().next_hop = sys(4);
    s.spbm_multicast.clear();
    s.spbv_spvid.get_mut(&103).unwrap().incoming = Some(sys(4));
    s.spbv_spvid.get_mut(&103).unwrap().outgoing.clear();
    let after = resolve(&s, &ports(&[("ad", 4)]));
    let lines: Vec<String> = events_between(&before, &after)
        .iter()
        .map(format_spb_event)
        .collect();
    assert_eq!(
        lines,
        // Multicast first (802.1Q §27.14.1 b), then unicast.
        vec![
            "- spb mcast bvid 4051 isid 10000 source 02:00:5e:00:00:03\n",
            "+ spb spvid 103 base 100 source 02:00:5e:00:00:03 in ad out -\n",
            "+ spb spbv-mcast spvid 101 group 01:00:5e:00:00:01 base 100 source 02:00:5e:00:00:01 in local out ad local no\n",
            "+ spb unicast bvid 4051 mac 02:00:5e:00:00:03 port ad nexthop 02:00:5e:00:00:04 owner 02:00:5e:00:00:03\n",
            "- spb port ab\n",
        ]
    );
    // And back: the port comes first.
    let lines: Vec<String> = events_between(&after, &before)
        .iter()
        .map(format_spb_event)
        .collect();
    assert_eq!(lines[0], "+ spb port ab neighbor 02:00:5e:00:00:02\n");
    assert!(events_between(&before, &before).is_empty());
}

#[test]
fn removals_and_markers_have_their_own_lines() {
    let k = UnicastKey {
        vid: 100,
        mac: [0, 0x11, 0x22, 0x33, 0x44, 0x55],
    };
    assert_eq!(
        format_spb_event(&SpbEvent::SpbvUnicast(Change::Remove(k))),
        "- spb spbv-unicast vid 100 mac 00:11:22:33:44:55\n"
    );
    assert_eq!(
        format_spb_event(&SpbEvent::SpbvMcast(Change::Remove(SpbvMulticastKey {
            spvid: 7,
            group: [1, 2, 3, 4, 5, 6],
        }))),
        "- spb spbv-mcast spvid 7 group 01:02:03:04:05:06\n"
    );
    assert_eq!(
        format_spb_event(&SpbEvent::Spvid(Change::Remove(7))),
        "- spb spvid 7\n"
    );
    assert_eq!(
        format_spb_event(&SpbEvent::NotRunning),
        "error: spb is not enabled\n"
    );
}
