use std::collections::BTreeMap;

use super::*;
use crate::spb::feed::resolve;
use wren_spb::digest::TopologyDigest;
use wren_spb::{
    spbm_multicast_da, ForwardingState, SpbmMulticastEntry, SpbmMulticastKey, SpvidEntry,
    TreePosition, UnicastEntry, UnicastKey,
};

fn sys(n: u8) -> SystemId {
    SystemId([0x02, 0, 0x5e, 0, 0, n])
}

/// Bridge 1 of the square 1-2-3-4-1 (ports `ab` to 2, `ad` to 4): bridge 3
/// is reached through 2; the I-SID tree rooted at 3 arrives on `ab` and is
/// copied to `ad`; SPVID 103 of bridge 3 likewise.
fn feed() -> FeedState {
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
    let ports = [("ab".to_string(), sys(2)), ("ad".to_string(), sys(4))].into();
    resolve(&s, &ports)
}

/// Where bridge 1 sits: 20 from bridge 3 on both VIDs, through 2, with 4 a
/// child at `child`.
fn trees(cost: u64, child: u64) -> TreePositions {
    let pos = TreePosition {
        cost,
        parent: Some(sys(2)),
        children: [(sys(4), child)].into(),
    };
    [4051, 100]
        .into_iter()
        .map(|vid| (TreeKey { vid, root: sys(3) }, pos.clone()))
        .collect()
}

fn gates<'a>(ab: Gate<'a>, ad: Gate<'a>) -> Gates<'a> {
    BTreeMap::from([("ab".to_string(), ab), ("ad".to_string(), ad)])
}

#[test]
fn open_gates_publish_the_computation_as_it_is() {
    let f = feed();
    assert_eq!(
        gated(&f, &trees(20, 30), &gates(Gate::Open, Gate::Open), true),
        f
    );
    assert_eq!(withheld(&f, &f), 0);
}

#[test]
fn a_closed_ingress_drops_the_tree_and_its_local_delivery() {
    let f = feed();
    let g = gated(&f, &trees(20, 30), &gates(Gate::Closed, Gate::Open), true);
    let mc = g.spbm_multicast.values().next().unwrap();
    assert_eq!(mc.incoming.as_deref(), Some("ab"));
    assert!(mc.outgoing.is_empty() && !mc.local);
    assert!(
        !g.spbv_spvid.contains_key(&103),
        "an SPVID tree is withheld"
    );
    // Unicast to 3 goes out of ab: withheld with loop-free-both ...
    assert!(g.spbm_unicast.is_empty());
    assert_eq!(withheld(&f, &g), 3);
    // ... and kept with loop-free-mcast-only.
    let g = gated(&f, &trees(20, 30), &gates(Gate::Closed, Gate::Open), false);
    assert_eq!(g.spbm_unicast, f.spbm_unicast);
}

#[test]
fn a_closed_replicate_to_port_is_left_out_of_the_set() {
    let f = feed();
    let g = gated(&f, &trees(20, 30), &gates(Gate::Open, Gate::Closed), true);
    let mc = g.spbm_multicast.values().next().unwrap();
    assert!(mc.outgoing.is_empty());
    assert!(mc.local, "frames still arrive on an open Root Port");
    assert_eq!(g.spbm_unicast, f.spbm_unicast);
}

#[test]
fn checked_gates_follow_the_snapshots() {
    let f = feed();
    let now = trees(20, 30);
    let check = |then: &TreePositions| {
        let ab = Gate::Check(vec![Some(then)]);
        let ad = Gate::Check(vec![Some(then)]);
        gated(&f, &now, &gates(ab, ad), true)
    };
    // Agreed on this very position: everything forwards.
    assert_eq!(check(&trees(20, 30)), f);
    // Agreed when this bridge was farther (30): it got closer, so its Root
    // Port waits, and with it the whole tree and the unicast through it.
    let g = check(&trees(30, 40));
    let mc = g.spbm_multicast.values().next().unwrap();
    assert!(mc.outgoing.is_empty() && !mc.local);
    assert!(g.spbm_unicast.is_empty());
    // Agreed when this bridge was closer (10) and 4 farther than 20: fine.
    assert_eq!(check(&trees(10, 25)), f);
    // Agreed when 4 was as close (20) as this bridge is now: ad waits.
    let g = check(&trees(10, 20));
    let mc = g.spbm_multicast.values().next().unwrap();
    assert!(mc.local && mc.outgoing.is_empty());
    assert_eq!(g.spbm_unicast, f.spbm_unicast);
    // An agreement sent before this bridge had a digest binds everything.
    let g = gated(&f, &now, &gates(Gate::Check(vec![None]), Gate::Open), false);
    assert!(g.spbm_multicast.values().all(|t| t.outgoing.is_empty()));
}

#[test]
fn the_sub_tlv_round_trips_and_a_short_digest_never_matches() {
    let d = AgreementDigest::new(
        Convention::LoopFreeBoth,
        &TopologyDigest {
            edge_count: 8,
            computed: [7; 20],
        },
    );
    let f = Fields {
        valid: true,
        an: 2,
        dan: 3,
        digest: Some(d),
    };
    let sub = sub_tlv(&f, Convention::Off);
    assert_eq!(
        (
            sub.valid,
            sub.agreement_number,
            sub.discarded_agreement_number
        ),
        (true, 2, 3)
    );
    assert_eq!(received(&sub), f);
    // Before any digest: an empty topology under the configured convention.
    let none = sub_tlv(
        &Fields {
            digest: None,
            valid: false,
            ..f
        },
        Convention::LoopFreeMcastOnly,
    );
    assert_eq!(&none.digest[..4], &[0x00, 0x30, 0, 0]);
    assert_eq!(none.digest.len(), 32);
    let mut short = sub.clone();
    short.digest.pop();
    assert_eq!(received(&short).digest, None);
}

#[test]
fn conventions_map_one_to_one() {
    assert_eq!(
        convention(SpbDigestConvention::LoopFreeBoth),
        Convention::LoopFreeBoth
    );
    assert_eq!(
        convention(SpbDigestConvention::LoopFreeMcastOnly),
        Convention::LoopFreeMcastOnly
    );
    assert_eq!(convention(SpbDigestConvention::Off), Convention::Off);
}
