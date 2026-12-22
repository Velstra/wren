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

/// The largest computation the limits let through (`Limits::default()`):
/// 1000 bridges, 200 000 I-SID trees, 29 B-VIDs of unicast, on four ports.
fn largest() -> (FeedState, TreePositions) {
    let bridges = 1000u16;
    let id = |n: u16| SystemId([0x02, 0, 0, 0, (n >> 8) as u8, n as u8]);
    let ports: BTreeMap<String, SystemId> = (0..4u16)
        .map(|p| (format!("p{p}"), id(bridges + 1 + p)))
        .collect();
    let nbrs: Vec<SystemId> = ports.values().copied().collect();
    let mut s = ForwardingState::default();
    let mut trees = TreePositions::new();
    for n in 1..=bridges {
        let root = id(n);
        let up = nbrs[usize::from(n % 4)];
        let children: BTreeMap<SystemId, u64> = nbrs
            .iter()
            .filter(|&&c| c != up)
            .map(|&c| (c, 30))
            .collect();
        for vid in 4051..4051 + 29 {
            trees.insert(
                TreeKey { vid, root },
                TreePosition {
                    cost: 20,
                    parent: Some(up),
                    children: children.clone(),
                },
            );
            s.spbm_unicast.insert(
                UnicastKey { vid, mac: root.0 },
                UnicastEntry {
                    next_hop: up,
                    owner: root,
                },
            );
        }
        for isid in 1..=200u32 {
            s.spbm_multicast.insert(
                SpbmMulticastKey {
                    bvid: 4051,
                    isid,
                    source: root,
                },
                SpbmMulticastEntry {
                    sp_source_id: u32::from(n),
                    da: spbm_multicast_da(u32::from(n), isid),
                    incoming: Some(up),
                    outgoing: children.keys().copied().collect(),
                    local: true,
                },
            );
        }
    }
    (resolve(&s, &ports), trees)
}

/// The cost of one publication at the largest computation (what the gating
/// worker does: gate, diff against what was published, count what is
/// withheld). A timing report, not a check:
/// `cargo test -p wren-daemon --release gating_cost -- --ignored --nocapture`.
#[test]
#[ignore = "timing report; run with --release --ignored --nocapture"]
fn gating_cost_at_the_limits() {
    use std::time::Instant;
    let (f, now) = largest();
    let then = now.clone();
    println!(
        "feed: {} multicast, {} unicast",
        f.spbm_multicast.len(),
        f.spbm_unicast.len()
    );
    let checks = || {
        (0..4)
            .map(|p| {
                let then = vec![Some(Arc::new(then.clone())), Some(Arc::new(then.clone()))];
                (format!("p{p}"), PortGate::Check(Some(then)))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let job = |gates| GateJob {
        epochs: BTreeMap::new(),
        computed: Arc::new(f.clone()),
        trees: Arc::new(now.clone()),
        gates,
        unicast: true,
        digest: None,
    };
    for (what, gates) in [
        ("every port checked, nothing changes", checks()),
        ("one port closes", {
            let mut g = checks();
            g.insert("p1".into(), PortGate::Check(None));
            g
        }),
    ] {
        let job = job(gates);
        let mut best = std::time::Duration::MAX;
        let mut out = (0, 0);
        for _ in 0..5 {
            let t = Instant::now();
            let p = prepare(&job, &f);
            best = best.min(t.elapsed());
            out = (p.events.len(), p.withheld);
        }
        println!(
            "{what}: {:?} per publication ({} events, {} withheld)",
            best, out.0, out.1
        );
    }
}

#[tokio::test]
async fn the_gating_worker_diffs_each_publication_against_the_last() {
    let f = Arc::new(feed());
    let (jobs, rx) = tokio::sync::watch::channel(None);
    let mut out = start_gating(Arc::default(), rx);
    let job = |ab: PortGate| {
        Arc::new(GateJob {
            epochs: BTreeMap::new(),
            computed: f.clone(),
            trees: Arc::new(trees(20, 30)),
            gates: [("ab".to_string(), ab), ("ad".to_string(), PortGate::Open)].into(),
            unicast: true,
            digest: None,
        })
    };
    jobs.send_replace(Some(job(PortGate::Open)));
    let first = out.recv().await.unwrap();
    assert_eq!(*first.feed, *f);
    assert_eq!(first.withheld, 0);
    assert_eq!(
        first.events,
        feed::events_between(&FeedState::default(), &f)
    );
    // Port ab closes: the second publication is a diff from the first.
    jobs.send_replace(Some(job(PortGate::Check(None))));
    let second = out.recv().await.unwrap();
    assert_eq!(second.withheld, 3);
    assert_eq!(second.events, feed::events_between(&f, &second.feed));
    // The worker ends with its sender.
    drop(jobs);
    assert!(out.recv().await.is_none());
}

/// How many more times [`flaky`] fails.
static FLAKY_FAILURES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// [`prepare`], failing (panicking) while [`FLAKY_FAILURES`] lasts.
fn flaky(job: &GateJob, last: &FeedState) -> Published {
    use std::sync::atomic::Ordering;
    let left = FLAKY_FAILURES.load(Ordering::SeqCst);
    if left > 0 {
        FLAKY_FAILURES.store(left - 1, Ordering::SeqCst);
        panic!("injected gating failure");
    }
    prepare(job, last)
}

#[tokio::test]
async fn a_failed_gating_is_retried_after_a_backoff_by_the_same_worker() {
    use std::sync::atomic::Ordering;
    FLAKY_FAILURES.store(1, Ordering::SeqCst);
    let f = Arc::new(feed());
    let (jobs, rx) = tokio::sync::watch::channel(None);
    let mut out = start_gating_with(Arc::default(), rx, flaky);
    let job = Arc::new(GateJob {
        epochs: BTreeMap::new(),
        computed: f.clone(),
        trees: Arc::new(trees(20, 30)),
        gates: [
            ("ab".to_string(), PortGate::Open),
            ("ad".to_string(), PortGate::Open),
        ]
        .into(),
        unicast: false,
        digest: None,
    });
    jobs.send_replace(Some(job));
    // The first try fails; the worker waits a second and tries the newest
    // job again, instead of ending (which would have the runner restart it
    // on every tick).
    let wait = std::time::Duration::from_secs(5);
    let p = tokio::time::timeout(wait, out.recv())
        .await
        .expect("retried within the backoff")
        .expect("the worker is still there");
    assert_eq!(FLAKY_FAILURES.load(Ordering::SeqCst), 0);
    assert_eq!(p.events, feed::events_between(&FeedState::default(), &f));
}
