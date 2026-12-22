use std::collections::BTreeMap;

use wren_config::spb::{SpbBvidSettings, SpbMode, SpbServiceSettings, SpbSettings};
use wren_isis::pdu::Lsp;
use wren_isis::{IsLevel, LspId};

use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

use super::*;
use crate::spb::originate::{lsp_fragments, AdjAdvert};

fn sys(n: u16) -> SystemId {
    SystemId([0x02, 0, 0x5e, 0, (n >> 8) as u8, n as u8])
}

fn bridge(n: u16, sp_source_id: u32, isids: u32) -> SpbSettings {
    SpbSettings {
        system_id: sys(n).0,
        bridge_priority: 0x8000,
        sp_source_id,
        sp_source_id_auto: false,
        mt_id: 0,
        area: vec![0],
        hello_interval: 1,
        hello_multiplier: 3,
        max_lsps: 4096,
        auth: None,
        interfaces: vec![],
        bvids: vec![SpbBvidSettings {
            vid: 4051,
            mode: SpbMode::Spbm,
            ect: 1,
            spvid: None,
            spvid_auto: false,
        }],
        services: (1..=isids)
            .map(|isid| SpbServiceSettings {
                isid,
                bvid: 4051,
                transmit: true,
                receive: true,
            })
            .collect(),
        spbv_macs: vec![],
        region: Default::default(),
    }
}

/// `count` bridges in a line, each linked to the next. Bridge `n` has
/// SPSourceID `n`, or 0 with `unassigned`, and `isids` services.
fn line(count: u16, unassigned: bool, isids: u32) -> Lsdb {
    let mut db = Lsdb::new();
    for n in 1..=count {
        let adjs: Vec<AdjAdvert> = [n - 1, n + 1]
            .into_iter()
            .filter(|&m| (1..=count).contains(&m))
            .map(|m| AdjAdvert {
                neighbor: sys(m),
                metric: 10,
                port_id: 0x8000 | m,
            })
            .collect();
        let source = if unassigned { 0 } else { u32::from(n) };
        let frags = lsp_fragments(&bridge(n, source, isids), &adjs).expect("fits");
        for (i, tlvs) in frags.into_iter().enumerate() {
            db.install(Lsp {
                level: IsLevel::L1,
                remaining_lifetime: 1200,
                lsp_id: LspId::new(sys(n), 0, i as u8),
                sequence_number: 1,
                checksum: 0,
                partition: false,
                attached: 0,
                overload: false,
                is_type: IsLevel::L1,
                tlvs,
            });
        }
    }
    db
}

fn input(db: Lsdb) -> ComputeInput {
    ComputeInput {
        db,
        ports: BTreeMap::from([("p2".to_string(), sys(2))]),
        mt_id: 0,
        me: sys(1),
        sp_source_id: 1,
    }
}

fn limits(bridges: usize, services: usize, issues: usize) -> Limits {
    Limits {
        bridges,
        services,
        issues,
    }
}

#[test]
fn a_snapshot_beyond_the_bridge_limit_is_refused() {
    let mut prev = Previous::default();
    let out = compute(&input(line(5, false, 1)), &mut prev, limits(3, 1000, 64));
    assert!(out.over_limit.unwrap().starts_with("5 bridges reachable"));
    assert!(
        out.result.unwrap().feed.spbm_unicast.is_empty(),
        "nothing computed yet"
    );
    let out = compute(&input(line(3, false, 1)), &mut prev, limits(3, 1000, 64));
    assert!(out.over_limit.is_none());
    assert!(!out.result.unwrap().events.is_empty());
}

#[test]
fn a_refused_snapshot_keeps_the_identity_its_trees_were_computed_with() {
    // Refused before anything was computed: the bridge is still named.
    let mut prev = Previous::default();
    let out = compute(&input(line(5, false, 1)), &mut prev, limits(3, 1000, 64));
    let local = out.result.unwrap().feed.local.expect("always named");
    assert_eq!((local.system_id, local.sp_source_id), (sys(1), 1));
    // Refused later: the kept trees carry the SPSourceID held back then, not
    // the one the refused snapshot has.
    let kept = LocalInfo {
        sp_source_id: 7,
        ..local
    };
    prev.feed.local = Some(kept);
    let out = compute(&input(line(5, false, 1)), &mut prev, limits(3, 1000, 64));
    assert!(out.over_limit.is_some());
    assert_eq!(out.result.unwrap().feed.local, Some(kept));
}

#[test]
fn a_snapshot_beyond_the_service_limit_is_refused() {
    let mut prev = Previous::default();
    let out = compute(&input(line(2, false, 10)), &mut prev, limits(10, 15, 64));
    assert!(out.over_limit.unwrap().starts_with("20 I-SID memberships"));
}

#[test]
fn issues_are_capped_and_each_is_reported_once() {
    let mut prev = Previous::default();
    let out = compute(&input(line(10, true, 1)), &mut prev, limits(100, 1000, 4));
    let done = out.result.expect("computed");
    assert_eq!(done.state.issues.len(), 4);
    assert_eq!(out.new_issues.len(), 4);
    assert!(out.issues_dropped >= 6, "{} dropped", out.issues_dropped);
    let again = compute(&input(line(10, true, 1)), &mut prev, limits(100, 1000, 4));
    assert!(again.new_issues.is_empty(), "already reported");
    assert!(again.result.unwrap().events.is_empty(), "nothing changed");
}

#[tokio::test]
async fn the_worker_computes_snapshots_and_diffs_against_its_last_result() {
    let (tx, mut out) = start(Limits::default(), Previous::default(), Duration::ZERO);
    tx.send_replace(Some(Arc::new(input(line(3, false, 1)))));
    let first = out.recv().await.unwrap().result.unwrap();
    assert!(!first.events.is_empty());
    assert!(!first.feed.spbm_unicast.is_empty());
    tx.send_replace(Some(Arc::new(input(line(3, false, 1)))));
    let second = out.recv().await.unwrap().result.unwrap();
    assert!(second.events.is_empty());
    drop(tx);
    assert!(
        out.recv().await.is_none(),
        "the worker ends with the runner"
    );
}

/// `count` bridges that advertise no adjacency at all (as an unauthenticated
/// neighbour could flood them), numbered from 1000.
fn islands(db: &mut Lsdb, count: u16) {
    for n in 1000..1000 + count {
        for (i, tlvs) in lsp_fragments(&bridge(n, u32::from(n), 50), &[])
            .unwrap()
            .into_iter()
            .enumerate()
        {
            db.install(Lsp {
                level: IsLevel::L1,
                remaining_lifetime: 1200,
                lsp_id: LspId::new(sys(n), 0, i as u8),
                sequence_number: 1,
                checksum: 0,
                partition: false,
                attached: 0,
                overload: false,
                is_type: IsLevel::L1,
                tlvs,
            });
        }
    }
}

#[test]
fn bridges_without_a_path_to_us_do_not_count_against_the_limits() {
    let mut db = line(3, false, 1);
    islands(&mut db, 20);
    let mut prev = Previous::default();
    let out = compute(&input(db), &mut prev, limits(3, 10, 64));
    assert!(out.over_limit.is_none(), "{:?}", out.over_limit);
    assert!(!out.result.unwrap().feed.spbm_unicast.is_empty());
}

#[test]
fn a_refused_snapshot_still_withdraws_what_went_through_a_dead_port() {
    let mut prev = Previous::default();
    let first = compute(&input(line(3, false, 1)), &mut prev, limits(3, 1000, 64));
    let kept = first.result.unwrap();
    assert!(!kept.feed.spbm_unicast.is_empty());
    // Now over the limit, and the only port's adjacency is gone.
    let mut gone = input(line(4, false, 1));
    gone.ports.clear();
    let out = compute(&gone, &mut prev, limits(3, 1000, 64));
    assert!(out.over_limit.is_some());
    let done = out.result.expect("the last state, re-resolved");
    assert!(
        done.feed.spbm_unicast.is_empty(),
        "no entry through a dead port"
    );
    assert!(!done.events.is_empty(), "the withdrawals are streamed");
    assert_eq!(done.state, kept.state, "the computed state itself is kept");
}

static PANICKED: AtomicBool = AtomicBool::new(false);

fn panics_once(job: &ComputeInput, prev: &mut Previous, limits: Limits) -> ComputeOutput {
    if !PANICKED.swap(true, AtomicOrdering::SeqCst) {
        panic!("injected failure");
    }
    compute(job, prev, limits)
}

#[tokio::test]
async fn a_failing_computation_is_reported_and_the_worker_carries_on() {
    let (tx, mut out) = start_with(
        Limits::default(),
        Previous::default(),
        Duration::ZERO,
        panics_once,
    );
    tx.send_replace(Some(Arc::new(input(line(3, false, 1)))));
    let failed = out.recv().await.unwrap();
    assert_eq!(failed.failed.as_deref(), Some("injected failure"));
    assert!(failed.result.is_none());
    // After its backoff it computes the next snapshot from where it was.
    tx.send_replace(Some(Arc::new(input(line(3, false, 1)))));
    let next = tokio::time::timeout(Duration::from_secs(5), out.recv())
        .await
        .expect("the worker is still there")
        .unwrap();
    assert!(next.failed.is_none());
    assert!(!next.result.unwrap().events.is_empty());
}

#[tokio::test]
async fn a_restarted_worker_continues_from_the_state_subscribers_have() {
    let mut prev = Previous::default();
    let done = compute(&input(line(3, false, 1)), &mut prev, Limits::default())
        .result
        .unwrap();
    let seed = Previous::of(&done.state, &done.feed, &done.trees, done.topology);
    let (tx, mut out) = start(Limits::default(), seed, Duration::ZERO);
    tx.send_replace(Some(Arc::new(input(line(3, false, 1)))));
    let again = out.recv().await.unwrap().result.unwrap();
    assert!(again.events.is_empty(), "nothing re-sent, nothing missed");
}
