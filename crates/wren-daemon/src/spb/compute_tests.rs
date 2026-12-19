use std::collections::BTreeMap;

use wren_config::spb::{SpbBvidSettings, SpbMode, SpbServiceSettings, SpbSettings};
use wren_isis::pdu::Lsp;
use wren_isis::{IsLevel, LspId};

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
    assert!(out.result.is_none());
    assert!(out.over_limit.unwrap().starts_with("5 bridges"));
    let out = compute(&input(line(3, false, 1)), &mut prev, limits(3, 1000, 64));
    assert!(out.over_limit.is_none());
    assert!(!out.result.unwrap().events.is_empty());
}

#[test]
fn a_snapshot_beyond_the_service_limit_is_refused() {
    let mut prev = Previous::default();
    let out = compute(&input(line(2, false, 10)), &mut prev, limits(10, 15, 64));
    assert!(out.result.is_none());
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
    let (tx, rx) = watch::channel(None);
    let (out_tx, mut out) = mpsc::channel(4);
    spawn_worker(rx, out_tx, Limits::default());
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
