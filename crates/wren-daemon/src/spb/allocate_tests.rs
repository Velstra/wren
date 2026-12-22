//! The runner's side of auto-allocation (IEEE 802.1Q-2022 §27.10), without
//! sockets: when it allocates, what its LSPs say meanwhile, and how it reacts
//! to the claims of other bridges.

use tokio::sync::{mpsc, watch};
use wren_config::spb::{SpbBvidSettings, SpbMode, SpbPortSettings, SpbRegionSettings, SpbSettings};
use wren_isis::adjacency::{AdjEvent, Adjacency};
use wren_isis::mt::{MtCap, MtField};
use wren_isis::pdu::{Csnp, Lsp};
use wren_isis::spb::{ect_algorithm, MtCapSubTlv, SpbInstance, VlanIdTuple};
use wren_isis::tlv::{LspEntry, Tlv};
use wren_isis::{IsLevel, LspId, SystemId};
use wren_spb::SpbTopology;

use super::super::port::Nbr;
use super::super::Runner;
use super::{SYNC_CEILING_SECS, SYNC_FALLBACK_SECS, SYNC_QUIET_SECS};

const ME: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 1];
const PEER: SystemId = SystemId([0x02, 0, 0x5e, 0, 0, 2]);
/// The §27.10 candidate of bridge 0x8000/0200.5e00.0001 with nothing in use.
const FIRST_SP_SOURCE_ID: u32 = 0x5ec;
/// Its SPVID candidates from the default pool 3600..=3999: the first, and the
/// next one once that is taken.
const FIRST_SPVID: u16 = 3665;
const SECOND_SPVID: u16 = 3778;

fn settings(auto_src: bool, auto_vids: &[u16]) -> SpbSettings {
    let mut bvids = vec![SpbBvidSettings {
        vid: 4051,
        mode: SpbMode::Spbm,
        ect: 1,
        spvid: None,
        spvid_auto: false,
    }];
    bvids.extend(auto_vids.iter().map(|&vid| SpbBvidSettings {
        vid,
        mode: SpbMode::Spbv,
        ect: 1,
        spvid: None,
        spvid_auto: true,
    }));
    SpbSettings {
        system_id: ME,
        bridge_priority: 0x8000,
        sp_source_id: if auto_src { 0 } else { 1 },
        sp_source_id_auto: auto_src,
        mt_id: 0,
        area: vec![0],
        hello_interval: 1,
        hello_multiplier: 3,
        max_lsps: 4096,
        auth: None,
        interfaces: vec![SpbPortSettings {
            // No such interface: opening it fails, so nothing is ever sent.
            name: "spba-absent0".into(),
            metric: 10,
            port_id: 0x8001,
        }],
        bvids,
        services: vec![],
        spbv_macs: vec![],
        // The default pool of a bridge with SPBV (IEEE 802.1Q-2022 §13.8).
        region: SpbRegionSettings {
            spvid_pool: if auto_vids.is_empty() {
                vec![]
            } else {
                vec![(3600, 3999)]
            },
            ..Default::default()
        },
    }
}

fn runner(cfg: SpbSettings) -> Runner {
    let (frames, _) = mpsc::channel(1);
    let (compute, _) = watch::channel(None);
    Runner::new(cfg, frames, compute)
}

/// Bring up the adjacency with [`PEER`] on the only port.
fn adjacency_up(r: &mut Runner) {
    neighbour(r, true);
}

/// [`PEER`] on the only port, with our side of the adjacency up or not yet.
fn neighbour(r: &mut Runner, up: bool) {
    let mut adj = Adjacency::new(PEER, IsLevel::L1);
    if up {
        adj.handle(AdjEvent::HelloTwoWay);
    }
    let mut nbr = Nbr::new(PEER, [0xaa, 0, 0, 0, 0, 2], 0, 3);
    nbr.adj = adj;
    nbr.ext_id = Some(1);
    // A neighbour in our region with our Base VIDs: SPB operationally up.
    nbr.spb = wren_spb::region::HelloSpb {
        mcids: Some((r.mcid, r.mcid)),
        tuples: r.tuples.clone(),
    };
    nbr.oper = Ok(());
    r.ports[0].nbr = Some(nbr);
}

/// The fragment-zero LSP of bridge `sys` claiming SPSourceID `src` (V bit
/// `auto`) and the SPBV tuples `(base VID, SPVID, A bit)`.
fn peer_lsp(sys: SystemId, priority: u16, src: u32, auto: bool, spbv: &[(u16, u16, bool)]) -> Lsp {
    let trees = spbv
        .iter()
        .map(|&(base_vid, spvid, auto_spvid)| VlanIdTuple {
            use_flag: true,
            spbm: false,
            auto_spvid,
            reserved: 0,
            ect_algorithm: ect_algorithm(1),
            base_vid,
            spvid,
        })
        .collect();
    Lsp {
        level: IsLevel::L1,
        remaining_lifetime: 1200,
        lsp_id: LspId::new(sys, 0, 0),
        sequence_number: 1,
        checksum: 0x1234,
        partition: false,
        attached: 0,
        overload: false,
        is_type: IsLevel::L1,
        tlvs: vec![Tlv::MtCapability(MtCap {
            mt: MtField::new(0),
            sub_tlvs: vec![MtCapSubTlv::SpbInstance(SpbInstance {
                cist_root_id: [0; 8],
                cist_external_root_path_cost: 0,
                bridge_priority: priority,
                reserved: 0,
                auto_sp_source_id: auto,
                sp_source_id: src,
                trees,
            })],
        })],
    }
}

/// The SPB-Inst of our own fragment zero.
fn own_instance(r: &Runner) -> SpbInstance {
    let lsp = r.db.get(&r.own_id(0)).expect("own fragment zero");
    lsp.tlvs
        .iter()
        .find_map(|t| match t {
            Tlv::MtCapability(cap) => cap.sub_tlvs.iter().find_map(|s| match s {
                MtCapSubTlv::SpbInstance(i) => Some(i.clone()),
                _ => None,
            }),
            _ => None,
        })
        .expect("SPB-Inst")
}

fn csnp(entries: Vec<LspEntry>) -> Csnp {
    Csnp {
        level: IsLevel::L1,
        source_id: (PEER, 0),
        start_lsp_id: LspId::new(SystemId([0; 6]), 0, 0),
        end_lsp_id: LspId::new(SystemId([0xff; 6]), 0xff, 0xff),
        tlvs: vec![Tlv::LspEntries(entries)],
    }
}

#[tokio::test]
async fn an_auto_sp_source_id_is_0_until_the_database_is_acquired() {
    let mut r = runner(settings(true, &[]));
    adjacency_up(&mut r);
    r.reoriginate().await;
    let inst = own_instance(&r);
    assert_eq!((inst.sp_source_id, inst.auto_sp_source_id), (0, true));
    // 0 leaves this bridge out of every SPF, its own included.
    assert_eq!(SpbTopology::from_lsdb(&r.db, 0).left_out(), [SystemId(ME)]);

    // No CSNP from the neighbour yet: nothing is allocated.
    r.now = 100;
    r.allocate().await;
    assert_eq!(own_instance(&r).sp_source_id, 0);
    // Its CSNP lists an LSP we do not hold yet: still nothing. (The peer is
    // acquiring too: its SPSourceID 0 claims nothing, so the candidate is the
    // one with every value free.)
    let theirs = peer_lsp(PEER, 0x8000, 0, true, &[]);
    let entry = LspEntry {
        remaining_lifetime: 1200,
        lsp_id: theirs.lsp_id,
        sequence_number: 1,
        checksum: 0x1234,
    };
    r.process_csnp(0, csnp(vec![entry])).await;
    r.allocate().await;
    assert_eq!(own_instance(&r).sp_source_id, 0);
    assert!(!r.alloc.acquired);
    // The LSP arrives: the database is acquired and the §27.10 candidate is
    // taken, with the V bit.
    r.db.install(theirs);
    r.allocate().await;
    assert!(r.alloc.acquired);
    let inst = own_instance(&r);
    assert_eq!(
        (inst.sp_source_id, inst.auto_sp_source_id),
        (FIRST_SP_SOURCE_ID, true)
    );
    assert_eq!(r.cfg.sp_source_id, FIRST_SP_SOURCE_ID);
    assert!(SpbTopology::from_lsdb(&r.db, 0)
        .index_of(SystemId(ME))
        .is_some());
    // A new adjacency starts its description afresh, but a held value stays.
    r.adjacency_changed(0, PEER, true).await;
    r.allocate().await;
    assert!(!r.alloc.acquired);
    assert_eq!(own_instance(&r).sp_source_id, FIRST_SP_SOURCE_ID);
}

#[tokio::test]
async fn a_lone_bridge_allocates_after_one_holding_time() {
    let mut r = runner(settings(true, &[]));
    r.reoriginate().await;
    r.now = 2; // holding time 3 s
    r.allocate().await;
    assert_eq!(own_instance(&r).sp_source_id, 0);
    r.now = 3;
    r.allocate().await;
    assert_eq!(own_instance(&r).sp_source_id, FIRST_SP_SOURCE_ID);
}

#[tokio::test]
async fn an_auto_sp_source_id_moves_off_a_clash_it_loses_and_keeps_one_it_wins() {
    let mut r = runner(settings(true, &[]));
    r.now = 10;
    r.allocate().await;
    assert_eq!(r.cfg.sp_source_id, FIRST_SP_SOURCE_ID);
    // A greater Bridge ID auto-allocates the same value: ours stays.
    let greater = SystemId([0x02, 0, 0x5e, 0, 0, 9]);
    r.db.install(peer_lsp(greater, 0x8000, FIRST_SP_SOURCE_ID, true, &[]));
    r.allocate().await;
    assert_eq!(r.cfg.sp_source_id, FIRST_SP_SOURCE_ID);
    // A lesser one (priority 0x1000) claims it too: it is theirs, we move.
    let lesser = SystemId([0x02, 0, 0x5e, 0, 0, 8]);
    r.db.install(peer_lsp(lesser, 0x1000, FIRST_SP_SOURCE_ID, true, &[]));
    r.allocate().await;
    let moved = own_instance(&r).sp_source_id;
    assert!(moved != 0 && moved != FIRST_SP_SOURCE_ID, "{moved:#x}");
    assert!(own_instance(&r).auto_sp_source_id);
}

#[tokio::test]
async fn a_configured_sp_source_id_is_never_moved() {
    // An auto SPVID keeps the allocation pass running; the configured
    // SPSourceID 1 loses its clash with a lesser Bridge ID but stays: only
    // the operator can change it (§27.10).
    let mut r = runner(settings(false, &[100]));
    r.reoriginate().await;
    let lesser = SystemId([0x02, 0, 0x5e, 0, 0, 0]);
    r.db.install(peer_lsp(lesser, 0x1000, 1, false, &[]));
    r.now = 100;
    r.allocate().await;
    assert!(r.alloc.acquired);
    let inst = own_instance(&r);
    assert_eq!((inst.sp_source_id, inst.auto_sp_source_id), (1, false));
    assert_ne!(
        inst.trees.iter().find(|t| !t.spbm).unwrap().spvid,
        0,
        "the pass ran"
    );
    // Nor by an auto claim of a lesser Bridge ID.
    let mut auto = peer_lsp(lesser, 0x1000, 1, true, &[]);
    auto.sequence_number = 2;
    r.db.install(auto);
    r.allocate().await;
    assert_eq!(r.cfg.sp_source_id, 1);
}

#[tokio::test]
async fn a_value_held_by_a_purged_lsp_is_free_again() {
    let mut r = runner(settings(true, &[]));
    let other = SystemId([0x02, 0, 0x5e, 0, 0, 7]);
    let mut theirs = peer_lsp(other, 0x8000, FIRST_SP_SOURCE_ID, false, &[]);
    r.db.install(theirs.clone());
    // Purged (or aged out): its claim no longer counts.
    theirs.remaining_lifetime = 0;
    theirs.sequence_number = 2;
    r.db.install(theirs);
    r.now = 10;
    r.allocate().await;
    assert_eq!(r.cfg.sp_source_id, FIRST_SP_SOURCE_ID);
}

#[tokio::test]
async fn auto_spvids_take_successive_candidates_and_yield_to_configured_ones() {
    let mut r = runner(settings(false, &[100, 200]));
    r.reoriginate().await;
    let spvids = |r: &Runner| -> Vec<(u16, u16, bool)> {
        own_instance(r)
            .trees
            .iter()
            .filter(|t| !t.spbm)
            .map(|t| (t.base_vid, t.spvid, t.auto_spvid))
            .collect()
    };
    assert_eq!(spvids(&r), [(100, 0, true), (200, 0, true)]);
    r.now = 10;
    r.allocate().await;
    assert_eq!(
        spvids(&r),
        [(100, FIRST_SPVID, true), (200, SECOND_SPVID, true)]
    );
    // A bridge with a greater Bridge ID configures SPVID 3665: §27.10 would
    // grant it to us, but our auto value yields to a configured one.
    let greater = SystemId([0x02, 0, 0x5e, 0, 0, 9]);
    r.db.install(peer_lsp(
        greater,
        0x8000,
        9,
        false,
        &[(100, FIRST_SPVID, false)],
    ));
    r.allocate().await;
    let now = spvids(&r);
    assert_eq!(now[1], (200, SECOND_SPVID, true), "the other SPVID is kept");
    assert!(
        ![0, FIRST_SPVID, SECOND_SPVID].contains(&now[0].1),
        "{now:?}"
    );
    assert!((3600..=3999).contains(&now[0].1));
    // Base VIDs are never SPVIDs: another bridge using our candidate as a
    // Base VID moves us too.
    let mut r = runner(settings(false, &[100]));
    r.db.install(peer_lsp(
        greater,
        0x8000,
        9,
        false,
        &[(FIRST_SPVID, 3601, false)],
    ));
    r.now = 10;
    r.allocate().await;
    let got = spvids(&r)[0].1;
    assert!(got != FIRST_SPVID && got != 3601 && got != 0);
}

#[tokio::test]
async fn spbv_addresses_carry_spvid_0_until_their_auto_spvid_is_allocated() {
    // IEEE 802.1Q-2022 §28.12.9 d: an SPBV-ADDR whose SPVID is not allocated
    // yet carries SPVID 0 (receivers act on it once it has one).
    let mut cfg = settings(false, &[100]);
    cfg.spbv_macs = vec![wren_config::spb::SpbvMacSettings {
        vid: 100,
        mac: [0x01, 0x00, 0x5e, 0, 0, 1],
        transmit: true,
        receive: true,
    }];
    let mut r = runner(cfg);
    r.reoriginate().await;
    let addrs = |r: &Runner| -> Vec<u16> {
        r.db.iter()
            .filter(|l| l.lsp_id.system_id == SystemId(ME))
            .flat_map(|l| l.tlvs.iter())
            .filter_map(|t| match t {
                Tlv::MtCapability(cap) => Some(cap.sub_tlvs.iter()),
                _ => None,
            })
            .flatten()
            .filter_map(|s| match s {
                MtCapSubTlv::SpbvAddr(a) => Some(a.spvid),
                _ => None,
            })
            .collect()
    };
    assert_eq!(addrs(&r), [0]);
    r.now = 10;
    r.allocate().await;
    assert_eq!(addrs(&r), [FIRST_SPVID]);
}

/// The SPSourceID our own fragment zero advertises.
fn own_sp_source_id(r: &Runner) -> u32 {
    own_instance(r).sp_source_id
}

/// The neighbour went Up first and sent its CSNPs while our side was still
/// initialising: they are dropped, and it sends no more. The bounded fallback
/// allocates after [`SYNC_FALLBACK_SECS`] anyway.
#[tokio::test]
async fn a_csnp_sent_before_our_side_was_up_does_not_block_allocation() {
    let mut r = runner(settings(true, &[]));
    r.reoriginate().await;
    neighbour(&mut r, false);
    r.now = 5;
    r.process_csnp(0, csnp(vec![])).await;
    neighbour(&mut r, true);
    r.adjacency_changed(0, PEER, true).await;
    r.now = 5 + SYNC_FALLBACK_SECS - 1;
    r.allocate().await;
    assert_eq!(own_sp_source_id(&r), 0);
    assert!(!r.alloc.acquired);
    r.now = 5 + SYNC_FALLBACK_SECS;
    r.allocate().await;
    assert!(r.alloc.acquired);
    assert_eq!(own_sp_source_id(&r), FIRST_SP_SOURCE_ID);
}

/// A neighbour that never sends a CSNP (none is required on point-to-point
/// links after adjacency-up).
#[tokio::test]
async fn a_neighbour_that_never_sends_a_csnp_does_not_block_allocation() {
    let mut r = runner(settings(true, &[]));
    r.reoriginate().await;
    neighbour(&mut r, true);
    r.adjacency_changed(0, PEER, true).await;
    for now in 1..SYNC_FALLBACK_SECS {
        r.now = now;
        r.allocate().await;
        assert_eq!(own_sp_source_id(&r), 0, "at {now} s");
    }
    r.now = SYNC_FALLBACK_SECS;
    r.allocate().await;
    assert_eq!(own_sp_source_id(&r), FIRST_SP_SOURCE_ID);
}

/// A CSNP lists an LSP we never take in (refused: `max-lsps`, a failed
/// authentication or checksum). The fallback allocates once the port has been
/// quiet for [`SYNC_QUIET_SECS`]; an LSP still arriving postpones it.
#[tokio::test]
async fn a_refused_lsp_does_not_block_allocation_but_a_flooding_neighbour_delays_it() {
    let mut r = runner(settings(true, &[]));
    r.reoriginate().await;
    neighbour(&mut r, true);
    r.adjacency_changed(0, PEER, true).await;
    let refused = LspEntry {
        remaining_lifetime: 1200,
        lsp_id: LspId::new(SystemId([0x02, 0, 0x5e, 0, 0, 0x77]), 0, 0),
        sequence_number: 1,
        checksum: 0x1234,
    };
    r.process_csnp(0, csnp(vec![refused])).await;
    // Another LSP arrives through the port late in the fallback period.
    let late = SYNC_FALLBACK_SECS - 5;
    r.now = late;
    let theirs = peer_lsp(PEER, 0x8000, 0, true, &[]);
    let raw = wren_isis::pdu::Pdu {
        max_area_addresses: 0,
        body: wren_isis::pdu::PduBody::Lsp(theirs.clone()),
    }
    .encode();
    r.process_lsp(0, theirs, &raw).await;
    assert!(r.db.contains(&LspId::new(PEER, 0, 0)));
    r.now = late + SYNC_QUIET_SECS - 1;
    r.allocate().await;
    assert_eq!(own_sp_source_id(&r), 0, "the port is not quiet yet");
    r.now = late + SYNC_QUIET_SECS;
    r.allocate().await;
    assert_eq!(own_sp_source_id(&r), FIRST_SP_SOURCE_ID);
}

/// A clash seen while the database is not acquired (here: a new adjacency
/// joins two networks) is not acted on; once it is acquired, the least Bridge
/// ID keeps the value and we move.
#[tokio::test]
async fn a_held_value_is_kept_until_the_database_is_acquired_then_a_lost_clash_moves_it() {
    let mut r = runner(settings(true, &[]));
    r.now = 10;
    r.allocate().await;
    assert_eq!(own_sp_source_id(&r), FIRST_SP_SOURCE_ID);
    r.now = 20;
    neighbour(&mut r, true);
    r.adjacency_changed(0, PEER, true).await;
    let lesser = SystemId([0x02, 0, 0x5e, 0, 0, 0]);
    r.db.install(peer_lsp(lesser, 0x8000, FIRST_SP_SOURCE_ID, true, &[]));
    r.now = 21;
    r.allocate().await;
    assert!(!r.alloc.acquired);
    assert_eq!(own_sp_source_id(&r), FIRST_SP_SOURCE_ID, "kept meanwhile");
    // The neighbour describes its database, which we hold: acquired.
    let entry = LspEntry {
        remaining_lifetime: 1200,
        lsp_id: LspId::new(lesser, 0, 0),
        sequence_number: 1,
        checksum: 0x1234,
    };
    r.process_csnp(0, csnp(vec![entry])).await;
    r.now = 22;
    r.allocate().await;
    assert!(r.alloc.acquired);
    let moved = own_sp_source_id(&r);
    assert!(moved != 0 && moved != FIRST_SP_SOURCE_ID, "{moved:#x}");
}

/// With every SPVID of the pool taken, an auto Base VID gets none (SPVID 0,
/// logged once); one already held is kept, and a value freed is taken.
#[tokio::test]
async fn an_exhausted_spvid_pool_leaves_the_base_vid_at_0_and_keeps_held_values() {
    let mut r = runner(settings(false, &[100, 200]));
    r.reoriginate().await;
    r.now = 10;
    r.allocate().await;
    assert_eq!(r.cfg.bvids[1].spvid, Some(FIRST_SPVID));
    assert_eq!(r.cfg.bvids[2].spvid, Some(SECOND_SPVID));
    // Another bridge takes every other VID of the pool as an SPVID, and our
    // second SPVID too (its lesser Bridge ID wins it).
    let other = SystemId([0x02, 0, 0x5e, 0, 0, 0]);
    let holder = |seq: u32, spvids: &[u16]| {
        let tuples: Vec<(u16, u16, bool)> = spvids.iter().map(|&v| (100, v, true)).collect();
        let mut lsp = peer_lsp(other, 0x8000, 9, false, &tuples);
        lsp.sequence_number = seq;
        lsp
    };
    let all: Vec<u16> = (3600..=3999).filter(|&v| v != FIRST_SPVID).collect();
    r.db.install(holder(1, &all));
    r.allocate().await;
    assert_eq!(r.cfg.bvids[1].spvid, Some(FIRST_SPVID), "held: kept");
    assert_eq!(r.cfg.bvids[2].spvid, None, "lost, and none free");
    assert!(r.alloc.exhausted.contains(&200));
    let spvids: Vec<u16> = own_instance(&r).trees.iter().map(|t| t.spvid).collect();
    assert!(spvids.contains(&FIRST_SPVID) && spvids.contains(&0));
    // Still none at the next pass (the warning is not repeated: it is logged
    // only when the Base VID enters the exhausted set).
    r.allocate().await;
    assert!(r.alloc.exhausted.contains(&200));
    // The other bridge gives one up: it is taken, and the Base VID leaves the
    // exhausted set.
    r.db.install(holder(2, &all[..all.len() - 1]));
    r.allocate().await;
    assert_eq!(r.cfg.bvids[2].spvid, Some(3999));
    assert!(r.alloc.exhausted.is_empty());
}

/// SPVIDs come from the region's `spvid-pool`, gaps between its ranges
/// excluded; a reload that shrinks the pool gives up the held SPVIDs outside
/// it.
#[tokio::test]
async fn auto_spvids_come_from_the_configured_pool() {
    let mut cfg = settings(false, &[100, 200]);
    cfg.region.spvid_pool = vec![(201, 202), (301, 302)];
    cfg.region.spvid_pool_configured = true;
    let mut r = runner(cfg);
    r.now = 10;
    r.allocate().await;
    // Four free VIDs, Bridge ID mod 4 = 1: the second (202); then three
    // left, mod 3 = 0: the first (201).
    let got = |r: &Runner| (r.cfg.bvids[1].spvid, r.cfg.bvids[2].spvid);
    assert_eq!(got(&r), (Some(202), Some(201)));
    r.cfg.region.spvid_pool = vec![(301, 302)];
    r.allocate().await;
    assert_eq!(got(&r), (Some(302), Some(301)));
}

/// An LSP as it arrives through port 0: decoded, with its wire bytes.
async fn receive(r: &mut Runner, lsp: Lsp) {
    let raw = wren_isis::pdu::Pdu {
        max_area_addresses: 0,
        body: wren_isis::pdu::PduBody::Lsp(lsp.clone()),
    }
    .encode();
    r.process_lsp(0, lsp, &raw).await;
}

/// The fragment-zero LSP of an unrelated bridge number `n`, at `seq`.
fn other_bridge(n: u16, seq: u32) -> Lsp {
    let [hi, lo] = n.to_be_bytes();
    let mut lsp = peer_lsp(SystemId([0x06, 0, 0, 0, hi, lo]), 0x8000, 0, true, &[]);
    lsp.sequence_number = seq;
    lsp
}

/// Refreshes of LSPs already held arrive all the time in a large database;
/// they do not keep the port from being quiet.
#[tokio::test]
async fn refreshes_of_held_lsps_do_not_delay_the_fallback() {
    let mut r = runner(settings(true, &[]));
    r.reoriginate().await;
    neighbour(&mut r, true);
    r.adjacency_changed(0, PEER, true).await;
    receive(&mut r, other_bridge(1, 1)).await; // new at 0 s
    for now in (2..SYNC_FALLBACK_SECS).step_by(2) {
        r.now = now;
        receive(&mut r, other_bridge(1, now as u32)).await;
        assert!(r.db.contains(&other_bridge(1, 0).lsp_id));
    }
    r.now = SYNC_FALLBACK_SECS;
    receive(&mut r, other_bridge(1, 1000)).await;
    r.allocate().await;
    assert_eq!(own_sp_source_id(&r), FIRST_SP_SOURCE_ID);
}

/// A neighbour whose new LSP IDs never stop (a growing database, or one
/// inventing IDs) cannot hold the allocation back past the ceiling.
#[tokio::test]
async fn new_lsp_ids_without_end_meet_the_ceiling() {
    let mut r = runner(settings(true, &[]));
    r.reoriginate().await;
    neighbour(&mut r, true);
    r.adjacency_changed(0, PEER, true).await;
    for now in 1..SYNC_CEILING_SECS {
        r.now = now;
        receive(&mut r, other_bridge(now as u16, 1)).await;
        r.allocate().await;
        assert_eq!(own_sp_source_id(&r), 0, "at {now} s");
    }
    r.now = SYNC_CEILING_SECS;
    receive(&mut r, other_bridge(SYNC_CEILING_SECS as u16, 1)).await;
    r.allocate().await;
    assert!(r.alloc.acquired);
    assert_ne!(own_sp_source_id(&r), 0);
}
