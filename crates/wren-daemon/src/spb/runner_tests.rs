//! The runner without sockets: ports that never open (their sends go nowhere),
//! neighbours set up by hand, PDUs handed in directly.

use std::time::{Duration, Instant};

use wren_config::spb::{SpbAuth, SpbBvidSettings, SpbMode, SpbPortSettings};
use wren_isis::adjacency::{AdjEvent, Adjacency};
use wren_isis::pdu::{Csnp, P2pHello, Psnp};
use wren_isis::tlv::{LspEntry, Tlv};
use wren_isis::{IsLevel, LspId, SystemId};
use wren_spb::diff::Change;

use super::compute::ComputeOutput;
use super::lsdb::{lsp_entries, REQUEST_BURST, SEQ_HOLD_SECS};
use super::port::Nbr;
use super::*;
use crate::isis::verify_pdu_auth;
use crate::monitor::fanout;
use wren_isis::pdu::{Lsp, Pdu, PduBody};

const ME: [u8; 6] = [0x02, 0, 0x5e, 0, 0, 1];
const PEER: SystemId = SystemId([0x02, 0, 0x5e, 0, 0, 2]);
const PEER_SNPA: [u8; 6] = [0xaa, 0, 0, 0, 0, 2];

fn settings() -> SpbSettings {
    SpbSettings {
        system_id: ME,
        bridge_priority: 0x8000,
        sp_source_id: 1,
        sp_source_id_auto: false,
        mt_id: 0,
        area: vec![0],
        hello_interval: 1,
        hello_multiplier: 3,
        max_lsps: 4096,
        auth: None,
        interfaces: vec![SpbPortSettings {
            // No such interface: opening it fails, so nothing is ever sent.
            name: "spbt-absent0".into(),
            metric: 10,
            port_id: 0x8001,
        }],
        bvids: vec![SpbBvidSettings {
            vid: 4051,
            mode: SpbMode::Spbm,
            ect: 1,
            spvid: None,
            spvid_auto: false,
        }],
        services: vec![],
        spbv_macs: vec![],
        region: Default::default(),
    }
}

/// A runner whose only port has an up adjacency with [`PEER`].
fn runner(cfg: SpbSettings) -> Runner {
    let (frames, _) = mpsc::channel(1);
    let (compute, _) = watch::channel(None);
    let mut r = Runner::new(cfg, frames, compute);
    let mut adj = Adjacency::new(PEER, IsLevel::L1);
    adj.handle(AdjEvent::HelloTwoWay);
    assert!(adj.is_up());
    let mut nbr = Nbr::new(PEER, PEER_SNPA, 0, 3);
    nbr.adj = adj;
    nbr.ext_id = Some(1);
    // A neighbour in our region with our Base VIDs: SPB operationally up.
    nbr.spb = wren_spb::region::HelloSpb {
        mcids: Some((r.mcid, r.mcid)),
        tuples: r.tuples.clone(),
    };
    nbr.oper = Ok(());
    r.ports[0].nbr = Some(nbr);
    r
}

fn lsp(id: LspId, seq: u32, lifetime: u16) -> Lsp {
    Lsp {
        level: IsLevel::L1,
        remaining_lifetime: lifetime,
        lsp_id: id,
        sequence_number: seq,
        checksum: 0,
        partition: false,
        attached: 0,
        overload: false,
        is_type: IsLevel::L1,
        tlvs: vec![Tlv::ProtocolsSupported(vec![0xc1])],
    }
}

fn remote(n: u32) -> LspId {
    let b = n.to_be_bytes();
    LspId::new(SystemId([0x06, 0, b[0], b[1], b[2], b[3]]), 0, 0)
}

fn own(r: &Runner, frag: u8) -> &Lsp {
    r.db.get(&r.own_id(frag)).expect("own fragment stored")
}

// --- HIGH 1: zero-age sweep ----------------------------------------------------

#[test]
fn tens_of_thousands_of_purges_age_out_in_one_linear_pass() {
    let mut r = runner(settings());
    for n in 0..40_000 {
        r.db.install(lsp(remote(n), 1, 0));
    }
    let started = Instant::now();
    r.now = 100;
    r.sweep_zero_age();
    assert_eq!(r.db.len(), 40_000, "kept for ZeroAgeLifetime first");
    r.now = 100 + ZERO_AGE_LIFETIME;
    r.sweep_zero_age();
    assert!(r.db.is_empty());
    assert!(r.zero_since.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the sweep took {:?}",
        started.elapsed()
    );
}

// --- HIGH 2: sequence numbers never wrap ---------------------------------------

#[tokio::test]
async fn a_forged_copy_at_the_largest_sequence_number_withdraws_and_never_wraps() {
    let mut r = runner(settings());
    r.reoriginate().await;
    assert_eq!(own(&r, 0).sequence_number, 1);
    let tlvs = r.own[&0].clone();

    // A forged copy of our fragment zero at 0xFFFFFFFF.
    let forged = lsp(r.own_id(0), u32::MAX, 1200);
    r.process_own_lsp(forged.clone()).await;
    let held = own(&r, 0);
    assert_eq!(held.sequence_number, u32::MAX, "no wrap to 0");
    assert_eq!(held.remaining_lifetime, 0, "purged");
    assert!(held.tlvs.is_empty(), "a purge is the header only");
    assert_eq!(r.seq_hold[&0], SEQ_HOLD_SECS);

    // While withdrawn: a live copy is purged again, nothing is originated, and
    // the refresh leaves the fragment alone.
    r.now = 600;
    r.process_own_lsp(forged).await;
    r.housekeeping().await;
    assert_eq!(own(&r, 0).remaining_lifetime, 0);
    assert_eq!(own(&r, 0).sequence_number, u32::MAX);

    // MaxAge + ZeroAgeLifetime later it restarts at 1 with its content.
    r.now = SEQ_HOLD_SECS;
    r.housekeeping().await;
    let back = own(&r, 0);
    assert_eq!(back.sequence_number, 1);
    assert_eq!(back.remaining_lifetime, LSP_LIFETIME);
    // The neighbour timed out meanwhile: the content changed while withdrawn
    // and the restart carries the current one.
    assert_ne!(back.tlvs, tlvs);
    assert_eq!(back.tlvs, r.own[&0]);
    assert!(r.seq_hold.is_empty());
}

#[tokio::test]
async fn one_below_the_largest_is_outrun_once_and_then_withdrawn() {
    let mut r = runner(settings());
    r.reoriginate().await;
    r.process_own_lsp(lsp(r.own_id(0), u32::MAX - 1, 1200))
        .await;
    assert_eq!(own(&r, 0).sequence_number, u32::MAX);
    assert_ne!(own(&r, 0).remaining_lifetime, 0);
    // A copy equal to ours changes nothing.
    let same = own(&r, 0).clone();
    r.process_own_lsp(same).await;
    assert!(r.seq_hold.is_empty());
    // The next origination has no sequence number left.
    let tlvs = r.own[&0].clone();
    r.originate_fragment(0, tlvs).await;
    assert_eq!(own(&r, 0).sequence_number, u32::MAX);
    assert_eq!(own(&r, 0).remaining_lifetime, 0);
    assert!(r.seq_hold.contains_key(&0));
}

#[tokio::test]
async fn a_pre_restart_copy_at_our_sequence_number_is_outrun() {
    // We restarted and came to the sequence number a neighbour still holds,
    // with other content. Whichever checksum is larger, only a newer instance
    // makes every bridge agree (ISO 10589 §7.3.16.2).
    for flip in [0x0001, 0x8000] {
        let mut r = runner(settings());
        r.reoriginate().await;
        let ours = own(&r, 0).clone();
        let mut old = ours.clone();
        old.checksum ^= flip;
        old.tlvs = vec![Tlv::ProtocolsSupported(vec![0xc1])];
        r.process_own_lsp(old.clone()).await;
        assert_eq!(own(&r, 0).sequence_number, ours.sequence_number + 1);
        assert_eq!(own(&r, 0).tlvs, ours.tlvs);
        // The old copy arriving again, or our own one, changes nothing more.
        r.process_own_lsp(old).await;
        let current = own(&r, 0).clone();
        r.process_own_lsp(current).await;
        assert_eq!(own(&r, 0).sequence_number, ours.sequence_number + 1);
    }
}

#[tokio::test]
async fn a_neighbour_purging_our_current_instance_gets_a_newer_one() {
    let mut r = runner(settings());
    r.reoriginate().await;
    r.process_own_lsp(lsp(r.own_id(0), 1, 0)).await;
    assert_eq!(own(&r, 0).sequence_number, 2);
    assert_ne!(own(&r, 0).remaining_lifetime, 0);
}

#[tokio::test]
async fn an_authenticated_purge_carries_only_the_authentication_tlv() {
    let key = b"spb-test-key".to_vec();
    let mut cfg = settings();
    cfg.auth = Some(SpbAuth::HmacSha256 {
        key: key.clone(),
        key_id: 7,
    });
    let mut r = runner(cfg);
    r.reoriginate().await;
    r.process_own_lsp(lsp(r.own_id(0), u32::MAX, 1200)).await;
    let purge = own(&r, 0).clone();
    assert_eq!(purge.remaining_lifetime, 0);
    assert_eq!(purge.tlvs.len(), 1);
    assert!(matches!(purge.tlvs[0], Tlv::Authentication { .. }));
    let bytes = Pdu {
        max_area_addresses: 0,
        body: PduBody::Lsp(purge),
    }
    .encode();
    let auth = IsisAuth::HmacSha256 { key, key_id: 7 };
    assert!(
        verify_pdu_auth(Some(&auth), &bytes),
        "a stored copy re-sends verifiably"
    );
}

// --- HIGH 3: one recompute never disconnects a reading client -------------------

fn spvid_removals(n: usize) -> Vec<SpbEvent> {
    (0..n)
        .map(|i| SpbEvent::Spvid(Change::Remove(i as u16)))
        .collect()
}

#[tokio::test]
async fn a_recompute_larger_than_the_backlog_reaches_a_draining_client_whole() {
    let (client, mut stream) = mpsc::channel(16);
    let mut subs = vec![compute::subscribe(Vec::new(), client)];
    compute::publish(&mut subs, spvid_removals(6000));
    compute::publish(&mut subs, spvid_removals(3));
    assert_eq!(subs.len(), 1, "still subscribed");
    drop(subs);
    let mut lines = String::new();
    while let Some(item) = stream.recv().await {
        match item {
            Feed::Event(e) => lines.push_str(&format_spb_event(&e)),
            Feed::FellBehind => panic!("a draining client was disconnected"),
        }
    }
    let lines: Vec<&str> = lines.lines().collect();
    assert_eq!(lines.len(), 6003);
    assert_eq!(lines[0], "- spb spvid 0");
    assert_eq!(lines[5999], "- spb spvid 5999");
    assert_eq!(lines[6002], "- spb spvid 2");
}

#[tokio::test]
async fn event_by_event_the_same_recompute_would_have_disconnected_it() {
    let (client, _stream) = mpsc::channel(16);
    let mut subs = vec![Subscriber::spawn(Vec::new(), client, SPB_SUBSCRIBER_CAP)];
    for e in spvid_removals(6000) {
        fanout(&mut subs, e);
    }
    assert!(subs.is_empty(), "the old per-event queueing overflowed");
}

// --- database bound, request pacing ---------------------------------------------

#[tokio::test]
async fn a_full_database_drops_new_remote_ids_but_always_takes_ours() {
    let mut cfg = settings();
    cfg.max_lsps = 4;
    let mut r = runner(cfg);
    r.reoriginate().await;
    for n in 0..6 {
        let l = lsp(remote(n), 1, 1200);
        let raw = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(l.clone()),
        }
        .encode();
        r.process_lsp(0, l, &raw).await;
    }
    assert!(r.db.contains(&remote(3)));
    assert!(!r.db.contains(&remote(4)), "beyond max-lsps");
    // A newer instance of a stored ID is still taken.
    let l = lsp(remote(0), 2, 1200);
    r.process_lsp(0, l, &[]).await;
    assert_eq!(r.db.get(&remote(0)).unwrap().sequence_number, 2);
    // Our own fragments are never crowded out.
    let tlvs = r.own[&0].clone();
    r.originate_fragment(0, tlvs).await;
    assert_eq!(own(&r, 0).sequence_number, 2);
    assert_eq!(r.db.len(), 5);
}

#[tokio::test]
async fn csnps_queue_requested_lsps_and_they_go_out_at_a_bounded_rate() {
    let mut r = runner(settings());
    for n in 0..100 {
        r.db.install(lsp(remote(n), 1, 1200));
    }
    let empty = Csnp {
        level: IsLevel::L1,
        source_id: (PEER, 0),
        start_lsp_id: LspId::new(SystemId([0; 6]), 0, 0),
        end_lsp_id: LspId::new(SystemId([0xff; 6]), 0xff, 0xff),
        tlvs: vec![],
    };
    r.process_csnp(0, empty.clone()).await;
    assert_eq!(r.ports[0].requested.len(), 100);
    // The same CSNP again, many times, adds nothing.
    for _ in 0..50 {
        r.process_csnp(0, empty.clone()).await;
    }
    assert_eq!(r.ports[0].requested.len(), 100);
    r.serve_requests().await;
    assert_eq!(r.ports[0].requested.len(), 100 - REQUEST_BURST);
}

fn psnp(entries: Vec<LspEntry>) -> Psnp {
    Psnp {
        level: IsLevel::L1,
        source_id: (PEER, 0),
        tlvs: vec![Tlv::LspEntries(entries)],
    }
}

fn entry_of(lsp: &Lsp) -> LspEntry {
    LspEntry {
        remaining_lifetime: lsp.remaining_lifetime,
        lsp_id: lsp.lsp_id,
        sequence_number: lsp.sequence_number,
        checksum: lsp.checksum,
    }
}

#[tokio::test]
async fn a_psnp_acknowledging_our_copy_sends_nothing_back() {
    // ISO 10589 §7.3.15.2: a PSNP entry equal to our copy acknowledges it. A
    // neighbour that acknowledges every LSP on a point-to-point link must not
    // get the same LSPs again, or both sides loop forever.
    let mut r = runner(settings());
    let held = lsp(remote(1), 6, 1200);
    r.db.install(held.clone());
    let mut aged = entry_of(&held);
    aged.remaining_lifetime -= 3;
    for _ in 0..20 {
        r.process_psnp(0, psnp(vec![aged])).await;
    }
    assert!(r.ports[0].requested.is_empty());
}

#[tokio::test]
async fn a_psnp_requesting_or_holding_an_older_copy_gets_ours() {
    let mut r = runner(settings());
    let held = lsp(remote(1), 6, 1200);
    let other = lsp(remote(2), 3, 1200);
    r.db.install(held.clone());
    r.db.install(other.clone());
    let request = LspEntry {
        remaining_lifetime: 0,
        lsp_id: held.lsp_id,
        sequence_number: 0,
        checksum: 0,
    };
    let mut older = entry_of(&other);
    older.sequence_number = 2;
    r.process_psnp(0, psnp(vec![request, older])).await;
    let queued: Vec<LspId> = r.ports[0].requested.iter().copied().collect();
    assert_eq!(queued, vec![held.lsp_id, other.lsp_id]);
}

/// Wrap `pdu` in a frame received from the neighbour on port 0.
fn from_peer(pdu: &[u8]) -> RxFrame {
    let mut data = vec![0xfe, 0xfe, 0x03];
    data.extend_from_slice(pdu);
    RxFrame {
        idx: 0,
        src: PEER_SNPA,
        data,
    }
}

/// An LSP with a checksum: an entry without one is never requested.
fn live_lsp(n: u32) -> Lsp {
    Lsp {
        checksum: 1,
        ..lsp(remote(n), 1, 1200)
    }
}

fn ids(r: &Runner) -> Vec<LspId> {
    r.db.summary().iter().map(|e| e.lsp_id).collect()
}

fn decode_csnp(pdu: &[u8]) -> Csnp {
    match Pdu::decode(pdu).expect("a valid PDU").body {
        PduBody::Csnp(c) => c,
        _ => panic!("not a CSNP"),
    }
}

#[tokio::test]
async fn csnps_and_psnps_with_more_entries_than_one_tlv_holds_are_read() {
    // Each runner has `n` LSPs that the other does not have. Their IDs
    // alternate, so that every CSNP covers LSPs of both. The limits are 15
    // entries in a TLV and 64 in a CSNP.
    for n in [15, 16, 64, 65, 200] {
        let (mut a, mut b) = (runner(settings()), runner(settings()));
        for i in 0..n {
            a.db.install(live_lsp(2 * i));
            b.db.install(live_lsp(2 * i + 1));
        }

        // `b` queues all its LSPs, because the CSNPs of `a` list none of them.
        for csnp in a.csnps() {
            b.handle_frame(from_peer(&csnp)).await;
        }
        let queued: Vec<LspId> = b.ports[0].requested.iter().copied().collect();
        assert_eq!(queued, ids(&b), "{n} LSPs each");

        // `b` requests all LSPs of `a`, and `a` queues them.
        let mut wanted = Vec::new();
        for csnp in a.csnps() {
            let c = decode_csnp(&csnp);
            let sync =
                b.db.evaluate_csnp(&lsp_entries(&c.tlvs), c.start_lsp_id, c.end_lsp_id);
            wanted.extend(sync.request);
        }
        assert_eq!(wanted, ids(&a), "{n} LSPs each");
        a.handle_frame(from_peer(&b.request_psnp(&wanted))).await;
        let queued: Vec<LspId> = a.ports[0].requested.iter().copied().collect();
        assert_eq!(queued, wanted, "{n} LSPs each");
    }
}

#[tokio::test]
async fn csnps_of_an_equal_database_queue_nothing() {
    let (mut a, mut b) = (runner(settings()), runner(settings()));
    for i in 0..100 {
        a.db.install(live_lsp(i));
        b.db.install(live_lsp(i));
    }
    let mut listed = Vec::new();
    for csnp in a.csnps() {
        listed.extend(lsp_entries(&decode_csnp(&csnp).tlvs));
        b.handle_frame(from_peer(&csnp)).await;
    }
    assert_eq!(listed, a.db.summary());
    assert!(b.ports[0].requested.is_empty());
}

// --- Hellos ---------------------------------------------------------------------

fn bare_hello(source: SystemId) -> P2pHello {
    P2pHello {
        circuit_type: IsLevel::L1,
        source_id: source,
        holding_time: 3,
        local_circuit_id: 1,
        tlvs: vec![],
    }
}

#[tokio::test]
async fn a_refused_hello_tears_down_only_the_neighbour_it_came_from() {
    let mut r = runner(settings());
    let elsewhere = [0xaa, 0, 0, 0, 0, 9];
    r.process_hello(0, bare_hello(SystemId([0x02, 0, 0, 0, 0, 9])), elsewhere)
        .await;
    assert!(r.ports[0].up(), "a stranger's bad Hello changes nothing");
    assert!(r.ports[0].refused.is_some());
    r.process_hello(0, bare_hello(PEER), PEER_SNPA).await;
    assert!(!r.ports[0].up());
}

#[tokio::test]
async fn a_hello_with_our_own_system_id_is_refused() {
    let mut r = runner(settings());
    r.ports[0].nbr = None;
    let me = r.me;
    r.process_hello(0, bare_hello(me), [0xaa, 0, 0, 0, 0, 1])
        .await;
    assert!(r.ports[0].nbr.is_none());
    assert!(r.ports[0]
        .refused
        .as_deref()
        .unwrap()
        .contains("own System ID"));
}

/// A Hello `from` would send, as a frame on port 0.
fn hello_frame(from: &Runner) -> RxFrame {
    let mut tlvs = from.hello_base.clone();
    tlvs.push(Tlv::P2pThreeWay {
        adj_state: 2,
        ext_local_circuit_id: 1,
        neighbor: None,
    });
    let pdu = from.encode(Pdu {
        max_area_addresses: 0,
        body: PduBody::P2pHello(P2pHello {
            circuit_type: IsLevel::L1,
            source_id: from.me,
            holding_time: 3,
            local_circuit_id: 1,
            tlvs,
        }),
    });
    let mut data = vec![0xfe, 0xfe, 0x03];
    data.extend_from_slice(&pdu);
    RxFrame {
        idx: 0,
        src: PEER_SNPA,
        data,
    }
}

fn keyed(system_id: [u8; 6], key: &[u8]) -> Runner {
    let mut cfg = settings();
    cfg.system_id = system_id;
    cfg.auth = Some(SpbAuth::HmacSha256 {
        key: key.to_vec(),
        key_id: 1,
    });
    let mut r = runner(cfg);
    r.ports[0].nbr = None;
    r
}

#[tokio::test]
async fn hellos_must_carry_the_configured_authentication() {
    let peer = keyed(PEER.0, b"right");
    let mut good = keyed(ME, b"right");
    good.handle_frame(hello_frame(&peer)).await;
    assert!(good.ports[0].nbr.is_some(), "a verified Hello is heard");

    let mut wrong = keyed(ME, b"wrong");
    wrong.handle_frame(hello_frame(&peer)).await;
    assert!(wrong.ports[0].nbr.is_none());
    assert_eq!(
        wrong.ports[0].refused.as_deref(),
        Some("authentication failed")
    );

    let mut none = runner(settings());
    none.ports[0].nbr = None;
    let mut unkeyed = settings();
    unkeyed.system_id = PEER.0;
    let plain = runner(unkeyed);
    let mut strict = keyed(ME, b"right");
    strict.handle_frame(hello_frame(&plain)).await;
    assert!(
        strict.ports[0].nbr.is_none(),
        "an unauthenticated Hello is dropped"
    );
    none.handle_frame(hello_frame(&plain)).await;
    assert!(none.ports[0].nbr.is_some());
}

// --- ports ----------------------------------------------------------------------

#[test]
fn a_missing_interface_leaves_the_port_closed_and_the_runner_running() {
    let mut r = runner(settings());
    r.open_ports();
    assert!(r.ports[0].link.is_none());
    let infos = r.adj_infos();
    assert!(!infos[0].open);
    assert!(r
        .answer(SpbQuery::Adjacency)
        .contains("not-open (retrying)"));
}

#[tokio::test]
async fn a_client_holding_too_many_events_back_is_disconnected_not_buffered() {
    // The client reads nothing: one batch sits in its queue, one in the
    // subscriber task's hands, and the third would make the backlog too heavy.
    let (client, mut stream) = mpsc::channel(1);
    let mut subs = vec![compute::subscribe(Vec::new(), client)];
    let big = SPB_MAX_PENDING_EVENTS / 2 + 1;
    for _ in 0..3 {
        compute::publish(&mut subs, spvid_removals(big));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(subs.is_empty(), "disconnected");
    let mut items = Vec::new();
    while let Some(item) = stream.recv().await {
        items.push(item);
    }
    assert_eq!(items.len(), 3, "two batches, then the reason");
    assert!(matches!(items[2], Feed::FellBehind));
}

// --- sequence-number holds ---------------------------------------------------------

#[tokio::test]
async fn repeated_holds_are_counted_and_shown() {
    let mut r = runner(settings());
    r.reoriginate().await;
    for round in 0..5u64 {
        r.now = round * SEQ_HOLD_SECS;
        if round > 0 {
            r.housekeeping().await; // releases the previous hold
        }
        r.process_own_lsp(lsp(r.own_id(0), u32::MAX, 1200)).await;
    }
    assert_eq!(r.holds, 5);
    assert_eq!(r.consecutive_holds, 5);
    let summary = r.answer(SpbQuery::Summary);
    assert!(
        summary.contains("sequence-number holds 5 consecutive 5 fragments-withdrawn 1"),
        "{summary}"
    );
    // A hold long after the last one starts a new series.
    r.now += SEQ_HOLD_SECS;
    r.housekeeping().await;
    r.now += 10 * SEQ_HOLD_SECS;
    r.process_own_lsp(lsp(r.own_id(0), u32::MAX, 1200)).await;
    assert_eq!(r.consecutive_holds, 1);
}

// --- the computation worker -----------------------------------------------------

#[tokio::test]
async fn a_failed_computation_is_retried_and_shown() {
    let mut r = runner(settings());
    r.dirty = false;
    r.computed(ComputeOutput {
        result: None,
        over_limit: None,
        failed: Some("injected".into()),
        new_issues: Vec::new(),
        issues_dropped: 0,
        millis: 0,
    });
    assert!(
        r.dirty,
        "the next housekeeping hands the snapshot over again"
    );
    let summary = r.answer(SpbQuery::Summary);
    assert!(
        summary.contains("computation failures 1 worker-restarts 0 last-failure \"injected\""),
        "{summary}"
    );
}

#[tokio::test]
async fn a_worker_that_ended_is_replaced_and_fed_again() {
    let mut r = runner(settings());
    r.dirty = false;
    let _results = r.restart_worker(compute::Limits::default());
    assert_eq!(r.worker_restarts, 1);
    assert!(r.dirty);
    r.request_compute();
    assert!(
        r.compute.borrow().is_some(),
        "the new worker gets the snapshot"
    );
    assert!(r.answer(SpbQuery::Summary).contains("worker-restarts 1"));
}

// --- SPB Operationally up / down (IEEE 802.1Q-2022 §28.2) -----------------------

/// [`settings`] for a bridge `sys` with B-VID 4051 under ECT `ect`, with a
/// service on it (so its U bit is set) or without.
fn bridge(sys: [u8; 6], ect: u8, service: bool) -> SpbSettings {
    let mut cfg = settings();
    cfg.system_id = sys;
    cfg.bvids[0].ect = ect;
    if service {
        cfg.services = vec![wren_config::spb::SpbServiceSettings {
            isid: 10000,
            bvid: 4051,
            transmit: true,
            receive: true,
        }];
    }
    cfg
}

/// A runner for `cfg` with no neighbour yet.
fn alone(cfg: SpbSettings) -> Runner {
    let mut r = runner(cfg);
    r.ports[0].nbr = None;
    r
}

/// A Hello `from` sends on port 0 that reports our System ID and circuit
/// back (the three-way handshake completes).
fn two_way_hello(from: &Runner) -> RxFrame {
    let mut tlvs = from.hello_base.clone();
    tlvs.push(Tlv::P2pThreeWay {
        adj_state: 0,
        ext_local_circuit_id: 1,
        neighbor: Some((ME, 1)),
    });
    let pdu = from.encode(Pdu {
        max_area_addresses: 0,
        body: PduBody::P2pHello(P2pHello {
            circuit_type: IsLevel::L1,
            source_id: from.me,
            holding_time: 3,
            local_circuit_id: 1,
            tlvs,
        }),
    });
    let mut data = vec![0xfe, 0xfe, 0x03];
    data.extend_from_slice(&pdu);
    RxFrame {
        idx: 0,
        src: PEER_SNPA,
        data,
    }
}

/// The SPB-Metric our fragment zero advertises towards `nbr`.
fn advertised_metric(r: &Runner, nbr: SystemId) -> Option<u32> {
    own(r, 0).tlvs.iter().find_map(|t| match t {
        Tlv::ExtendedIsReachability(reach) => reach
            .iter()
            .find(|e| e.neighbor_id[..6] == nbr.0)
            .and_then(|e| e.spb_link_metric())
            .map(|m| m.metric),
        _ => None,
    })
}

/// Install the LSP `cfg` would originate with an up adjacency to us.
fn install_peer_lsp(r: &mut Runner, cfg: &SpbSettings) {
    let adj = super::originate::AdjAdvert {
        neighbor: SystemId(ME),
        metric: 10,
        port_id: 0x8001,
    };
    let frags = super::originate::lsp_fragments(cfg, &[adj]).unwrap();
    let mut l = lsp(LspId::new(SystemId(cfg.system_id), 0, 0), 1, 1200);
    l.tlvs = frags.into_iter().next().unwrap();
    r.db.install(l);
}

fn spf_cost(r: &Runner) -> Option<u32> {
    wren_spb::SpbTopology::from_lsdb(&r.db, 0).link_cost(SystemId(ME), PEER)
}

#[tokio::test]
async fn an_ect_mismatch_in_use_keeps_the_adjacency_but_not_the_spb_link() {
    // Both ends use B-VID 4051, under different ECT algorithms.
    let mut r = alone(bridge(ME, 1, true));
    let peer = alone(bridge(PEER.0, 2, true));
    r.handle_frame(two_way_hello(&peer)).await;
    assert!(
        r.ports[0].up(),
        "the IS-IS adjacency forms (802.1Q §27.4.1)"
    );
    assert!(!r.ports[0].spb_up());
    assert!(matches!(
        r.ports[0].nbr.as_ref().unwrap().oper,
        Err(wren_spb::region::OperDown::BaseVid { vid: 4051, .. })
    ));
    assert!(r.ports[0].refused.is_none());
    // Advertised as SPB operationally down: 2^24 - 1 (§28.2 b) ...
    assert_eq!(advertised_metric(&r, PEER), Some(0x00ff_ffff));
    // ... so no bridge's computation uses the link, and the FDB has no port.
    install_peer_lsp(&mut r, &bridge(PEER.0, 2, true));
    assert_eq!(spf_cost(&r), None);
    assert!(r.up_ports().is_empty());
    let shown = r.answer(SpbQuery::Adjacency);
    assert!(
        shown.contains("state Up")
            && shown.contains("spb-oper down \"Base VID 4051 differs with a Use-Flag set"),
        "{shown}"
    );
    let summary = r.answer(SpbQuery::Summary);
    assert!(
        summary.contains("spb-oper-up 0 of 1 adjacencies"),
        "{summary}"
    );

    // The neighbour is reconfigured to ECT 1: the link comes up at once.
    let fixed = alone(bridge(PEER.0, 1, true));
    r.handle_frame(two_way_hello(&fixed)).await;
    assert!(r.ports[0].spb_up());
    assert_eq!(advertised_metric(&r, PEER), Some(10));
    install_peer_lsp(&mut r, &bridge(PEER.0, 1, true));
    assert_eq!(spf_cost(&r), Some(10));
    assert_eq!(r.up_ports().len(), 1);
    assert!(r.answer(SpbQuery::Adjacency).contains("spb-oper up"));
}

#[tokio::test]
async fn an_ect_mismatch_with_every_use_flag_clear_is_matched() {
    // 802.1Q §28.2 d, §28.9: a Base VID nobody uses may be moved to another
    // algorithm bridge by bridge without taking the link out of service.
    let mut r = alone(bridge(ME, 1, false));
    let peer = alone(bridge(PEER.0, 2, false));
    r.handle_frame(two_way_hello(&peer)).await;
    assert!(r.ports[0].spb_up());
    assert_eq!(advertised_metric(&r, PEER), Some(10));
}

#[tokio::test]
async fn an_mcid_mismatch_is_a_region_boundary_unless_ignored() {
    let mut other = bridge(PEER.0, 1, true);
    other.region.mcid_name = "elsewhere".into();
    let peer = alone(other);

    let mut r = alone(bridge(ME, 1, true));
    r.handle_frame(two_way_hello(&peer)).await;
    assert!(r.ports[0].up() && !r.ports[0].spb_up());
    assert!(matches!(
        r.ports[0].nbr.as_ref().unwrap().oper,
        Err(wren_spb::region::OperDown::McidMismatch { .. })
    ));
    assert_eq!(advertised_metric(&r, PEER), Some(0x00ff_ffff));
    assert!(r.answer(SpbQuery::Adjacency).contains(
        "spb-oper down \"MCID mismatch (region boundary): ours 'IEEE802.1 SPB Default' rev 0"
    ));

    let mut lenient = bridge(ME, 1, true);
    lenient.region.mcid_check = wren_config::spb::SpbMcidCheck::Ignore;
    let mut r = alone(lenient);
    r.handle_frame(two_way_hello(&peer)).await;
    assert!(r.ports[0].spb_up());
    assert!(r.answer(SpbQuery::Summary).contains("check ignore"));
}

#[tokio::test]
async fn the_use_flag_follows_the_database_and_can_take_a_link_down() {
    // Neither end uses 4051 itself: the ECT mismatch is tolerated ...
    let mut r = alone(bridge(ME, 1, false));
    let peer = alone(bridge(PEER.0, 2, false));
    r.handle_frame(two_way_hello(&peer)).await;
    assert!(r.ports[0].spb_up());
    assert!(!r.tuples[0].use_flag);
    // ... until a third bridge of the region advertises U for (4051, ECT 1):
    // our Hello Use-Flag is the region's OR (802.1Q §28.12.4 e), and with it
    // set the mismatch counts.
    let third = bridge([0x02, 0, 0x5e, 0, 0, 3], 1, true);
    install_peer_lsp(&mut r, &third);
    r.dirty = true;
    r.housekeeping().await;
    assert!(r.tuples[0].use_flag);
    let sent = super::hello::hello_spb(0, &r.hello_base);
    assert!(sent.tuples[0].use_flag, "the Hello carries it");
    assert!(!r.ports[0].spb_up());
    assert_eq!(advertised_metric(&r, PEER), Some(0x00ff_ffff));
    // The third bridge's LSP is purged: the flag clears, the link returns.
    let id = LspId::new(SystemId([0x02, 0, 0x5e, 0, 0, 3]), 0, 0);
    r.db.install(lsp(id, 2, 0));
    r.dirty = true;
    r.housekeeping().await;
    assert!(!r.tuples[0].use_flag);
    assert!(r.ports[0].spb_up());
    assert_eq!(advertised_metric(&r, PEER), Some(10));
}

#[tokio::test]
async fn an_ect_change_in_use_is_latched_until_it_is_undone() {
    // We do not use 4051; the neighbour does (its Hello Use-Flag is set).
    let mut r = alone(bridge(ME, 1, false));
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 1, true))))
        .await;
    assert!(r.ports[0].spb_up());
    // It moves 4051 to ECT 2 while in use (802.1Q §28.2 f) ...
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 2, true))))
        .await;
    assert!(!r.ports[0].spb_up());
    assert_eq!(r.ports[0].nbr.as_ref().unwrap().latched, Some(4051));
    assert!(matches!(
        r.ports[0].nbr.as_ref().unwrap().oper,
        Err(wren_spb::region::OperDown::AlteredInUse { vid: 4051 })
    ));
    assert_eq!(advertised_metric(&r, PEER), Some(0x00ff_ffff));
    assert!(r
        .answer(SpbQuery::Adjacency)
        .contains("spb-oper down \"Base VID 4051 changed in use"));
    // ... and back, still in use (a restarted neighbour comes back the same
    // way, Down to Up on one Hello): the alteration is undone, the latch is
    // released and the link is in SPB use again.
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 1, true))))
        .await;
    assert!(r.ports[0].spb_up());
    assert_eq!(r.ports[0].nbr.as_ref().unwrap().latched, None);
    assert_eq!(advertised_metric(&r, PEER), Some(10));
}

#[tokio::test]
async fn an_ect_change_with_every_use_flag_clear_is_released_too() {
    let mut r = alone(bridge(ME, 1, false));
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 1, true))))
        .await;
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 2, true))))
        .await;
    assert_eq!(r.ports[0].nbr.as_ref().unwrap().latched, Some(4051));
    // It stays on ECT 2 but stops using 4051: both Use-Flags are clear, the
    // VID is matched (§28.2 d, §28.9) and the latch goes.
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 2, false))))
        .await;
    assert!(r.ports[0].spb_up());
    assert_eq!(r.ports[0].nbr.as_ref().unwrap().latched, None);
}

#[tokio::test]
async fn moving_an_unused_vid_and_adding_a_service_at_once_is_no_alteration() {
    // Neither end uses 4051.
    let mut r = alone(bridge(ME, 1, false));
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 1, false))))
        .await;
    assert!(r.ports[0].spb_up());
    // One Hello moves it to ECT 2 (allowed while unused, §28.9) and sets its
    // Use-Flag for a new service: judged by the flags it had before, this is
    // no §28.2 f alteration. The Base VIDs differ with a Use-Flag set now, so
    // the link is down by §28.2 d, and comes back once they agree.
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 2, true))))
        .await;
    let nbr = r.ports[0].nbr.as_ref().unwrap();
    assert_eq!(nbr.latched, None);
    assert!(matches!(
        nbr.oper,
        Err(wren_spb::region::OperDown::BaseVid { vid: 4051, .. })
    ));
    r.handle_frame(two_way_hello(&alone(bridge(PEER.0, 2, false))))
        .await;
    assert!(r.ports[0].spb_up());
}

#[tokio::test]
async fn a_hello_without_spb_sub_tlvs_still_forms_the_adjacency() {
    let mut r = alone(bridge(ME, 1, true));
    let mut peer = alone(bridge(PEER.0, 1, true));
    peer.hello_base.retain(|t| !matches!(t, Tlv::MtPortCap(_)));
    r.handle_frame(two_way_hello(&peer)).await;
    assert!(r.ports[0].up());
    assert_eq!(
        r.ports[0].nbr.as_ref().unwrap().oper,
        Err(wren_spb::region::OperDown::NoMcid)
    );
    assert_eq!(advertised_metric(&r, PEER), Some(0x00ff_ffff));
}

#[test]
fn a_retiring_runner_cannot_overwrite_its_successors_hello_tuples() {
    // The only test that touches the process-wide slot.
    let tuple = |ect| wren_isis::spb::BvidTuple {
        ect_algorithm: wren_isis::spb::ect_algorithm(ect),
        base_vid: 4051,
        use_flag: true,
        spbm: true,
        reserved: 0,
    };
    let old = super::claim_hello_tuples(&[tuple(1)]);
    let new = super::claim_hello_tuples(&[tuple(1)]);
    assert!(new > old);
    // The old generation's late housekeeping tick is ignored ...
    super::remember_hello_tuples(old, &[tuple(2)]);
    assert_eq!(super::last_hello_tuples().1, vec![tuple(1)]);
    // ... the current generation's is kept.
    super::remember_hello_tuples(new, &[tuple(3)]);
    assert_eq!(super::last_hello_tuples().1, vec![tuple(3)]);
}

#[path = "runner_agree_tests.rs"]
mod agree;
