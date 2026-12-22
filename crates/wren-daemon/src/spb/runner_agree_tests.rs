//! The agreement protocol in the runner (802.1Q §13.17): what is published
//! while a neighbour has not agreed, and when it is released.

use super::*;
use crate::spb::agree::{received, sub_tlv};
use wren_config::spb::SpbDigestConvention;
use wren_isis::spb::SpbDigest;
use wren_spb::agreement::PortAgreement;
use wren_spb::digest::{AgreementDigest, Convention};

/// The convention B's digests carry (matching ignores it).
const CONV: Convention = Convention::LoopFreeBoth;

/// Bridge A (us) and its neighbour B, both with I-SID 10000 on B-VID 4051:
/// A with an up, SPB-usable adjacency to B and both LSPs in its database.
async fn pair(convention: SpbDigestConvention) -> (Runner, Runner) {
    let mut a_cfg = bridge(ME, 1, true);
    a_cfg.region.digest_convention = convention;
    let mut b_cfg = bridge(PEER.0, 1, true);
    b_cfg.sp_source_id = 2;
    let mut a = runner(a_cfg);
    a.reoriginate().await;
    install_peer_lsp(&mut a, &b_cfg);
    (a, alone(b_cfg))
}

/// Run one computation on A at once, as the worker would.
fn compute_now(a: &mut Runner, prev: &mut compute::Previous) {
    let job = compute::ComputeInput {
        db: a.db.clone(),
        ports: a.up_ports(),
        mt_id: a.cfg.mt_id,
        me: a.me,
        sp_source_id: a.cfg.sp_source_id,
    };
    let out = compute::compute(&job, prev, compute::Limits::default());
    a.computed(out);
    settle(a);
}

/// Run the gating job A asked for, if any, as its worker would, and hand
/// the publication back.
fn settle(a: &mut Runner) {
    if let Some(job) = take_job(a) {
        finish_job(a, &job);
    }
}

/// The gating job A asked for and the worker would start on now, if any.
fn take_job(a: &mut Runner) -> Option<Arc<crate::spb::agree::GateJob>> {
    let rx = a.gate_worker.as_mut().expect("tests run no gating worker");
    if !rx.has_changed().unwrap_or(false) {
        return None;
    }
    let job = rx.borrow_and_update().clone();
    job
}

/// The worker finishes `job`: A gets its publication.
fn finish_job(a: &mut Runner, job: &crate::spb::agree::GateJob) {
    let p = crate::spb::agree::prepare(job, &a.feed);
    a.published(p);
}

/// One computation on A, without gating it yet.
fn compute_only(a: &mut Runner, prev: &mut compute::Previous) {
    let job = compute::ComputeInput {
        db: a.db.clone(),
        ports: a.up_ports(),
        mt_id: a.cfg.mt_id,
        me: a.me,
        sp_source_id: a.cfg.sp_source_id,
    };
    a.computed(compute::compute(&job, prev, compute::Limits::default()));
}

/// Whether A's Hello on its port says V.
fn v(a: &Runner) -> bool {
    a.digest_to_send(0).valid
}

/// B's Hello to A, carrying `digest` (or no SPB-Digest at all).
fn hello_from(b: &Runner, digest: Option<SpbDigest>) -> RxFrame {
    let mut frame = two_way_hello(b);
    let mut tlvs = b.hello_base.clone();
    match digest {
        Some(d) => hello::set_digest(&mut tlvs, d),
        None => {
            for t in &mut tlvs {
                if let Tlv::MtPortCap(c) = t {
                    c.sub_tlvs
                        .retain(|s| !matches!(s, wren_isis::spb::PortCapSubTlv::SpbDigest(_)));
                }
            }
        }
    }
    tlvs.push(Tlv::P2pThreeWay {
        adj_state: 0,
        ext_local_circuit_id: 1,
        neighbor: Some((ME, 1)),
    });
    let pdu = b.encode(Pdu {
        max_area_addresses: 0,
        body: PduBody::P2pHello(P2pHello {
            circuit_type: IsLevel::L1,
            source_id: b.me,
            holding_time: 3,
            local_circuit_id: 1,
            tlvs,
        }),
    });
    frame.data.truncate(3);
    frame.data.extend_from_slice(&pdu);
    frame
}

/// A hears `frame`, and its next pace tick publishes what that changed.
async fn hear(a: &mut Runner, frame: RxFrame) {
    a.handle_frame(frame).await;
    a.publish_if_gates_changed();
    settle(a);
}

/// B's side of the agreement: a machine that computed the same digest as A.
struct PeerB {
    machine: PortAgreement<u32>,
    digest: AgreementDigest,
}

impl PeerB {
    fn new(digest: AgreementDigest) -> Self {
        let mut machine = PortAgreement::new();
        machine.computed(&digest, &0);
        machine.agree_spt(&digest);
        PeerB { machine, digest }
    }

    /// One exchange: B hears A's current Hello, then A hears B's, and A's
    /// next pace tick gates what that changed.
    async fn exchange(&mut self, a: &mut Runner, b: &Runner) {
        a.handle_frame(self.reply(a, b)).await;
        a.publish_if_gates_changed();
        settle(a);
    }

    /// B hears A's current Hello and answers.
    fn reply(&mut self, a: &Runner, b: &Runner) -> RxFrame {
        let from_a = received(&a.digest_to_send(0));
        self.machine.receive(&from_a, Some((&self.digest, &0)));
        self.machine.agree_spt(&self.digest);
        hello_from(b, Some(sub_tlv(&self.machine.sent_fields(), CONV)))
    }
}

fn mcast_lines(a: &Runner) -> String {
    a.answer(SpbQuery::Fdb(show::FdbTable::Multicast))
}

#[tokio::test]
async fn a_neighbour_without_the_sub_tlv_is_never_held_back() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    hear(&mut a, hello_from(&b, None)).await;
    compute_now(&mut a, &mut prev);
    assert!(!a.computed_feed.spbm_unicast.is_empty());
    assert!(!a.computed_feed.spbm_multicast.is_empty());
    assert_eq!(a.feed, a.computed_feed, "nothing withheld (RFC 6329 §13.2)");
    // agreeND := agreeN: nothing of ours stays outstanding on the port.
    let m = &a.ports[0].nbr.as_ref().unwrap().agreement.machine;
    assert_eq!(m.received_fields().dan, m.sent_fields().an);
    let adj = a.answer(SpbQuery::Adjacency);
    assert!(
        adj.contains("rx none (neighbor sends no SPB-Digest: not gated)"),
        "{adj}"
    );
}

#[tokio::test]
async fn forwarding_waits_for_the_neighbour_to_agree_then_follows() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let digest = a.agreement_digest().expect("computed");
    assert_eq!(digest.convention_id(), 2);
    assert_eq!(digest.edge_count(), 2, "A to B and B to A");
    // B speaks the protocol but has not agreed yet: nothing goes through the
    // port. The tree from B arrives on the port: dropped, not delivered.
    let mut peer = PeerB::new(digest);
    hear(
        &mut a,
        hello_from(
            &b,
            Some(sub_tlv(&PortAgreement::<u32>::new().sent_fields(), CONV)),
        ),
    )
    .await;
    assert!(a.feed.spbm_unicast.is_empty());
    let lines = mcast_lines(&a);
    assert!(
        lines.contains("source 02:00:5e:00:00:02 da 03:00:02:00:27:10 spsrc 0x00002 in spbt-absent0 out - local no"),
        "{lines}"
    );
    assert!(
        lines.contains(
            "source 02:00:5e:00:00:01 da 03:00:01:00:27:10 spsrc 0x00001 in local out - local no"
        ),
        "{lines}"
    );
    assert!(a.ports[0].hello_due, "a triggered Hello is due");
    let summary = a.answer(SpbQuery::Summary);
    assert!(
        summary.contains(&format!(
            "agreement convention loop-free-both digest {} edges 2 withheld 3",
            digest.hex()
        )),
        "{summary}"
    );
    // The handshake (§13.29.14, §13.29.32) completes within a few Hellos
    // each way, and the computation is published whole.
    for _ in 0..4 {
        peer.exchange(&mut a, &b).await;
    }
    let m = &a.ports[0].nbr.as_ref().unwrap().agreement.machine;
    assert!(m.topology_matched());
    assert!(peer.machine.topology_matched());
    assert_eq!(a.feed, a.computed_feed);
    let adj = a.answer(SpbQuery::Adjacency);
    assert!(adj.contains("digest same match yes outstanding 0"), "{adj}");
    // V is set: A's forwarding conforms to its digest.
    assert!(a.digest_to_send(0).valid);
}

#[tokio::test]
async fn loop_free_mcast_only_lets_unicast_through() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeMcastOnly).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let begin = PortAgreement::<u32>::new().sent_fields();
    hear(&mut a, hello_from(&b, Some(sub_tlv(&begin, CONV)))).await;
    assert_eq!(a.feed.spbm_unicast, a.computed_feed.spbm_unicast);
    assert!(a
        .feed
        .spbm_multicast
        .values()
        .all(|t| t.outgoing.is_empty()));
    assert_eq!(a.agreement_digest().unwrap().convention_id(), 3);
}

#[tokio::test]
async fn the_off_convention_never_holds_back_but_still_answers() {
    let (mut a, b) = pair(SpbDigestConvention::Off).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let digest = a.agreement_digest().unwrap();
    assert_eq!(digest.convention_id(), 1);
    let begin = PortAgreement::<u32>::new().sent_fields();
    hear(&mut a, hello_from(&b, Some(sub_tlv(&begin, CONV)))).await;
    assert_eq!(a.feed, a.computed_feed);
    // The neighbour can still reach a match with this bridge.
    let mut peer = PeerB::new(digest);
    for _ in 0..4 {
        peer.exchange(&mut a, &b).await;
    }
    assert!(peer.machine.topology_matched());
}

#[tokio::test]
async fn an_adjacency_that_goes_down_starts_its_agreement_again() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let mut peer = PeerB::new(a.agreement_digest().unwrap());
    let begin = PortAgreement::<u32>::new().sent_fields();
    hear(&mut a, hello_from(&b, Some(sub_tlv(&begin, CONV)))).await;
    for _ in 0..4 {
        peer.exchange(&mut a, &b).await;
    }
    assert!(a.ports[0]
        .nbr
        .as_ref()
        .unwrap()
        .agreement
        .machine
        .matched_ever());
    // B restarts: its Hello reports the adjacency down.
    let mut down = hello_from(&b, Some(sub_tlv(&begin, a.convention)));
    let mut tlvs = b.hello_base.clone();
    tlvs.push(Tlv::P2pThreeWay {
        adj_state: 2,
        ext_local_circuit_id: 1,
        neighbor: None,
    });
    let pdu = b.encode(Pdu {
        max_area_addresses: 0,
        body: PduBody::P2pHello(P2pHello {
            circuit_type: IsLevel::L1,
            source_id: b.me,
            holding_time: 3,
            local_circuit_id: 1,
            tlvs,
        }),
    });
    down.data.truncate(3);
    down.data.extend_from_slice(&pdu);
    hear(&mut a, down).await;
    let nbr = a.ports[0].nbr.as_ref().unwrap();
    assert!(!nbr.adj.is_up());
    assert!(!nbr.agreement.machine.matched_ever(), "BEGIN again");
    assert_eq!(nbr.agreement.machine.sent_fields().an, 1);
}

#[tokio::test]
async fn due_hellos_are_sent_once_per_tick() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let begin = PortAgreement::<u32>::new().sent_fields();
    hear(&mut a, hello_from(&b, Some(sub_tlv(&begin, CONV)))).await;
    assert!(a.ports[0].hello_due);
    a.send_due_hellos().await;
    assert!(!a.ports[0].hello_due);
}

#[tokio::test]
async fn hellos_are_gated_again_once_per_pace_tick() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let begin = PortAgreement::<u32>::new().sent_fields();
    // Without a tick, the Hello only marks the gates dirty: what was
    // published (nothing held back: no digest heard yet) stands.
    a.handle_frame(hello_from(&b, Some(sub_tlv(&begin, CONV))))
        .await;
    assert!(a.gate_dirty);
    assert_eq!(a.feed, a.computed_feed);
    // The tick hands the gating to the worker; the runner publishes what it
    // returns.
    a.publish_if_gates_changed();
    assert!(!a.gate_dirty);
    assert_eq!(a.feed, a.computed_feed, "not before the worker is done");
    settle(&mut a);
    assert!(a.feed.spbm_unicast.is_empty(), "held back");
    // A tick with nothing heard asks for nothing.
    a.publish_if_gates_changed();
    assert!(!a.gate_worker.as_mut().unwrap().has_changed().unwrap());
}

#[tokio::test]
async fn a_lasting_digest_mismatch_is_shown_and_logged_once() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let ours = a.agreement_digest().unwrap();
    // B computed from another database (one edge more).
    let other = AgreementDigest::new(
        CONV,
        &wren_spb::digest::TopologyDigest {
            edge_count: ours.edge_count() + 1,
            computed: ours.computed(),
        },
    );
    let mut peer = PeerB::new(other);
    a.now = 100;
    peer.exchange(&mut a, &b).await;
    let nbr = a.ports[0].nbr.as_ref().unwrap();
    assert_eq!(nbr.agreement.mismatch_since, Some(100));
    // Within three Hello intervals: a handshake may still be under way.
    let limit = 3 * u64::from(a.cfg.hello_interval);
    a.now = 100 + limit;
    peer.exchange(&mut a, &b).await;
    assert!(a.mismatch_for(0).is_none());
    a.log_mismatches();
    assert!(!a.ports[0].nbr.as_ref().unwrap().agreement.mismatch_logged);
    let adj = a.answer(SpbQuery::Adjacency);
    assert!(!adj.contains("mismatch"), "{adj}");
    // Past them: shown, and logged once for the episode.
    a.now = 101 + limit;
    peer.exchange(&mut a, &b).await;
    let adj = a.answer(SpbQuery::Adjacency);
    let want = format!(
        " digest differs match no outstanding 1 (digest mismatch since {} s)",
        limit + 1
    );
    assert!(adj.contains(&want), "{adj}");
    a.log_mismatches();
    assert!(a.ports[0].nbr.as_ref().unwrap().agreement.mismatch_logged);
    // B computes the same digest: the episode ends, and nothing is shown.
    peer = PeerB::new(ours);
    for _ in 0..4 {
        peer.exchange(&mut a, &b).await;
    }
    let a_nbr = a.ports[0].nbr.as_ref().unwrap();
    assert_eq!(a_nbr.agreement.mismatch_since, None);
    assert!(!a_nbr.agreement.mismatch_logged);
    assert!(a_nbr.agreement.machine.topology_matched());
    assert!(!a.answer(SpbQuery::Adjacency).contains("mismatch"));
}

#[tokio::test]
async fn v_waits_for_a_gating_of_the_port_as_it_is_after_the_neighbour_starts_a_digest() {
    // §13.17 f: V says this bridge's forwarding conforms to its digest. A
    // gating requested while the neighbour sent no digest (port open) must
    // not set V once the neighbour does (port closed until a match).
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    compute_only(&mut a, &mut prev);
    let stale = take_job(&mut a).expect("gating asked for");
    let begin = PortAgreement::<u32>::new().sent_fields();
    a.handle_frame(hello_from(&b, Some(sub_tlv(&begin, CONV))))
        .await;
    assert!(a.gate_dirty);
    finish_job(&mut a, &stale);
    assert!(!v(&a), "gated with the port open: no V");
    // Another Hello before the next tick sets no V either.
    a.handle_frame(hello_from(&b, Some(sub_tlv(&begin, CONV))))
        .await;
    assert!(!v(&a));
    // The tick gates the port as it is (closed); its publication sets V.
    a.publish_if_gates_changed();
    settle(&mut a);
    assert!(a.feed.spbm_unicast.is_empty(), "held back");
    assert!(v(&a));
}

#[tokio::test]
async fn v_waits_for_a_gating_after_the_agreement_starts_again() {
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let begin = PortAgreement::<u32>::new().sent_fields();
    hear(&mut a, hello_from(&b, Some(sub_tlv(&begin, CONV)))).await;
    assert!(v(&a));
    // A gating is under way when B restarts: its Hello reports the
    // adjacency down, and the agreement starts again (and takes the digest
    // again, with V clear).
    compute_only(&mut a, &mut prev);
    let stale = take_job(&mut a).expect("gating asked for");
    let mut tlvs = b.hello_base.clone();
    hello::set_digest(&mut tlvs, sub_tlv(&begin, CONV));
    tlvs.push(Tlv::P2pThreeWay {
        adj_state: 2,
        ext_local_circuit_id: 1,
        neighbor: None,
    });
    let pdu = b.encode(Pdu {
        max_area_addresses: 0,
        body: PduBody::P2pHello(P2pHello {
            circuit_type: IsLevel::L1,
            source_id: b.me,
            holding_time: 3,
            local_circuit_id: 1,
            tlvs,
        }),
    });
    let mut down = two_way_hello(&b);
    down.data.truncate(3);
    down.data.extend_from_slice(&pdu);
    a.handle_frame(down).await;
    assert!(!a.ports[0]
        .nbr
        .as_ref()
        .unwrap()
        .agreement
        .machine
        .matched_ever());
    // The restarted B and A exchange Hellos until A has taken the digest
    // again (no pace tick in between).
    let mut fresh = PeerB::new(a.agreement_digest().unwrap());
    for _ in 0..4 {
        let frame = fresh.reply(&a, &b);
        a.handle_frame(frame).await;
    }
    let m = &a.ports[0].nbr.as_ref().unwrap().agreement.machine;
    assert_eq!(m.sent_fields().digest, a.agreement_digest());
    assert!(!v(&a));
    // The gating requested before the restart finishes: no V for it.
    finish_job(&mut a, &stale);
    assert!(!v(&a), "gated before the agreement started again");
    let frame = fresh.reply(&a, &b);
    a.handle_frame(frame).await;
    assert!(!v(&a));
    // The next tick gates the port as it is now; that sets V.
    a.publish_if_gates_changed();
    settle(&mut a);
    assert!(v(&a));
}

#[tokio::test]
async fn a_computation_that_arrives_during_a_gating_waits_for_its_own() {
    // B sends no digest: A's port is open and takes each digest at once.
    let (mut a, b) = pair(SpbDigestConvention::LoopFreeBoth).await;
    let mut prev = compute::Previous::default();
    hear(&mut a, hello_from(&b, None)).await;
    compute_only(&mut a, &mut prev);
    let first = take_job(&mut a).unwrap();
    let d1 = a.agreement_digest().unwrap();
    // While the worker gates it, a bridge C appears behind B: a new digest.
    let mut c_cfg = bridge([2, 0, 0x5e, 0, 0, 3], 1, true);
    c_cfg.sp_source_id = 3;
    let adj = super::super::originate::AdjAdvert {
        neighbor: PEER,
        metric: 10,
        port_id: 0x8001,
    };
    let mut l = lsp(LspId::new(SystemId(c_cfg.system_id), 0, 0), 1, 1200);
    l.tlvs = super::super::originate::lsp_fragments(&c_cfg, &[adj])
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    a.db.install(l);
    compute_only(&mut a, &mut prev);
    let d2 = a.agreement_digest().unwrap();
    assert_ne!(d1, d2);
    assert_eq!(a.digest_to_send(0).digest, d2.0.to_vec());
    // The first gating finishes: published, but V is not for its digest.
    finish_job(&mut a, &first);
    assert_eq!(a.published_digest, Some(d1));
    assert!(!v(&a));
    // The second one carries the new computation and sets V.
    settle(&mut a);
    assert_eq!(a.published_digest, Some(d2));
    assert_eq!(a.feed, a.computed_feed);
    assert!(v(&a));
}

#[tokio::test]
async fn an_allocated_sp_source_id_reaches_subscribers_with_the_trees_it_names() {
    // A data plane builds the DA of the trees this bridge roots from the
    // `local` line, so a subscriber from before the allocation needs it again.
    let mut cfg = bridge(ME, 1, true);
    cfg.region.digest_convention = SpbDigestConvention::Off;
    cfg.sp_source_id = 0;
    cfg.sp_source_id_auto = true;
    let mut b_cfg = bridge(PEER.0, 1, true);
    b_cfg.sp_source_id = 2;
    let mut a = runner(cfg);
    a.reoriginate().await;
    install_peer_lsp(&mut a, &b_cfg);
    let mut prev = compute::Previous::default();
    compute_now(&mut a, &mut prev);
    let said = |events: &[SpbEvent]| -> Vec<u32> {
        events
            .iter()
            .filter_map(|e| match e {
                SpbEvent::Local(l) => Some(l.sp_source_id),
                _ => None,
            })
            .collect()
    };
    assert_eq!(said(&feed::snapshot(&a.feed)), [0]);

    a.allocate().await; // the wait for the database starts
    assert_eq!(a.cfg.sp_source_id, 0);
    a.now = 1000; // and is over
    a.allocate().await;
    let id = a.cfg.sp_source_id;
    assert_ne!(id, 0);
    compute_only(&mut a, &mut prev);
    let job = take_job(&mut a).expect("the computation asks for gating");
    let events = crate::spb::agree::prepare(&job, &a.feed).events;
    assert!(matches!(&events[0], SpbEvent::Local(l) if l.sp_source_id == id));
    assert_eq!(said(&events), [id]);
    let own_das: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            SpbEvent::SpbmMcast(Change::Add(k, t) | Change::Replace(k, t)) => {
                (k.source == a.me).then_some(t.da)
            }
            _ => None,
        })
        .collect();
    assert_eq!(own_das, [wren_spb::spbm_multicast_da(id, 10_000)]);
    finish_job(&mut a, &job);
    assert_eq!(said(&feed::snapshot(&a.feed)), [id]);

    // Nothing changed: the line is not repeated.
    compute_only(&mut a, &mut prev);
    let job = take_job(&mut a).expect("the computation asks for gating");
    assert!(crate::spb::agree::prepare(&job, &a.feed).events.is_empty());
}
