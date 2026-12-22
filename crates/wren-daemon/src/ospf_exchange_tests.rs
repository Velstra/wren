//! The database exchange and flooding of the OSPFv2 and OSPFv3 runners, two speakers
//! joined by a link that can lose and repeat packets.
//!
//! Both runners include this file as a child module, so every test runs once per
//! protocol: the names used here (`Ospf`, `Lsa`, `speaker`, …) resolve to the
//! including runner's own. [`SENT`] stands in for the socket.

use std::cell::RefCell;

use super::tests::*;
use super::*;

thread_local! {
    /// What the runner's `send` was given since it was last emptied.
    pub(super) static SENT: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// The packet type, which both versions carry in the second byte.
fn kind(packet: &[u8]) -> u8 {
    packet[1]
}

fn sent() -> Vec<Vec<u8>> {
    SENT.with(|s| s.take())
}

/// What the run loop does after every event.
async fn settle(_speaker: &mut Ospf) {}

/// Every LSA header a speaker holds, by database, without the age.
fn databases(speaker: &Ospf) -> Vec<(usize, LsaKey, i32, u16, u16)> {
    lsdbs(speaker)
        .into_iter()
        .enumerate()
        .flat_map(|(i, db)| db.iter().map(move |l| (i, l.header)))
        .map(|(i, h)| (i, h.key(), h.ls_seq, h.ls_checksum, h.length))
        .collect()
}

fn state(speaker: &Ospf) -> NeighborState {
    neighbor(speaker).fsm.state
}

/// The slave (`sides[0]`) and the master (`sides[1]`) of one adjacency.
struct Link {
    sides: [Ospf; 2],
    /// The packets underway, each with the side it goes to.
    wire: VecDeque<(usize, Vec<u8>)>,
    now: u64,
}

impl Link {
    async fn new(mtu: u16, lsas: [u32; 2]) -> Self {
        let mut link = Link {
            sides: [
                speaker(LOW, HIGH, mtu, lsas[0]).await,
                speaker(HIGH, LOW, mtu, lsas[1]).await,
            ],
            wire: VecDeque::new(),
            now: 100,
        };
        sent();
        for (side, peer) in [(0, HIGH), (1, LOW)] {
            link.sides[side].start_dd_exchange(0, peer).await;
            link.collect(side);
        }
        link
    }

    /// Put what `side` has just sent on the wire.
    fn collect(&mut self, side: usize) {
        self.wire.extend(sent().into_iter().map(|p| (1 - side, p)));
    }

    /// Deliver the next packet `copies` times (0: it is lost).
    async fn step(&mut self, copies: usize) {
        let (to, packet) = self.wire.pop_front().expect("a packet underway");
        for _ in 0..copies {
            self.sides[to]
                .handle_packet(&raw(&packet), self.now, false)
                .await;
            settle(&mut self.sides[to]).await;
            self.collect(to);
        }
    }

    /// The retransmission timers of both sides, RxmtInterval later.
    async fn tick(&mut self) {
        self.now += RXMT_INTERVAL_SECS;
        for side in 0..2 {
            self.sides[side].retransmit_init_dds().await;
            self.sides[side].retransmit_pending().await;
            settle(&mut self.sides[side]).await;
            self.collect(side);
        }
    }

    fn converged(&self) -> bool {
        self.sides
            .iter()
            .all(|s| state(s) == NeighborState::Full && neighbor(s).retransmit_list.is_empty())
            && databases(&self.sides[0]) == databases(&self.sides[1])
    }

    /// Run for up to `ticks` RxmtIntervals; `copies` decides on every packet.
    async fn run(&mut self, ticks: usize, mut copies: impl FnMut(&[u8]) -> usize) -> bool {
        for _ in 0..ticks {
            while let Some((_, packet)) = self.wire.front() {
                let copies = copies(packet);
                self.step(copies).await;
            }
            if self.converged() {
                return true;
            }
            self.tick().await;
        }
        false
    }

    /// How often either side started the exchange over.
    fn restarts(&self) -> u32 {
        self.sides.iter().map(|s| s.next_dd_seq - 1).sum()
    }

    fn describe(&self) -> String {
        self.sides
            .iter()
            .map(|s| {
                let n = neighbor(s);
                format!(
                    "{:?} with {} LSAs, {} requested, {} unacknowledged; ",
                    n.fsm.state,
                    databases(s).len(),
                    n.request_list.len(),
                    n.retransmit_list.len()
                )
            })
            .collect()
    }
}

/// A small deterministic generator (an LCG), good for 0..100.
fn percent(seed: &mut u64) -> u64 {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*seed >> 33) % 100
}

/// Losing any single packet costs time, never the adjacency: the exchange neither
/// hangs nor starts over, and both databases end up the same.
#[tokio::test]
async fn any_one_lost_packet_is_recovered_without_a_restart() {
    let mut position = 0;
    loop {
        let mut link = Link::new(1500, [150, 200]).await;
        let mut seen = 0;
        let mut lost = None;
        let converged = link
            .run(12, |p| {
                seen += 1;
                if seen - 1 == position {
                    lost = Some(kind(p));
                    return 0;
                }
                1
            })
            .await;
        let Some(lost) = lost else {
            assert!(position > 10, "only {position} packets");
            break;
        };
        let what = format!("packet {position} (type {lost}) lost");
        assert!(converged, "{what}: {}", link.describe());
        assert_eq!(link.restarts(), 0, "{what}");
        position += 1;
    }
}

/// A lossy link that also repeats packets: always Full with equal databases.
#[tokio::test]
async fn a_lossy_link_ends_full_with_identical_databases() {
    for case in 0..40u64 {
        let mut link = Link::new(1500, [250, 120]).await;
        let mut seed = case;
        let converged = link
            .run(200, |_| match percent(&mut seed) {
                0..30 => 0,
                30..40 => 2,
                _ => 1,
            })
            .await;
        assert!(converged, "seed {case}: {}", link.describe());
    }
}

/// The MTU of both ends is lowered in the middle of an exchange: what is repeated
/// names the new one, so the exchange goes on.
#[tokio::test]
async fn an_mtu_lowered_during_the_exchange_does_not_stop_it() {
    for steps in 1..5 {
        for lost in [false, true] {
            let mut link = Link::new(9100, [900, 900]).await;
            for _ in 0..steps {
                link.step(1).await;
            }
            for side in &mut link.sides {
                side.ifaces[0].mtu = LinkMtu::fixed(1500);
            }
            // What is underway still names 9100, if it arrives at all.
            for _ in 0..link.wire.len() {
                link.step(usize::from(!lost)).await;
            }
            let converged = link.run(12, |_| 1).await;
            assert!(converged, "after {steps} packets: {}", link.describe());
            assert_eq!(link.restarts(), 0, "after {steps} packets");
        }
    }
}

/// The master may accept our first answer only after its MTU was raised; until then
/// it repeats its first DD. That is a duplicate, not a new exchange (§10.6).
#[tokio::test]
async fn a_repeated_first_dd_gets_the_same_answer() {
    let mut low = speaker(LOW, HIGH, 9000, 3).await;
    for _ in 0..5 {
        low.handle_dd(0, HIGH, &init_dd(1500, 7)).await;
        assert_eq!(state(&low), NeighborState::Exchange);
        assert_eq!(last_dd(&low).dd_sequence, 7);
        assert_eq!(last_dd(&low).lsa_headers.len(), 3);
    }
    assert_eq!(low.next_dd_seq, 0, "the exchange was started over");
    assert_eq!(sent().len(), 5);

    // With another sequence number the master did start over, and so do we.
    low.handle_dd(0, HIGH, &init_dd(1500, 8)).await;
    assert_eq!(state(&low), NeighborState::ExStart);
}

/// Both roles take only the next DD in sequence and repeats of the last one (§10.6).
#[tokio::test]
async fn a_dd_out_of_sequence_restarts_the_exchange() {
    for (sequence, expected) in [
        (6, NeighborState::ExStart),
        (7, NeighborState::Exchange),
        (8, NeighborState::Exchange),
        (9, NeighborState::ExStart),
    ] {
        let mut low = speaker(LOW, HIGH, 1500, 300).await;
        low.handle_dd(0, HIGH, &init_dd(1500, 7)).await;
        let dd = DatabaseDescription {
            flags: DD_FLAG_MASTER | DD_FLAG_MORE,
            dd_sequence: sequence,
            ..init_dd(1500, 0)
        };
        // Not the first DD again: the Init bit is clear.
        let expected = if sequence == 7 {
            NeighborState::ExStart
        } else {
            expected
        };
        low.handle_dd(0, HIGH, &dd).await;
        assert_eq!(state(&low), expected, "slave, sequence {sequence}");
    }
    for (sequence, expected) in [
        (4, NeighborState::ExStart),
        (5, NeighborState::Exchange), // the last answer once more
        (6, NeighborState::Exchange),
        (7, NeighborState::ExStart),
    ] {
        let mut high = speaker(HIGH, LOW, 1500, 300).await;
        high.ifaces[0].neighbors.get_mut(&LOW).unwrap().dd_seq = 5;
        let answer = |dd_sequence| DatabaseDescription {
            flags: DD_FLAG_MORE,
            dd_sequence,
            ..init_dd(1500, 0)
        };
        high.handle_dd(0, LOW, &answer(5)).await;
        assert_eq!(state(&high), NeighborState::Exchange);
        let next = last_dd(&high);
        high.handle_dd(0, LOW, &answer(sequence)).await;
        assert_eq!(state(&high), expected, "master, sequence {sequence}");
        if sequence == 5 {
            assert_eq!(last_dd(&high), next, "a duplicate is not answered");
        }
    }
    sent();
}

/// What the database holds is what the wire carries, also after an LSA was changed:
/// flushed, or originated again with a new sequence number.
#[tokio::test]
async fn stored_checksums_stay_right_when_an_lsa_changes() {
    let assert_stamped = |speaker: &Ospf, when: &str| {
        for lsa in lsdbs(speaker).into_iter().flat_map(|db| db.iter()) {
            let mut stamped = lsa.clone();
            stamped.stamp();
            assert_eq!(lsa.header, stamped.header, "{when}");
        }
    };
    let mut speaker = speaker(LOW, HIGH, 1500, 3).await;
    speaker
        .apply_redistribution(Redistribution::Announce(external_route()))
        .await;
    speaker.reoriginate_and_flood().await;
    assert_stamped(&speaker, "originated");
    assert!(databases(&speaker).len() > 4);

    let external = external_route().prefix;
    speaker
        .apply_redistribution(Redistribution::Withdraw(external))
        .await;
    // Flush an area LSA too: one we are no longer the originator of.
    let stale = router_lsa([5, 5, 5, 5], [5, 5, 5, 5], 1);
    let area = speaker.areas.get_mut(&BACKBONE).unwrap();
    area.originated_networks.insert(stale.key());
    area.lsdb.install(stale.clone());
    speaker.lsa_seqs.insert((BACKBONE, stale.key()), 2);
    speaker.reoriginate_and_flood().await;
    let flushed = lsdbs(&speaker)
        .into_iter()
        .flat_map(|db| db.iter())
        .filter(|l| l.header.ls_age == MAX_AGE)
        .count();
    assert_eq!(flushed, 2);
    assert_stamped(&speaker, "flushed");
}
