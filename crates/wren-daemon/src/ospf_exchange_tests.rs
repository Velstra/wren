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

const DESCRIPTION: u8 = 2;
const REQUEST: u8 = 3;
const UPDATE: u8 = 4;
const ACK: u8 = 5;

/// The packet type, which both versions carry in the second byte.
fn kind(packet: &[u8]) -> u8 {
    packet[1]
}

pub(super) fn sent() -> Vec<Vec<u8>> {
    SENT.with(|s| s.take())
}

/// What the run loop does after every event.
async fn settle(speaker: &mut Ospf) {
    speaker.advance_loading().await;
}

/// Let `time` pass, without waiting.
pub(super) async fn pass(time: Duration) {
    tokio::time::pause();
    tokio::time::advance(time).await;
    tokio::time::resume();
}

const RXMT_INTERVAL: Duration = Duration::from_secs(RXMT_INTERVAL_SECS);

/// What the run loop does every second about packets that are not answered.
async fn repeat_unanswered(speaker: &mut Ospf) {
    speaker.retransmit_init_dds().await;
    speaker.retransmit_exchange().await;
}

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
pub(super) struct Link {
    pub(super) sides: [Ospf; 2],
    /// The packets underway, each with the side it goes to.
    pub(super) wire: VecDeque<(usize, Vec<u8>)>,
    pub(super) now: u64,
    /// How many packets were delivered or lost, to notice an exchange without an end.
    packets: usize,
}

impl Link {
    pub(super) async fn new(mtu: u16, lsas: [u32; 2]) -> Self {
        let mut link = Link {
            sides: [
                speaker(LOW, HIGH, mtu, lsas[0]).await,
                speaker(HIGH, LOW, mtu, lsas[1]).await,
            ],
            wire: VecDeque::new(),
            now: 100,
            packets: 0,
        };
        sent();
        for (side, peer) in [(0, HIGH), (1, LOW)] {
            link.sides[side].start_dd_exchange(0, peer).await;
            link.collect(side);
        }
        link
    }

    /// Put what `side` has just sent on the wire.
    pub(super) fn collect(&mut self, side: usize) {
        self.wire.extend(sent().into_iter().map(|p| (1 - side, p)));
    }

    /// Deliver the next packet `copies` times (0: it is lost).
    pub(super) async fn step(&mut self, copies: usize) {
        let (to, packet) = self.wire.pop_front().expect("a packet underway");
        self.packets += 1;
        assert!(self.packets < 20_000, "no end: {}", self.describe());
        for _ in 0..copies {
            self.sides[to]
                .handle_packet(&raw(&packet), self.now, false)
                .await;
            settle(&mut self.sides[to]).await;
            self.collect(to);
        }
    }

    /// A third router's LSA `id`, instance `seq`, reaches `side` from elsewhere.
    async fn learn(&mut self, side: usize, id: u8, seq: i32) {
        let area = self.sides[side].areas.get_mut(&BACKBONE).unwrap();
        let id = [9, 9, 9, id];
        let lsa = area.lsdb.originate(router_lsa(id, id, seq));
        self.sides[side].flood_lsa(BACKBONE, &lsa).await;
        settle(&mut self.sides[side]).await;
        self.collect(side);
    }

    /// The retransmission timers of both sides, RxmtInterval later.
    async fn tick(&mut self) {
        self.now += RXMT_INTERVAL_SECS;
        pass(RXMT_INTERVAL).await;
        for side in 0..2 {
            repeat_unanswered(&mut self.sides[side]).await;
            self.sides[side].retransmit_lsas().await;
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
    pub(super) async fn run(
        &mut self,
        ticks: usize,
        mut copies: impl FnMut(&[u8]) -> usize,
    ) -> bool {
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

    /// `side` starts anew after a minute, with an interface on the link only, and the other
    /// one notices.
    pub(super) async fn restart(&mut self, side: usize) {
        self.now += 60;
        self.sides[1 - side].age_lsdbs(60).await;
        let (router_id, peer) = [(LOW, HIGH), (HIGH, LOW)][side];
        self.sides[side] = speaker(router_id, peer, 1500, 0).await;
        let fresh = speaker(peer, router_id, 1500, 0).await.ifaces.remove(0);
        self.sides[1 - side].ifaces[0].neighbors = fresh.neighbors;
        self.wire.clear();
        sent();
        for (side, peer) in [(0, HIGH), (1, LOW)] {
            self.sides[side].start_dd_exchange(0, peer).await;
            self.collect(side);
        }
    }

    /// How often either side started the exchange over.
    fn restarts(&self) -> u32 {
        self.sides.iter().map(|s| s.next_dd_seq - 1).sum()
    }

    pub(super) fn describe(&self) -> String {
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

/// A lossy link that also repeats packets, while other LSAs keep changing on both
/// sides: always Full with equal databases.
#[tokio::test]
async fn a_lossy_link_ends_full_with_identical_databases() {
    for case in 0..60u64 {
        let mut link = Link::new(1500, [250, 120]).await;
        let mut seed = case;
        for change in 0..12 {
            for _ in 0..percent(&mut seed) / 5 {
                if !link.wire.is_empty() {
                    link.step(usize::from(percent(&mut seed) >= 30)).await;
                }
            }
            let (side, id) = (change % 2, change % 6);
            link.learn(side, id as u8, change as i32 + 1).await;
            if change % 3 == 2 {
                link.tick().await;
            }
        }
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

/// An LSA that reaches one side while the exchange is under way is flooded to the
/// other, also if that packet is lost at first (RFC 2328 §13.3 step 1a, §13.6).
#[tokio::test]
async fn an_lsa_installed_during_the_exchange_reaches_the_neighbour() {
    for lose_the_first in [false, true] {
        for steps in 1..9 {
            let mut link = Link::new(1500, [150, 200]).await;
            for _ in 0..steps {
                link.step(1).await;
            }
            // Side 1 has taken stock of its database already: this one is not in it.
            link.learn(1, 1, 7).await;
            let mut updates = 0;
            let converged = link
                .run(12, |p| {
                    updates += usize::from(kind(p) == UPDATE);
                    usize::from(!(lose_the_first && kind(p) == UPDATE && updates == 1))
                })
                .await;
            assert!(converged, "after {steps} packets: {}", link.describe());
        }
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

/// `speaker` has just sent a packet of the type `packet`. That is repeated only once the
/// retransmission interval has passed since, and then every time it has passed again.
async fn assert_repeated_in_time(speaker: &mut Ospf, packet: u8) {
    let second = Duration::from_secs(1);
    for round in 0..3 {
        for time in [Duration::ZERO, RXMT_INTERVAL - second] {
            pass(time).await;
            repeat_unanswered(speaker).await;
            let early = sent().len();
            assert_eq!(early, 0, "type {packet}, round {round}, after {time:?}");
        }
        pass(second).await;
        repeat_unanswered(speaker).await;
        let kinds: Vec<u8> = sent().iter().map(|p| kind(p)).collect();
        assert_eq!(kinds, [packet], "round {round}");
    }
}

/// The timer looks at every packet by itself: one that was sent a moment ago is not lost
/// yet (RFC 2328 §10.8, §10.9). Some routers do not get over the last Database
/// Description of an exchange if it comes twice at once.
#[tokio::test]
async fn a_packet_is_not_repeated_before_the_interval_has_passed() {
    // The master's Database Description.
    let mut high = speaker(HIGH, LOW, 1500, 300).await;
    high.ifaces[0].neighbors.get_mut(&LOW).unwrap().dd_seq = 5;
    let answer = DatabaseDescription {
        flags: DD_FLAG_MORE,
        ..init_dd(1500, 5)
    };
    high.handle_dd(0, LOW, &answer).await;
    assert_eq!(state(&high), NeighborState::Exchange);
    assert_eq!(sent().len(), 1);
    assert_repeated_in_time(&mut high, DESCRIPTION).await;

    // The Link State Request.
    let mut low = speaker(LOW, HIGH, 1500, 0).await;
    let wanted = router_lsa([9, 9, 9, 9], [9, 9, 9, 9], 5);
    let n = low.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
    n.fsm.state = NeighborState::Loading;
    n.request_list.insert(wanted.key(), wanted.header);
    settle(&mut low).await;
    assert_eq!(sent().len(), 1);
    assert_repeated_in_time(&mut low, REQUEST).await;
}

/// Each neighbour has a time of its own.
#[tokio::test]
async fn an_older_request_does_not_take_a_newer_one_along() {
    const THIRD: Ipv4Addr = Ipv4Addr::new(3, 3, 3, 3);
    let wanted = [1, 2].map(|id| router_lsa([9, 9, 9, id], [9, 9, 9, id], 5).header);
    let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
    let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
    n.fsm.state = NeighborState::Loading;
    n.request_list.insert(wanted[0].key(), wanted[0]);
    settle(&mut speaker).await;
    pass(Duration::from_secs(2)).await;
    second_neighbor(&mut speaker, THIRD, &wanted);
    settle(&mut speaker).await;
    assert_eq!(sent().len(), 2);

    let mut lengths = Vec::new();
    for second in 3..=7 {
        pass(Duration::from_secs(1)).await;
        repeat_unanswered(&mut speaker).await;
        lengths.extend(sent().iter().map(|p| (second, p.len())));
    }
    // The one for two LSAs is the longer one.
    let [(5, first), (7, second)] = lengths[..] else {
        panic!("{lengths:?}");
    };
    assert!(first < second);
}

/// The wait timer starts an exchange that is through within a moment, in the same second in
/// which all other timers are due.
#[tokio::test]
async fn an_exchange_from_the_wait_timer_is_not_repeated_in_the_same_second() {
    // Its router ID is below ours, so we are the master.
    const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 0);
    let mut speaker = lan_speaker().await;
    lan_hello(&mut speaker, says(PEER, 5, NONE, NONE)).await;
    pass(8 * RXMT_INTERVAL).await;
    sent();
    speaker.ifaces[0].wait_deadline = Some(0);
    speaker.fire_wait_timers(0).await;
    let answer = DatabaseDescription {
        flags: DD_FLAG_MORE,
        ..init_dd(1500, neighbor(&speaker).dd_seq)
    };
    speaker.handle_dd(0, PEER, &answer).await;
    assert_eq!(state(&speaker), NeighborState::Exchange);
    let descriptions = |sent: Vec<Vec<u8>>| sent.iter().filter(|p| kind(p) == DESCRIPTION).count();
    assert_eq!(descriptions(sent()), 2, "the first one and the next");

    repeat_unanswered(&mut speaker).await;
    speaker.retransmit_lsas().await;
    assert_eq!(descriptions(sent()), 0);
}

/// A neighbour restarts shortly before our packets are due again. The new exchange has times
/// of its own.
#[tokio::test]
async fn a_restarted_neighbour_does_not_get_a_repeat_of_the_exchange_before() {
    let wanted = router_lsa([9, 9, 9, 9], [9, 9, 9, 9], 5).header;
    let almost = RXMT_INTERVAL - Duration::from_secs(1);
    let mut high = speaker(HIGH, LOW, 1500, 300).await;
    high.start_dd_exchange(0, LOW).await;
    for round in 0..2 {
        // It takes our number and describes an LSA that we ask for.
        let answer = DatabaseDescription {
            flags: DD_FLAG_MORE,
            lsa_headers: vec![wanted],
            ..init_dd(1500, neighbor(&high).dd_seq)
        };
        sent();
        high.handle_dd(0, LOW, &answer).await;
        settle(&mut high).await;
        assert_eq!(state(&high), NeighborState::Exchange);
        assert_eq!(sent().len(), 2, "round {round}");
        pass(almost).await;
        repeat_unanswered(&mut high).await;
        assert_eq!(sent().len(), 0, "round {round}");
        if round == 0 {
            high.handle_dd(0, LOW, &init_dd(1500, 99)).await;
            assert_eq!(state(&high), NeighborState::ExStart);
        }
    }
    pass(RXMT_INTERVAL - almost).await;
    repeat_unanswered(&mut high).await;
    let mut kinds: Vec<u8> = sent().iter().map(|p| kind(p)).collect();
    kinds.sort_unstable();
    assert_eq!(kinds, [DESCRIPTION, REQUEST]);
}

/// The first Database Description is repeated every second, because the neighbour may not
/// be ready for it yet, but not at once when the wait timer has just started the exchange.
#[tokio::test]
async fn the_first_dd_is_not_sent_twice_at_once() {
    let mut speaker = speaker(LOW, HIGH, 1500, 3).await;
    sent();
    speaker.start_dd_exchange(0, HIGH).await;
    let first = sent();
    assert_eq!(first.len(), 1);
    for _ in 0..3 {
        repeat_unanswered(&mut speaker).await;
        assert_eq!(sent().len(), 0);
        pass(Duration::from_secs(1)).await;
        repeat_unanswered(&mut speaker).await;
        assert_eq!(sent(), first);
    }
}

/// A Database Description that comes twice does no harm, whatever the state: the slave
/// repeats its answer, the master drops it (§10.6, §10.8).
#[tokio::test]
async fn a_dd_that_comes_twice_does_no_harm() {
    for lsas in [[0, 0], [150, 200], [0, 300], [300, 0]] {
        let mut link = Link::new(1500, lsas).await;
        let mut states = HashSet::new();
        while let Some((to, packet)) = link.wire.front().cloned() {
            link.step(1).await;
            let before = state(&link.sides[to]);
            if kind(&packet) != DESCRIPTION || before == NeighborState::ExStart {
                continue;
            }
            let answer = neighbor(&link.sides[to]).last_dd.clone();
            link.sides[to]
                .handle_packet(&raw(&packet), link.now, false)
                .await;
            let kinds: Vec<u8> = sent().iter().map(|p| kind(p)).collect();
            let expected: &[u8] = if to == 0 { &[DESCRIPTION] } else { &[] };
            assert_eq!(kinds, expected, "side {to} in {before:?}, {lsas:?}");
            assert_eq!(state(&link.sides[to]), before);
            assert_eq!(neighbor(&link.sides[to]).last_dd, answer);
            states.insert((to, format!("{before:?}")));
        }
        assert!(link.converged(), "{lsas:?}: {}", link.describe());
        assert_eq!(link.restarts(), 0, "{lsas:?}");
        assert!(states.len() >= 2, "{states:?}");
    }
    // Every packet twice.
    let mut link = Link::new(1500, [150, 200]).await;
    assert!(link.run(12, |_| 2).await, "{}", link.describe());
    assert_eq!(link.restarts(), 0);
}

/// Only a router that hears us sends a Database Description, so it takes the place of the
/// Hello that says so, and is answered itself (section 10.6). Otherwise the exchange waits
/// until the neighbour repeats it.
#[tokio::test]
async fn a_dd_from_a_neighbour_in_init_starts_the_exchange() {
    // The neighbour is the master: we take its number and describe what we have.
    let mut low = speaker(LOW, HIGH, 1500, 3).await;
    one_way_hello(&mut low, 0, 1).await;
    assert_eq!(state(&low), NeighborState::Init);
    sent();
    low.handle_dd(0, HIGH, &init_dd(1500, 7)).await;
    assert_eq!(state(&low), NeighborState::Exchange);
    assert_eq!(last_dd(&low).dd_sequence, 7);
    assert_eq!(last_dd(&low).lsa_headers.len(), 3);

    // We are: our own first one goes out at once.
    let mut high = speaker(HIGH, LOW, 1500, 3).await;
    let neighbor = high.ifaces[0].neighbors.get_mut(&LOW).unwrap();
    neighbor.fsm.state = NeighborState::Init;
    sent();
    high.handle_dd(0, LOW, &init_dd(1500, 7)).await;
    assert_eq!(state(&high), NeighborState::ExStart);
    assert_eq!(sent().len(), 1);
}

/// One that we reject says nothing, and a Hello that still does not list us has the last word:
/// the Database Description was from before the neighbour restarted.
#[tokio::test]
async fn a_neighbour_stays_in_init_without_a_valid_dd() {
    let mut low = speaker(LOW, HIGH, 1500, 3).await;
    one_way_hello(&mut low, 0, 1).await;
    low.handle_dd(0, HIGH, &init_dd(9000, 7)).await;
    assert_eq!(state(&low), NeighborState::Init);
    low.handle_dd(0, HIGH, &init_dd(1500, 7)).await;
    assert_ne!(state(&low), NeighborState::Init);
    one_way_hello(&mut low, 0, 2).await;
    assert_eq!(state(&low), NeighborState::Init);
    assert!(neighbor(&low).last_dd.is_none());
    sent();
}

/// On a LAN the Database Description makes no adjacency that is not due, and the router that
/// sent it has a say in the election again.
#[tokio::test]
async fn a_dd_from_a_neighbour_in_init_on_a_lan() {
    const FOURTH: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 4);
    let deaf = |from, dr, bdr| LanHello {
        hears: &[],
        ..says(from, 5, dr, bdr)
    };
    // Neither the designated router nor the backup, and nor are we.
    let mut speaker = full_with_dr_and_backup().await;
    lan_hello(&mut speaker, deaf(FOURTH, THIRD, HIGH)).await;
    sent();
    lan_dd(&mut speaker, FOURTH).await;
    let fourth = lan_neighbor(&mut speaker, FOURTH).fsm.state;
    assert_eq!(fourth, NeighborState::TwoWay);
    assert!(sent().is_empty());

    lan_hello(&mut speaker, deaf(THIRD, THIRD, HIGH)).await;
    assert_eq!(speaker.ifaces[0].fsm.dr, HIGH);
    lan_dd(&mut speaker, THIRD).await;
    assert_eq!(elected(&speaker), (THIRD, HIGH));
    let third = lan_neighbor(&mut speaker, THIRD).fsm.state;
    assert_eq!(third, NeighborState::Exchange);

    // Before the first election nobody is adjacent.
    let mut speaker = lan_speaker().await;
    lan_hello(&mut speaker, deaf(HIGH, NONE, NONE)).await;
    lan_dd(&mut speaker, HIGH).await;
    let high = lan_neighbor(&mut speaker, HIGH).fsm.state;
    assert_eq!(high, NeighborState::TwoWay);
    assert_eq!(speaker.ifaces[0].fsm.state, InterfaceState::Waiting);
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

/// What an LSA that is flooded means for a neighbour we are still asking for its own
/// instance of it (§13.3 step 1b).
#[tokio::test]
async fn flooding_looks_at_the_request_list_first() {
    let instance = |seq| {
        let mut lsa = router_lsa([9, 9, 9, 9], [9, 9, 9, 9], seq);
        lsa.stamp();
        lsa
    };
    for (seq, still_wanted, flooded) in [(4, true, false), (5, false, false), (6, false, true)] {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        let wanted = instance(5);
        n.request_list.insert(wanted.key(), wanted.header);

        // In ExStart it takes no part in flooding.
        speaker.flood_lsa(BACKBONE, &instance(seq)).await;
        assert_eq!(neighbor(&speaker).request_list.len(), 1);
        assert!(sent().is_empty());

        let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        n.fsm.state = NeighborState::Loading;
        speaker.flood_lsa(BACKBONE, &instance(seq)).await;
        let n = neighbor(&speaker);
        assert_eq!(n.request_list.len(), usize::from(still_wanted), "{seq}");
        assert_eq!(n.retransmit_list.len(), usize::from(flooded), "{seq}");
        assert_eq!(sent().len(), usize::from(flooded), "{seq}");

        // It is repeated until acknowledged, not only once the adjacency is Full.
        speaker.retransmit_lsas().await;
        let updates = sent().iter().filter(|p| kind(p) == UPDATE).count();
        assert_eq!(updates, usize::from(flooded), "{seq}");

        // Nothing is left to wait for: the adjacency is complete.
        settle(&mut speaker).await;
        let expected = if still_wanted {
            NeighborState::Loading
        } else {
            NeighborState::Full
        };
        assert_eq!(state(&speaker), expected, "{seq}");
        sent();
    }
}

/// A Link State Update from a neighbour that is not in Exchange yet is dropped (§13).
#[tokio::test]
async fn an_update_before_the_exchange_is_dropped() {
    let mut lsa = router_lsa([9, 9, 9, 9], [9, 9, 9, 9], 5);
    lsa.stamp();
    for (state, installed) in [
        (NeighborState::ExStart, 0),
        (NeighborState::Exchange, 1),
        (NeighborState::Full, 1),
    ] {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        n.fsm.state = state;
        let update = LinkStateUpdate {
            lsas: vec![lsa.clone()],
        };
        speaker.handle_lsu(0, HIGH, update, 100).await;
        assert_eq!(databases(&speaker).len(), installed, "{state:?}");
        assert_eq!(sent().len(), installed, "{state:?}");
    }
}

/// At most one Link State Request is outstanding (§10.9), and the SPF is not run for
/// every packet of the answers.
#[tokio::test]
async fn one_request_at_a_time_loads_the_database() {
    let mut link = Link::new(1500, [0, 2000]).await;
    let mut requests = 0;
    while !link.wire.is_empty() {
        let (to, packet) = link.wire.front().unwrap();
        if *to == 1 && kind(packet) == REQUEST {
            requests += 1;
            // The one before is answered in full.
            let n = neighbor(&link.sides[0]);
            let open = n
                .requested
                .iter()
                .filter(|k| n.request_list.contains_key(*k));
            assert_eq!(open.count(), n.requested.len());
        }
        link.step(1).await;
        let sent = link
            .wire
            .iter()
            .filter(|(to, p)| *to == 1 && kind(p) == REQUEST);
        assert!(sent.count() <= 1);
    }
    assert!(link.converged(), "{}", link.describe());
    let fits = LinkStateRequest::max_entries(link.sides[0].max_body(&link.sides[0].ifaces[0]));
    assert!(requests >= 2000 / fits, "{requests} requests");
    assert!(link.sides[0].spf_due.is_some(), "left to the run loop");
}

/// The neighbour asks for an LSA that is gone: without a new exchange it would ask
/// for ever and stay in Loading (§10.7).
#[tokio::test]
async fn a_request_for_an_unknown_lsa_starts_the_exchange_over() {
    let mut link = Link::new(1500, [0, 200]).await;
    let gone = lsdbs(&link.sides[1])
        .into_iter()
        .find_map(|db| db.iter().next())
        .unwrap()
        .key();
    // The master has described everything by its second DD.
    while state(&link.sides[1]) != NeighborState::Exchange {
        link.step(1).await;
    }
    let area = link.sides[1].areas.get_mut(&BACKBONE).unwrap();
    area.lsdb.remove(&gone).unwrap();
    assert!(link.run(12, |_| 1).await, "{}", link.describe());
    assert!(link.restarts() > 0);
    assert!(link.sides[0].areas[&BACKBONE].lsdb.get(&gone).is_none());
}

/// An answer completes a request also when its checksum is not the described one, as
/// with a flushed LSA from an older wren; an instance from before that one does not.
#[tokio::test]
async fn an_answer_with_another_checksum_completes_the_request() {
    let mut lsa = router_lsa([9, 9, 9, 9], [9, 9, 9, 9], 5);
    lsa.stamp();
    for (described_seq, expected) in [(5, NeighborState::Full), (6, NeighborState::Loading)] {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        n.fsm.state = NeighborState::Loading;
        let mut described = lsa.header;
        described.ls_checksum = u16::MAX;
        described.ls_seq = described_seq;
        n.request_list.insert(described.key(), described);
        let update = LinkStateUpdate {
            lsas: vec![lsa.clone()],
        };
        speaker.handle_lsu(0, HIGH, update, 100).await;
        settle(&mut speaker).await;
        assert_eq!(state(&speaker), expected);
        sent();
    }
}

/// Two authenticated speakers in ExStart, and nothing underway.
async fn authenticated_link() -> Link {
    let mut link = Link::new(1500, [150, 200]).await;
    link.sides.iter_mut().for_each(authenticate);
    link.wire.clear();
    link
}

/// Some implementations drop a packet whose cryptographic sequence number is not
/// above the last one, although OSPFv2 allows equal numbers (RFC 2328 §D.3).
#[tokio::test]
async fn every_authenticated_packet_has_a_higher_number_than_the_last() {
    let mut link = authenticated_link().await;
    let mut packets: [Vec<u64>; 2] = Default::default();
    for _ in 0..8 {
        for side in 0..2 {
            link.sides[side].send_hellos().await;
            link.collect(side);
        }
        link.tick().await;
        while let Some((to, packet)) = link.wire.front() {
            packets[1 - to].push(number(packet).expect("an authenticated packet"));
            link.step(1).await;
        }
    }
    assert!(link.converged(), "{}", link.describe());
    for numbers in packets {
        assert!(numbers.len() > 15, "{numbers:?}");
        assert!(numbers.is_sorted_by(|a, b| a < b), "{numbers:?}");
    }
}

/// A replayed packet is dropped while its neighbour is known. A neighbour that comes
/// back with lower numbers, after losing its clock for example, is a new one as soon
/// as the old one is gone.
#[tokio::test]
async fn lower_numbers_are_dropped_only_while_the_neighbour_is_known() {
    let mut low = speaker(LOW, HIGH, 1500, 1).await;
    let mut high = speaker(HIGH, LOW, 1500, 1).await;
    authenticate(&mut low);
    authenticate(&mut high);
    sent();
    high.send_hellos().await;
    let old = sent().remove(0);
    high.send_hellos().await;
    let new = sent().remove(0);
    assert!(number(&old) < number(&new));

    low.handle_packet(&raw(&new), 10, false).await;
    assert_eq!(neighbor(&low).last_seen, 10);
    low.handle_packet(&raw(&old), 20, false).await;
    assert_eq!(neighbor(&low).last_seen, 10, "a replay was accepted");

    low.age_neighbors(10 + u64::from(low.cfg.dead_interval))
        .await;
    assert!(low.ifaces[0].neighbors.is_empty());
    low.handle_packet(&raw(&old), 60, false).await;
    assert_eq!(neighbor(&low).last_seen, 60);
}

pub(super) const AREA_1: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);

/// Every LSA of its own that a speaker holds, with the sequence number and the age.
fn own_lsas(speaker: &Ospf) -> BTreeMap<(usize, LsaKey), (i32, u16)> {
    lsdbs(speaker)
        .into_iter()
        .chain([&speaker.areas[&AREA_1].lsdb])
        .enumerate()
        .flat_map(|(i, db)| db.iter().map(move |l| (i, l.header)))
        .filter(|(_, h)| h.advertising_router == speaker.cfg.router_id)
        .map(|(i, h)| ((i, h.key()), (h.ls_seq, h.ls_age)))
        .collect()
}

/// The LSAs that are new or another instance in `after`.
fn changes(
    before: &BTreeMap<(usize, LsaKey), (i32, u16)>,
    after: &BTreeMap<(usize, LsaKey), (i32, u16)>,
) -> Vec<(usize, LsaKey)> {
    let changed = |key| before.get(key).map(|v| v.0) != after.get(key).map(|v| v.0);
    after.keys().filter(|k| changed(k)).copied().collect()
}

impl Link {
    /// Two area border routers, Full on the backbone, each with a network in area 1 and
    /// the second one with another in the backbone.
    pub(super) async fn border_routers() -> Self {
        let mut link = Link::new(1500, [0, 0]).await;
        attach(&mut link.sides[0], AREA_1, 1);
        attach(&mut link.sides[1], AREA_1, 2);
        attach(&mut link.sides[1], BACKBONE, 3);
        assert!(link.run(5, |_| 1).await, "{}", link.describe());
        link.run_spf().await;
        assert!(link.run(5, |_| 1).await, "{}", link.describe());
        link
    }

    /// Deliver everything and run the SPFs that are due until nothing is. Returns how
    /// many it took.
    pub(super) async fn run_spf(&mut self) -> usize {
        for runs in 0..20 {
            while !self.wire.is_empty() {
                self.step(1).await;
            }
            let due = |s: &Ospf| s.spf_due.is_some();
            let Some(side) = self.sides.iter().position(due) else {
                return runs;
            };
            self.sides[side].scheduled_spf().await;
            self.collect(side);
        }
        panic!("the SPF runs do not end");
    }
}

/// Neither an SPF nor an adjacency that is complete makes a router originate the same
/// LSA again: two border routers would keep each other busy for ever.
#[tokio::test]
async fn an_lsa_that_did_not_change_is_not_originated_again() {
    let mut link = Link::border_routers().await;
    let before = link.sides.each_ref().map(own_lsas);
    // A Router-LSA for each area, a summary into each.
    assert!(before.iter().all(|own| own.len() >= 4), "{before:?}");
    for side in 0..2 {
        link.sides[side].scheduled_spf().await;
        link.sides[side].reoriginate_and_flood().await;
        link.collect(side);
    }
    assert!(link.wire.is_empty());
    assert_eq!(link.sides.each_ref().map(own_lsas), before);
}

/// A change goes out at once, and only what changed.
#[tokio::test]
async fn an_lsa_that_changed_is_originated_at_once() {
    let mut link = Link::border_routers().await;
    let external = |own: &BTreeMap<(usize, LsaKey), (i32, u16)>| {
        let mut found = own
            .iter()
            .filter(|((_, key), _)| key.0 == LsType::AsExternal);
        found.next().map(|(_, instance)| *instance)
    };
    for (step, metric) in [("announced", 20), ("metric", 30)] {
        link.now += 2; // past MinLSArrival
        let before = own_lsas(&link.sides[0]);
        link.sides[0].cfg.redistribute_metric = metric;
        let announce = Redistribution::Announce(external_route());
        link.sides[0].apply_redistribution(announce).await;
        link.collect(0);
        let after = own_lsas(&link.sides[0]);
        // At first the Router-LSAs of both areas change too, they get the E-bit.
        let expected = if metric == 20 { 3 } else { 1 };
        assert_eq!(changes(&before, &after).len(), expected, "{step}");
        assert_eq!(link.run_spf().await, 1, "{step}");
        assert_eq!(databases(&link.sides[0]), databases(&link.sides[1]));
    }
    // Withdrawn and announced again, before it is gone from the database.
    let (seq, _) = external(&own_lsas(&link.sides[0])).unwrap();
    let withdraw = Redistribution::Withdraw(external_route().prefix);
    link.sides[0].apply_redistribution(withdraw).await;
    let withdrawn = external(&own_lsas(&link.sides[0]));
    assert_eq!(withdrawn, Some((seq + 1, MAX_AGE)));
    let announce = Redistribution::Announce(external_route());
    link.sides[0].apply_redistribution(announce).await;
    assert_eq!(external(&own_lsas(&link.sides[0])), Some((seq + 2, 0)));
}

/// The refresh timer renews every LSA, also those that did not change, and the
/// neighbour gets them.
#[tokio::test]
async fn the_refresh_renews_every_lsa() {
    let mut link = Link::border_routers().await;
    let announce = Redistribution::Announce(external_route());
    link.sides[0].apply_redistribution(announce).await;
    link.collect(0);
    link.run_spf().await;
    let before = own_lsas(&link.sides[0]);
    link.now += 2; // past MinLSArrival
    link.sides[0].refresh_own_lsas().await;
    link.collect(0);
    let after = own_lsas(&link.sides[0]);
    assert_eq!(changes(&before, &after).len(), before.len());
    assert!(link.run_spf().await <= 1);
    assert_eq!(databases(&link.sides[0]), databases(&link.sides[1]));
}

/// A newer instance of an LSA of ours, from before a restart, is superseded (RFC 2328
/// §13.4), although its content is the same. So is one with our number that somebody has
/// aged out. The other LSAs stay.
#[tokio::test]
async fn a_newer_copy_of_our_own_lsa_is_superseded() {
    for (ahead, age) in [(10, 1), (1, MAX_AGE), (0, MAX_AGE)] {
        let mut link = Link::border_routers().await;
        for db in 0..lsdbs(&link.sides[0]).len() {
            let own = |l: &&Lsa| l.header.advertising_router == LOW;
            let Some(mut lsa) = lsdbs(&link.sides[0])[db].iter().find(own).cloned() else {
                continue;
            };
            let before = own_lsas(&link.sides[0]);
            let key = (db, lsa.key());
            lsa.header.ls_seq += ahead;
            lsa.header.ls_age = age;
            lsa.stamp();
            let newer = lsa.header.ls_seq;
            let update = LinkStateUpdate { lsas: vec![lsa] };
            link.sides[0].handle_lsu(0, HIGH, update, 200).await;
            let after = own_lsas(&link.sides[0]);
            assert!(after[&key].0 > newer, "{key:?} {ahead} {age}");
            assert!(after[&key].1 < MAX_AGE, "{key:?} {ahead} {age}");
            assert_eq!(changes(&before, &after), [key], "{ahead} {age}");
        }
    }
}

/// After a restart, the neighbour returns our old Router-LSA, which has the link to it. The
/// first new one has it, too: a second one within MinLSArrival would be dropped, and the
/// neighbour without a route through us until the retransmission.
#[tokio::test]
async fn the_link_stays_announced_while_we_restart() {
    let mut link = Link::new(1500, [0, 0]).await;
    assert!(link.run(5, |_| 1).await, "{}", link.describe());
    let link_known = |neighbour: &Ospf| {
        let mut lsas = lsdbs(neighbour)[AREA_DB].iter();
        lsas.any(|lsa| match &lsa.body {
            LsaBody::Router(body) => {
                let mut links = body.links.iter();
                lsa.header.advertising_router == LOW
                    && links.any(|l| l.link_type == RouterLinkType::PointToPoint)
            }
            _ => false,
        })
    };
    assert!(link_known(&link.sides[1]));
    link.restart(0).await;
    while !link.wire.is_empty() {
        link.step(1).await;
        assert!(link_known(&link.sides[1]), "{}", link.describe());
    }
    assert!(link.converged(), "{}", link.describe());
}

/// The first instance after a restart has the number of the first one before it. If the
/// content is another one, the checksum decides which is newer (RFC 2328 §13.1), and ours
/// has to win in the end.
#[tokio::test]
async fn a_copy_with_our_number_and_other_content_is_superseded() {
    for metric in 1..10 {
        let mut link = Link::new(1500, [0, 0]).await;
        let route = Redistribution::Announce(external_route());
        link.sides[0].cfg.redistribute_metric = 20 - metric;
        link.sides[0].apply_redistribution(route.clone()).await;
        link.collect(0);
        assert!(link.run(5, |_| 1).await, "{metric}: {}", link.describe());
        link.restart(0).await;
        link.sides[0].cfg.redistribute_metric = metric;
        link.sides[0].apply_redistribution(route).await;
        link.collect(0);
        assert!(link.run(5, |_| 1).await, "{metric}: {}", link.describe());
    }
}

/// The checksum is a sum modulo 255, so it is the same for 0 and 255. With the same number
/// as well, all routers take the old copy and ours for one instance: only the age of the
/// neighbour's tells that it is from before the restart.
#[tokio::test]
async fn a_copy_that_only_looks_like_ours_is_superseded() {
    let mut link = Link::new(1500, [0, 0]).await;
    let route = Redistribution::Announce(external_route());
    for (round, metric) in [255, 0].into_iter().enumerate() {
        if round == 1 {
            link.restart(0).await;
        }
        link.sides[0].cfg.redistribute_metric = metric;
        link.sides[0].apply_redistribution(route.clone()).await;
        link.collect(0);
        assert!(link.run(5, |_| 1).await, "{metric}: {}", link.describe());
        let mut lsas = lsdbs(&link.sides[1]).into_iter().flat_map(|db| db.iter());
        let theirs = lsas.find_map(|l| match &l.body {
            LsaBody::AsExternal(body) => Some(body.metric),
            _ => None,
        });
        assert_eq!(theirs, Some(metric));
    }
}

/// Some neighbours do not list what we have described ourselves with the same number and
/// checksum (RFC 5243), so nothing tells of such a copy. But they list our old Router-LSA,
/// and then all our LSAs are originated again. Not so for a neighbour without old copies.
#[tokio::test]
async fn a_neighbour_with_an_old_copy_gets_new_instances_of_all_our_lsas() {
    for old_copy in [true, false] {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let announce = Redistribution::Announce(external_route());
        speaker.apply_redistribution(announce).await;
        speaker.reoriginate_and_flood().await;
        let all = |speaker: &Ospf| -> Vec<(LsaKey, i32)> {
            let dbs = lsdbs(speaker).into_iter();
            dbs.flat_map(|db| db.iter().map(|l| (l.key(), l.header.ls_seq)))
                .collect()
        };
        let before = all(&speaker);
        let ours = |(key, _): &&(LsaKey, i32)| key.0 == LsType::Router;
        let (router, seq) = *before.iter().find(ours).unwrap();
        let mut dbs = lsdbs(&speaker).into_iter();
        let mut header = *dbs.find_map(|db| db.header(&router)).unwrap();
        header.ls_seq = if old_copy { seq + 7 } else { seq };
        drop(dbs);
        speaker.process_dd_headers(0, HIGH, &[header]);
        let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        n.request_list.clear();
        n.fsm.state = NeighborState::Loading;
        settle(&mut speaker).await;
        assert_eq!(state(&speaker), NeighborState::Full);
        // The Router-LSA changes in any case: it gets the link to the neighbour.
        for ((key, before), (_, after)) in before.iter().zip(all(&speaker)) {
            assert_eq!(
                after > *before,
                old_copy || key.0 == LsType::Router,
                "{key:?}"
            );
        }
        sent();
    }
}

/// A route that ends because an LSA has reached MaxAge is withdrawn from the other
/// areas, too.
#[tokio::test]
async fn an_lsa_that_ages_out_takes_its_summaries_along() {
    let mut link = Link::border_routers().await;
    let low = &mut link.sides[0];
    let summaries = |own: BTreeMap<(usize, LsaKey), (i32, u16)>| {
        let last = own.keys().map(|k| k.0).max().unwrap();
        own.into_iter()
            .filter(|((db, key), (_, age))| *db == last && key.0 == SUMMARY && *age < MAX_AGE)
            .count()
    };
    let before = summaries(own_lsas(low));
    let backbone = &mut low.areas.get_mut(&BACKBONE).unwrap().lsdb;
    let theirs: Vec<Lsa> = backbone
        .iter()
        .filter(|l| l.header.advertising_router == HIGH)
        .cloned()
        .collect();
    for mut lsa in theirs {
        backbone.remove(&lsa.key());
        lsa.header.ls_age = MAX_AGE - 1;
        backbone.install(lsa);
    }
    low.age_lsdbs(1).await;
    assert!(summaries(own_lsas(low)) < before, "{before}");
}

/// After a quick restart a neighbour may still hold our LSAs as we withdrew them. They
/// count as newer than the first ones we originate now, so it does not ask for those, and
/// it need not list what has reached MaxAge. It gets them when the adjacency is complete.
#[tokio::test]
async fn a_new_neighbour_is_sent_our_own_lsas() {
    let mut speaker = speaker(LOW, HIGH, 1500, 3).await;
    attach(&mut speaker, AREA_1, 1);
    let announce = Redistribution::Announce(external_route());
    speaker.apply_redistribution(announce).await;
    speaker.reoriginate_and_flood().await;
    let theirs = router_lsa([9, 9, 9, 9], [9, 9, 9, 9], 1);
    let area = speaker.areas.get_mut(&BACKBONE).unwrap();
    area.lsdb.install(theirs);
    let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
    n.fsm.state = NeighborState::Loading;
    sent();

    settle(&mut speaker).await;
    assert_eq!(state(&speaker), NeighborState::Full);
    let own: Vec<(LsaKey, i32)> = lsdbs(&speaker)
        .into_iter()
        .flat_map(|db| db.iter().map(|l| (l.key(), l.header.ls_seq)))
        .filter(|(key, _)| key.2 == LOW)
        .collect();
    let list = &neighbor(&speaker).retransmit_list;
    assert!(own.len() >= 3, "{own:?}");
    assert_eq!(list.len(), own.len());
    for (key, seq) in &own {
        assert_eq!(list[key].header.ls_seq, *seq, "{key:?}");
    }
    let updates = sent().iter().filter(|p| kind(p) == UPDATE).count();
    assert!((1..=own.len()).contains(&updates), "{updates}");
}

/// How many summaries of the first border router a speaker holds.
pub(super) fn summaries(speaker: &Ospf) -> usize {
    let ours = |l: &&Lsa| l.header.advertising_router == LOW && l.key().0 == SUMMARY;
    lsdbs(speaker)
        .into_iter()
        .flat_map(|db| db.iter().filter(ours))
        .filter(|l| l.header.ls_age < MAX_AGE)
        .count()
}

/// After a restart with fewer networks the neighbour still has our summaries from before.
/// Those we no longer originate are aged out (RFC 2328 §13.4), but only after a while: a
/// network that is slow to return gets its LSA back without a gap.
#[tokio::test]
async fn a_summary_from_before_a_restart_is_aged_out() {
    let mut link = Link::border_routers().await;
    attach(&mut link.sides[0], AREA_1, 4);
    attach(&mut link.sides[0], AREA_1, 5);
    link.sides[0].reoriginate_and_flood().await;
    link.collect(0);
    link.run_spf().await;
    assert_eq!(summaries(&link.sides[1]), 3);

    // The first network of area 1 is missing at first, the last one for good.
    link.restart(0).await;
    attach(&mut link.sides[0], AREA_1, 4);
    assert!(link.run(5, |_| 1).await, "{}", link.describe());
    link.run_spf().await;
    assert_eq!(summaries(&link.sides[1]), 3);
    link.now += 2; // past MinLSArrival
    attach(&mut link.sides[0], AREA_1, 1);
    link.sides[0].reoriginate_and_flood().await;
    link.collect(0);
    link.run_spf().await;
    assert_eq!(summaries(&link.sides[1]), 3);

    link.sides[0].flush_leftovers(link.now).await;
    link.collect(0);
    assert!(link.wire.is_empty(), "too early");
    link.now += 60;
    link.sides[0].flush_leftovers(link.now).await;
    link.collect(0);
    link.run_spf().await;
    assert_eq!(summaries(&link.sides[1]), 2);
    assert_eq!(databases(&link.sides[0]), databases(&link.sides[1]));
}

/// Make `speaker` the designated router of its link, or let it give up that role.
async fn set_designated(speaker: &mut Ospf, designated: bool) {
    let router_id = speaker.cfg.router_id;
    let fsm = &mut speaker.ifaces[0].fsm;
    fsm.iface_type = InterfaceType::Broadcast;
    fsm.dr = if designated {
        router_id
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    speaker.reoriginate_and_flood().await;
}

/// What a speaker holds from the first router about a network whose designated router that
/// is, with the sequence number. Every such LSA has the ID of an interface or its address.
fn of_the_network(speaker: &Ospf) -> Vec<(LsaKey, i32)> {
    let ours = |l: &&Lsa| {
        l.header.advertising_router == LOW
            && l.header.ls_age < MAX_AGE
            && l.key().0 != LsType::Router
            && !l.key().1.is_unspecified()
    };
    let lsas = lsdbs(speaker)[AREA_DB].iter().filter(ours);
    lsas.map(|l| (l.key(), l.header.ls_seq)).collect()
}

/// A designated router whose link went down, or that was restarted, cannot reach the others
/// to withdraw what it announced for the network. They return it when it is back. It is aged
/// out if another router has the role now (RFC 2328 §13.4), and replaced if not.
#[tokio::test]
async fn the_lsas_of_a_former_designated_router_are_aged_out() {
    for returns_to_the_role in [false, true] {
        let mut link = Link::new(1500, [0, 0]).await;
        assert!(link.run(5, |_| 1).await, "{}", link.describe());
        set_designated(&mut link.sides[0], true).await;
        link.collect(0);
        link.run_spf().await;
        let before = of_the_network(&link.sides[1]);
        assert!(!before.is_empty());

        link.restart(0).await;
        assert!(link.run(5, |_| 1).await, "{}", link.describe());
        link.run_spf().await;
        assert_eq!(of_the_network(&link.sides[1]), before, "too early");
        link.now += 2; // past MinLSArrival
        if returns_to_the_role {
            set_designated(&mut link.sides[0], true).await;
            link.collect(0);
            link.run_spf().await;
        }

        link.now += 60;
        link.sides[0].flush_leftovers(link.now).await;
        link.collect(0);
        link.run_spf().await;
        let after = of_the_network(&link.sides[1]);
        if returns_to_the_role {
            assert_eq!(after.len(), before.len());
            let newer =
                |((key, seq), old): (&(LsaKey, i32), &(LsaKey, i32))| *key == old.0 && *seq > old.1;
            assert!(after.iter().zip(&before).all(newer), "{after:?}");
        } else {
            assert_eq!(after, [], "still there");
        }
        assert_eq!(databases(&link.sides[0]), databases(&link.sides[1]));
    }
}

impl Link {
    /// The second after its start in which `sides[0]` withdraws a summary from before. The
    /// exchange is over at once, in second 3.
    pub(super) async fn leftover_withdrawn_at(&mut self, third: Option<NeighborState>) -> u64 {
        self.now = 3;
        self.sides[1].lsa_installed_at.clear();
        assert!(self.run(2, |_| 1).await, "{}", self.describe());
        assert_eq!(self.now, 3, "a retransmission was needed");
        assert_eq!(summaries(&self.sides[1]), 1);
        if let Some(state) = third {
            add_neighbor(&mut self.sides[0], Ipv4Addr::new(9, 9, 9, 9), state);
        }
        for now in self.now..300 {
            self.sides[0].flush_leftovers(now).await;
            self.collect(0);
            if !self.wire.is_empty() {
                self.run_spf().await;
                assert_eq!(summaries(&self.sides[1]), 0);
                return now;
            }
        }
        panic!("not withdrawn");
    }
}

/// What a summary stands for can still be missing as long as another link has no neighbour
/// yet. On a broadcast link that takes until the wait timer is over (RFC 2328 §9.4).
#[tokio::test]
async fn a_summary_from_before_a_restart_waits_for_the_neighbours() {
    for (other_link, expected) in [(false, 13), (true, 50)] {
        let mut link = Link::border_routers().await;
        link.restart(0).await;
        if other_link {
            attach(&mut link.sides[0], BACKBONE, 7);
        }
        assert_eq!(link.leftover_withdrawn_at(None).await, expected);
    }
}

/// The same for a second neighbour on a link that is not done with the exchange yet.
#[tokio::test]
async fn a_summary_from_before_a_restart_waits_for_a_slow_neighbour() {
    for (state, expected) in [
        (NeighborState::TwoWay, 13), // as two routers that are not designated stay
        (NeighborState::ExStart, 50),
        (NeighborState::Loading, 50),
    ] {
        let mut link = Link::border_routers().await;
        link.restart(0).await;
        assert_eq!(link.leftover_withdrawn_at(Some(state)).await, expected);
    }
}

/// A withdrawn LSA leaves the database once every neighbour has acknowledged it (RFC 2328
/// §14).
#[tokio::test]
async fn a_withdrawn_lsa_is_removed_once_it_is_acknowledged() {
    let mut link = Link::border_routers().await;
    attach(&mut link.sides[0], AREA_1, 4);
    link.sides[0].reoriginate_and_flood().await;
    link.collect(0);
    link.run_spf().await;
    let held = |speaker: &Ospf| {
        let ours = |l: &&Lsa| l.header.advertising_router == LOW && l.key().0 == SUMMARY;
        lsdbs(speaker)[AREA_DB].iter().filter(ours).count()
    };
    assert_eq!([held(&link.sides[0]), held(&link.sides[1])], [2, 2]);
    link.now += 2; // past MinLSArrival
    link.sides[0].ifaces.pop();
    link.sides[0].reoriginate_and_flood().await;
    link.collect(0);
    link.sides[0].age_lsdbs(1).await;
    assert_eq!(held(&link.sides[0]), 2, "not acknowledged yet");
    link.run_spf().await;
    for side in &mut link.sides {
        assert_eq!(held(side), 2);
        side.age_lsdbs(1).await;
        assert_eq!(held(side), 1);
    }
}

impl Link {
    /// Let four retransmission intervals pass, with what is done every second.
    async fn wait(&mut self) {
        for _ in 0..4 {
            self.tick().await;
            for side in 0..2 {
                self.sides[side].age_lsdbs(RXMT_INTERVAL_SECS as u16).await;
                self.collect(side);
            }
            self.run_spf().await;
        }
    }

    /// The sequence numbers of the LSAs of `sides[0]` that both sides have.
    fn numbers(&self) -> Vec<i32> {
        assert!(self.converged(), "{}", self.describe());
        lsdbs(&self.sides[0])
            .into_iter()
            .flat_map(|db| db.iter().map(|l| l.header))
            .filter(|h| h.advertising_router == LOW)
            .inspect(|h| assert!(h.ls_age < MAX_AGE, "{h:?}"))
            .map(|h| h.ls_seq)
            .collect()
    }
}

impl Link {
    /// Have `sides[0]` originate all its LSAs with the sequence number `seq`.
    async fn advance_numbers(&mut self, seq: i32) {
        for next_seq in self.sides[0].lsa_seqs.values_mut() {
            *next_seq = (seq - 1).into();
        }
        self.renew().await;
        let numbers = self.numbers();
        assert!(numbers.iter().all(|n| *n == seq), "{numbers:?}");
    }

    async fn renew(&mut self) {
        self.now += 2; // past MinLSArrival
        self.sides[0].refresh_own_lsas().await;
        self.collect(0);
        self.wait().await;
    }
}

/// After MaxSequenceNumber an LSA is withdrawn first and then starts again (RFC 2328
/// §12.1.6), at every router.
#[tokio::test]
async fn sequence_numbers_start_again_after_the_last_one() {
    let mut link = Link::border_routers().await;
    link.advance_numbers(MAX_SEQUENCE_NUMBER).await;
    let count = link.numbers().len();
    link.renew().await;
    assert_eq!(link.numbers(), vec![INITIAL_SEQUENCE_NUMBER; count]);
}

/// The same if a neighbour returns such an LSA after a restart. It must not come back for
/// ever.
#[tokio::test]
async fn a_returned_copy_with_the_last_sequence_number_is_withdrawn() {
    for seq in [MAX_SEQUENCE_NUMBER, MAX_SEQUENCE_NUMBER - 1] {
        let mut link = Link::border_routers().await;
        link.advance_numbers(seq).await;
        link.restart(0).await;
        link.wait().await;
        let numbers = link.numbers();
        assert!(!numbers.is_empty());
        let first = |n: &i32| (INITIAL_SEQUENCE_NUMBER..INITIAL_SEQUENCE_NUMBER + 5).contains(n);
        assert!(numbers.iter().all(first), "{seq}: {numbers:?}");
    }
}

const AREA_2: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 2);

/// The networks that `speaker` announces into `area` in summaries, with the metric.
pub(super) fn announced_into(speaker: &Ospf, area: Ipv4Addr) -> HashMap<Prefix, u32> {
    speaker.areas[&area]
        .lsdb
        .iter()
        .filter(|l| l.header.advertising_router == speaker.cfg.router_id)
        .filter(|l| l.header.ls_age < MAX_AGE)
        .filter_map(summary_network)
        .collect()
}

/// An area gets the networks of all others from its border router, also those that other
/// border routers announce into the backbone. The backbone gets only what is inside the
/// areas of the border router (RFC 2328 §12.4.3).
#[tokio::test]
async fn an_area_gets_the_networks_of_all_other_areas() {
    let mut link = Link::border_routers().await;
    attach(&mut link.sides[0], AREA_2, 4);
    attach(&mut link.sides[1], AREA_2, 5);
    for side in 0..2 {
        link.sides[side].reoriginate_and_flood().await;
        link.collect(side);
    }
    link.run_spf().await;
    // The first one has 1 in area 1 and 4 in area 2, the second one 2 in area 1, 3 in the
    // backbone and 5 in area 2.
    let into = |area| {
        let all = announced_into(&link.sides[0], area);
        (1..=5)
            .filter(|net| all.contains_key(&attached(*net)))
            .collect::<Vec<u8>>()
    };
    assert_eq!(into(BACKBONE), [1, 4]);
    assert_eq!(into(AREA_1), [2, 3, 4, 5]);
    assert_eq!(into(AREA_2), [1, 2, 3, 5]);

    // Without the backbone it must not lead from one area to the other.
    let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
    speaker.ifaces[0].area = AREA_1;
    speaker.areas = BTreeMap::from([(AREA_1, Area::new())]);
    attach(&mut speaker, AREA_2, 4);
    speaker.reoriginate_and_flood().await;
    assert_eq!(announced_into(&speaker, AREA_1), HashMap::new());
}

/// What a border router announces into an area follows the best path to a network outside
/// the area: its cost, another path that is better, and its end.
#[tokio::test]
async fn a_summary_follows_the_best_path() {
    let mut link = Link::border_routers().await;
    let net_2 = |l: &&Lsa| summary_network(l).is_some_and(|(network, _)| network == attached(2));
    let lsdb = &link.sides[1].areas[&BACKBONE].lsdb;
    let mut lsa = lsdb.iter().find(net_2).unwrap().clone();
    let first = &mut link.sides[0];
    let into = |s: &Ospf, area| announced_into(s, area).get(&attached(2)).copied();
    assert_eq!(into(first, AREA_1), Some(20)); // 10 to the other one, and 10
    for (metric, age, cost) in [
        (25, 1, Some(35)),
        // LSInfinity means unreachable, and the metric has no more than 24 bits.
        (LS_INFINITY - 1, 1, None),
        (5, 1, Some(15)),
        (5, MAX_AGE, None),
        (5, 1, Some(15)),
    ] {
        set_metric(&mut lsa, metric);
        lsa.header.ls_age = age;
        lsa.header.ls_seq += 1;
        lsa.stamp();
        link.now += 2;
        let lsas = vec![lsa.clone()];
        first
            .handle_lsu(0, HIGH, LinkStateUpdate { lsas }, link.now)
            .await;
        first.scheduled_spf().await;
        assert_eq!(into(first, AREA_1), cost, "metric {metric}, age {age}");
        assert_eq!(into(first, BACKBONE), None);
    }

    // A path inside an area of ours comes first, whatever the other one costs. The area
    // itself gets no summary.
    first.cfg.cost = 50;
    attach(first, AREA_2, 2);
    first.reoriginate_and_flood().await;
    first.run_spf_and_announce().await;
    first.reoriginate_and_flood().await;
    assert_eq!(into(first, AREA_1), Some(50));
    assert_eq!(into(first, BACKBONE), Some(50));
    assert_eq!(into(first, AREA_2), None);
    attach(first, AREA_1, 2);
    first.reoriginate_and_flood().await;
    assert_eq!(into(first, AREA_1), None);
    assert_eq!(into(first, BACKBONE), Some(50));
    assert_eq!(into(first, AREA_2), None);
}

/// The AS boundary routers that `speaker` announces into `area`, with the metric.
pub(super) fn asbrs_announced_into(speaker: &Ospf, area: Ipv4Addr) -> Vec<(Ipv4Addr, u32)> {
    speaker.areas[&area]
        .lsdb
        .iter()
        .filter(|l| l.header.advertising_router == speaker.cfg.router_id)
        .filter(|l| l.header.ls_age < MAX_AGE)
        .filter_map(summary_asbr)
        .collect()
}

/// A border router names the ASBRs of one area in the others, or their external routes
/// could not be used there (RFC 2328 §12.4.3, §16.4).
#[tokio::test]
async fn an_asbr_is_announced_into_the_other_areas() {
    let mut link = Link::border_routers().await;
    assert_eq!(asbrs_announced_into(&link.sides[0], AREA_1), []);
    become_asbr(&mut link.sides[1]);
    link.now += 2; // past MinLSArrival
    link.sides[1].reoriginate_and_flood().await;
    link.collect(1);
    link.run_spf().await;
    assert_eq!(asbrs_announced_into(&link.sides[0], AREA_1), [(HIGH, 10)]);
    assert_eq!(asbrs_announced_into(&link.sides[0], BACKBONE), []);
    // The ASBR is a border router as well. It does not announce itself.
    assert_eq!(asbrs_announced_into(&link.sides[1], AREA_1), []);

    // Now it is in area 1 too, where everybody finds it without help.
    let first = &mut link.sides[0];
    attach(first, AREA_2, 4);
    first.reoriginate_and_flood().await;
    let mut routers: Vec<Lsa> = first.areas[&BACKBONE].lsdb.iter().cloned().collect();
    routers.retain(|l| l.header.ls_type == LsType::Router);
    let area_1 = &mut first.areas.get_mut(&AREA_1).unwrap().lsdb;
    for mut lsa in routers {
        lsa.header.ls_seq += 10; // newer than our own one there
        lsa.stamp();
        area_1.install(lsa);
    }
    meet_in(first, AREA_1, HIGH);
    first.originate_summaries().await;
    assert_eq!(asbrs_announced_into(first, AREA_1), []);
    assert_eq!(asbrs_announced_into(first, BACKBONE), []);
    assert_eq!(asbrs_announced_into(first, AREA_2), [(HIGH, 10)]);
}

/// An ASBR in an area behind another border router: its external route is used, and it is
/// announced into our area, until the other border router withdraws it.
#[tokio::test]
async fn an_asbr_behind_another_border_router_is_used_and_announced() {
    let asbr = Ipv4Addr::new(9, 9, 9, 9);
    let mut link = Link::border_routers().await;
    learn_link_lsa(&mut link.sides[0], HIGH);
    let (network, external) = external_route_of(asbr);
    let mut lsas = vec![external, asbr_summary_of(HIGH, asbr, 7)];
    link.now += 2;
    for (age, announced) in [(1, vec![(asbr, 17)]), (MAX_AGE, vec![])] {
        lsas[1].header.ls_age = age;
        lsas[1].header.ls_seq += 1;
        lsas[1].stamp();
        let update = LinkStateUpdate { lsas: lsas.clone() };
        let speaker = &mut link.sides[0];
        speaker.handle_lsu(0, HIGH, update, link.now).await;
        speaker.scheduled_spf().await;
        assert_eq!(asbrs_announced_into(speaker, AREA_1), announced);
        assert_eq!(asbrs_announced_into(speaker, BACKBONE), []);
        let is_used = speaker.announced.contains(&network);
        assert_eq!(is_used, !announced.is_empty());
        link.now += 2;
    }

    // At LSInfinity it is unreachable.
    let mut far = asbr_summary_of(HIGH, asbr, LS_INFINITY - 1);
    far.header.ls_seq = lsas[1].header.ls_seq + 1;
    far.stamp();
    let update = LinkStateUpdate { lsas: vec![far] };
    link.sides[0].handle_lsu(0, HIGH, update, link.now).await;
    link.sides[0].scheduled_spf().await;
    assert_eq!(asbrs_announced_into(&link.sides[0], AREA_1), []);
}

/// A router in several areas without the backbone is no border router (RFC 3509 §2.1). It
/// does not say it is one, and it uses what the border routers announce into its areas.
#[tokio::test]
async fn a_router_without_the_backbone_uses_the_summaries_of_all_its_areas() {
    let asbr = Ipv4Addr::new(9, 9, 9, 9);
    let mut link = Link::border_routers().await;
    learn_link_lsa(&mut link.sides[0], HIGH);
    let (external, lsa) = external_route_of(asbr);
    let mut lsas = vec![lsa, asbr_summary_of(HIGH, asbr, 7)];
    lsas[1].stamp();
    link.now += 2;
    let speaker = &mut link.sides[0];
    speaker
        .handle_lsu(0, HIGH, LinkStateUpdate { lsas }, link.now)
        .await;

    // The link to the border router is in area 2 now, not in the backbone.
    speaker.ifaces[0].area = AREA_2;
    let area = speaker.areas.remove(&BACKBONE).unwrap();
    speaker.areas.insert(AREA_2, area);
    speaker.reoriginate_and_flood().await;
    speaker.run_spf_and_announce().await;
    assert!(
        speaker.announced.contains(&attached(2)),
        "{:?}",
        speaker.announced
    );
    assert!(
        speaker.announced.contains(&external),
        "{:?}",
        speaker.announced
    );
    let own = speaker.areas[&AREA_1].lsdb.iter();
    let own = own.filter(|l| l.header.advertising_router == LOW);
    let mut flags = own.filter_map(|l| match &l.body {
        LsaBody::Router(router) => Some(router.flags),
        _ => None,
    });
    assert_eq!(flags.next().unwrap() & RTR_FLAG_B, 0);
}

/// The withdrawal of an LSA has the number of the live one. A late acknowledgment of that
/// does not confirm it (RFC 2328 §13.7).
#[test]
fn an_acknowledgment_of_the_live_lsa_does_not_confirm_its_withdrawal() {
    let mut live = asbr_summary_of(LOW, HIGH, 7);
    live.stamp();
    let mut withdrawal = live.clone();
    withdrawal.header.ls_age = MAX_AGE;
    let mut pending = HashMap::from([(live.key(), withdrawal.clone())]);
    clear_acked_lsas(&mut pending, &[live.header]);
    assert_eq!(pending.len(), 1);
    clear_acked_lsas(&mut pending, &[withdrawal.header]);
    assert_eq!(pending.len(), 0);
}

/// An update can end in a BadLSReq (§13 step 6). What was installed from it before that
/// is acknowledged, flooded on and used all the same: it counts as known from now on,
/// so nothing would do it later.
#[tokio::test]
async fn an_update_that_ends_in_a_bad_request_is_not_forgotten() {
    const THIRD: Ipv4Addr = Ipv4Addr::new(3, 3, 3, 3);
    let instance = |id: u8| {
        let mut lsa = router_lsa([9, 9, 9, id], [9, 9, 9, id], 5);
        lsa.stamp();
        lsa
    };
    let (new, known, after) = (instance(1), instance(2), instance(3));
    let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
    let area = speaker.areas.get_mut(&BACKBONE).unwrap();
    area.lsdb.install(known.clone());
    second_neighbor(&mut speaker, THIRD, &[]);
    let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
    n.fsm.state = NeighborState::Loading;
    // It described an instance we have: not asked for by a correct exchange.
    n.request_list.insert(known.key(), known.header);

    let update = LinkStateUpdate {
        lsas: vec![new.clone(), known, after.clone()],
    };
    speaker.handle_lsu(0, HIGH, update, 100).await;

    let neighbors = &speaker.ifaces[0].neighbors;
    assert_eq!(neighbors[&HIGH].fsm.state, NeighborState::ExStart);
    let lsdb = &speaker.areas[&BACKBONE].lsdb;
    assert!(lsdb.get(&new.key()).is_some());
    assert!(
        lsdb.get(&after.key()).is_none(),
        "the rest is not processed"
    );
    assert!(neighbors[&THIRD].retransmit_list.contains_key(&new.key()));
    assert!(speaker.spf_due.is_some());
    let kinds: Vec<u8> = sent().iter().map(|p| kind(p)).collect();
    assert!(kinds.contains(&UPDATE) && kinds.contains(&ACK), "{kinds:?}");
}

/// Each of two links to the same router is a next hop of its own, as long as the neighbour
/// there is Full. The LSAs of both ends still have both links: an SPF that comes before
/// they are renewed must not use a link without a Full neighbour either.
#[tokio::test]
async fn a_link_is_a_next_hop_while_its_neighbour_is_full() {
    use NeighborState::{Down, ExStart, Full, Loading};
    let (mut speaker, network) = two_full_links().await;
    for (states, expected) in [
        ([Down, Full], vec![far_end(9)]),
        ([Full, Full], vec![far_end(8), far_end(9)]),
        ([Full, ExStart], vec![far_end(8)]),
        ([Loading, Down], vec![]),
    ] {
        for (iface, state) in speaker.ifaces.iter_mut().zip(states) {
            iface.neighbors.get_mut(&HIGH).unwrap().fsm.state = state;
        }
        let told = told_about(&mut speaker, network).await;
        assert_eq!(told, Some(expected), "{states:?}");
        assert_eq!(links_announced(&speaker), 2);
    }
}

/// What an SPF tells the routing table about `network`: its gateways, none if it is
/// withdrawn, and `None` if it says nothing.
pub(super) async fn told_about(speaker: &mut Ospf, network: Prefix) -> Option<Vec<IpAddr>> {
    let (tx, mut rx) = mpsc::channel(100);
    speaker.updates = tx;
    speaker.scheduled_spf().await;
    let mut told = None;
    while let Ok(update) = rx.try_recv() {
        match update {
            RouteUpdate::Announce(route) if route.prefix == network => {
                let mut gateways: Vec<_> =
                    route.nexthops.iter().filter_map(|n| n.gateway).collect();
                gateways.sort();
                told = Some(gateways);
            }
            RouteUpdate::Withdraw { prefix, .. } if prefix == network => told = Some(Vec::new()),
            _ => {}
        }
    }
    told
}

/// The point-to-point links in our Router-LSA for the backbone.
pub(super) fn links_announced(speaker: &Ospf) -> usize {
    let own = |l: &&Lsa| l.header.advertising_router == LOW;
    let lsas = lsdbs(speaker)[AREA_DB].iter().filter(own);
    let links = lsas.flat_map(|lsa| match &lsa.body {
        LsaBody::Router(body) => body.links.as_slice(),
        _ => &[],
    });
    links
        .filter(|l| l.link_type == RouterLinkType::PointToPoint)
        .count()
}

/// Two links to a Full neighbour, and an external network of its own.
pub(super) async fn two_full_links() -> (Ospf, Prefix) {
    let mut speaker = two_links().await;
    let (network, external) = external_route_of(HIGH);
    speaker.external_lsdb.install(external);
    for iface in &mut speaker.ifaces {
        iface.neighbors.get_mut(&HIGH).unwrap().fsm.state = NeighborState::Full;
    }
    speaker.reoriginate_and_flood().await;
    assert_eq!(links_announced(&speaker), 2);
    let told = told_about(&mut speaker, network).await;
    assert_eq!(told, Some(vec![far_end(8), far_end(9)]));
    (speaker, network)
}

/// A neighbour that does not list us any more, or that starts the exchange over, is not Full
/// from then on. That changes our Router-LSA (RFC 2328 section 12.4) and the routes, and
/// must not wait until the neighbour is Full again or its dead interval is over.
#[tokio::test]
async fn a_neighbour_that_is_no_longer_full_is_no_next_hop() {
    use NeighborState::{ExStart, Init};
    for expected in [Init, ExStart] {
        let (mut speaker, network) = two_full_links().await;
        if expected == Init {
            one_way_hello(&mut speaker, 0, 5).await;
        } else {
            speaker.handle_dd(0, HIGH, &init_dd(1500, 77)).await;
        }
        assert_eq!(state(&speaker), expected);
        assert_eq!(links_announced(&speaker), 1, "{expected:?}");
        assert!(speaker.spf_due.is_some(), "{expected:?}");
        let told = told_about(&mut speaker, network).await;
        assert_eq!(told, Some(vec![far_end(9)]), "{expected:?}");
    }
}

const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
const THIRD: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);

/// A Hello on the LAN, with router IDs also where OSPFv2 has addresses.
#[derive(Clone, Copy)]
pub(super) struct LanHello {
    pub(super) from: Ipv4Addr,
    pub(super) priority: u8,
    pub(super) dr: Ipv4Addr,
    pub(super) bdr: Ipv4Addr,
    pub(super) hears: &'static [Ipv4Addr],
}

/// A Hello of a router that hears us.
fn says(from: Ipv4Addr, priority: u8, dr: Ipv4Addr, bdr: Ipv4Addr) -> LanHello {
    LanHello {
        from,
        priority,
        dr,
        bdr,
        hears: &[LOW],
    }
}

fn elected(speaker: &Ospf) -> (Ipv4Addr, Ipv4Addr) {
    (speaker.ifaces[0].fsm.dr, speaker.ifaces[0].fsm.bdr)
}

/// `THIRD` is the designated router and `HIGH` its backup, and we are Full with both.
async fn full_with_dr_and_backup() -> Ospf {
    let mut speaker = lan_speaker().await;
    for from in [HIGH, THIRD, HIGH] {
        lan_hello(&mut speaker, says(from, 5, THIRD, HIGH)).await;
    }
    assert_eq!(elected(&speaker), (THIRD, HIGH));
    for id in [HIGH, THIRD] {
        lan_neighbor(&mut speaker, id).fsm.state = NeighborState::Full;
    }
    speaker.reoriginate_and_flood().await;
    assert_eq!(transit_dr(&speaker), Some(THIRD));
    speaker
}

/// All start together. We elect before the others have declared anything, and `HIGH` finds
/// out later that it is the backup (RFC 2328 section 10.5).
#[tokio::test]
async fn a_neighbour_that_becomes_or_stops_being_the_backup_is_noticed() {
    let mut speaker = lan_speaker().await;
    for (from, priority) in [(HIGH, 5), (THIRD, 9)] {
        lan_hello(&mut speaker, says(from, priority, NONE, NONE)).await;
    }
    speaker.ifaces[0].wait_deadline = Some(0);
    speaker.fire_wait_timers(0).await;
    assert_eq!(speaker.ifaces[0].fsm.dr, THIRD);

    lan_hello(&mut speaker, says(THIRD, 9, THIRD, NONE)).await;
    lan_hello(&mut speaker, says(HIGH, 5, THIRD, HIGH)).await;
    assert_eq!(elected(&speaker), (THIRD, HIGH));
    let state = lan_neighbor(&mut speaker, HIGH).fsm.state;
    assert_eq!(state, NeighborState::ExStart, "adjacent with the backup");

    // Not eligible any more.
    lan_hello(&mut speaker, says(HIGH, 0, THIRD, NONE)).await;
    assert_eq!(elected(&speaker), (THIRD, LOW));
}

/// The designated router gives up its role and stays up. The link in our Router-LSA has to
/// lead to its successor, or every route over the LAN is lost.
#[tokio::test]
async fn our_lsa_follows_a_designated_router_that_resigns() {
    let mut speaker = full_with_dr_and_backup().await;
    lan_hello(&mut speaker, says(THIRD, 0, HIGH, NONE)).await;
    lan_hello(&mut speaker, says(HIGH, 5, HIGH, LOW)).await;
    assert_eq!(elected(&speaker), (HIGH, LOW));
    assert_eq!(transit_dr(&speaker), Some(HIGH));
}

/// We are the designated router, until a better one takes the role and we stay up. Our
/// Network-LSA has to go then: it would describe the LAN a second time.
#[tokio::test]
async fn our_network_lsa_goes_when_another_router_takes_the_role() {
    let live = |speaker: &Ospf| {
        let all = lsdbs(speaker).into_iter().flat_map(|db| db.iter());
        all.filter(|l| l.header.ls_type == LsType::Network)
            .filter(|l| l.header.advertising_router == LOW && l.header.ls_age < MAX_AGE)
            .count()
    };
    let mut speaker = lan_speaker().await;
    lan_hello(&mut speaker, says(HIGH, 0, NONE, NONE)).await;
    speaker.ifaces[0].wait_deadline = Some(0);
    speaker.fire_wait_timers(0).await;
    assert_eq!(elected(&speaker), (LOW, NONE));
    lan_neighbor(&mut speaker, HIGH).fsm.state = NeighborState::Full;
    speaker.reoriginate_and_flood().await;
    assert_eq!(live(&speaker), 1);

    lan_hello(&mut speaker, says(HIGH, 9, HIGH, NONE)).await;
    assert_eq!(speaker.ifaces[0].fsm.dr, HIGH);
    assert_eq!(live(&speaker), 0);
    sent();
}

/// Another router declares itself designated, as after a LAN that was split: the better one
/// of the two keeps the role, and the one that loses it says so.
#[tokio::test]
async fn of_two_designated_routers_the_better_one_is_used() {
    let mut speaker = full_with_dr_and_backup().await;
    lan_hello(&mut speaker, says(HIGH, 9, HIGH, NONE)).await;
    assert_eq!(speaker.ifaces[0].fsm.dr, HIGH);
    assert_eq!(transit_dr(&speaker), Some(HIGH));
    lan_hello(&mut speaker, says(THIRD, 5, HIGH, THIRD)).await;
    assert_eq!(elected(&speaker), (HIGH, THIRD));
}

#[tokio::test]
async fn a_changed_priority_is_noticed() {
    let mut speaker = full_with_dr_and_backup().await;
    lan_hello(&mut speaker, says(THIRD, 5, THIRD, NONE)).await;
    // Both declare themselves.
    lan_hello(&mut speaker, says(HIGH, 5, HIGH, NONE)).await;
    assert_eq!(speaker.ifaces[0].fsm.dr, THIRD);
    lan_hello(&mut speaker, says(HIGH, 6, HIGH, NONE)).await;
    assert_eq!(speaker.ifaces[0].fsm.dr, HIGH);
}

/// The wait ends early only when the backup itself, or a designated router without one,
/// speaks to us (RFC 2328 section 9.2). Before that we do not know the roles, and a router
/// that knows nobody would elect itself.
#[tokio::test]
async fn the_wait_ends_when_a_role_is_certain() {
    let deaf = |said: LanHello| LanHello { hears: &[], ..said };
    let waiting = (NONE, NONE);
    for (said, expected) in [
        (deaf(says(HIGH, 5, HIGH, NONE)), waiting),
        (deaf(says(HIGH, 5, THIRD, HIGH)), waiting),
        (says(HIGH, 5, THIRD, NONE), waiting),
        (says(HIGH, 5, HIGH, THIRD), waiting),
        (says(HIGH, 5, THIRD, THIRD), waiting),
        (says(HIGH, 5, HIGH, NONE), (HIGH, LOW)),
    ] {
        let mut speaker = lan_speaker().await;
        lan_hello(&mut speaker, said).await;
        assert_eq!(
            elected(&speaker),
            expected,
            "dr {} bdr {}",
            said.dr,
            said.bdr
        );
        let is_waiting = speaker.ifaces[0].fsm.state == InterfaceState::Waiting;
        assert_eq!(is_waiting, expected == waiting);
    }
    let mut speaker = lan_speaker().await;
    lan_hello(&mut speaker, says(THIRD, 5, THIRD, HIGH)).await;
    lan_hello(&mut speaker, says(HIGH, 5, THIRD, HIGH)).await;
    assert_eq!(elected(&speaker), (THIRD, HIGH));
}

/// A router in [`Lan`]: its interface and what the others told it.
struct Router {
    iface: Interface,
    heard: BTreeMap<Ipv4Addr, Candidate>,
    /// How often its roles changed.
    changes: usize,
}

impl Router {
    fn run(&mut self, event: InterfaceEvent) {
        let before = (self.iface.dr, self.iface.bdr);
        let others: Vec<Candidate> = self.heard.values().copied().collect();
        self.iface.handle(event, &others);
        self.changes += usize::from(before != (self.iface.dr, self.iface.bdr));
    }
}

/// Nothing but the elections of several routers that hear each other.
struct Lan(Vec<Router>);

impl Lan {
    fn new(priorities: &[u8]) -> Self {
        let routers = priorities.iter().zip(1..).map(|(priority, n)| {
            let id = Ipv4Addr::new(10, 0, 0, n);
            let mut iface = Interface::new(id, *priority, InterfaceType::Broadcast);
            iface.handle(InterfaceEvent::InterfaceUp, &[]);
            Router {
                iface,
                heard: BTreeMap::new(),
                changes: 0,
            }
        });
        Lan(routers.collect())
    }

    /// Every router sends a Hello, in `order`. All of them say what was true before the round
    /// if they send `at_once`.
    fn round(&mut self, order: &[usize], at_once: bool) {
        let say = |r: &Router| Candidate {
            router_id: r.iface.router_id,
            priority: r.iface.priority,
            declared_dr: r.iface.dr,
            declared_bdr: r.iface.bdr,
        };
        let early: Vec<Candidate> = self.0.iter().map(say).collect();
        for from in order {
            let said = if at_once {
                early[*from]
            } else {
                say(&self.0[*from])
            };
            for to in (0..self.0.len()).filter(|to| to != from) {
                let router = &mut self.0[to];
                let before = router.heard.insert(said.router_id, said);
                let names_backup = !said.declared_bdr.is_unspecified();
                let state = router.iface.state;
                let event = hello_event(state, before.as_ref(), Some(&said), names_backup);
                if let Some(event) = event {
                    router.run(event);
                }
            }
        }
    }

    /// Goes on until nobody changes a role any more, and checks that all agree then.
    fn settles(&mut self, order: &[usize], at_once: bool, case: &str) {
        let changes = |lan: &Lan| lan.0.iter().map(|r| r.changes).sum::<usize>();
        let start = changes(self);
        for _ in 0..5 {
            self.round(order, at_once);
        }
        let settled = changes(self);
        for _ in 0..5 {
            self.round(order, at_once);
        }
        assert_eq!(changes(self), settled, "it goes on changing: {case}");
        let most = 3 * self.0.len();
        assert!(
            settled - start <= most,
            "{} changes: {case}",
            settled - start
        );
        let roles: HashSet<_> = self.0.iter().map(|r| (r.iface.dr, r.iface.bdr)).collect();
        assert_eq!(roles.len(), 1, "they do not agree: {case}");
        let eligible = self.0.iter().filter(|r| r.iface.priority > 0).count();
        let (dr, bdr) = roles.into_iter().next().unwrap();
        assert_eq!(!dr.is_unspecified(), eligible > 0, "{case}");
        assert_eq!(!bdr.is_unspecified(), eligible > 1, "{case}");
        assert!(dr != bdr || eligible == 0, "{case}");
    }
}

/// All routers of a LAN agree on the designated router and the backup within a few Hellos,
/// and nobody changes a role after that: when they start together, when two parts of a LAN
/// with a designated router each are joined, and when a priority changes.
#[test]
fn elections_come_to_an_end() {
    let orders = [
        vec![0, 1, 2, 3],
        vec![3, 2, 1, 0],
        vec![2, 0, 3, 1],
        vec![1, 3, 0, 2],
    ];
    for n in 0..3_usize.pow(4) * orders.len() * 2 * 2 {
        let (n, at_once) = (n / 2, n % 2 == 1);
        let (n, was_split) = (n / 2, n % 2 == 1);
        let (n, order) = (n / orders.len(), &orders[n % orders.len()]);
        let priorities = [n % 3, n / 3 % 3, n / 9 % 3, n / 27 % 3].map(|p| p as u8);
        let case = format!("{priorities:?} {order:?} at once {at_once} split {was_split}");

        let mut lan = Lan::new(&priorities);
        if was_split {
            // Everybody is alone and elects itself, if it can.
            lan.0
                .iter_mut()
                .for_each(|r| r.run(InterfaceEvent::WaitTimer));
        } else {
            lan.round(order, at_once);
            for from in order {
                lan.0[*from].run(InterfaceEvent::WaitTimer);
                lan.round(order, at_once);
            }
        }
        lan.settles(order, at_once, &case);

        for (who, priority) in [(3, 0), (0, 9), (3, 9)] {
            lan.0[who].iface.priority = priority;
            lan.0[who].run(InterfaceEvent::NeighborChange);
            lan.settles(
                order,
                at_once,
                &format!("{case}, then {who} has {priority}"),
            );
        }
    }
}

/// A Hello that says nothing new, or comes from a router that does not hear us, is no reason
/// for an election.
#[test]
fn only_news_cause_an_election() {
    use InterfaceEvent::{BackupSeen, NeighborChange};
    use InterfaceState::{Backup, Waiting};
    let router = |priority, declared_dr, declared_bdr| Candidate {
        router_id: HIGH,
        priority,
        declared_dr,
        declared_bdr,
    };
    let other = router(1, THIRD, LOW);
    for (before, after, expected) in [
        (Some(other), Some(other), None),
        (Some(other), Some(router(1, LOW, THIRD)), None),
        (None, None, None),
        (None, Some(other), Some(NeighborChange)),
        (Some(other), None, Some(NeighborChange)),
        (
            Some(other),
            Some(router(2, THIRD, LOW)),
            Some(NeighborChange),
        ),
        (
            Some(other),
            Some(router(1, HIGH, LOW)),
            Some(NeighborChange),
        ),
        (
            Some(router(1, HIGH, LOW)),
            Some(other),
            Some(NeighborChange),
        ),
        (
            Some(other),
            Some(router(1, THIRD, HIGH)),
            Some(NeighborChange),
        ),
        (
            Some(router(1, THIRD, HIGH)),
            Some(other),
            Some(NeighborChange),
        ),
    ] {
        let event = hello_event(Backup, before.as_ref(), after.as_ref(), true);
        assert_eq!(event, expected, "{before:?} {after:?}");
    }
    let event = hello_event(Waiting, None, Some(&router(1, THIRD, HIGH)), true);
    assert_eq!(event, Some(BackupSeen));
    assert_eq!(hello_event(Waiting, None, Some(&other), true), None);
}
