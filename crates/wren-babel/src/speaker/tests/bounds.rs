//! What one host on a link can make us store, send and compute. Without authentication
//! it may play any number of neighbours, so each test sends the worst input there is
//! for one table or timer and measures what comes of it.

use super::*;

/// The `i`-th of many prefixes.
fn nth(i: usize) -> Prefix {
    let addr = Ipv6Addr::new(0x2001, 0xdb8, (i >> 16) as u16, i as u16, 0, 0, 0, 0);
    Prefix::new(addr.into(), 64).unwrap()
}

/// Updates for the prefixes `range`, in packets of a size that fits a link.
fn updates(
    range: std::ops::Range<usize>,
    id: RouterId,
    interval: u16,
    metric: u16,
) -> Vec<Vec<Tlv>> {
    let update = |i| Tlv::Update {
        flags: 0,
        interval,
        seqno: 1,
        metric,
        prefix: nth(i),
        v4_via_v6: false,
    };
    let all: Vec<usize> = range.collect();
    all.chunks(50)
        .map(|c| {
            let body = c.iter().map(|i| update(*i));
            std::iter::once(Tlv::RouterId(id)).chain(body).collect()
        })
        .collect()
}

impl Bench {
    fn recv_all(&mut self, peer: u16, packets: Vec<Vec<Tlv>>) {
        for body in packets {
            self.recv_from(IFACE, peer, body);
        }
    }
}

const RETRACT_ALL: Tlv = Tlv::RetractAll {
    interval: 1600,
    seqno: 1,
};

/// A retracted route takes up room for as long as it is remembered, so it counts. One
/// neighbour that announces and retracts ever new prefixes gets no further than its own
/// limit, whatever interval it announces, and leaves the others theirs.
#[test]
fn retracted_routes_count_towards_the_limit_of_their_neighbour() {
    for interval in [1, 1600, u16::MAX] {
        let mut b = Bench::with_limits(Limits {
            routes: 4000,
            routes_per_neighbour: 1000,
            ..Limits::default()
        });
        b.link_up(IFACE, 3);
        for round in 0..6 {
            let new = round * 1000..(round + 1) * 1000;
            b.recv_all(PEER, updates(new.clone(), rid(9), interval, 0));
            b.recv(vec![RETRACT_ALL]);
            // Announcing a retracted route again is not a way around it.
            b.recv_all(PEER, updates(new, rid(9), interval, 0));
            assert!(
                b.s.table.entry_count() <= 1000,
                "{}",
                b.s.table.entry_count()
            );
        }
        b.recv_all(3, updates(50_000..51_000, rid(8), 1600, 0));
        assert_eq!(b.s.table.prefixes_of(neighbour(3)).len(), 1000);

        // It gets its room back soon, even if it had asked for half an hour.
        b.recv(vec![RETRACT_ALL]);
        b.recv_all(3, updates(50_000..51_000, rid(8), 1600, 0));
        b.run(50_000);
        b.recv_all(3, updates(50_000..51_000, rid(8), 1600, 0));
        b.run(8_000);
        assert_eq!(b.s.table.entry_count(), 1000, "interval {interval}");
    }
}

/// What we remember of lost prefixes is bounded by the same limit: a new route finds no
/// room before the retraction of the one it replaces is through.
#[test]
fn short_lived_routes_do_not_pile_up_as_retractions() {
    let mut b = Bench::with_limits(Limits {
        routes_per_neighbour: 200,
        ..Limits::default()
    });
    let mut most = 0;
    for second in 0..120 {
        let new = second * 200..(second + 1) * 200;
        b.recv_all(PEER, updates(new, rid(9), 1, 0));
        b.run(1000);
        most = most.max(b.s.retracted.len() + b.s.holds.len());
    }
    assert!((200..=800).contains(&most), "{most}");
}

/// Every originator of a prefix leaves a feasibility distance behind for three minutes.
/// A neighbour that keeps changing the originators of its routes is stopped before
/// these fill the memory, and the others are not.
#[test]
fn changing_originators_do_not_pile_up_as_sources() {
    let mut b = Bench::with_limits(Limits {
        routes_per_neighbour: 200,
        ..Limits::default()
    });
    b.link_up(IFACE, 3);
    let id = |round: u16| [9, 0, 0, 0, 0, 0, (round >> 8) as u8, round as u8];
    let mut most = 0;
    for round in 0..300 {
        b.recv_all(PEER, updates(0..200, id(round), 1600, 0));
        b.run(200);
        most = most.max(b.s.table.sources.source_count());
    }
    assert!((400..=600).contains(&most), "{most}");
    b.recv_all(3, updates(1000..1200, rid(8), 1600, 0));
    assert_eq!(b.s.table.prefixes_of(neighbour(3)).len(), 200);

    b.run(182_000);
    b.recv_all(PEER, updates(0..200, id(999), 1600, 0));
    assert_eq!(b.s.table.selected(nth(0)).unwrap().router_id, id(999));
}

/// How many packets of `outputs` go to a single neighbour.
fn unicasts(outputs: &[Output]) -> usize {
    let is_unicast = |o: &&Output| matches!(o, Output::Send { to: Some(_), .. });
    outputs.iter().filter(is_unicast).count()
}

/// A host that plays 1000 neighbours and retracts 20,000 routes would have us wait for 20
/// million acknowledgments. We wait for some and hold the other prefixes for the time.
#[test]
fn lost_routes_cost_a_bounded_number_of_acknowledgments() {
    let mut b = Bench::new();
    for peer in 100..1100 {
        b.link_up(IFACE, peer);
    }
    b.recv_all(PEER, updates(0..20_000, rid(9), 60_000, 0));
    b.run(3000);
    b.recv(vec![RETRACT_ALL]);
    let out = b.run(200);
    let held = |o: &&Output| matches!(o, Output::Unreachable(_));
    assert_eq!(out.iter().filter(held).count(), 20_000);
    assert_eq!(b.s.holds.len(), 20_000);
    assert!(b.s.holds.awaited() <= 10_000);
    // Everybody is asked at most four times, about ten prefixes.
    let sent = unicasts(&out) + unicasts(&b.run(50_000));
    assert!((3000..=4200).contains(&sent), "{sent}");
    let out = b.run(10_000);
    let gone = |o: &&Output| matches!(o, Output::Withdraw(_));
    assert_eq!(out.iter().filter(gone).count(), 20_000);
    assert_eq!(b.s.holds.len(), 0);
}

/// Routes that come and go all the time do not cause a flood of requests either, even
/// if they are acknowledged.
#[test]
fn flapping_routes_do_not_multiply_into_requests() {
    let mut b = Bench::new();
    for peer in 100..1100 {
        b.link_up(IFACE, peer);
    }
    b.run(3000);
    let mut sent = 0;
    for _ in 0..300 {
        b.recv_all(PEER, updates(0..10, rid(9), 1600, 0));
        sent += unicasts(&b.run(100));
        b.recv(vec![RETRACT_ALL]);
        sent += unicasts(&b.run(100));
    }
    assert!((1000..=25_000).contains(&sent), "{sent} in a minute");
}

/// A Hello that announces the longest interval there is.
fn lone_hello() -> Vec<Tlv> {
    vec![Tlv::Hello {
        flags: 0,
        seqno: 1,
        interval: u16::MAX,
    }]
}

/// One packet from each of a thousand addresses fills the neighbour table. It neither
/// keeps new neighbours out nor pushes out those we have, and it does not last.
#[test]
fn neighbours_that_are_never_usable_make_room() {
    let mut b = Bench::new();
    for peer in 1000..3000 {
        b.recv_from(IFACE, peer, lone_hello());
        b.recv_all(peer, updates(0..1, rid(9), 60_000, 0));
    }
    assert_eq!(b.s.neighbours.ids().count(), 1024);
    assert_eq!(b.s.table.entry_count(), 1023, "the routes go with them");
    b.link_up(IFACE, 3);
    let usable = |b: &Bench| b.s.neighbours.reachable().collect::<Vec<_>>();
    assert_eq!(usable(&b), [neighbour(PEER), neighbour(3)]);
    b.run(211_000);
    assert_eq!(usable(&b), [neighbour(PEER), neighbour(3)]);
    assert_eq!(b.s.neighbours.ids().count(), 2);
}

/// A usable neighbour keeps its place, and the BFD sessions, which follow the usable
/// ones, do not change with every packet of a stranger.
#[test]
fn strangers_do_not_disturb_usable_neighbours() {
    let mut b = Bench::with_limits(Limits {
        neighbours: 3,
        ..Limits::default()
    });
    b.link_up(IFACE, 3);
    let changes = b.s.neighbours.two_way_changes();
    for peer in 1000..3000 {
        b.recv_from(IFACE, peer, lone_hello());
    }
    assert_eq!(b.s.neighbours.two_way_changes(), changes);
    let two_way: Vec<_> = b.s.neighbours.two_way().collect();
    assert_eq!(two_way, [neighbour(PEER), neighbour(3)]);
    // When all are usable there is no room.
    b.link_up(IFACE, 4);
    b.link_up(IFACE, 5);
    assert_eq!(b.s.neighbours.cost(&neighbour(5)), METRIC_INFINITY);
    assert_eq!(b.s.neighbours.reachable().count(), 3);
}

fn ihu(rxcost: u16) -> Vec<Tlv> {
    vec![Tlv::Ihu {
        rxcost,
        interval: 60_000,
        address: Some(ll(1).into()),
    }]
}

/// An IHU is a few bytes, but if it changes the cost of the link we select again for
/// every route of the neighbour. So a link that comes and goes is used less often.
#[test]
fn an_alternating_cost_does_not_reselect_each_time() {
    for (one, other) in [(96, METRIC_INFINITY), (96, 97)] {
        let mut b = Bench::new();
        b.recv_all(PEER, updates(0..1000, rid(9), 60_000, 0));
        b.run(1000);
        b.s.reselections = 0;
        let mut links = 0;
        for _ in 0..3000 {
            b.recv(ihu(other));
            links += count_links(&b.run(10));
            b.recv(ihu(one));
            links += count_links(&b.run(10));
        }
        // At most eleven times in a minute, and each time it was lost before.
        let selected = b.s.reselections;
        assert!((5000..=22_000).contains(&selected), "{selected}");
        assert!(links <= 22, "{links}");

        // However often it was lost before, a link is given up at once.
        b.run(10_000);
        assert_eq!(b.s.neighbours.cost(&neighbour(PEER)), 96);
        b.recv(ihu(METRIC_INFINITY));
        assert_eq!(b.s.table.selected(nth(0)), None);
        b.recv(ihu(96));
        b.run(11_000);
        assert_eq!(b.s.table.selected(nth(0)).unwrap().metric, 96);
    }
}

fn count_links(outputs: &[Output]) -> usize {
    let is_link = |o: &&Output| matches!(o, Output::Link { .. });
    outputs.iter().filter(is_link).count()
}

/// When many neighbours vanish together, each prefix is looked at once per tick rather
/// than once per neighbour, and the log stays readable.
#[test]
fn many_neighbours_vanish_in_one_pass() {
    let mut b = Bench::new();
    let mut links = 0;
    for peer in 1000..1100 {
        b.link_up(IFACE, peer);
        b.recv_all(peer, updates(0..200, rid(9), 60_000, 0));
        links += count_links(&b.s.take_outputs());
    }
    assert_eq!(b.s.table.entry_count(), 20_000);
    b.hellos.retain(|(_, peer), _| *peer == PEER);
    b.s.reselections = 0;
    links += count_links(&b.run(211_000));
    assert_eq!(b.s.neighbours.ids().count(), 1);
    assert_eq!(b.s.table.entry_count(), 0);
    let selected = b.s.reselections;
    assert!((200..=1000).contains(&selected), "{selected}");
    assert!((20..=70).contains(&links), "{links} of 200");
}

/// The number of updates of `prefix` in `outputs`.
fn updates_of(prefix: Prefix, outputs: &[Output]) -> usize {
    let is_update = |t: &Tlv| matches!(t, Tlv::Update { prefix: p, .. } if *p == prefix);
    let body = |o: &Output| match o {
        Output::Send { data, .. } => Packet::decode(data).unwrap().body,
        _ => Vec::new(),
    };
    let tlvs = outputs.iter().flat_map(body);
    tlvs.filter(is_update).count()
}

/// A request for all routes is one TLV, the answer may be megabytes. Asking all the time
/// gets some at once and then one in eight seconds, besides the periodic ones.
#[test]
fn full_dumps_cannot_be_asked_for_without_end() {
    let mut b = Bench::new();
    b.s.originate(nth(7), Origin::Local, 0, b.now);
    b.run(60_000);
    let mut dumps = Vec::new();
    for _ in 0..800 {
        b.recv(vec![Tlv::RouteRequest { prefix: None }; 20]);
        dumps.extend(b.run(100));
    }
    let sent = updates_of(nth(7), &dumps);
    assert!((14..=20).contains(&sent), "{sent} in 80 seconds");
}

/// Our sequence number goes up by one per packet at most, and not with every packet. It
/// would be back where it was before others have forgotten it.
#[test]
fn seqno_requests_do_not_race_through_the_sequence_numbers() {
    let mut b = Bench::new();
    b.s.originate(nth(7), Origin::Local, 0, b.now);
    b.run(3000);
    let first = b.s.seqno();
    let request = |seqno| Tlv::SeqnoRequest {
        seqno,
        hop_count: 64,
        router_id: rid(1),
        prefix: nth(7),
    };
    for _ in 0..500 {
        let next = b.s.seqno().wrapping_add(1);
        b.recv((0..50).map(|i| request(next.wrapping_add(i))).collect());
        b.run(10);
    }
    let raised = b.s.seqno().wrapping_sub(first);
    assert!((40..=51).contains(&raised), "{raised} in 5 seconds");
}

/// An acknowledgment is sent at once, and only that: one packet for one, and nothing
/// that is waiting for its batch goes out early.
#[test]
fn acknowledgments_do_not_flush_everything() {
    let mut b = Bench::new();
    b.run(5000);
    b.s.originate(nth(7), Origin::Local, 0, b.now);
    b.recv(vec![
        Tlv::AckReq {
            nonce: 7,
            interval: 1
        };
        30
    ]);
    let out = b.s.take_outputs();
    assert_eq!((out.len(), unicasts(&out)), (1, 1));
    assert_eq!(updates_of(nth(7), &b.run(0)), 0);
    assert_eq!(updates_of(nth(7), &b.run(200)), 1);
}

/// A neighbour whose routes come and go all the time uses up its own share. When another
/// one loses a route, that is still over as soon as everybody has acknowledged it.
#[test]
fn a_flapping_neighbour_leaves_acknowledgments_for_the_others() {
    let mut b = Bench::new();
    for peer in [3, 4, 5] {
        b.link_up(IFACE, peer);
    }
    b.recv_all(3, updates(90_000..90_001, rid(8), 60_000, 0));
    b.run(1000);
    for _ in 0..20 {
        b.recv_all(PEER, updates(0..2000, rid(9), 1600, 0));
        b.run(400);
        b.recv(vec![RETRACT_ALL]);
    }
    b.recv_from(IFACE, 3, vec![RETRACT_ALL]);
    assert!(b.s.holds.is_awaited(nth(90_000)));
    assert!(!b.s.holds.is_awaited(nth(1999)));
}
