//! Flooding while databases are exchanged, for the OSPFv2 and the OSPFv3 runner.
//!
//! Both runners include this file as a child module, so every test runs once per
//! protocol: the names used here (`Ospf`, `Lsa`, `router`, …) resolve to the
//! including runner's own. [`SENT`] stands in for the socket.

use std::cell::RefCell;

use super::tests::*;
use super::*;

thread_local! {
    /// What the runner's `send` was given since it was last emptied.
    pub(super) static SENT: RefCell<Vec<(IpAddr, Vec<u8>)>> = const { RefCell::new(Vec::new()) };
}

/// The packet type, which both versions carry in the second byte.
const REQUEST: u8 = 3;
const UPDATE: u8 = 4;

/// Some routers and the packets between them.
struct Net {
    routers: Vec<Ospf>,
    /// The packets underway: from, to (both counted from 1), and the bytes.
    wire: Vec<(u8, u8, Vec<u8>)>,
    now: u64,
}

impl Net {
    /// All routers start the exchange at the same moment. `links` has the peers of each.
    async fn start(links: &[&[u8]]) -> Self {
        SENT.take();
        let mut net = Net {
            routers: Vec::new(),
            wire: Vec::new(),
            now: 100,
        };
        for (n, peers) in (1..).zip(links) {
            net.routers.push(router(n, peers).await);
            for peer in *peers {
                let peer = Ipv4Addr::new(10, 0, 0, *peer);
                net.at(n).start_dd_exchange(0, peer).await;
            }
            net.collect(n);
        }
        net
    }

    fn at(&mut self, n: u8) -> &mut Ospf {
        &mut self.routers[usize::from(n) - 1]
    }

    /// Put what router `from` has just sent on the wire.
    fn collect(&mut self, from: u8) {
        let sent = SENT.take();
        self.wire
            .extend(sent.into_iter().map(|(dst, p)| (from, router_at(dst), p)));
    }

    /// Deliver the packet at `position`, or the first one underway in that direction. A
    /// Database Description is never lost.
    async fn deliver(&mut self, position: usize, lose: bool) {
        let (from, to, _) = self.wire[position];
        let first = self.wire.iter().position(|p| (p.0, p.1) == (from, to));
        let (_, _, packet) = self.wire.remove(first.unwrap());
        if !lose || packet[1] < REQUEST {
            let now = self.now;
            self.at(to)
                .handle_packet(&raw(from, &packet), now, false)
                .await;
            // As the run loop does after every event.
            self.at(to).advance_loading().await;
            self.collect(to);
        }
    }

    /// Router `n` gets instance `seq` of the LSA `id` from elsewhere.
    async fn learn(&mut self, n: u8, id: u8, seq: i32) {
        let lsa = foreign_lsa(id, seq);
        let router = self.at(n);
        router
            .areas
            .get_mut(&BACKBONE)
            .unwrap()
            .lsdb
            .install(lsa.clone());
        router.flood_lsa(BACKBONE, &lsa).await;
        self.collect(n);
    }

    /// The retransmission timers of all routers, RxmtInterval later.
    async fn tick(&mut self) {
        self.now += RXMT_INTERVAL_SECS;
        for n in (1..).take(self.routers.len()) {
            self.at(n).retransmit_init_dds().await;
            self.at(n).retransmit_pending().await;
            self.collect(n);
        }
    }

    /// The instances of the LSAs a router holds.
    fn database(&self, n: usize) -> Vec<(LsaKey, i32)> {
        let lsdb = &self.routers[n].areas[&BACKBONE].lsdb;
        lsdb.iter().map(|l| (l.key(), l.header.ls_seq)).collect()
    }

    /// What is not as it should be once the network has settled.
    fn wrong(&self) -> Vec<String> {
        let mut wrong = Vec::new();
        for (i, router) in self.routers.iter().enumerate() {
            if self.database(i) != self.database(0) {
                wrong.push(format!("router {}: another database than router 1", i + 1));
            }
            for (peer, n) in &router.ifaces[0].neighbors {
                let (requested, pending) = (n.request_list.len(), n.retransmit_list.len());
                if n.fsm.state != NeighborState::Full || requested + pending > 0 {
                    wrong.push(format!(
                        "router {}: {peer} is {:?}, {requested} requested, {pending} not acknowledged",
                        i + 1,
                        n.fsm.state
                    ));
                }
            }
        }
        wrong
    }
}

fn foreign_lsa(id: u8, seq: i32) -> Lsa {
    let mut lsa = router_lsa([9, 9, 9, id], [9, 9, 9, id], seq);
    lsa.stamp();
    lsa
}

/// A small deterministic generator (an LCG) for numbers below `n`.
fn random(seed: &mut u64, n: usize) -> usize {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    (*seed >> 33) as usize % n
}

/// An LSA from one neighbour goes on to another that is still exchanging databases with
/// us, and is repeated until that one acknowledges it (RFC 2328 §13.3 step 1a, §13.6).
#[tokio::test]
async fn an_lsa_reaches_a_neighbour_that_still_exchanges_databases() {
    const FIRST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SECOND: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
    let updates_to = |n: u8| {
        let sent = SENT.take().into_iter();
        sent.filter(|(dst, p)| router_at(*dst) == n && p[1] == UPDATE)
            .count()
    };
    for (state, reached) in [
        (NeighborState::ExStart, 0),
        (NeighborState::Exchange, 1),
        (NeighborState::Loading, 1),
        (NeighborState::Full, 1),
    ] {
        let mut router = router(2, &[1, 3]).await;
        let neighbors = &mut router.ifaces[0].neighbors;
        neighbors.get_mut(&FIRST).unwrap().fsm.state = NeighborState::Full;
        let second = neighbors.get_mut(&SECOND).unwrap();
        second.fsm.state = state;
        if state == NeighborState::Loading {
            second.request_list = vec![foreign_lsa(8, 1).key()];
        }
        SENT.take();

        let lsa = foreign_lsa(7, 1);
        let update = LinkStateUpdate {
            lsas: vec![lsa.clone()],
        };
        router.handle_lsu(0, FIRST, update, 100).await;
        assert_eq!(updates_to(3), reached, "{state:?}: flooded");
        router.retransmit_pending().await;
        assert_eq!(updates_to(3), reached, "{state:?}: repeated");
        let ack = LinkStateAck {
            lsa_headers: vec![lsa.header],
        };
        router.handle_lsack(0, SECOND, &ack);
        router.retransmit_pending().await;
        assert_eq!(updates_to(3), 0, "{state:?}: acknowledged");

        // A redistributed route takes another way.
        let route = Redistribution::Announce(external_route());
        router.apply_redistribution(route).await;
        let sent = &router.ifaces[0].neighbors[&SECOND].retransmit_list;
        let sent = sent.keys().filter(|key| key.0 == LsType::AsExternal);
        assert_eq!(sent.count(), reached, "{state:?}: external");
    }
}

/// The last LSA we asked one neighbour for can arrive from another: the adjacency with the
/// first is Full then. Its own answer may be lost, and nothing is left to ask it for again.
#[tokio::test]
async fn an_adjacency_is_full_when_the_last_lsa_came_from_another_neighbour() {
    const FIRST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SECOND: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
    let (last, other) = (foreign_lsa(7, 1), foreign_lsa(8, 1));
    for (wanted, expected) in [
        (vec![last.key()], NeighborState::Full),
        (vec![last.key(), other.key()], NeighborState::Loading),
    ] {
        let mut router = router(2, &[1, 3]).await;
        let neighbors = &mut router.ifaces[0].neighbors;
        neighbors.get_mut(&FIRST).unwrap().fsm.state = NeighborState::Full;
        let second = neighbors.get_mut(&SECOND).unwrap();
        second.fsm.state = NeighborState::Loading;
        second.request_list = wanted;

        let update = LinkStateUpdate {
            lsas: vec![last.clone()],
        };
        router.handle_lsu(0, FIRST, update, 100).await;
        router.advance_loading().await;
        assert_eq!(router.ifaces[0].neighbors[&SECOND].fsm.state, expected);
    }
}

/// Three routers that start together, in random order and with lost packets: afterwards
/// all adjacencies are Full, and all have the newest instance of every LSA.
#[tokio::test]
async fn routers_that_start_together_end_with_the_same_database() {
    let chain: &[&[u8]] = &[&[2], &[1, 3], &[2]];
    let mesh: &[&[u8]] = &[&[2, 3], &[1, 3], &[1, 2]];
    for links in [chain, mesh] {
        for case in 0..200 {
            let mut seed = case;
            let mut net = Net::start(links).await;
            for n in 1..=3 {
                for id in 1..=3 {
                    let seq = random(&mut seed, 4) as i32;
                    if seq > 0 {
                        net.learn(n, id, seq).await;
                    }
                }
            }
            for _ in 0..40 {
                while !net.wire.is_empty() {
                    let position = random(&mut seed, net.wire.len());
                    let lose = case % 2 == 1 && random(&mut seed, 4) == 0;
                    net.deliver(position, lose).await;
                }
                if net.wrong().is_empty() {
                    break;
                }
                net.tick().await;
            }
            assert!(
                net.wrong().is_empty(),
                "{links:?}, seed {case}: {:?}",
                net.wrong()
            );
        }
    }
}

/// A withdrawn route leaves an LSA behind that is described in the next exchange. Its
/// header has to name the instance that is sent, or the neighbour asks for it for ever.
#[tokio::test]
async fn an_adjacency_forms_again_after_a_redistributed_route_was_withdrawn() {
    /// Far more than the exchange needs.
    const PACKETS: usize = 200;
    let mut net = Net::start(&[&[2], &[1]]).await;
    let route = external_route();
    let prefix = route.prefix;
    for change in [
        None,
        Some(Redistribution::Announce(route)),
        Some(Redistribution::Withdraw(prefix)),
    ] {
        net.now += RXMT_INTERVAL_SECS;
        if let Some(change) = change {
            net.at(2).apply_redistribution(change).await;
            net.collect(2);
        }
        while !net.wire.is_empty() {
            net.deliver(0, false).await;
        }
        assert!(net.wrong().is_empty(), "{:?}", net.wrong());
    }

    net.now += RXMT_INTERVAL_SECS;
    for (n, peer) in [(1, 2), (2, 1)] {
        let peer = Ipv4Addr::new(10, 0, 0, peer);
        let neighbors = &mut net.at(n).ifaces[0].neighbors;
        neighbors.get_mut(&peer).unwrap().fsm.state = NeighborState::ExStart;
        net.at(n).start_dd_exchange(0, peer).await;
        net.collect(n);
    }
    for _ in 0..PACKETS {
        if !net.wire.is_empty() {
            net.deliver(0, false).await;
        }
    }
    assert!(net.wire.is_empty(), "the exchange does not end");
    assert!(net.wrong().is_empty(), "{:?}", net.wrong());
}
