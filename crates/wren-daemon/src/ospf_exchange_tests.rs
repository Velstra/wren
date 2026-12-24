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
const UPDATE: u8 = 4;

fn foreign_lsa(id: u8, seq: i32) -> Lsa {
    let mut lsa = router_lsa([9, 9, 9, id], [9, 9, 9, id], seq);
    lsa.stamp();
    lsa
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
