//! The election on a LAN when a neighbour takes a role or gives it up (RFC 2328 §9.2, §10.5).

use super::exchange_tests::SENT;
use super::tests::speaker;
use super::*;

/// Router `n` of the LAN by its Router ID, 0 for nobody.
fn id(n: u8) -> Ipv4Addr {
    match n {
        0 => Ipv4Addr::UNSPECIFIED,
        n => Ipv4Addr::new(10, 0, 0, n),
    }
}

/// And by its address there.
fn address(n: u8) -> Ipv4Addr {
    match n {
        0 => Ipv4Addr::UNSPECIFIED,
        n => Ipv4Addr::new(192, 0, 2, n),
    }
}

/// A Hello of router `from` with the designated router and the backup it names.
#[derive(Clone, Copy, Debug)]
struct Said {
    from: u8,
    priority: u8,
    dr: u8,
    bdr: u8,
}

fn says(from: u8, priority: u8, dr: u8, bdr: u8) -> Said {
    Said {
        from,
        priority,
        dr,
        bdr,
    }
}

/// Router `n`, in Waiting state.
async fn router(n: u8) -> Ospf {
    let mut router = speaker(id(n), InterfaceType::Broadcast, &[]).await;
    let iface = &mut router.ifaces[0];
    iface.addr = address(n);
    iface.fsm.handle(InterfaceEvent::InterfaceUp, &[]);
    iface.wait_deadline = Some(40);
    router
}

async fn hello(router: &mut Ospf, said: Said, hears: &[Ipv4Addr], now: u64) {
    let packet = Hello {
        network_mask: len_to_mask(24),
        hello_interval: 10,
        options: OPT_E,
        router_priority: said.priority,
        dead_interval: 40,
        designated_router: address(said.dr),
        backup_designated_router: address(said.bdr),
        neighbors: hears.to_vec(),
    };
    let src = address(said.from);
    router
        .handle_hello(0, src, id(said.from), src, &packet, now)
        .await;
}

/// Router 1 gets a Hello from a router that hears it.
async fn hear(router: &mut Ospf, said: Said) {
    hello(router, said, &[id(1)], 1).await;
}

/// The designated router and the backup, by number.
fn elected(router: &Ospf) -> (u8, u8) {
    let fsm = &router.ifaces[0].fsm;
    (fsm.dr.octets()[3], fsm.bdr.octets()[3])
}

/// The Router-LSA of router 1 in its database.
fn router_lsa(router: &Ospf) -> &Lsa {
    let key = (LsType::Router, id(1), id(1));
    router.areas[&BACKBONE].lsdb.get(&key).unwrap()
}

/// The designated router that the link in this Router-LSA leads to.
fn transit(router: &Ospf) -> Option<u8> {
    let LsaBody::Router(body) = &router_lsa(router).body else {
        unreachable!()
    };
    let mut links = body.links.iter();
    let link = links.find(|l| l.link_type == RouterLinkType::Transit)?;
    Some(link.link_id.octets()[3])
}

/// Router 1 on a LAN with the designated router 3 and its backup 2, Full with both.
async fn settled() -> Ospf {
    let mut router = router(1).await;
    for from in [2, 3, 2, 3] {
        hear(&mut router, says(from, 5, 3, 2)).await;
    }
    router.fire_wait_timers(40).await;
    // Whatever the first Hellos led to: the roles that the LAN has.
    router.ifaces[0].fsm.dr = id(3);
    router.ifaces[0].fsm.bdr = id(2);
    router.ifaces[0].fsm.state = InterfaceState::DrOther;
    for neighbor in router.ifaces[0].neighbors.values_mut() {
        neighbor.fsm.state = NeighborState::Full;
    }
    router.reoriginate_and_flood().await;
    assert_eq!(transit(&router), Some(3));
    SENT.take();
    router
}

/// As after a LAN that was split: the better one of two designated routers keeps the role.
#[tokio::test]
async fn a_neighbour_that_takes_the_role_is_noticed() {
    let mut router = settled().await;
    hear(&mut router, says(2, 9, 2, 0)).await;
    assert_eq!(elected(&router).0, 2);
    assert_eq!(transit(&router), Some(2), "our LSA follows");
    hear(&mut router, says(3, 5, 2, 3)).await;
    assert_eq!(elected(&router), (2, 3));
}

/// A designated router that resigns and stays up. The link in our Router-LSA has to lead
/// to its successor, or every route over the LAN is lost.
#[tokio::test]
async fn a_neighbour_that_gives_up_the_role_is_noticed() {
    let mut router = settled().await;
    hear(&mut router, says(3, 0, 2, 0)).await;
    hear(&mut router, says(2, 5, 2, 1)).await;
    assert_eq!(elected(&router), (2, 1));
    assert_eq!(transit(&router), Some(2), "our LSA follows");
}

/// A backup keeps its role when a better router appears, so only its own Hello tells who it
/// is. We need an adjacency with it, and it with us.
#[tokio::test]
async fn a_neighbour_that_becomes_or_stops_being_the_backup_is_noticed() {
    let mut router = router(1).await;
    for (from, priority) in [(2, 5), (3, 9), (4, 6)] {
        hear(&mut router, says(from, priority, 0, 0)).await;
    }
    router.fire_wait_timers(40).await;
    hear(&mut router, says(3, 9, 3, 0)).await;
    assert_eq!(elected(&router), (3, 4));

    hear(&mut router, says(2, 5, 3, 2)).await;
    assert_eq!(elected(&router), (3, 2));
    let backup = &router.ifaces[0].neighbors[&address(2)];
    assert_eq!(backup.fsm.state, NeighborState::ExStart);

    hear(&mut router, says(2, 5, 3, 0)).await;
    assert_eq!(elected(&router), (3, 4));
}

#[tokio::test]
async fn a_changed_priority_is_noticed() {
    let mut router = settled().await;
    // Both declare themselves, and router 3 has the higher Router ID.
    hear(&mut router, says(2, 5, 2, 0)).await;
    assert_eq!(elected(&router).0, 3);
    hear(&mut router, says(2, 6, 2, 0)).await;
    assert_eq!(elected(&router).0, 2);
}

/// Two routers that did not hear each other for longer than the dead interval are both
/// designated router. They agree again after some Hellos, whoever speaks first.
#[tokio::test]
async fn two_designated_routers_agree_after_an_outage() {
    for order in 0..64_u32 {
        let mut routers = [router(1).await, router(2).await];
        for router in &mut routers {
            router.fire_wait_timers(40).await;
            assert_eq!(router.ifaces[0].fsm.state, InterfaceState::Dr);
        }
        let turns = (0..6).map(|turn| (order >> turn & 1) as usize);
        for from in turns.chain([0, 1, 0, 1, 0, 1]) {
            let (dr, bdr) = elected(&routers[from]);
            let said = says(from as u8 + 1, 1, dr, bdr);
            let neighbors = routers[from].ifaces[0].neighbors.values();
            let hears: Vec<_> = neighbors.map(|n| n.fsm.router_id).collect();
            hello(&mut routers[1 - from], said, &hears, 41).await;
        }
        let roles = routers.each_ref().map(elected);
        assert_eq!(roles, [(2, 1); 2], "order {order:06b}");
    }
}

#[tokio::test]
async fn a_hello_without_news_sets_nothing_off() {
    let mut router = settled().await;
    let before = router_lsa(&router).clone();
    for _ in 0..3 {
        // The names of other routers are no claim of the sender.
        for said in [says(2, 5, 3, 2), says(3, 5, 3, 2), says(3, 5, 3, 0)] {
            hear(&mut router, said).await;
        }
    }
    assert_eq!(elected(&router), (3, 2));
    assert_eq!(*router_lsa(&router), before);
    assert!(SENT.take().is_empty());
}

#[tokio::test]
async fn nobody_is_elected_before_the_end_of_the_wait() {
    let mut router = router(1).await;
    for (from, priority) in [(2, 5), (3, 5), (2, 9), (3, 0)] {
        hear(&mut router, says(from, priority, 0, 0)).await;
        assert_eq!(router.ifaces[0].fsm.state, InterfaceState::Waiting);
        assert_eq!(elected(&router), (0, 0));
    }
    router.fire_wait_timers(40).await;
    assert_eq!(elected(&router).0, 2);
}

/// A Grace-LSA of router `of` that arrives from router `from`.
async fn grace_lsa(router: &mut Ospf, from: u8, of: u8, age: u16) {
    announce(router, from, of, age, 60, 1).await;
}

async fn announce(router: &mut Ospf, from: u8, of: u8, age: u16, grace_period: u32, now: u64) {
    let grace = wren_ospf::grace::GraceLsa {
        grace_period,
        reason: wren_ospf::grace::RestartReason::SoftwareRestart,
        interface_address: address(of),
    };
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: age,
            ls_type: LsType::OpaqueLink,
            link_state_id: Ipv4Addr::new(wren_ospf::grace::OPAQUE_TYPE_GRACE, 0, 0, 0),
            ..router.self_header(LsType::OpaqueLink, id(of), OPT_E)
        },
        body: LsaBody::Opaque(OpaqueLsa {
            data: grace.encode(),
        }),
    };
    lsa.header.advertising_router = id(of);
    let update = LinkStateUpdate { lsas: vec![lsa] };
    router.handle_lsu(0, address(from), update, now).await;
}

/// The first Hello of a designated router that restarts gracefully lists nobody. It keeps
/// the role until it is back, and our LSAs stay: a changed one would also end the help of
/// the other routers (RFC 3623 §3.2).
#[tokio::test]
async fn an_announced_restart_changes_nothing() {
    let mut router = settled().await;
    let before = router_lsa(&router).clone();
    grace_lsa(&mut router, 3, 3, 1).await;
    SENT.take();
    hello(&mut router, says(3, 5, 0, 0), &[], 1).await;
    assert_eq!(elected(&router), (3, 2));
    // It hears us again, and does not know its role yet.
    for dr in [0, 3] {
        hear(&mut router, says(3, 5, dr, 0)).await;
        assert_eq!(elected(&router), (3, 2));
    }
    assert_eq!(*router_lsa(&router), before);
    let sent = SENT.take();
    assert!(sent.iter().all(|(_, packet)| packet[1] == 2), "no LSA");
}

/// Without a Grace-LSA of its own the router may have lost everything: the others go on
/// without it at once.
#[tokio::test]
async fn a_restart_that_was_not_announced_costs_the_role() {
    // None at all, that of another router, and one that is over.
    for (of, age) in [(0, 1), (2, 1), (3, MAX_AGE)] {
        let mut router = settled().await;
        if of > 0 {
            grace_lsa(&mut router, 3, 3, if of == 3 { 1 } else { MAX_AGE }).await;
            grace_lsa(&mut router, 3, of, age).await;
        }
        hello(&mut router, says(3, 5, 0, 0), &[], 1).await;
        assert_eq!(elected(&router).0, 2, "Grace-LSA of {of}, age {age}");
        assert_eq!(transit(&router), Some(2));
    }
}

/// A router that announces a restart and never hears us again keeps the role for the time it
/// asked for, but not for more than two minutes, however often it announces it.
#[tokio::test]
async fn an_announced_restart_does_not_last_for_ever() {
    for (grace_period, end) in [(60, 61), (u32::MAX, 121)] {
        let mut router = settled().await;
        for now in 1..end {
            if now % 10 == 1 {
                announce(&mut router, 3, 3, 1, grace_period, now).await;
                hello(&mut router, says(3, 5, 0, 0), &[], now).await;
                hello(&mut router, says(2, 5, 3, 2), &[id(1)], now).await;
            }
            router.age_neighbors(now).await;
            assert_eq!(elected(&router), (3, 2), "{grace_period} s, after {now} s");
        }
        router.age_neighbors(end).await;
        assert_eq!(elected(&router).0, 2, "{grace_period} s");
        assert_eq!(transit(&router), Some(2));
    }
}

/// It withdraws the announcement, or is silent for the dead interval.
#[tokio::test]
async fn an_announced_restart_can_end_early() {
    for (withdrawn, end) in [(true, 6), (false, 41)] {
        let mut router = settled().await;
        announce(&mut router, 3, 3, 1, 120, 1).await;
        hello(&mut router, says(3, 5, 0, 0), &[], 1).await;
        if withdrawn {
            announce(&mut router, 3, 3, MAX_AGE, 120, 5).await;
        }
        hello(&mut router, says(2, 5, 3, 2), &[id(1)], 5).await;
        router.age_neighbors(end).await;
        assert_eq!(elected(&router).0, 2, "withdrawn: {withdrawn}");
        assert_eq!(transit(&router), Some(2));
    }
}

/// Once it is over, a later restart is one that was not announced.
#[tokio::test]
async fn an_old_announcement_counts_for_nothing() {
    let mut router = settled().await;
    announce(&mut router, 3, 3, 1, 60, 1).await;
    for said in [says(2, 5, 3, 2), says(3, 5, 3, 0)] {
        hello(&mut router, said, &[id(1)], 60).await;
    }
    router.age_neighbors(61).await;
    let state = router.ifaces[0].neighbors[&address(3)].fsm.state;
    assert_eq!(state, NeighborState::Full, "it did not restart at all");
    hello(&mut router, says(3, 5, 3, 0), &[id(1)], 70).await;
    hello(&mut router, says(3, 5, 0, 0), &[], 80).await;
    assert_eq!(elected(&router).0, 2);
}

/// The designated router restarts, and its Hello lists us before it knows any role. While it
/// names nobody it keeps the one it had, whether or not we help it (RFC 3623 §3).
#[tokio::test]
async fn a_restarting_designated_router_keeps_its_role_until_it_decides() {
    // It takes the role back, or another router has it then.
    for (then, expected) in [(says(3, 5, 3, 2), (3, 2)), (says(3, 5, 2, 3), (2, 3))] {
        let mut router = settled().await;
        let helper = GrHelper {
            deadline: 120,
            seen_at_entry: 1,
        };
        router.helping.insert(id(3), helper);
        for now in [2, 12] {
            hello(&mut router, says(3, 5, 0, 0), &[id(1)], now).await;
            assert_eq!(elected(&router), (3, 2));
            assert_eq!(transit(&router), Some(3));
            router.age_neighbors(now).await;
        }
        assert!(router.helping.is_empty());
        let backup = says(2, 5, then.dr, then.bdr);
        for said in [then, backup] {
            hello(&mut router, said, &[id(1)], 22).await;
        }
        assert_eq!(elected(&router), expected);
    }
}
