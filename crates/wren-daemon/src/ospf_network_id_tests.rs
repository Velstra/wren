//! Networks with the same address and different masks, which share a Link State ID unless
//! one of them gets another one (RFC 2328 appendix E).

use super::exchange_tests::{Link, AREA_1};
use super::tests::*;
use super::*;

const WIDE: &str = "10.0.0.0/8";
const MIDDLE: &str = "10.0.0.0/16";
const NARROW: &str = "10.0.0.0/24";

fn net(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn nets(list: &[&str]) -> Vec<Prefix> {
    let mut nets: Vec<Prefix> = list.iter().map(|n| net(n)).collect();
    nets.sort();
    nets
}

/// The networks in the LSAs of `ls_type` by `router`, each with its instance: the Link
/// State ID and the sequence number.
fn described(db: &Lsdb, ls_type: LsType, router: Ipv4Addr) -> Vec<(Prefix, (Ipv4Addr, i32))> {
    let mut found: Vec<_> = db
        .iter_type(ls_type)
        .filter(|l| l.header.advertising_router == router && l.header.ls_age < MAX_AGE)
        .map(|l| {
            let mask = match &l.body {
                LsaBody::AsExternal(body) => body.network_mask,
                LsaBody::Summary(body) => body.network_mask,
                other => panic!("{other:?}"),
            };
            let len = u32::from(mask).leading_ones() as u8;
            let id = l.header.link_state_id;
            let network = Prefix::new(id.into(), len).unwrap();
            (network, (id, l.header.ls_seq))
        })
        .collect();
    found.sort();
    found
}

fn networks(db: &Lsdb, ls_type: LsType, router: Ipv4Addr) -> Vec<Prefix> {
    let found = described(db, ls_type, router);
    found.into_iter().map(|(network, _)| network).collect()
}

async fn announce(speaker: &mut Ospf, network: Prefix) {
    let via = wren_core::NextHop::via("192.0.2.1".parse().unwrap());
    let route = wren_core::Route::new(network, wren_core::Protocol::Static, vec![via], 0);
    let announce = Redistribution::Announce(route);
    speaker.apply_redistribution(announce).await;
}

async fn withdraw(speaker: &mut Ospf, network: Prefix) {
    let withdraw = Redistribution::Withdraw(network);
    speaker.apply_redistribution(withdraw).await;
}

/// Set the networks HIGH has behind it in the NSSA of `speaker`.
fn networks_of_the_neighbour(speaker: &mut Ospf, networks: &[Prefix]) {
    let area = &mut speaker.areas.get_mut(&NSSA).unwrap().lsdb;
    let mut lsa = area
        .iter()
        .find(|l| l.header.advertising_router == HIGH)
        .unwrap()
        .clone();
    let LsaBody::Router(body) = &mut lsa.body else {
        unreachable!()
    };
    let stubs = networks.iter().map(|network| RouterLink {
        link_id: ip(&network.addr().to_string()),
        link_data: len_to_mask(network.len()),
        link_type: RouterLinkType::Stub,
        metric: 10,
    });
    body.links = body.links[..1].iter().copied().chain(stubs).collect();
    lsa.header.ls_seq += 1;
    lsa.header.length = 0;
    area.install(lsa);
}

const ORDERS: [[&str; 3]; 6] = [
    [WIDE, MIDDLE, NARROW],
    [WIDE, NARROW, MIDDLE],
    [MIDDLE, WIDE, NARROW],
    [MIDDLE, NARROW, WIDE],
    [NARROW, WIDE, MIDDLE],
    [NARROW, MIDDLE, WIDE],
];

/// Every network has an LSA, in whatever order they come, and none of them changes when
/// another network comes or goes.
#[tokio::test]
async fn each_redistributed_network_has_its_own_lsa() {
    for order in ORDERS {
        for gone in order {
            let mut speaker = beside_a_router(NSSA).await;
            attach(&mut speaker, BACKBONE, 0);
            let own = |speaker: &Ospf| {
                [
                    described(&speaker.external_lsdb, LsType::AsExternal, LOW),
                    described(&speaker.areas[&NSSA].lsdb, LsType::Nssa, LOW),
                ]
            };
            let mut before = own(&speaker);
            for (i, network) in order.iter().enumerate() {
                announce(&mut speaker, net(network)).await;
                let after = own(&speaker);
                for (before, after) in before.iter().zip(&after) {
                    let names: Vec<Prefix> = after.iter().map(|(n, _)| *n).collect();
                    assert_eq!(names, nets(&order[..=i]), "{order:?}");
                    assert!(before.iter().all(|lsa| after.contains(lsa)), "{order:?}");
                }
                before = after;
            }
            withdraw(&mut speaker, net(gone)).await;
            for (before, after) in before.iter().zip(own(&speaker)) {
                let mut expected = before.clone();
                expected.retain(|(network, _)| *network != net(gone));
                assert_eq!(after, expected, "{order:?} without {gone}");
            }
            // It returns, also right away.
            announce(&mut speaker, net(gone)).await;
            for lsas in own(&speaker) {
                let names: Vec<Prefix> = lsas.iter().map(|(n, _)| *n).collect();
                assert_eq!(names, nets(&order), "{order:?} with {gone} again");
            }
        }
    }
}

/// The router hands over the static routes of both address families.
#[tokio::test]
async fn an_ipv6_static_route_is_left_out() {
    let route = |prefix| {
        let hop = wren_core::NextHop::via("10.0.0.9".parse().unwrap());
        let route = wren_core::Route::new(net(prefix), wren_core::Protocol::Static, vec![hop], 0);
        Redistribution::Announce(route)
    };
    let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
    speaker.apply_redistribution(route("2001:db8::/48")).await;
    assert!(!speaker.is_asbr());
    speaker.apply_redistribution(route(WIDE)).await;
    let own = networks(&speaker.external_lsdb, LsType::AsExternal, LOW);
    assert_eq!(own, nets(&[WIDE]));
}

/// The same for the summaries of a border router.
#[tokio::test]
async fn each_summarized_network_has_its_own_lsa() {
    for order in ORDERS {
        let mut speaker = beside_a_router(NSSA).await;
        attach(&mut speaker, BACKBONE, 9);
        let link = net("10.1.0.0/24");
        let own = |s: &Ospf| {
            let backbone = &s.areas[&BACKBONE].lsdb;
            let mut lsas = described(backbone, LsType::SummaryNetwork, LOW);
            lsas.retain(|(network, _)| *network != link);
            lsas
        };
        let mut before = Vec::new();
        for i in 0..order.len() {
            networks_of_the_neighbour(&mut speaker, &nets(&order[..=i]));
            speaker.originate_summaries().await;
            let after = own(&speaker);
            let names: Vec<Prefix> = after.iter().map(|(n, _)| *n).collect();
            assert_eq!(names, nets(&order[..=i]), "{order:?}");
            assert!(before.iter().all(|lsa| after.contains(lsa)), "{order:?}");
            before = after;
        }
        networks_of_the_neighbour(&mut speaker, &nets(&order[1..]));
        speaker.originate_summaries().await;
        before.retain(|(network, _)| *network != net(order[0]));
        assert_eq!(own(&speaker), before, "{order:?}");
    }
}

/// The ASBR in an NSSA has an algorithm of its own for its Link State IDs. The border
/// router gives the type-5 LSAs others, unique together with what it redistributes itself.
#[tokio::test]
async fn translated_networks_have_ids_of_our_own() {
    let mut speaker = beside_a_router(NSSA).await;
    attach(&mut speaker, BACKBONE, 0);
    let own = |s: &Ospf| networks(&s.external_lsdb, LsType::AsExternal, LOW);
    let type_7 = |id: &str, len| {
        let mut lsa = external_lsa(LsType::Nssa, OPT_NP, "10.1.0.2");
        lsa.header.link_state_id = ip(id);
        let LsaBody::AsExternal(body) = &mut lsa.body else {
            unreachable!()
        };
        body.network_mask = len_to_mask(len);
        lsa
    };
    speaker.cfg.redistribute_metric = 5;
    announce(&mut speaker, net(MIDDLE)).await;
    for lsa in [type_7("10.0.0.0", 8), type_7("10.0.0.255", 24)] {
        speaker.areas.get_mut(&NSSA).unwrap().lsdb.install(lsa);
    }
    speaker.originate_summaries().await;
    assert_eq!(own(&speaker), nets(&[WIDE, MIDDLE, NARROW]));

    // The ASBR has the network too that we redistribute: one LSA for both, ours first.
    let area = &mut speaker.areas.get_mut(&NSSA).unwrap().lsdb;
    area.install(type_7("10.0.255.255", 16));
    let middle = |s: &Ospf| {
        let mut lsas = s.external_lsdb.iter_type(LsType::AsExternal);
        lsas.find_map(|l| match &l.body {
            LsaBody::AsExternal(b)
                if b.network_mask == len_to_mask(16) && l.header.ls_age < MAX_AGE =>
            {
                Some((b.metric, b.forwarding_address))
            }
            _ => None,
        })
    };
    let ours = Some((5, Ipv4Addr::UNSPECIFIED));
    for _ in 0..2 {
        speaker.originate_summaries().await;
        assert_eq!(own(&speaker), nets(&[WIDE, MIDDLE, NARROW]));
        assert_eq!(middle(&speaker), ours);
        speaker.originate_externals().await;
        assert_eq!(middle(&speaker), ours);
    }
    // Without ours, the translated one takes over at once.
    withdraw(&mut speaker, net(MIDDLE)).await;
    assert_eq!(own(&speaker), nets(&[WIDE, MIDDLE, NARROW]));
    assert_eq!(middle(&speaker), Some((20, ip("10.1.0.2"))));
}

/// The default route of an NSSA is one LSA, whether we make it up as its border router or
/// redistribute it as well.
#[tokio::test]
async fn an_nssa_has_one_default_route() {
    let mut speaker = beside_a_router(NSSA).await;
    attach(&mut speaker, BACKBONE, 0);
    speaker.cfg.nssa_default_areas.insert(NSSA);
    let own = |s: &Ospf| described(&s.areas[&NSSA].lsdb, LsType::Nssa, LOW);
    announce(&mut speaker, net("0.0.0.0/1")).await;
    announce(&mut speaker, net("0.0.0.0/0")).await;
    speaker.originate_summaries().await;
    let first = own(&speaker);
    let names: Vec<Prefix> = first.iter().map(|(n, _)| *n).collect();
    assert_eq!(names, nets(&["0.0.0.0/0", "0.0.0.0/1"]));
    assert_eq!(first[0].1 .0, Ipv4Addr::UNSPECIFIED);
    speaker.originate_externals().await;
    speaker.originate_summaries().await;
    assert_eq!(own(&speaker), first);
}

/// Whatever comes and goes, the neighbour has an LSA for each network that stays, after
/// every single packet. A host route takes the ID of another network, which has to move.
#[tokio::test]
async fn a_network_that_stays_is_never_missing_at_the_neighbour() {
    let all = nets(&[
        "0.0.0.0/0",
        "0.0.0.0/1",
        WIDE,
        MIDDLE,
        NARROW,
        "10.0.0.0/32",
        "10.0.0.255/32",
        "10.0.255.255/32",
    ]);
    let there = |link: &Link| networks(&link.sides[1].external_lsdb, LsType::AsExternal, LOW);
    let mut link = Link::new(1500, [0, 0]).await;
    assert!(link.run(5, |_| 1).await, "{}", link.describe());
    let mut announced = Vec::new();
    let mut seed = 7u64;
    for step in 0..400 {
        link.now += 2; // past MinLSArrival
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let network = all[(seed >> 33) as usize % all.len()];
        let mut stay = announced.clone();
        stay.retain(|n| *n != network);
        if stay.len() == announced.len() {
            announce(&mut link.sides[0], network).await;
            announced.push(network);
        } else {
            withdraw(&mut link.sides[0], network).await;
            announced = stay.clone();
        }
        link.collect(0);
        while !link.wire.is_empty() {
            link.step(1).await;
            let there = there(&link);
            for network in &stay {
                assert!(there.contains(network), "step {step}: {network}");
            }
        }
        link.run_spf().await;
        announced.sort();
        assert_eq!(there(&link), announced, "step {step}");
    }
}

/// After a restart the networks can come in another order, so that the neighbour's old
/// copies have the same Link State IDs for other networks. One of them is gone for good.
#[tokio::test]
async fn old_copies_from_before_a_restart_are_replaced() {
    let there = |s: &Ospf| {
        let backbone = &s.areas[&BACKBONE].lsdb;
        [
            networks(&s.external_lsdb, LsType::AsExternal, LOW),
            networks(backbone, LsType::SummaryNetwork, LOW),
        ]
    };
    for before in ORDERS {
        for after in ORDERS {
            let mut link = Link::new(1500, [0, 0]).await;
            for round in [&before[..], &after[..2]] {
                if round.len() == 2 {
                    link.restart(0).await;
                }
                // Each of them as an external network and as one of area 1.
                for network in round {
                    let speaker = &mut link.sides[0];
                    announce(speaker, net(network)).await;
                    attach(speaker, AREA_1, 0);
                    speaker.ifaces.last_mut().unwrap().mask_len = net(network).len();
                    speaker.reoriginate_and_flood().await;
                    link.collect(0);
                }
                assert!(link.run(9, |_| 1).await, "{}", link.describe());
                link.run_spf().await;
                link.now += 60;
                link.sides[0].flush_leftovers(link.now).await;
                link.collect(0);
                link.run_spf().await;
                let expected = nets(round);
                for side in &link.sides {
                    assert_eq!(
                        there(side),
                        [expected.clone(), expected.clone()],
                        "{before:?}, then {after:?}"
                    );
                }
            }
        }
    }
}

/// A neighbour that helps us through a graceful restart stops when one of our LSAs changes
/// (RFC 3623 §3.2).
#[tokio::test]
async fn a_graceful_restart_withdraws_no_summary_before_the_grace_period_is_over() {
    let mut link = Link::border_routers().await;
    link.restart(0).await;
    link.sides[0].cfg.graceful_restart = true;
    link.sides[0].cfg.grace_period = 90;
    assert_eq!(link.leftover_withdrawn_at(None).await, 100);
}
