//! The way of a change from the central task to a peer: what is sent, in which order,
//! and what a peer costs that does not take it.

use super::*;

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const TEACHER: [u8; 4] = [10, 0, 0, 7];

fn prefix(k: u32) -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | k)), 32).unwrap()
}

/// A path of [`TEACHER`] with the MED `med`.
fn path(med: u32) -> Path {
    Path {
        med,
        ..learned_path(true, TEACHER)
    }
}

/// A RIB with `count` routes, [`PACKED`] to a set of attributes.
fn full_rib(count: u32) -> BgpRib {
    let mut rib = BgpRib::new();
    for first in (0..count).step_by(PACKED as usize) {
        let path = Arc::new(path(first / PACKED));
        for k in first..count.min(first + PACKED) {
            rib.update(ip(TEACHER), prefix(k), Arc::clone(&path));
        }
    }
    rib
}

const PACKED: u32 = 10;

/// Every table the central task has, all empty but the RIB.
struct Central {
    rib: BgpRib,
    paths: AddPathState,
    evpn_rib: EvpnRib,
    advertised: Advertised,
    evpn_originated: EvpnOriginated,
}

impl Central {
    fn new(rib: BgpRib) -> Self {
        Self {
            rib,
            paths: AddPathState::default(),
            evpn_rib: EvpnRib::new(),
            advertised: Advertised::new(),
            evpn_originated: EvpnOriginated::new(),
        }
    }

    fn tables(&mut self) -> Tables<'_> {
        Tables {
            advertised: &self.advertised,
            rib: &self.rib,
            paths: &mut self.paths,
            evpn_originated: &self.evpn_originated,
            evpn_rib: &self.evpn_rib,
            flowspec: &[],
            sr_policies: &[],
            link_state: &[],
            vpnv4: vec![],
        }
    }
}

/// Read UPDATEs up to the End-of-RIB marker for IPv4 unicast.
async fn initial_table(rd: &mut PeerReader, add_path: bool) -> Vec<Update> {
    let mut updates = Vec::new();
    loop {
        let read = rd.next(true, AddPath::ipv4(add_path));
        match timeout(Duration::from_secs(5), read).await.unwrap() {
            Ok(Message::Update(u)) if u.end_of_rib() == Some((AFI_IPV4, SAFI_UNICAST)) => {
                return updates;
            }
            Ok(Message::Update(u)) => updates.push(u),
            Ok(Message::Keepalive) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn routes_with_the_same_attributes_leave_in_one_update() {
    let (mut rd, _rx, session, _) = established_session().await;
    let count = 20_000;
    Central::new(full_rib(count)).tables().offer_all(&session);
    session.routes.wake();
    let updates = initial_table(&mut rd, false).await;
    let routes: BTreeSet<Prefix> = updates.iter().flat_map(|u| u.nlri.clone()).collect();
    assert_eq!(routes.len(), count as usize);
    // The table has no order, so attributes that are used in two portions take two
    // UPDATEs: more than the 2000 there would be at best, and far fewer than 20,000.
    assert!(updates.len() < count as usize / 2, "{}", updates.len());
}

#[tokio::test]
async fn the_routes_of_one_event_are_announced_together() {
    let (mut rd, _rx, session, _) = established_session().await;
    let sessions = Sessions::from([(PEER, session)]);
    let mut rib = BgpRib::new();
    let shared = Arc::new(path(1));
    for k in 0..100 {
        let ev = rib.update(ip(TEACHER), prefix(k), Arc::clone(&shared));
        propagate(&ev.unwrap(), &sessions, &Advertised::new());
        tokio::task::yield_now().await;
    }
    sessions[&PEER].routes.wake();
    assert_eq!(next_update(&mut rd).await.unwrap().nlri.len(), 100);
}

#[tokio::test]
async fn the_end_of_rib_comes_while_changes_keep_coming() {
    // RFC 4724 §2: the marker says the initial table is complete. A restarting peer
    // waits for it, so routes that change all the time must not hold it back.
    let (mut rd, _rx, session, _) = established_session().await;
    let count = 10_000;
    Central::new(full_rib(count)).tables().offer_all(&session);
    session.routes.wake();
    let churn = tokio::spawn(async move {
        let mut round = 0;
        loop {
            round += 1;
            let route = UnicastRoute::Learned(Arc::new(path(round)));
            change(&session, |lanes| {
                for k in 0..200 {
                    // Routes of the initial table, and new ones.
                    let known = UnicastNlri::from(prefix(k));
                    let new = UnicastNlri::from(prefix(count + round * 200 + k));
                    lanes.ipv4.put(known, Some(route.clone()));
                    lanes.ipv4.put(new, Some(route.clone()));
                }
            });
            sleep(Duration::from_micros(200)).await;
        }
    });
    let updates = initial_table(&mut rd, false).await;
    assert!(!churn.is_finished());
    churn.abort();
    let routes: BTreeSet<Prefix> = updates.iter().flat_map(|u| u.nlri.clone()).collect();
    assert!((0..count).all(|k| routes.contains(&prefix(k))), "complete");
    // Nothing that came later was put in front of it.
    assert_eq!(routes.len(), count as usize);
}

#[tokio::test]
async fn every_path_of_an_add_path_peer_precedes_the_end_of_rib() {
    let peer = PeerInfo {
        add_path: true,
        ..test_peer(PEER)
    };
    let caps = vec![Capability::AddPath(vec![(
        AFI_IPV4,
        SAFI_UNICAST,
        ADD_PATH_BOTH,
    )])];
    let (mut rd, _rx, session, _, _) =
        established_session_with(test_local(), peer, test_peer_open(caps)).await;
    assert!(session.add_path);
    let mut central = Central::new(full_rib(3000));
    for k in 0..3000 {
        let second = learned_path(true, [10, 0, 0, 8]);
        central.rib.update(ip([10, 0, 0, 8]), prefix(k), second);
    }
    // One of them is ours as well: it has the identifier 0.
    let ours = Arc::new(plain_route(prefix(0)));
    central.advertised.insert(prefix(0), ours);
    central.tables().offer_all(&session);
    session.routes.wake();
    let mut paths = BTreeSet::new();
    for u in initial_table(&mut rd, true).await {
        paths.extend(u.nlri.into_iter().zip(u.nlri_path_ids));
    }
    assert_eq!(paths.len(), 6001);
    assert!(paths.contains(&(prefix(0), 0)));
}

#[tokio::test]
async fn a_refresh_sends_the_family_it_asks_for_again() {
    let peer = PeerInfo {
        evpn: true,
        rr_client: true,
        ..test_peer(PEER)
    };
    let caps = vec![Capability::Multiprotocol {
        afi: AFI_L2VPN,
        safi: SAFI_EVPN,
    }];
    let (mut rd, mut wr, mut rx, session, _, _) =
        quiet_established_session(test_local(), peer, test_peer_open(caps)).await;
    let mut central = Central::new(full_rib(1));
    let mac = EvpnNlri::Imet {
        rd: vpn_advert().nlri.rd,
        eth_tag: 0,
        orig_ip: ip(TEACHER),
    };
    let learned = learned_path(false, TEACHER);
    central.evpn_rib.update(ip(TEACHER), mac.clone(), learned);
    central.tables().offer_all(&session);
    session.routes.wake();
    let initial = initial_table(&mut rd, false).await;
    assert_eq!(initial[0].nlri, [prefix(0)]);
    // The other markers and the EVPN route.
    for _ in 0..3 {
        next_update(&mut rd).await.unwrap();
    }
    for (afi, safi) in [(AFI_L2VPN, SAFI_EVPN), (AFI_IPV4, SAFI_UNICAST)] {
        peer_send(&mut wr, &Message::RouteRefresh { afi, safi }).await;
        let Some(PeerMsg::RefreshRequest { afi, safi, .. }) = rx.recv().await else {
            panic!("expected the request");
        };
        central.tables().offer_family(&session, afi, safi);
        session.routes.wake();
        let update = next_update(&mut rd).await.unwrap();
        assert_eq!(mp_reach_evpn(&update).is_some(), afi == AFI_L2VPN);
        assert_eq!(!update.nlri.is_empty(), afi == AFI_IPV4);
        assert_eq!(update.end_of_rib(), None);
    }
}

#[tokio::test]
async fn a_default_route_goes_to_the_peer_it_is_configured_for() {
    let default: Prefix = "0.0.0.0/0".parse().unwrap();
    let ours = |route: &Option<UnicastRoute>| matches!(route, Some(UnicastRoute::Originated(_)));
    let with_default = SessionHandle {
        default_route: Some(Arc::new(plain_route(default))),
        ..idle_session().0
    };
    let (a, b) = (ip([10, 0, 0, 1]), ip([10, 0, 0, 2]));
    let sessions = Sessions::from([(a, with_default), (b, idle_session().0)]);
    let mut central = Central::new(BgpRib::new());
    for session in sessions.values() {
        central.tables().offer_all(session);
    }
    assert!(ours(&waiting(&sessions[&a])[0].1));
    assert!(waiting(&sessions[&b]).is_empty());
    // A learned default route comes and goes. The first peer keeps ours throughout.
    let update = central.rib.update(ip(TEACHER), default, path(0));
    let withdraw = central.rib.withdraw(ip(TEACHER), default);
    for (ev, learned) in [(update, true), (withdraw, false)] {
        propagate(&ev.unwrap(), &sessions, &central.advertised);
        assert!(ours(&waiting(&sessions[&a])[0].1));
        let told = &waiting(&sessions[&b])[0].1;
        assert_eq!((told.is_some(), ours(told)), (learned, false));
    }
}

#[tokio::test]
async fn a_route_whose_attributes_outgrow_a_message_is_withdrawn() {
    // RFC 4271 §9.2: a route that does not fit a message is not advertised. The peer
    // must not keep the version it has.
    let (mut rd, _rx, session, _) = established_session().await;
    let nlri = UnicastNlri::from(prefix(1));
    let huge = Path {
        communities: (0..1020).collect(),
        ..path(0)
    };
    let offer = |path| {
        let route = UnicastRoute::Learned(Arc::new(path));
        change(&session, |lanes| lanes.ipv4.put(nlri, Some(route)));
    };
    offer(path(0));
    assert_eq!(next_update(&mut rd).await.unwrap().nlri, [prefix(1)]);
    offer(huge);
    assert_eq!(next_update(&mut rd).await.unwrap().withdrawn, [prefix(1)]);
    offer(path(1));
    assert_eq!(next_update(&mut rd).await.unwrap().nlri, [prefix(1)]);
}

#[tokio::test]
async fn a_stalled_peer_costs_one_entry_per_route_and_holds_up_nobody() {
    // Two peers, one of which stops reading. The whole table changes again and again:
    // the other peer gets it, the central task never waits, and the stalled peer's
    // changes do not add up. It is given up after the hold time (3 s), not before.
    let (_stalled_rd, mut stalled_rx, stalled, _) = established_session().await;
    let (mut rd, _rx, fast, _) = established_session().await;
    let (stalled_addr, fast_addr) = (ip([10, 0, 0, 1]), ip([10, 0, 0, 2]));
    let outbox = Arc::clone(&stalled.routes);
    let sessions = Sessions::from([(stalled_addr, stalled), (fast_addr, fast)]);
    let start = Instant::now();
    let reader = tokio::spawn(async move {
        // Until every route has its last MED.
        let mut meds: HashMap<Prefix, u32> = HashMap::new();
        let mut done = 0;
        while done < COUNT {
            let u = next_update(&mut rd).await.unwrap();
            let med = u.attributes.iter().find_map(|a| match a {
                PathAttribute::MultiExitDisc(med) => Some(*med),
                _ => None,
            });
            for p in u.nlri {
                if meds.insert(p, med.unwrap()) != Some(ROUNDS) && med == Some(ROUNDS) {
                    done += 1;
                }
            }
        }
    });
    const COUNT: u32 = 5000;
    const ROUNDS: u32 = 10;
    let (mut rib, none) = (BgpRib::new(), Advertised::new());
    let mut slowest = Duration::ZERO;
    for round in 1..=ROUNDS {
        let path = Arc::new(path(round));
        for first in (0..COUNT).step_by(100) {
            let event = Instant::now();
            for k in first..first + 100 {
                if let Some(ev) = rib.update(ip(TEACHER), prefix(k), Arc::clone(&path)) {
                    propagate(&ev, &sessions, &none);
                }
            }
            sessions.values().for_each(|s| s.routes.wake());
            slowest = slowest.max(event.elapsed());
            tokio::task::yield_now().await;
        }
    }
    let waiting = outbox.take(|lanes| lanes.ipv4.len());
    assert!(waiting <= COUNT as usize, "{waiting} entries");
    assert!(waiting > COUNT as usize / 2, "it is stalled: {waiting}");
    reader.await.unwrap();
    // Waiting for the stalled peer would have taken the hold time.
    assert!(slowest < Duration::from_secs(1), "{slowest:?}");
    assert!(stalled_rx.try_recv().is_err(), "not given up yet");
    let down = timeout(Duration::from_secs(5), stalled_rx.recv()).await;
    assert!(matches!(down, Ok(Some(PeerMsg::Down { .. }))));
    assert!(
        start.elapsed() > Duration::from_secs(3),
        "within the hold time"
    );
}
