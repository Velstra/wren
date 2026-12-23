//! What a peer holds from us must follow what we may export to it: every way a route
//! stops being exportable, in every address family, has to end in a withdrawal.

use super::*;
use wren_bgp::evpn::EvpnKey;

const PEER: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Another peer, which the learned routes come from.
const TEACHER: [u8; 4] = [10, 0, 0, 7];

fn pfx(s: &str) -> Prefix {
    s.parse().unwrap()
}

/// [`test_local`] with an IPv6 next hop, so IPv6 routes can be announced.
fn dual_stack_local() -> Local {
    Local {
        next_hop6: Some("2001:db8::1".parse().unwrap()),
        ..test_local()
    }
}

fn ebgp_peer() -> PeerInfo {
    PeerInfo {
        peer_type: PeerType::Ebgp,
        ..test_peer(PEER)
    }
}

/// A path learned from [`TEACHER`] over eBGP, exportable to every peer, with a next hop
/// of the family of `prefix`.
fn exportable(prefix: &Prefix) -> Path {
    let mut path = learned_path(true, TEACHER);
    if !prefix.is_ipv4() {
        path.next_hop = "2001:db8::7".parse().unwrap();
    }
    path
}

/// What happens to the best path of a route.
type Change = fn(&mut Path);

/// An Established session under test and what its peer holds.
struct Rig {
    rd: PeerReader,
    rx: mpsc::Receiver<PeerMsg>,
    session: SessionHandle,
    /// The End-of-RIB marker that comes last.
    last: (u16, u8),
    /// The unicast routes the peer holds, as `(prefix, Path Identifier)`.
    routes: BTreeSet<(Prefix, u32)>,
    evpn: BTreeSet<EvpnKey>,
    vpn: BTreeSet<VpnKey>,
}

impl Rig {
    async fn new(local: Local, peer: PeerInfo, caps: Vec<Capability>) -> Self {
        let last = match (peer.vpnv4, peer.evpn) {
            (true, _) => (AFI_IPV4, SAFI_MPLS_VPN),
            (_, true) => (AFI_L2VPN, SAFI_EVPN),
            _ => (AFI_IPV6, SAFI_UNICAST),
        };
        let (rd, rx, session, _, _) =
            established_session_with(local, peer, test_peer_open(caps)).await;
        Self {
            rd,
            rx,
            session,
            last,
            routes: BTreeSet::new(),
            evpn: BTreeSet::new(),
            vpn: BTreeSet::new(),
        }
    }

    /// Make `changes` for the session and apply every UPDATE it sends for them to what
    /// the peer holds. Returns how many routes were withdrawn; withdrawing one the peer
    /// does not hold fails the test.
    async fn run(&mut self, changes: impl FnOnce(&mut Lanes)) -> usize {
        // The End-of-RIB comes after everything the changes caused.
        change(&self.session, |lanes| {
            changes(lanes);
            end_of_rib(lanes);
        });
        let mut withdrawn = 0;
        loop {
            let read = self.rd.next(true, AddPath::ipv4(self.session.add_path));
            let msg = timeout(Duration::from_secs(5), read).await;
            let u = match msg.expect("a message arrives").unwrap() {
                Message::Keepalive => continue,
                Message::Update(u) => u,
                other => panic!("unexpected {other:?}"),
            };
            if let Some(marker) = u.end_of_rib() {
                if marker == self.last {
                    return withdrawn;
                }
                continue;
            }
            withdrawn += self.apply(&u);
        }
    }

    fn apply(&mut self, u: &Update) -> usize {
        let mut withdrawn = 0;
        let id = |ids: &[u32], i: usize| ids.get(i).copied().unwrap_or(0);
        for (i, p) in u.withdrawn.iter().enumerate() {
            let key = (*p, id(&u.withdrawn_path_ids, i));
            assert!(self.routes.remove(&key), "{key:?} was not held");
            withdrawn += 1;
        }
        for (id, p) in mp_unreach_unicast(u) {
            assert!(self.routes.remove(&(*p, id)), "{p} {id} was not held");
            withdrawn += 1;
        }
        for n in mp_unreach_evpn(u) {
            assert!(self.evpn.remove(&n.key()), "{n:?} was not held");
            withdrawn += 1;
        }
        for n in mp_unreach_vpn(u) {
            assert!(self.vpn.remove(&n.key()), "{n:?} was not held");
            withdrawn += 1;
        }
        for (i, p) in u.nlri.iter().enumerate() {
            self.routes.insert((*p, id(&u.nlri_path_ids, i)));
        }
        for (_, nlri, _) in mp_reach_unicast(u) {
            self.routes.extend(nlri.map(|(id, p)| (*p, id)));
        }
        if let Some((_, nlri)) = mp_reach_evpn(u) {
            self.evpn.extend(nlri.iter().map(|n| n.key()));
        }
        if let Some((_, nlri)) = mp_reach_vpn(u) {
            self.vpn.extend(nlri.iter().map(|n| n.key()));
        }
        withdrawn
    }

    /// The best path of `prefix` is now `path`.
    async fn learn(&mut self, prefix: Prefix, path: Option<Path>) -> usize {
        let route = path.map(|path| UnicastRoute::Learned(Arc::new(path)));
        self.run(|lanes| {
            let nlri = UnicastNlri::from(prefix);
            lanes.unicast(&nlri).put(nlri, route);
        })
        .await
    }

    async fn originate(&mut self, routes: Vec<OriginRoute>) -> usize {
        self.run(|lanes| originate(lanes, routes)).await
    }
}

/// A filter that rejects routes with a MED of 100 or more.
fn reject_high_med() -> Filter {
    use wren_filter::{Action, Match, Modify, Rule};
    Filter {
        rules: vec![Rule {
            matcher: Match {
                metric_ge: Some(100),
                ..Match::any()
            },
            modify: Modify::default(),
            action: Action::Reject,
        }],
        default: Action::Accept,
    }
}

fn with_export(local: Local, filter: Filter) -> Local {
    Local {
        exports: HashMap::from([(PEER, filter)]),
        ..local
    }
}

/// Change the best path of a route the peer holds to one it must not get, for every
/// reason there is: the peer is sent exactly one withdrawal, and gets the route back
/// once it is exportable again.
#[tokio::test]
async fn a_learned_route_that_stops_being_exportable_is_withdrawn() {
    let from_the_peer: Change = |p| p.peer_addr = PEER;
    let from_ibgp: Change = |p| p.from_ebgp = false;
    let otc: Change = |p| p.otc = Some(64500);
    let customer = PeerInfo {
        role: Some(BgpRole::Customer),
        ..ebgp_peer()
    };
    let cases: Vec<(&str, PeerInfo, Local, Change)> = vec![
        ("NO_EXPORT", ebgp_peer(), dual_stack_local(), |p| {
            p.communities = vec![NO_EXPORT]
        }),
        ("NO_ADVERTISE", test_peer(PEER), dual_stack_local(), |p| {
            p.communities = vec![NO_ADVERTISE]
        }),
        (
            "the best path is now the peer's own",
            ebgp_peer(),
            dual_stack_local(),
            from_the_peer,
        ),
        (
            "the best path is now an iBGP one",
            test_peer(PEER),
            dual_stack_local(),
            from_ibgp,
        ),
        ("OTC toward a provider", customer, dual_stack_local(), otc),
        (
            "the export filter rejects it",
            ebgp_peer(),
            with_export(dual_stack_local(), reject_high_med()),
            |p| p.med = 100,
        ),
        (
            "a next hop of the other family toward iBGP",
            test_peer(PEER),
            dual_stack_local(),
            |p| {
                p.next_hop = match p.next_hop {
                    IpAddr::V4(_) => "2001:db8::7".parse().unwrap(),
                    IpAddr::V6(_) => ip(TEACHER),
                }
            },
        ),
    ];
    for (why, peer, local, change) in cases {
        let mut rig = Rig::new(local, peer, vec![]).await;
        for prefix in [pfx("10.1.0.0/16"), pfx("2001:db8:1::/48")] {
            let mut refused = exportable(&prefix);
            change(&mut refused);
            for round in 0..2 {
                assert_eq!(
                    rig.learn(prefix, Some(exportable(&prefix))).await,
                    0,
                    "{why}"
                );
                assert!(rig.routes.contains(&(prefix, 0)), "{why}: {prefix} held");
                let withdrawn = rig.learn(prefix, Some(refused.clone())).await;
                assert_eq!(withdrawn, 1, "{why}: {prefix}, round {round}");
                // Said once: another change to an unexportable path is not news.
                assert_eq!(rig.learn(prefix, Some(refused.clone())).await, 0, "{why}");
            }
        }
        assert!(rig.routes.is_empty(), "{why}");
    }
}

#[tokio::test]
async fn a_reflector_withdraws_from_a_non_client_but_not_from_a_client() {
    // RFC 4456 §3.2: a route of a non-client iBGP peer goes to clients only. When the
    // best path moves from an eBGP to such an iBGP path, a client keeps the route.
    for (rr_client, withdrawals) in [(true, 0), (false, 1)] {
        let peer = PeerInfo {
            rr_client,
            ..test_peer(PEER)
        };
        let mut rig = Rig::new(test_local(), peer, vec![]).await;
        let prefix = pfx("10.1.0.0/16");
        rig.learn(prefix, Some(learned_path(true, TEACHER))).await;
        let withdrawn = rig.learn(prefix, Some(learned_path(false, TEACHER))).await;
        assert_eq!(withdrawn, withdrawals);
        assert_eq!(rig.routes.contains(&(prefix, 0)), rr_client);
    }
}

fn origin(prefix: &str, communities: Vec<u32>) -> OriginRoute {
    OriginRoute {
        prefix: pfx(prefix),
        communities,
        large_communities: vec![],
        ext_communities: vec![],
        atomic_aggregate: false,
    }
}

#[tokio::test]
async fn an_originated_route_that_stops_being_exportable_is_withdrawn() {
    // A reload changes the redistribution filter, which now tags the route.
    let mut rig = Rig::new(dual_stack_local(), ebgp_peer(), vec![]).await;
    for prefix in ["10.2.0.0/16", "2001:db8:2::/48"] {
        for tag in [NO_EXPORT, NO_ADVERTISE] {
            assert_eq!(rig.originate(vec![origin(prefix, vec![])]).await, 0);
            assert!(rig.routes.contains(&(pfx(prefix), 0)));
            let tagged = vec![origin(prefix, vec![tag])];
            let withdrawn = rig.originate(tagged.clone()).await;
            assert_eq!(withdrawn, 1, "{prefix} tag {tag:#x}");
            assert_eq!(rig.originate(tagged).await, 0);
        }
    }
    assert!(rig.routes.is_empty());
}

/// An export filter that replaces the communities of every route.
fn tag_with(communities: Vec<u32>) -> Filter {
    use wren_filter::{Action, Match, Modify, Rule};
    Filter {
        rules: vec![Rule {
            matcher: Match::any(),
            modify: Modify {
                set_communities: Some(communities),
                ..Modify::default()
            },
            action: Action::Accept,
        }],
        default: Action::Accept,
    }
}

#[tokio::test]
async fn no_export_set_by_the_export_filter_is_for_the_peer() {
    // The community holds back a route that has it. One that the export filter adds is
    // sent along: it asks the peer to keep the route in its AS. Removing it there does
    // not release the route either. The same for our own routes and learned ones.
    const TAG: u32 = 65001 << 16 | 1;
    let prefix = pfx("10.5.0.0/16");
    for (has, sets, announced) in [
        (vec![], vec![NO_EXPORT], true),
        (vec![NO_EXPORT], vec![TAG], false),
    ] {
        for ours in [true, false] {
            let local = with_export(test_local(), tag_with(sets.clone()));
            let mut rig = Rig::new(local, ebgp_peer(), vec![]).await;
            if ours {
                let route = origin("10.5.0.0/16", has.clone());
                rig.originate(vec![route]).await;
            } else {
                let path = Path {
                    communities: has.clone(),
                    ..learned_path(true, TEACHER)
                };
                rig.learn(prefix, Some(path)).await;
            }
            let held = rig.routes.contains(&(prefix, 0));
            assert_eq!(held, announced, "ours {ours}, has {has:x?}, sets {sets:x?}");
        }
    }
}

#[tokio::test]
async fn a_summary_only_aggregate_withdraws_its_contributors() {
    // 10.3.0.0/16 aggregates with summary-only: the first contributor that appears
    // brings the aggregate, and the last one that goes takes it away.
    let mut rig = Rig::new(test_local(), test_peer(PEER), vec![]).await;
    let mut originated = BTreeMap::new();
    let mut advertised = Advertised::new();
    let sessions = Sessions::from([(PEER, idle_session().0)]);
    let aggregate = Aggregate {
        prefix: pfx("10.3.0.0/16"),
        summary_only: true,
    };
    let no_aggregates: &[Aggregate] = &[];
    let steps = [
        ("10.3.1.0/24", no_aggregates, vec!["10.3.1.0/24"]),
        ("10.3.2.0/24", &[aggregate], vec!["10.3.0.0/16"]),
    ];
    for (route, aggregates, held) in steps {
        apply_redistribution(
            Redistribution::Announce(static_route(route)),
            &mut originated,
            aggregates,
            &mut advertised,
            &BgpRib::new(),
            &sessions,
        );
        let changes = waiting(&sessions[&PEER]);
        rig.run(|lanes| {
            for (nlri, route) in changes {
                lanes.ipv4.put(nlri, route);
            }
        })
        .await;
        let held: BTreeSet<_> = held.into_iter().map(|p| (pfx(p), 0)).collect();
        assert_eq!(rig.routes, held);
    }
}

#[tokio::test]
async fn a_route_of_our_own_goes_before_a_learned_one() {
    // The same prefix is learned and originated here. The peer gets ours as long as
    // there is one, then the learned one, and a withdrawal only when both are gone.
    let mut rig = Rig::new(test_local(), test_peer(PEER), vec![]).await;
    let prefix = pfx("10.4.0.0/16");
    let sessions = Sessions::from([(PEER, idle_session().0)]);
    let mut rib = BgpRib::new();
    let (mut originated, mut advertised) = (BTreeMap::new(), Advertised::new());
    let ours = |route: &UnicastRoute| matches!(route, UnicastRoute::Originated(_));
    macro_rules! told {
        () => {{
            let changes = waiting(&sessions[&PEER]);
            let kinds: Vec<_> = changes.iter().map(|(_, r)| r.as_ref().map(ours)).collect();
            let withdrawn = rig
                .run(|lanes| {
                    for (nlri, route) in changes {
                        lanes.ipv4.put(nlri, route);
                    }
                })
                .await;
            (kinds, withdrawn)
        }};
    }
    macro_rules! redistribute {
        ($r:expr) => {
            apply_redistribution($r, &mut originated, &[], &mut advertised, &rib, &sessions)
        };
    }

    let learned = rib.update(ip(TEACHER), prefix, learned_path(true, TEACHER));
    propagate(&learned.unwrap(), &sessions, &advertised);
    assert_eq!(told!(), (vec![Some(false)], 0), "the learned route");
    redistribute!(Redistribution::Announce(static_route("10.4.0.0/16")));
    assert_eq!(told!(), (vec![Some(true)], 0), "ours");
    let better = Path {
        local_pref: 500,
        ..learned_path(true, TEACHER)
    };
    let learned = rib.update(ip(TEACHER), prefix, better);
    propagate(&learned.unwrap(), &sessions, &advertised);
    assert_eq!(told!(), (vec![], 0), "still ours");
    redistribute!(Redistribution::Withdraw(prefix));
    assert_eq!(told!(), (vec![Some(false)], 0), "the learned one again");
    propagate(
        &rib.withdraw(ip(TEACHER), prefix).unwrap(),
        &sessions,
        &advertised,
    );
    assert_eq!(told!(), (vec![None], 1), "gone");
}

#[tokio::test]
async fn a_large_withdrawal_is_split_to_the_message_size() {
    // 3000 /24s take 12000 octets; one message holds 4096.
    let mut rig = Rig::new(dual_stack_local(), test_peer(PEER), vec![]).await;
    let v4 = (0..3000u32).map(|k| format!("10.{}.{}.0/24", k / 256, k % 256));
    let v6 = (0..3000u32).map(|k| format!("2001:db8:{k:x}::/48"));
    let routes: Vec<OriginRoute> = v4.chain(v6).map(|p| origin(&p, vec![])).collect();
    let prefixes: Vec<Prefix> = routes.iter().map(|r| r.prefix).collect();
    rig.originate(routes).await;
    assert_eq!(rig.routes.len(), 6000);
    let withdraw = |lanes: &mut Lanes| {
        for nlri in prefixes.into_iter().map(UnicastNlri::from) {
            lanes.unicast(&nlri).put(nlri, None);
        }
    };
    assert_eq!(rig.run(withdraw).await, 6000);
}

fn mac_route(last: u8) -> EvpnNlri {
    EvpnNlri::MacIp {
        rd: wren_core::RouteDistinguisher::parse("65001:1")
            .unwrap()
            .into(),
        esi: Esi::ZERO,
        eth_tag: 0,
        mac: [2, 0, 0, 0, 0, last],
        ip: None,
        label1: 100,
        label2: None,
    }
}

const EVPN_CAP: Capability = Capability::Multiprotocol {
    afi: AFI_L2VPN,
    safi: SAFI_EVPN,
};

#[tokio::test]
async fn an_evpn_route_that_stops_being_exportable_is_withdrawn() {
    let peer = PeerInfo {
        evpn: true,
        ..test_peer(PEER)
    };
    let mut rig = Rig::new(test_local(), peer, vec![EVPN_CAP]).await;
    let nlri = mac_route(1);
    let offer =
        |route: Option<EvpnRoute>| |lanes: &mut Lanes| lanes.evpn.put(mac_route(1).key(), route);
    let learned = |path: &Path| {
        offer(Some(EvpnRoute::Learned(
            mac_route(1),
            Arc::new(path.clone()),
        )))
    };
    let good = learned_path(true, TEACHER);
    let own = Path {
        peer_addr: PEER,
        ..good.clone()
    };
    let ibgp = learned_path(false, TEACHER);
    let no_advertise = Path {
        communities: vec![NO_ADVERTISE],
        ..good.clone()
    };
    for refused in [own, ibgp, no_advertise] {
        assert_eq!(rig.run(learned(&good)).await, 0);
        assert!(rig.evpn.contains(&nlri.key()));
        assert_eq!(rig.run(learned(&refused)).await, 1);
        assert_eq!(rig.run(learned(&refused)).await, 0);
    }
    rig.run(learned(&good)).await;
    assert_eq!(rig.run(offer(None)).await, 1);
    assert_eq!(rig.run(offer(None)).await, 0);
}

#[tokio::test]
async fn a_vpn_route_that_stops_being_exportable_is_withdrawn() {
    let peer = PeerInfo {
        vpnv4: true,
        ..ebgp_peer()
    };
    let mut rig = Rig::new(test_local(), peer, vec![VPNV4_CAP]).await;
    let plain = vpn_advert();
    let tagged = VpnAdvert {
        communities: vec![NO_EXPORT],
        ..vpn_advert()
    };
    let nlri = plain.nlri;
    let offer = |route: Option<VpnAdvert>| {
        move |lanes: &mut Lanes| lanes.vpnv4.put(nlri.key(), route.map(Arc::new))
    };
    assert_eq!(rig.run(offer(Some(plain))).await, 0);
    assert!(rig.vpn.contains(&nlri.key()));
    assert_eq!(rig.run(offer(Some(tagged.clone()))).await, 1);
    assert_eq!(rig.run(offer(Some(tagged))).await, 0);
    assert_eq!(rig.run(offer(None)).await, 0);
}

#[tokio::test]
async fn an_evpn_best_route_that_moves_between_peers_reaches_both() {
    // Peers A and B both offer the MAC, and peer A is under test. Each time the best
    // route changes hands, A is told: the end of its own route here is a withdrawal, and
    // B's route comes with B's next hop.
    let (a, b) = ([127, 0, 0, 1], [10, 0, 0, 2]);
    let peer = PeerInfo {
        evpn: true,
        rr_client: true,
        ..test_peer(PEER)
    };
    let mut rig = Rig::new(test_local(), peer, vec![EVPN_CAP]).await;
    let sessions = Sessions::from([(PEER, idle_session().0)]);
    let mut originated = EvpnOriginated::new();
    let mut rib = EvpnRib::new();
    let mut mh = MhTable::new(Ipv4Addr::new(192, 0, 2, 1).into(), vec![], vec![]);
    macro_rules! tell {
        ($ev:expr) => {{
            handle_evpn_event(
                $ev.expect("the best route changes"),
                &mut [],
                &mut [],
                &mut mh,
                &mut vec![],
                &originated,
                &sessions,
            );
            tell!()
        }};
        () => {{
            let changes = sessions[&PEER].routes.take(|lanes| lanes.evpn.take(10).0);
            rig.run(|lanes| changes.into_iter().for_each(|(n, r)| lanes.evpn.put(n, r)))
                .await
        }};
    }
    let better = Path {
        local_pref: 200,
        ..learned_path(false, b)
    };
    let held = BTreeSet::from([mac_route(1).key()]);
    assert_eq!(
        tell!(rib.update(ip(a), mac_route(1), learned_path(false, a))),
        0
    );
    assert!(rig.evpn.is_empty(), "its own route");
    assert_eq!(tell!(rib.update(ip(b), mac_route(1), better)), 0);
    assert_eq!(rig.evpn, held, "B's route");
    assert_eq!(tell!(rib.withdraw(ip(b), mac_route(1))), 1);
    assert_eq!(tell!(rib.withdraw(ip(a), mac_route(1))), 0);

    // A MAC that is also local: ours goes first, and leaves the learned one behind.
    let ours = Arc::new(EvpnOriginRoute {
        nlri: mac_route(1),
        ext_communities: vec![],
        next_hop: vec![192, 0, 2, 1],
        srv6: None,
        pmsi_vni: None,
    });
    let offered = EvpnRoute::Originated(Arc::clone(&ours));
    offer_evpn_route(sessions.values(), &mac_route(1).key(), Some(offered));
    originated.insert(mac_route(1).key(), ours);
    assert_eq!(tell!(), 0);
    assert_eq!(rig.evpn, held, "ours");
    let learned = rib.update(ip(b), mac_route(1), learned_path(false, b));
    assert_eq!(tell!(learned), 0);
    assert_eq!(tell!(rib.withdraw(ip(b), mac_route(1))), 0);
    assert_eq!(rig.evpn, held, "still ours");
}

const ADD_PATH_CAP: fn() -> Capability =
    || Capability::AddPath(vec![(AFI_IPV4, SAFI_UNICAST, ADD_PATH_BOTH)]);

#[tokio::test]
async fn an_add_path_that_stops_being_exportable_is_withdrawn_under_its_id() {
    // What the session itself checks for a path the central task offers.
    let otc = PeerInfo {
        role: Some(BgpRole::Customer),
        ..ebgp_peer()
    };
    let cases: Vec<(&str, PeerInfo, Change)> = vec![
        ("OTC toward a provider", otc, |p| p.otc = Some(64500)),
        ("an IPv6 next hop toward iBGP", test_peer(PEER), |p| {
            p.next_hop = "2001:db8::7".parse().unwrap()
        }),
        ("the path is the peer's own", ebgp_peer(), |p| {
            p.peer_addr = PEER
        }),
    ];
    for (why, peer, change) in cases {
        let peer = PeerInfo {
            add_path: true,
            ..peer
        };
        let mut rig = Rig::new(test_local(), peer, vec![ADD_PATH_CAP()]).await;
        let prefix = pfx("10.5.0.0/16");
        let good = learned_path(true, TEACHER);
        let mut refused = good.clone();
        change(&mut refused);
        let offer = |lanes: &mut Lanes, path_id, path: &Path| {
            let route = UnicastRoute::Learned(Arc::new(path.clone()));
            lanes.ipv4.put(UnicastNlri { prefix, path_id }, Some(route));
        };
        let both = |lanes: &mut Lanes| {
            offer(lanes, 1, &good);
            offer(lanes, 2, &good);
        };
        assert_eq!(rig.run(both).await, 0, "{why}");
        assert_eq!(rig.routes.len(), 2, "{why}");
        let withdrawn = rig.run(|lanes| offer(lanes, 2, &refused)).await;
        assert_eq!(withdrawn, 1, "{why}");
        assert_eq!(rig.routes, BTreeSet::from([(prefix, 1)]), "{why}");
    }
}

#[tokio::test]
async fn an_add_path_peer_hears_of_every_path_that_leaves_the_rib() {
    // Two paths from one peer, under two Path Identifiers, and one from another. The
    // first peer's stale routes are flushed after a graceful restart: both of its
    // paths leave the RIB, and the ADD-PATH peer is told about both.
    let (a, b, out) = (ip([10, 0, 0, 1]), ip([10, 0, 0, 2]), ip([10, 0, 0, 3]));
    let prefix = pfx("10.6.0.0/16");
    let mut rib = BgpRib::new();
    rib.update_with_id(a, 1, prefix, learned_path(true, [10, 0, 0, 1]));
    rib.update_with_id(a, 2, prefix, learned_path(true, [10, 0, 0, 1]));
    rib.update(b, prefix, learned_path(true, [10, 0, 0, 2]));
    let session = SessionHandle {
        add_path: true,
        ..idle_session().0
    };
    let sessions = Sessions::from([(out, session)]);
    let mut state = AddPathState::default();
    let (updates, _router) = mpsc::channel(16);
    propagate_paths([prefix], &rib, &mut state, &sessions);
    let offered = waiting(&sessions[&out]);
    assert_eq!(offered.len(), 3);
    assert!(offered.iter().all(|(n, r)| n.path_id > 0 && r.is_some()));

    let advertised = Advertised::new();
    flush_stale(a, [prefix], &mut rib, 0, &updates, &sessions, &advertised).await;
    assert_eq!(rib.paths(&prefix).len(), 1, "both of A's paths are gone");
    propagate_paths([prefix], &rib, &mut state, &sessions);
    let told = waiting(&sessions[&out]);
    let ids = |gone: bool| -> BTreeSet<u32> {
        let of = told
            .iter()
            .filter(|(n, r)| n.path_id > 0 && r.is_none() == gone);
        of.map(|(n, _)| n.path_id).collect()
    };
    assert_eq!((ids(true).len(), ids(false).len()), (2, 1));
    // The best path moved as well. It has no identifier of its own for this peer.
    assert!(told.iter().all(|(n, r)| n.path_id > 0 || r.is_none()));
}

#[test]
fn rpki_revalidation_covers_every_path_not_only_the_best() {
    let (a, b) = (ip([10, 0, 0, 1]), ip([10, 0, 0, 2]));
    let prefix = pfx("10.7.0.0/16");
    let from_as = |peer, asn| Path {
        as_path: vec![AsPathSegment::Sequence(vec![asn])],
        ..learned_path(true, peer)
    };
    let mut rib = BgpRib::new();
    rib.update(a, prefix, from_as([10, 0, 0, 1], 64500));
    rib.update_with_id(b, 7, prefix, from_as([10, 0, 0, 2], 64666));
    let roa = RoaTable::new(vec![Roa {
        prefix,
        max_length: 16,
        origin_as: 64500,
    }]);
    assert_eq!(rpki_invalid_paths(&rib, &roa), vec![(prefix, b, 7)]);
}

#[tokio::test]
async fn a_peer_over_its_prefix_limit_reports_down() {
    // The central task drops the peer's routes of every address family on Down.
    let mut rig = Rig::new(test_local(), test_peer(PEER), vec![]).await;
    rig.session
        .cmd
        .try_send(SessionCmd::CeaseOverLimit)
        .unwrap();
    let msg = timeout(Duration::from_secs(2), rig.rx.recv()).await;
    assert!(matches!(msg, Ok(Some(PeerMsg::Down { .. }))));
}

/// A received UPDATE that names one route of every family wren reads.
fn update_of_every_family(as_path: Vec<u32>, otc: Option<u32>) -> Update {
    let mut attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(vec![AsPathSegment::Sequence(as_path)]),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 7)),
        // Withdrawals of the UPDATE itself, in front of the reachability.
        PathAttribute::MpUnreachNlri {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
            withdrawn: vec![pfx("2001:db8:aa::/48")],
            path_ids: vec![],
        },
        PathAttribute::MpReachNlri {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
            next_hop: "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
            nlri: vec![pfx("2001:db8:1::/48")],
            path_ids: vec![],
        },
        PathAttribute::MpReachEvpn {
            next_hop: vec![10, 0, 0, 7],
            nlri: vec![mac_route(1)],
        },
        PathAttribute::MpReachVpn {
            next_hop: encode_vpn_next_hop(Ipv4Addr::new(10, 0, 0, 7)),
            nlri: vec![vpn_advert().nlri],
        },
    ];
    attributes.extend(otc.map(PathAttribute::OnlyToCustomer));
    Update {
        withdrawn: vec![pfx("10.170.0.0/16")],
        attributes,
        nlri: vec![pfx("10.1.0.0/16"), pfx("10.2.0.0/16")],
        nlri_path_ids: vec![4, 5],
        withdrawn_path_ids: vec![3],
        malformed: None,
    }
}

#[test]
fn a_route_replaced_by_one_we_may_not_use_is_gone() {
    // The peer announced each route before in a usable form; this UPDATE replaces it.
    let looped = update_of_every_family(vec![64500, 65001], None);
    let (u, otc_add) = usable_update(looped, &test_local(), None, 64500);
    assert_eq!(otc_add, None);
    assert_eq!(reachable_unicast(&u).count(), 0);
    assert!(mp_reach_evpn(&u).is_none() && mp_reach_vpn(&u).is_none());
    let v4 = ["10.170.0.0/16", "10.1.0.0/16", "10.2.0.0/16"].map(pfx);
    assert_eq!(
        (u.withdrawn.as_slice(), &u.withdrawn_path_ids[..]),
        (&v4[..], &[3, 4, 5][..])
    );
    let v6: Vec<Prefix> = mp_unreach_unicast(&u).map(|(_, p)| *p).collect();
    assert_eq!(v6, ["2001:db8:aa::/48", "2001:db8:1::/48"].map(pfx));
    assert_eq!(mp_unreach_evpn(&u).collect::<Vec<_>>(), [&mac_route(1)]);
    assert_eq!(mp_unreach_vpn(&u), [vpn_advert().nlri]);
}

#[test]
fn a_leaked_route_replaces_the_unicast_and_vpn_routes_only() {
    // RFC 9234 §5: OTC on a route from a customer is a leak. EVPN has no such rule.
    let leaked = update_of_every_family(vec![64500], Some(64999));
    let role = Some(BgpRole::Customer);
    let (u, _) = usable_update(leaked, &test_local(), role, 64500);
    assert_eq!(reachable_unicast(&u).count(), 0);
    assert_eq!(u.withdrawn.len(), 3);
    assert_eq!(mp_unreach_unicast(&u).count(), 2);
    assert_eq!(mp_unreach_vpn(&u).len(), 1);
    assert!(mp_reach_evpn(&u).is_some());
}

#[test]
fn without_an_import_policy_only_the_withdrawals_count() {
    let mut update = update_of_every_family(vec![64500], None);
    update.attributes.push(PathAttribute::MpReachFlowSpec {
        afi: AFI_IPV4,
        next_hop: vec![],
        nlri: vec![FlowSpec { components: vec![] }],
    });
    // Two IPv4 prefixes, and a route each of IPv6, EVPN, VPN-IPv4 and FlowSpec.
    let (left, announced) = without_reachability(update.clone());
    assert_eq!(announced, 6);
    assert_eq!(reachable_unicast(&left).count(), 0);
    assert!(mp_reach_evpn(&left).is_none() && mp_reach_vpn(&left).is_none());
    assert!(mp_reach_flowspec(&left).is_none());
    assert_eq!(left.withdrawn, update.withdrawn);
    assert_eq!(left.withdrawn_path_ids, update.withdrawn_path_ids);
    assert_eq!(mp_unreach_unicast(&left).count(), 1);
}

#[test]
fn a_usable_update_is_left_alone() {
    let good = update_of_every_family(vec![64500], None);
    let provider = Some(BgpRole::Provider);
    let (u, otc_add) = usable_update(good.clone(), &test_local(), provider, 64500);
    assert_eq!((u, otc_add), (good, Some(64500)));
}

#[test]
fn ipv4_with_an_ipv6_next_hop_is_announced_and_withdrawn_in_the_mp_attributes() {
    // RFC 8950 §4: an IPv4 route announced in MP_REACH_NLRI (AFI 1) is withdrawn in
    // MP_UNREACH_NLRI (AFI 1), with its Path Identifier where ADD-PATH is in effect.
    let prefix = pfx("10.8.0.0/16");
    let announce = Update {
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![]),
            PathAttribute::MpReachNlri {
                afi: AFI_IPV4,
                safi: SAFI_UNICAST,
                next_hop: "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets().to_vec(),
                nlri: vec![prefix],
                path_ids: vec![7],
            },
        ],
        ..Default::default()
    };
    let withdraw = Update {
        attributes: vec![PathAttribute::MpUnreachNlri {
            afi: AFI_IPV4,
            safi: SAFI_UNICAST,
            withdrawn: vec![prefix],
            path_ids: vec![7],
        }],
        ..Default::default()
    };
    for (add_path, id) in [(false, 0), (true, 7)] {
        let received = |u: &Update| {
            let add_path = AddPath::ipv4(add_path);
            let wire = Message::Update(u.clone()).encode(true, add_path);
            match Message::decode(&wire, true, add_path) {
                Ok(Message::Update(u)) => u,
                other => panic!("unexpected {other:?}"),
            }
        };
        let announce = received(&announce);
        let announced: Vec<_> = mp_reach_unicast(&announce)
            .flat_map(|(_, routes, _)| routes)
            .collect();
        assert_eq!(announced, [(id, &prefix)]);
        assert_eq!(reachable_unicast(&announce).collect::<Vec<_>>(), [&prefix]);
        let withdraw = received(&withdraw);
        let withdrawn: Vec<_> = mp_unreach_unicast(&withdraw).collect();
        assert_eq!(withdrawn, [(id, &prefix)]);
    }
}

#[test]
fn ipv4_in_mp_reach_may_have_an_ipv4_next_hop() {
    // RFC 4760 §3 lets a speaker announce IPv4 unicast in MP_REACH_NLRI with the next
    // hop of that family. The routes replace the ones announced before in any case.
    let prefix = pfx("10.8.0.0/16");
    let announce = |next_hop: Vec<u8>| Update {
        attributes: vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![]),
            PathAttribute::MpReachNlri {
                afi: AFI_IPV4,
                safi: SAFI_UNICAST,
                next_hop,
                nlri: vec![prefix],
                path_ids: vec![],
            },
        ],
        ..Default::default()
    };
    let received = |u: Update| {
        let wire = Message::Update(u).encode(true, AddPath::ipv4(false));
        match Message::decode(&wire, true, AddPath::ipv4(false)) {
            Ok(Message::Update(u)) => u,
            other => panic!("unexpected {other:?}"),
        }
    };
    let u = received(announce(vec![192, 0, 2, 7]));
    let next_hop = "192.0.2.7".parse().unwrap();
    let hops: Vec<_> = mp_reach_unicast(&u)
        .map(|(hop, _, is_link_local)| (hop, is_link_local))
        .collect();
    assert_eq!(hops, [(next_hop, false)]);
    assert_eq!(reachable_unicast(&u).collect::<Vec<_>>(), [&prefix]);
}
