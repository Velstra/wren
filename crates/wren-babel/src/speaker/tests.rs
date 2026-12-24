//! The protocol against recorded packets of other implementations, and speakers
//! against each other over simulated links.

mod bounds;
mod start;

use super::*;

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn ll(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n)
}

fn rid(n: u8) -> RouterId {
    [0, 0, 0, 0, 10, 0, 0, n]
}

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|d| u8::from_str_radix(std::str::from_utf8(d).unwrap(), 16).unwrap())
        .collect()
}

/// A packet with the given body.
fn packet(body: &[u8]) -> Vec<u8> {
    let mut out = vec![42, 2];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn update(prefix: &str, seqno: u16, metric: u16) -> Tlv {
    Tlv::Update {
        flags: 0,
        interval: 1600,
        seqno,
        metric,
        prefix: p(prefix),
        v4_via_v6: false,
    }
}

// --- One speaker, and a neighbour played by the test ------------------------

const PEER: u16 = 2;
const IFACE: u32 = 1;

/// A speaker with router-id 1 whose link to neighbour `fe80::2` is up, at cost 96.
struct Bench {
    s: Speaker,
    now: u64,
    /// The sequence number of the last Hello of each neighbour.
    hellos: BTreeMap<(u32, u16), u16>,
    hellos_due: u64,
}

impl Bench {
    fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    fn with_limits(limits: Limits) -> Self {
        let mut s = Speaker::new(rid(1), 1, limits, 0);
        s.set_interface(IFACE, Some(ll(1)), Some(Ipv4Addr::new(10, 0, 0, 1)), 0);
        let mut b = Bench {
            s,
            now: 0,
            hellos: BTreeMap::new(),
            hellos_due: 60_000,
        };
        b.link_up(IFACE, PEER);
        b.run(2000);
        b
    }

    fn link_up(&mut self, iface: u32, peer: u16) {
        for _ in 0..2 {
            self.hello(iface, peer);
        }
    }

    fn hello(&mut self, iface: u32, peer: u16) {
        let last = self.hellos.entry((iface, peer)).or_default();
        *last += 1;
        let hello = Tlv::Hello {
            flags: 0,
            seqno: *last,
            interval: 6000,
        };
        let ihu = Tlv::Ihu {
            rxcost: 96,
            interval: 60_000,
            address: Some(ll(1).into()),
        };
        self.recv_from(iface, peer, vec![hello, ihu]);
    }

    fn recv(&mut self, body: Vec<Tlv>) {
        self.recv_from(IFACE, PEER, body);
    }

    fn recv_from(&mut self, iface: u32, peer: u16, body: Vec<Tlv>) {
        self.recv_bytes(iface, peer, &Packet::new(body).encode());
    }

    fn recv_bytes(&mut self, iface: u32, peer: u16, data: &[u8]) {
        self.s.receive(iface, ll(peer), data, self.now).unwrap();
    }

    /// Let `ms` pass, returning everything the speaker wanted done in that time. The
    /// neighbours keep their links up.
    fn run(&mut self, ms: u64) -> Vec<Output> {
        let end = self.now + ms;
        while self.s.next_wakeup() <= end {
            self.now = self.now.max(self.s.next_wakeup());
            if self.hellos_due <= self.now {
                self.hellos_due += 60_000;
                for (iface, peer) in self.hellos.keys().copied().collect::<Vec<_>>() {
                    self.hello(iface, peer);
                }
            }
            self.s.tick(self.now);
        }
        self.now = end;
        self.s.take_outputs()
    }

    fn route(&self, prefix: &str) -> Option<(IpAddr, u16)> {
        let s = self.s.table.selected(p(prefix))?;
        Some((s.next_hop, s.metric))
    }
}

/// The TLVs sent, with where they went. Hellos and IHUs are left out.
fn sent(outputs: &[Output]) -> Vec<(u32, Option<Ipv6Addr>, Tlv)> {
    let mut out = Vec::new();
    for o in outputs {
        if let Output::Send { iface, to, data } = o {
            for tlv in Packet::decode(data).unwrap().body {
                if !matches!(tlv, Tlv::Hello { .. } | Tlv::Ihu { .. }) {
                    out.push((*iface, *to, tlv));
                }
            }
        }
    }
    out
}

fn sent_tlvs(outputs: &[Output]) -> Vec<Tlv> {
    sent(outputs).into_iter().map(|(_, _, t)| t).collect()
}

/// The updates for `prefix` sent to everybody, as `(seqno, metric)`.
fn updates_for(outputs: &[Output], prefix: &str) -> Vec<(u16, u16)> {
    let wanted = p(prefix);
    sent(outputs)
        .into_iter()
        .filter(|(_, to, _)| to.is_none())
        .filter_map(|(_, _, t)| match t {
            Tlv::Update {
                seqno,
                metric,
                prefix,
                ..
            } if prefix == wanted => Some((seqno, metric)),
            _ => None,
        })
        .collect()
}

/// §4.6.8: an IPv4 update needs an IPv4 next hop in the same packet before it. The
/// IPv6 updates come first, and rely on the source address.
#[test]
fn ipv4_updates_follow_a_next_hop_and_ipv6_updates_precede_it() {
    let mut b = Bench::new();
    b.s.originate(p("10.1.0.0/24"), Origin::Local, 0, b.now);
    b.s.originate(p("2001:db8:1::/64"), Origin::Local, 0, b.now);
    let out = b.run(500);
    assert_eq!(
        sent_tlvs(&out),
        vec![
            Tlv::RouterId(rid(1)),
            update("2001:db8:1::/64", 1, 0),
            Tlv::NextHop("10.0.0.1".parse().unwrap()),
            update("10.1.0.0/24", 1, 0),
        ]
    );
    let bytes = "2a02 0037
                 060a 0000 000000000a000001
                 0812 0200 4000 0640 0001 0000 20010db800010000
                 0706 0100 0a000001
                 080d 0100 1800 0640 0001 0000 0a0100";
    let data: Vec<_> = out
        .iter()
        .filter_map(|o| match o {
            Output::Send { data, .. } => Some(data.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(data, vec![hex(bytes)]);
}

/// RFC 9229: without an IPv4 address on the interface the prefix goes out with AE 4.
#[test]
fn without_an_ipv4_address_ipv4_updates_are_v4_via_v6() {
    let mut b = Bench::new();
    b.s.set_interface(IFACE, Some(ll(1)), None, b.now);
    b.s.originate(p("10.1.0.0/24"), Origin::Local, 0, b.now);
    let tlvs = sent_tlvs(&b.run(500));
    assert!(!tlvs.iter().any(|t| matches!(t, Tlv::NextHop(_))));
    let v4_via_v6 = |t: &Tlv| matches!(t, Tlv::Update { v4_via_v6, .. } if *v4_via_v6);
    assert_eq!(tlvs.iter().filter(|t| v4_via_v6(t)).count(), 1);
}

/// A periodic update of FRR 10.7: compressed prefixes, an IPv4 next hop between the
/// two families.
#[test]
fn routes_of_an_frr_packet_have_the_next_hop_of_their_family() {
    let mut b = Bench::new();
    let body = "060a 0000 fe3a6ffffe802bf8
                0812 0280 4000 0640 3094 0000 20010db800220000
                080b 0280 4007 0640 3094 0000 05
                0706 0100 0a000002
                080d 0100 1800 0640 3094 0000 0a1600
                080d 0100 1800 0640 3094 0000 0a1605";
    b.recv_bytes(IFACE, PEER, &packet(&hex(body)));
    let v6 = Some((IpAddr::V6(ll(PEER)), 96));
    let v4 = Some(("10.0.0.2".parse().unwrap(), 96));
    assert_eq!(b.route("2001:db8:22::/64"), v6);
    assert_eq!(b.route("2001:db8:22:5::/64"), v6);
    assert_eq!(b.route("10.22.0.0/24"), v4);
    assert_eq!(b.route("10.22.5.0/24"), v4);
}

/// A periodic update of BIRD 3.4: IPv4 first, so the IPv4 next hop precedes the IPv6
/// updates and must not be taken for theirs. The reserved octet is not zero.
#[test]
fn routes_of_a_bird_packet_have_the_next_hop_of_their_family() {
    let mut b = Bench::new();
    let body = "060a 0000 000000000a000002
                0706 010e 0a000002
                080d 0100 1800 0640 0001 0000 0a1605
                080d 0100 1800 0640 0001 0000 0a1600
                0812 0280 4000 0640 0001 0000 20010db800220000
                080b 0200 4007 0640 0001 0000 05";
    b.recv_bytes(IFACE, PEER, &packet(&hex(body)));
    let v6 = Some((IpAddr::V6(ll(PEER)), 96));
    let v4 = Some(("10.0.0.2".parse().unwrap(), 96));
    assert_eq!(b.route("10.22.0.0/24"), v4);
    assert_eq!(b.route("2001:db8:22::/64"), v6);
    assert_eq!(b.route("2001:db8:22:5::/64"), v6);
    // The next hop is state of the packet, not of the neighbour.
    let body = "060a 0000 000000000a000002 080a 0200 0000 0640 0001 0000";
    b.recv_bytes(IFACE, PEER, &packet(&hex(body)));
    assert_eq!(b.route("::/0"), v6);
}

/// How BIRD 3.4 withdraws a route: a triggered update with no Router-Id before it.
/// None is needed (§4.6.9).
#[test]
fn a_retraction_needs_no_router_id() {
    let mut b = Bench::new();
    b.recv(vec![
        Tlv::RouterId(rid(2)),
        update("2001:db8:22:5::/64", 1, 0),
    ]);
    assert!(b.route("2001:db8:22:5::/64").is_some());
    b.run(500);
    let body = "0812 0280 4000 0640 0001 ffff 20010db800220005";
    b.recv_bytes(IFACE, PEER, &packet(&hex(body)));
    assert_eq!(b.route("2001:db8:22:5::/64"), None);
    let out = b.run(500);
    assert!(out.contains(&Output::Withdraw(p("2001:db8:22:5::/64"))));
}

/// How FRR 10.7 says that it starts afresh: a retraction with AE 0.
#[test]
fn a_retraction_with_the_wildcard_encoding_takes_every_route() {
    let mut b = Bench::new();
    b.recv(vec![
        Tlv::RouterId(rid(2)),
        update("2001:db8:1::/64", 1, 0),
        update("10.1.0.0/24", 1, 0),
    ]);
    b.link_up(IFACE, 3);
    b.recv_from(
        IFACE,
        3,
        vec![Tlv::RouterId(rid(3)), update("2001:db8:3::/64", 1, 0)],
    );
    b.recv_bytes(IFACE, PEER, &packet(&hex("080a 0040 0000 ffff 3094 ffff")));
    assert_eq!(b.route("2001:db8:1::/64"), None);
    assert_eq!(b.route("10.1.0.0/24"), None);
    assert!(b.route("2001:db8:3::/64").is_some());
}

/// Earlier versions of this implementation send IPv4 updates without a next hop.
#[test]
fn an_ipv4_update_without_a_next_hop_uses_the_packet_source() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::RouterId(rid(2)), update("10.1.0.0/24", 1, 0)]);
    assert_eq!(b.route("10.1.0.0/24"), Some((ll(PEER).into(), 96)));
}

#[test]
fn v4_via_v6_updates_use_the_ipv6_next_hop() {
    let mut b = Bench::new();
    b.recv(vec![
        Tlv::RouterId(rid(2)),
        Tlv::NextHop("10.0.0.2".parse().unwrap()),
        Tlv::NextHop(ll(9).into()),
        Tlv::Update {
            flags: 0,
            interval: 1600,
            seqno: 1,
            metric: 0,
            prefix: p("10.1.0.0/24"),
            v4_via_v6: true,
        },
        update("10.2.0.0/24", 1, 0),
    ]);
    assert_eq!(b.route("10.1.0.0/24"), Some((ll(9).into(), 96)));
    let v4: IpAddr = "10.0.0.2".parse().unwrap();
    assert_eq!(b.route("10.2.0.0/24"), Some((v4, 96)));
}

/// §4.6.9: an update without a router-id in the same packet is ignored, unless the
/// Router-Id flag derives one from the prefix.
#[test]
fn the_router_id_is_state_of_the_packet() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::RouterId(rid(2))]);
    b.recv(vec![update("2001:db8:1::/64", 1, 0)]);
    assert_eq!(b.route("2001:db8:1::/64"), None);
    b.recv(vec![
        Tlv::RouterId([0; 8]), // not a router-id
        update("2001:db8:1::/64", 1, 0),
        Tlv::Update {
            flags: UPDATE_FLAG_ROUTER_ID,
            interval: 1600,
            seqno: 1,
            metric: 0,
            prefix: p("2001:db8::a:b:c:d/128"),
            v4_via_v6: false,
        },
        update("2001:db8:2::/64", 1, 0),
    ]);
    assert_eq!(b.route("2001:db8:1::/64"), None);
    let id = b.s.table.selected(p("2001:db8:2::/64")).unwrap().router_id;
    assert_eq!(id, [0, 0xa, 0, 0xb, 0, 0xc, 0, 0xd]);
}

/// §3.5.3: a route that is not announced again expires after 3.5 times the announced
/// interval, retraction or not. FRR sends none when a redistributed route goes.
#[test]
fn a_route_that_is_no_longer_announced_expires() {
    let mut b = Bench::new();
    b.recv(vec![
        Tlv::RouterId(rid(2)),
        update("2001:db8:1::/64", 1, 0),
        update("2001:db8:2::/64", 1, 0),
    ]);
    for _ in 0..3 {
        b.run(16_000);
        b.recv(vec![Tlv::RouterId(rid(2)), update("2001:db8:1::/64", 1, 0)]);
    }
    // Shortly before that we ask for it.
    let out = b.run(6_000);
    let request = Tlv::RouteRequest {
        prefix: Some(p("2001:db8:2::/64")),
    };
    assert!(sent(&out).contains(&(IFACE, Some(ll(PEER)), request)));
    assert!(b.route("2001:db8:2::/64").is_some());
    let out = b.run(3_500);
    assert!(out.contains(&Output::Unreachable(p("2001:db8:2::/64"))));
    assert_eq!(b.route("2001:db8:2::/64"), None);
    assert!(b.route("2001:db8:1::/64").is_some());
}

/// §3.4.2: routes received while the link is not usable yet are, once it is.
#[test]
fn routes_wait_for_the_link_to_become_usable() {
    let mut b = Bench::new();
    b.hello(IFACE, 3);
    b.recv_from(
        IFACE,
        3,
        vec![Tlv::RouterId(rid(3)), update("2001:db8:3::/64", 1, 0)],
    );
    assert_eq!(b.route("2001:db8:3::/64"), None);
    b.hello(IFACE, 3);
    assert_eq!(b.route("2001:db8:3::/64"), Some((ll(3).into(), 96)));
    let out = b.run(200);
    let request = Tlv::RouteRequest { prefix: None };
    assert!(sent(&out).contains(&(IFACE, Some(ll(3)), request)));
}

/// The receive cost of an interface is what its neighbours are told in IHUs. They use
/// it for the way to us; our own way to them costs what they tell us.
#[test]
fn a_neighbour_is_told_the_receive_cost_of_its_interface() {
    let mut b = Bench::new();
    b.s.set_interface(2, Some(ll(1)), None, b.now);
    b.s.set_rxcost(2, 96);
    b.link_up(2, PEER);
    let out = b.run(20_000);
    let told = |wanted| -> BTreeSet<u16> {
        let mut costs = BTreeSet::new();
        for o in &out {
            let Output::Send { iface, data, .. } = o else {
                continue;
            };
            for tlv in Packet::decode(data).unwrap().body {
                match tlv {
                    Tlv::Ihu { rxcost, .. } if *iface == wanted => costs.insert(rxcost),
                    _ => continue,
                };
            }
        }
        costs
    };
    assert_eq!(told(2), BTreeSet::from([96]));
    assert_eq!(told(IFACE), BTreeSet::from([256]), "the default");
}

/// The same link-local address on two links is two neighbours.
#[test]
fn neighbours_with_one_address_on_two_interfaces_are_kept_apart() {
    let mut b = Bench::new();
    b.s.set_interface(2, Some(ll(1)), None, b.now);
    b.link_up(2, PEER);
    let body = || vec![Tlv::RouterId(rid(2)), update("2001:db8:1::/64", 1, 0)];
    b.recv(body());
    b.recv_from(2, PEER, body());
    b.run(500);
    b.recv(vec![update("2001:db8:1::/64", 1, METRIC_INFINITY)]);
    let out = b.run(500);
    let install = Output::Install {
        prefix: p("2001:db8:1::/64"),
        next_hop: ll(PEER).into(),
        iface: 2,
        metric: 96,
    };
    assert!(out.contains(&install), "{out:?}");
}

/// A neighbour that sends our own route back must not become our way to it.
#[test]
fn our_own_route_coming_back_is_never_used() {
    let mut b = Bench::new();
    b.s.originate(p("2001:db8:1::/64"), Origin::Redistributed, 0, b.now);
    b.run(500);
    let echo = || vec![Tlv::RouterId(rid(1)), update("2001:db8:1::/64", 1, 96)];
    b.recv(echo());
    b.s.stop_originating(p("2001:db8:1::/64"), Origin::Redistributed, b.now);
    b.recv(echo());
    let out = b.run(500);
    assert_eq!(b.route("2001:db8:1::/64"), None);
    assert_eq!(
        updates_for(&out, "2001:db8:1::/64"),
        vec![(1, METRIC_INFINITY)]
    );
}

/// What we originate is what we advertise, whatever others say about the prefix.
#[test]
fn an_originated_network_takes_precedence_over_a_learned_route() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::RouterId(rid(2)), update("2001:db8:1::/64", 1, 0)]);
    b.run(500);
    b.s.originate(p("2001:db8:1::/64"), Origin::Redistributed, 40, b.now);
    b.s.originate(p("2001:db8:1::/64"), Origin::Local, 0, b.now);
    let out = b.run(500);
    assert!(out.contains(&Output::Withdraw(p("2001:db8:1::/64"))));
    assert_eq!(updates_for(&out, "2001:db8:1::/64"), vec![(1, 0)]);
    // Without the local one it is still redistributed; without that, learned.
    b.s.stop_originating(p("2001:db8:1::/64"), Origin::Local, b.now);
    assert_eq!(b.route("2001:db8:1::/64"), None);
    b.s.stop_originating(p("2001:db8:1::/64"), Origin::Redistributed, b.now);
    assert_eq!(b.route("2001:db8:1::/64"), Some((ll(PEER).into(), 96)));
}

/// A retraction is sent twice at once and then with every periodic update for the
/// hold time, so that a neighbour that missed one does not keep the route.
#[test]
fn a_retraction_is_repeated_for_the_hold_time() {
    let mut b = Bench::new();
    b.s.originate(p("2001:db8:1::/64"), Origin::Redistributed, 0, b.now);
    b.run(500);
    b.s.stop_originating(p("2001:db8:1::/64"), Origin::Redistributed, b.now);
    let gone = (1, METRIC_INFINITY);
    assert_eq!(
        updates_for(&b.run(3000), "2001:db8:1::/64"),
        vec![gone, gone]
    );
    let later = updates_for(&b.run(60_000), "2001:db8:1::/64");
    assert!(later.len() >= 3 && later.iter().all(|u| *u == gone));
    assert_eq!(updates_for(&b.run(60_000), "2001:db8:1::/64"), vec![]);
}

/// §3.8.1.1: a request for a prefix is answered with an update for it, or a
/// retraction, and with nothing else.
#[test]
fn a_route_request_is_answered_with_an_update_or_a_retraction() {
    let mut b = Bench::new();
    b.s.originate(p("2001:db8:1::/64"), Origin::Local, 0, b.now);
    b.s.originate(p("2001:db8:2::/64"), Origin::Local, 0, b.now);
    b.run(500);
    let request = |s: &str| Tlv::RouteRequest { prefix: Some(p(s)) };
    b.recv(vec![request("2001:db8:1::/64"), request("2001:db8:9::/64")]);
    assert_eq!(
        sent_tlvs(&b.run(500)),
        vec![
            Tlv::RouterId(rid(1)),
            update("2001:db8:1::/64", 1, 0),
            update("2001:db8:9::/64", 1, METRIC_INFINITY),
        ]
    );
}

#[test]
fn full_dumps_on_request_are_rate_limited() {
    let mut b = Bench::new();
    b.s.originate(p("2001:db8:1::/64"), Origin::Local, 0, b.now);
    b.run(2000);
    let mut dumps = 0;
    for _ in 0..50 {
        b.recv(vec![Tlv::RouteRequest { prefix: None }]);
        dumps += updates_for(&b.run(40), "2001:db8:1::/64").len();
    }
    assert!((2..=3).contains(&dumps), "{dumps} dumps in 2 s");
}

/// §3.3: every Babel speaker has to answer an acknowledgment request, by unicast and
/// within the interval it gives.
#[test]
fn an_acknowledgment_request_is_answered_at_once() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::AckReq {
        nonce: 0xbeef,
        interval: 1,
    }]);
    let ack = (IFACE, Some(ll(PEER)), Tlv::Ack { nonce: 0xbeef });
    assert_eq!(sent(&b.run(0)), vec![ack]);
}

fn seqno_request(prefix: &str, id: u8, seqno: u16, hop_count: u8) -> Tlv {
    Tlv::SeqnoRequest {
        seqno,
        hop_count,
        router_id: rid(id),
        prefix: p(prefix),
    }
}

/// §3.8.1.2: a request for a newer number of ours raises it by one, however much is
/// asked for, and only if we have not got there yet.
#[test]
fn our_seqno_grows_by_one_per_request() {
    let mut b = Bench::new();
    b.s.originate(p("2001:db8:1::/64"), Origin::Local, 0, b.now);
    b.s.originate(p("2001:db8:2::/64"), Origin::Local, 0, b.now);
    b.run(2000);
    b.recv(vec![
        seqno_request("2001:db8:1::/64", 1, 2, 64),
        seqno_request("2001:db8:2::/64", 1, 2, 64),
    ]);
    let out = b.run(500);
    assert_eq!(updates_for(&out, "2001:db8:1::/64"), vec![(2, 0)]);
    assert_eq!(updates_for(&out, "2001:db8:2::/64"), vec![(2, 0)]);
    b.recv(vec![seqno_request("2001:db8:1::/64", 1, 900, 64)]);
    assert_eq!(updates_for(&b.run(500), "2001:db8:1::/64"), vec![(3, 0)]);
    // Another router-id: what we have is an answer already.
    b.recv(vec![seqno_request("2001:db8:1::/64", 7, 900, 64)]);
    assert_eq!(updates_for(&b.run(500), "2001:db8:1::/64"), vec![(3, 0)]);
    // Not our prefix: no answer.
    b.recv(vec![seqno_request("2001:db8:9::/64", 1, 900, 64)]);
    assert_eq!(sent(&b.run(500)), vec![]);
    assert_eq!(b.s.seqno(), 3);
}

/// §3.8.1.2: forwarded by unicast to one neighbour with a route, never back, not
/// twice, and not beyond the hop count. The answer is passed on at once.
#[test]
fn a_seqno_request_is_forwarded_towards_the_originator() {
    let mut b = Bench::new();
    b.link_up(IFACE, 3);
    b.recv(vec![
        Tlv::RouterId(rid(9)),
        update("2001:db8:9::/64", 5, 10),
    ]);
    b.run(2000);

    b.recv_from(IFACE, 3, vec![seqno_request("2001:db8:9::/64", 9, 6, 1)]);
    b.recv(vec![seqno_request("2001:db8:9::/64", 9, 6, 64)]);
    assert_eq!(sent(&b.run(500)), vec![], "hop count 1; and never back");

    let request = seqno_request("2001:db8:9::/64", 9, 6, 64);
    b.recv_from(IFACE, 3, vec![request.clone(), request]);
    let forwarded = seqno_request("2001:db8:9::/64", 9, 6, 63);
    assert_eq!(sent(&b.run(500)), vec![(IFACE, Some(ll(PEER)), forwarded)]);

    b.recv(vec![
        Tlv::RouterId(rid(9)),
        update("2001:db8:9::/64", 6, 10),
    ]);
    assert_eq!(updates_for(&b.run(500), "2001:db8:9::/64"), vec![(6, 106)]);
    // A new number nobody asked for is not worth a triggered update (§3.7.2).
    b.recv(vec![
        Tlv::RouterId(rid(9)),
        update("2001:db8:9::/64", 7, 10),
    ]);
    assert_eq!(sent(&b.run(500)), vec![]);
}

/// §3.8.2.1: with only unfeasible routes left a new sequence number is requested,
/// a few times, until a feasible route arrives.
#[test]
fn starvation_is_answered_with_a_seqno_request() {
    let mut b = Bench::new();
    b.link_up(IFACE, 3);
    b.recv(vec![
        Tlv::RouterId(rid(9)),
        update("2001:db8:9::/64", 5, 10),
    ]);
    b.run(500);
    // We have advertised 106, so this one may lead back to us.
    b.recv_from(
        IFACE,
        3,
        vec![Tlv::RouterId(rid(9)), update("2001:db8:9::/64", 5, 150)],
    );
    assert_eq!(b.route("2001:db8:9::/64"), Some((ll(PEER).into(), 106)));
    b.run(500);
    b.recv(vec![update("2001:db8:9::/64", 5, METRIC_INFINITY)]);
    assert_eq!(b.route("2001:db8:9::/64"), None);

    let request = (IFACE, None, seqno_request("2001:db8:9::/64", 9, 6, 64));
    let count = |out: &[Output]| sent(out).iter().filter(|s| **s == request).count();
    assert_eq!(count(&b.run(500)), 1);
    assert_eq!(count(&b.run(9000)), 2, "repeated after 2 s and 4 s more");

    b.recv_from(
        IFACE,
        3,
        vec![Tlv::RouterId(rid(9)), update("2001:db8:9::/64", 6, 150)],
    );
    assert_eq!(b.route("2001:db8:9::/64"), Some((ll(3).into(), 246)));
    assert_eq!(count(&b.run(20_000)), 0);
}

/// §3.8.2.2: the selected route gets worse than what we have advertised. We keep it,
/// and ask its neighbour for a new sequence number.
#[test]
fn an_unfeasible_update_of_the_selected_route_leads_to_a_request() {
    let mut b = Bench::new();
    b.recv(vec![
        Tlv::RouterId(rid(9)),
        update("2001:db8:9::/64", 5, 10),
    ]);
    b.run(500);
    b.recv(vec![
        Tlv::RouterId(rid(9)),
        update("2001:db8:9::/64", 5, 700),
    ]);
    assert_eq!(b.route("2001:db8:9::/64"), Some((ll(PEER).into(), 106)));
    let request = seqno_request("2001:db8:9::/64", 9, 6, 64);
    assert_eq!(sent(&b.run(500)), vec![(IFACE, Some(ll(PEER)), request)]);
    b.recv(vec![
        Tlv::RouterId(rid(9)),
        update("2001:db8:9::/64", 6, 700),
    ]);
    assert_eq!(b.route("2001:db8:9::/64"), Some((ll(PEER).into(), 796)));
}

/// §4.4: an unknown mandatory sub-TLV disables its TLV, but not what that TLV sets
/// for the ones after it (§4.5). An unknown optional one is skipped. 128 is the
/// source prefix of RFC 9079: taken for a plain route it would attract all traffic.
#[test]
fn a_mandatory_sub_tlv_disables_the_update_but_not_the_parser_state() {
    let mut b = Bench::new();
    let body = "060c 0000 000000000a000002 8000
                0815 02c0 8000 0640 0001 0000 20010db8000100000000000000000009 8001 00
                080b 0200 4006 0640 0001 0000 0007
                0816 0200 4000 0640 0001 0000 20010db800020000 0502 abcd";
    // Lengths: the second TLV is 10 + 16 + 3, the third 10 + 2, the last 10 + 8 + 4.
    let mut bytes = hex(body);
    bytes[15] = 29;
    bytes[46] = 12;
    b.recv_bytes(IFACE, PEER, &packet(&bytes));
    assert_eq!(b.route("2001:db8:1::9/128"), None);
    assert!(b.route("2001:db8:1:7::/64").is_some(), "the default prefix");
    let s = b.s.table.selected(p("2001:db8:2::/64")).unwrap();
    assert_eq!(s.router_id, [0, 0, 0, 0, 0, 0, 0, 9], "the router-id");
}

#[test]
fn only_an_ihu_for_us_counts() {
    let mut b = Bench::new();
    let ihu = |to: u16| Tlv::Ihu {
        rxcost: 500,
        interval: 1200,
        address: Some(ll(to).into()),
    };
    let id = NeighbourId {
        iface: IFACE,
        addr: ll(PEER),
    };
    b.recv(vec![ihu(7)]);
    assert_eq!(b.s.neighbours().cost(&id), 96);
    b.recv(vec![ihu(1)]);
    assert_eq!(b.s.neighbours().cost(&id), 500);
}

/// Anything that decodes is digested, and leaves the speaker working.
#[test]
fn arbitrary_packets_do_no_harm() {
    let mut b = Bench::new();
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let mut body = Vec::new();
        for _ in 0..random() % 6 {
            let len = (random() % 30) as u8;
            body.extend_from_slice(&[(random() % 12) as u8, len]);
            body.extend((0..len).map(|_| (random() % 5 * (random() % 64)) as u8));
        }
        let iface = (random() % 3) as u32;
        let from = (random() % 5) as u16;
        let _ = b.s.receive(iface, ll(from), &packet(&body), b.now);
        b.run(random() % 300);
    }
    b.s.forget(at(IFACE, PEER), b.now);
    b.link_up(IFACE, PEER);
    b.recv(vec![Tlv::RouterId(rid(2)), update("2001:db8:1::/64", 1, 0)]);
    b.run(500);
}

// --- Several speakers ---------------------------------------------------------

/// Speakers `0..n`, node `i` with router-id `i + 1`, and links between them. On link
/// `l` each node uses interface `l + 1` and the address `fe80::<node + 1>`.
struct Net {
    nodes: Vec<Speaker>,
    /// The nodes on each link, and whether it is up.
    links: Vec<(Vec<usize>, bool)>,
    fibs: Vec<BTreeMap<Prefix, (IpAddr, u32, u16)>>,
    /// The prefixes each node holds unreachable.
    held: Vec<BTreeSet<Prefix>>,
    now: u64,
    /// One packet in this many is lost; 0 for none.
    loss: u64,
    packets: u64,
}

impl Net {
    fn new(links: &[&[usize]]) -> Self {
        let count = links.iter().flat_map(|l| l.iter()).max().unwrap() + 1;
        let mut net = Net {
            nodes: (0..count)
                .map(|n| Speaker::new(rid(n as u8 + 1), 1, Limits::default(), 0))
                .collect(),
            links: links.iter().map(|l| (l.to_vec(), true)).collect(),
            fibs: vec![BTreeMap::new(); count],
            held: vec![BTreeSet::new(); count],
            now: 0,
            loss: 0,
            packets: 0,
        };
        for n in 0..count {
            net.add_interfaces(n);
        }
        net
    }

    fn add_interfaces(&mut self, n: usize) {
        for (l, (members, _)) in self.links.iter().enumerate() {
            if members.contains(&n) {
                let v4 = Ipv4Addr::new(10, 255, l as u8, n as u8 + 1);
                self.nodes[n].set_interface(
                    l as u32 + 1,
                    Some(ll(n as u16 + 1)),
                    Some(v4),
                    self.now,
                );
            }
        }
    }

    /// Replace a node with a new one, as after a crash.
    fn restart(&mut self, n: usize) {
        self.nodes[n] = Speaker::new(rid(n as u8 + 1), 1, Limits::default(), self.now);
        self.fibs[n].clear();
        self.held[n].clear();
        self.add_interfaces(n);
    }

    fn deliver(&mut self) {
        loop {
            let mut idle = true;
            for n in 0..self.nodes.len() {
                for output in self.nodes[n].take_outputs() {
                    idle = false;
                    self.carry_out(n, output);
                }
            }
            if idle {
                return;
            }
        }
    }

    fn carry_out(&mut self, n: usize, output: Output) {
        match output {
            Output::Send { iface, to, data } => {
                let (members, up) = &self.links[iface as usize - 1];
                if !up {
                    return;
                }
                for m in members.clone() {
                    self.packets += 1;
                    if self.loss != 0 && self.packets * 7919 % 9973 % self.loss == 0 {
                        continue;
                    }
                    if m != n && to.is_none_or(|a| a == ll(m as u16 + 1)) {
                        self.nodes[m]
                            .receive(iface, ll(n as u16 + 1), &data, self.now)
                            .unwrap();
                    }
                }
            }
            Output::Install {
                prefix,
                next_hop,
                iface,
                metric,
            } => {
                self.held[n].remove(&prefix);
                self.fibs[n].insert(prefix, (next_hop, iface, metric));
            }
            Output::Unreachable(prefix) => {
                self.fibs[n].remove(&prefix);
                assert!(self.held[n].insert(prefix));
            }
            Output::Withdraw(prefix) => {
                assert!(self.fibs[n].remove(&prefix).is_some() || self.held[n].remove(&prefix));
            }
            Output::Link { .. } | Output::LimitReached(_) => {}
        }
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        loop {
            self.deliver();
            let next = self.nodes.iter().map(Speaker::next_wakeup).min().unwrap();
            if next > end {
                break;
            }
            self.now = self.now.max(next);
            for node in &mut self.nodes {
                node.tick(self.now);
            }
            self.check_loops();
        }
        self.now = end;
    }

    /// The route node `n` uses for `prefix`: its own, or else the default route, unless
    /// the prefix is held unreachable or the node is where it is.
    fn lookup(&self, n: usize, prefix: &Prefix) -> Option<IpAddr> {
        let own = self.fibs[n].get(prefix);
        let is_final = self.held[n].contains(prefix) || self.nodes[n].originates(*prefix);
        let default = self.fibs[n].get(&p(DEFAULT)).filter(|_| !is_final);
        let (next_hop, iface, _) = own.or(default.filter(|_| !prefix.is_ipv4()))?;
        self.links[*iface as usize - 1].1.then_some(*next_hop)
    }

    /// Following the routes from any node never comes back to it.
    fn check_loops(&self) {
        let prefixes: BTreeSet<&Prefix> = self.fibs.iter().flat_map(|f| f.keys()).collect();
        for start in 0..self.nodes.len() {
            for prefix in &prefixes {
                let mut at = start;
                let mut hops = 0;
                while let Some(next_hop) = self.lookup(at, prefix) {
                    at = match next_hop {
                        IpAddr::V4(a) => a.octets()[3] as usize - 1,
                        IpAddr::V6(a) => a.segments()[7] as usize - 1,
                    };
                    hops += 1;
                    assert!(hops <= self.nodes.len(), "a loop for {prefix}");
                }
            }
        }
    }

    /// The node `n` forwards `prefix` to, and its metric.
    fn via(&self, n: usize, prefix: &str) -> Option<(usize, u16)> {
        let (next_hop, _, metric) = self.fibs[n].get(&p(prefix))?;
        let node = match next_hop {
            IpAddr::V4(a) => a.octets()[3] as usize - 1,
            IpAddr::V6(a) => a.segments()[7] as usize - 1,
        };
        Some((node, *metric))
    }
}

const V4: &str = "10.1.0.0/24";
const V6: &str = "2001:db8:1::/64";
const DEFAULT: &str = "::/0";

/// Node 0 originates [`V4`] and [`V6`].
fn net(links: &[&[usize]]) -> Net {
    let mut net = Net::new(links);
    for prefix in [V4, V6] {
        net.nodes[0].originate(p(prefix), Origin::Local, 0, 0);
    }
    net
}

#[test]
fn routes_cross_a_chain_in_both_families_and_are_withdrawn() {
    let mut n = net(&[&[0, 1], &[1, 2]]);
    n.run(12_000);
    for prefix in [V4, V6] {
        assert_eq!(n.via(1, prefix), Some((0, 256)));
        assert_eq!(n.via(2, prefix), Some((1, 512)));
        assert_eq!(n.via(0, prefix), None);
    }
    for prefix in [V4, V6] {
        let now = n.now;
        n.nodes[0].stop_originating(p(prefix), Origin::Local, now);
    }
    n.run(2000);
    assert!(n.fibs.iter().all(BTreeMap::is_empty), "{:?}", n.fibs);
    n.run(200_000);
    assert!(n.fibs.iter().all(BTreeMap::is_empty), "{:?}", n.fibs);
}

/// After an outage the originator still sends the sequence number and metric of
/// before, and that has to be good enough.
#[test]
fn routes_return_after_an_outage_of_any_length() {
    for outage in [3_000, 12_000, 30_000, 100_000, 400_000] {
        let mut n = net(&[&[0, 1], &[1, 2]]);
        n.run(12_000);
        n.links[0].1 = false;
        n.run(outage);
        if outage > 12_000 {
            assert_eq!(n.via(1, V6), None, "{outage} ms");
            assert_eq!(n.via(2, V6), None, "{outage} ms");
        }
        n.links[0].1 = true;
        n.run(12_000);
        assert_eq!(n.via(1, V6), Some((0, 256)), "{outage} ms");
        assert_eq!(n.via(2, V4), Some((1, 512)), "{outage} ms");
    }
}

/// The originator crashes and comes back with an older sequence number than the one
/// the network knows.
#[test]
fn a_restarted_originator_catches_up_with_its_old_sequence_number() {
    let mut n = net(&[&[0, 1], &[1, 2]]);
    n.nodes[0].seqno = 6;
    n.run(12_000);
    n.restart(0);
    let now = n.now;
    n.nodes[0].originate(p(V6), Origin::Local, 0, now);
    n.run(30_000);
    assert_eq!(n.via(1, V6), Some((0, 256)));
    assert_eq!(n.via(2, V6), Some((1, 512)));
}

/// A ring: when the short way breaks the long way is unfeasible for some nodes, and
/// only a new sequence number from the originator makes it usable.
#[test]
fn a_ring_reroutes_with_a_new_sequence_number() {
    let mut n = net(&[&[0, 1], &[1, 2], &[2, 3], &[3, 0]]);
    n.run(20_000);
    assert_eq!(n.via(1, V6), Some((0, 256)));
    n.links[0].1 = false;
    n.run(20_000);
    assert_eq!(n.via(1, V6), Some((2, 768)));
    assert_eq!(n.via(2, V4), Some((3, 512)));
    assert!(n.nodes[0].seqno() > 1);
    n.links[0].1 = true;
    n.run(30_000);
    assert_eq!(n.via(1, V6), Some((0, 256)));
}

/// Nodes on one LAN, and one behind it.
#[test]
fn a_shared_link_converges_and_survives_the_loss_of_a_router() {
    let mut n = net(&[&[0, 1, 2], &[1, 3], &[2, 3]]);
    n.run(20_000);
    let (first, metric) = n.via(3, V6).unwrap();
    assert_eq!(metric, 512);
    let link = first; // link 1 is that of node 1, link 2 that of node 2
    n.links[link].1 = false;
    n.run(20_000);
    let (second, metric) = n.via(3, V6).unwrap();
    assert_eq!(metric, 512);
    assert_ne!(first, second);
}

/// Shutting down retracts what we originate and what we pass on.
#[test]
fn a_goodbye_retracts_every_route() {
    let mut n = net(&[&[0, 1], &[1, 2]]);
    n.run(12_000);
    let now = n.now;
    n.nodes[1].goodbye(now);
    let outputs = n.nodes[1].take_outputs();
    assert_eq!(updates_for(&outputs, V6).len(), 2, "one per interface");
    for output in outputs {
        n.carry_out(1, output);
    }
    n.nodes[2].tick(now + BATCH_MS);
    n.nodes[2]
        .take_outputs()
        .into_iter()
        .for_each(|o| n.carry_out(2, o));
    assert_eq!(n.via(2, V6), None);
    assert_eq!(n.via(2, V4), None);
}

/// Random networks with links that come and go and lose every tenth packet: there is
/// never a loop, and when the links settle every node has the shortest path.
#[test]
fn random_networks_stay_loop_free_and_settle_on_the_shortest_paths() {
    const NODES: usize = 6;
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 20) as usize % n
    };
    for round in 0..40 {
        let mut links: Vec<Vec<usize>> = (1..NODES).map(|n| vec![random(n), n]).collect();
        for _ in 0..4 {
            let (a, b) = (random(NODES), random(NODES));
            if a != b {
                links.push(vec![a, b]);
            }
        }
        let links: Vec<&[usize]> = links.iter().map(Vec::as_slice).collect();
        let mut n = net(&links);
        n.loss = 10;
        for _ in 0..30 {
            let l = random(links.len());
            n.links[l].1 = random(3) > 0;
            n.run(random(15_000) as u64);
        }
        n.loss = 0;
        n.links.iter_mut().for_each(|l| l.1 = true);
        n.run(60_000);

        let mut hops = [
            0,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        ];
        for _ in 0..NODES {
            for l in &links {
                hops[l[0]] = hops[l[0]].min(hops[l[1]].saturating_add(1));
                hops[l[1]] = hops[l[1]].min(hops[l[0]].saturating_add(1));
            }
        }
        for (node, hops) in hops.iter().enumerate().skip(1) {
            for prefix in [V4, V6] {
                let metric = n.via(node, prefix).map(|(_, m)| m as usize);
                assert_eq!(metric, Some(hops * 256), "round {round}, node {node}");
            }
        }
    }
}

// --- Hostile and broken neighbours, and stopping ----------------------------

fn reached(outputs: &[Output]) -> Vec<Limit> {
    let limit = |o: &Output| match o {
        Output::LimitReached(l) => Some(*l),
        _ => None,
    };
    outputs.iter().filter_map(limit).collect()
}

/// Anybody on the link can send from any number of addresses. That must fill neither
/// our tables nor, with an IHU for each of them, the link.
#[test]
fn senders_without_hellos_get_neither_routes_nor_ihus() {
    let mut b = Bench::with_limits(Limits {
        neighbours: 50,
        ..Limits::default()
    });
    for peer in 100..300 {
        let body = vec![Tlv::RouterId(rid(9)), update(V6, 1, 0)];
        b.recv_from(IFACE, peer, body);
    }
    assert_eq!(b.s.neighbours.ids().count(), 50);
    assert_eq!(b.s.table.prefixes_of(neighbour(100)), vec![]);
    let out = b.run(4000);
    assert_eq!(reached(&out), vec![Limit::Neighbours], "reported once");
    let hellos = out.into_iter().filter_map(|o| match o {
        Output::Send { data, .. } => Some(Packet::decode(&data).unwrap().body),
        _ => None,
    });
    let ihus = hellos.flatten().filter(|t| matches!(t, Tlv::Ihu { .. }));
    assert_eq!(ihus.count(), 1, "only for the real neighbour");
}

fn neighbour(n: u16) -> NeighbourId {
    NeighbourId {
        iface: IFACE,
        addr: ll(n),
    }
}

/// One neighbour cannot take the whole route table, and all together cannot make it
/// grow without end. Known routes are still updated once a limit is reached.
#[test]
fn the_route_table_is_bounded_per_neighbour_and_in_total() {
    let mut b = Bench::with_limits(Limits {
        routes_per_neighbour: 100,
        routes: 150,
        ..Limits::default()
    });
    let prefix = |n: u16, i: u16| format!("2001:db8:{n:x}:{i:x}::/64");
    let announce = |b: &mut Bench, n: u16| {
        let updates = (0..200).map(|i| update(&prefix(n, i), 1, 0));
        let body = std::iter::once(Tlv::RouterId(rid(9))).chain(updates);
        b.recv_from(IFACE, n, body.collect());
        b.s.table.prefixes_of(neighbour(n)).len()
    };
    b.link_up(IFACE, 3);
    assert_eq!(announce(&mut b, PEER), 100);
    assert_eq!(announce(&mut b, 3), 50);
    let first = prefix(PEER, 0);
    b.recv(vec![Tlv::RouterId(rid(9)), update(&first, 1, 50)]);
    assert_eq!(b.route(&first), Some((ll(PEER).into(), 146)));
    announce(&mut b, PEER);
    let both = vec![Limit::RoutesPerNeighbour, Limit::Routes];
    assert_eq!(reached(&b.s.take_outputs()), both, "each reported once");

    // A retracted route takes up room only until it is flushed.
    b.recv(vec![Tlv::RetractAll {
        interval: 1600,
        seqno: 1,
    }]);
    b.run(57_000);
    assert_eq!(announce(&mut b, 3), 100);
}

/// However long the interval a neighbour announces, its route expires. The interval
/// 0xFFFF means that it will not be repeated.
#[test]
fn no_interval_keeps_a_route_for_ever() {
    for interval in [u16::MAX, u16::MAX - 1] {
        let mut b = Bench::new();
        let Tlv::Update { prefix, .. } = update(V6, 1, 0) else {
            unreachable!()
        };
        let update = Tlv::Update {
            flags: 0,
            interval,
            seqno: 1,
            metric: 0,
            prefix,
            v4_via_v6: false,
        };
        b.recv(vec![Tlv::RouterId(rid(2)), update]);
        for _ in 0..70 {
            assert!(b.route(V6).is_some() || b.now > 1_700_000, "{}", b.now);
            b.hello(IFACE, PEER);
            b.run(30_000);
        }
        assert_eq!(b.route(V6), None);
    }
}

/// A packet of thousands of wildcard retractions costs no more than one.
#[test]
fn repeated_wildcard_retractions_have_nothing_left_to_do() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    assert_eq!(b.s.table.prefixes_of(neighbour(PEER)), vec![p(V6)]);
    let retract = Tlv::RetractAll {
        interval: 1600,
        seqno: 1,
    };
    b.recv(vec![retract]);
    assert_eq!(b.s.table.prefixes_of(neighbour(PEER)), vec![]);
}

/// A neighbour that keeps sending changes cannot hold back our triggered update.
#[test]
fn a_triggered_update_is_not_postponed_by_further_changes() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    b.run(3000);
    let mut out = Vec::new();
    for i in 0..10 {
        let metric = 500 + i;
        b.recv(vec![Tlv::RouterId(rid(3)), update(V6, 1, metric)]);
        out.extend(b.run(50));
    }
    assert!(!updates_for(&out, V6).is_empty());
}

/// A better but unfeasible route of another originator: one request, not one per
/// repetition of the update.
#[test]
fn requests_for_another_originator_are_not_repeated_at_once() {
    let mut b = Bench::new();
    b.link_up(IFACE, 3);
    // We advertise (seqno 5, metric 96) for originator 9, and then select 2.
    b.recv(vec![Tlv::RouterId(rid(9)), update(V6, 5, 0)]);
    b.run(2000);
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 400)]);
    b.run(2000);
    let mut out = Vec::new();
    for _ in 0..5 {
        b.recv_from(IFACE, 3, vec![Tlv::RouterId(rid(9)), update(V6, 4, 10)]);
        out.extend(b.run(300));
    }
    let is_request = |t: &Tlv| matches!(t, Tlv::SeqnoRequest { .. });
    let requests: Vec<_> = sent_tlvs(&out).into_iter().filter(is_request).collect();
    assert_eq!(requests.len(), 1, "{requests:?}");
}

/// Whoever stops the speaker must not be left with its routes.
#[test]
fn a_goodbye_withdraws_the_installed_routes() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    b.run(1000);
    b.s.goodbye(b.now);
    let out = b.s.take_outputs();
    assert!(out.contains(&Output::Withdraw(p(V6))), "{out:?}");
}

// --- Hold time (§3.5.4) -------------------------------------------------------

/// Whether a prefix became unreachable or was removed, in order.
fn removals(outputs: &[Output], prefix: &str) -> Vec<Output> {
    let of_prefix =
        |o: &&Output| **o == Output::Unreachable(p(prefix)) || **o == Output::Withdraw(p(prefix));
    outputs.iter().filter(of_prefix).cloned().collect()
}

/// The nonces of the Acknowledgment Requests sent to `peer`, each of which has to
/// follow a retraction of `prefix` in its packet.
fn ack_requests(outputs: &[Output], peer: u16, prefix: &str) -> Vec<u16> {
    let mut nonces = Vec::new();
    for o in outputs {
        let Output::Send { to, data, .. } = o else {
            continue;
        };
        let body = Packet::decode(data).unwrap().body;
        for (i, tlv) in body.iter().enumerate() {
            if let Tlv::AckReq { nonce, .. } = tlv {
                assert_eq!(*to, Some(ll(peer)), "only who may still use us is asked");
                let retracts = |t: &Tlv| {
                    matches!(t, Tlv::Update { prefix: q, metric, .. }
                        if *q == p(prefix) && *metric == METRIC_INFINITY)
                };
                assert!(body[..i].iter().any(retracts), "{body:?}");
                nonces.push(*nonce);
            }
        }
    }
    nonces
}

/// A bench with a route from `PEER` that has also been advertised to neighbour 3, and
/// then retracted by `PEER`. With what came of the retraction.
fn retracted_bench() -> (Bench, Vec<Output>) {
    let mut b = Bench::new();
    b.link_up(IFACE, 3);
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    b.run(2000);
    b.recv(vec![update(V6, 1, METRIC_INFINITY)]);
    let out = b.run(200);
    (b, out)
}

/// A retracted prefix is unreachable, rather than left to a shorter one, until every
/// neighbour that may still send us its packets has acknowledged the retraction.
#[test]
fn a_retracted_prefix_is_unreachable_until_the_neighbours_know() {
    let (mut b, out) = retracted_bench();
    assert_eq!(removals(&out, V6), vec![Output::Unreachable(p(V6))]);
    let nonces = ack_requests(&out, 3, V6);
    assert_eq!(nonces.len(), 1);
    let nonce = nonces[0];
    // Neither another nonce nor another neighbour will do.
    let wrong = nonce.wrapping_add(1);
    b.recv_from(IFACE, 3, vec![Tlv::Ack { nonce: wrong }]);
    b.recv(vec![Tlv::Ack { nonce }]);
    assert_eq!(removals(&b.run(100), V6), vec![]);
    b.recv_from(IFACE, 3, vec![Tlv::Ack { nonce }]);
    assert_eq!(removals(&b.run(100), V6), vec![Output::Withdraw(p(V6))]);
    assert_eq!(removals(&b.run(60_000), V6), vec![]);
}

/// A neighbour that never acknowledges is asked a few times; its route has expired
/// after the hold time in any case.
#[test]
fn without_acknowledgments_a_prefix_is_unreachable_for_the_hold_time() {
    let (mut b, out) = retracted_bench();
    let mut asked = ack_requests(&out, 3, V6).len();
    for _ in 0..13 {
        b.hello(IFACE, 3);
        let out = b.run(4000);
        asked += ack_requests(&out, 3, V6).len();
        assert_eq!(removals(&out, V6), vec![]);
    }
    assert!((2..=5).contains(&asked), "{asked}");
    let out = b.run(6000);
    assert_eq!(removals(&out, V6), vec![Output::Withdraw(p(V6))]);
}

/// Who has retracted the prefix itself does not use us, nor does who is gone.
#[test]
fn nobody_who_cannot_use_us_is_waited_for() {
    let mut b = Bench::new();
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    b.run(2000);
    b.recv(vec![update(V6, 1, METRIC_INFINITY)]);
    let withdrawn = vec![Output::Withdraw(p(V6))];
    assert_eq!(removals(&b.run(200), V6), withdrawn);

    let (mut b, _) = retracted_bench();
    b.recv_from(IFACE, 3, vec![update(V6, 1, METRIC_INFINITY)]);
    assert_eq!(
        removals(&b.run(200), V6),
        vec![],
        "it had no route to retract"
    );
    b.s.forget(at(IFACE, 3), b.now);
    assert_eq!(removals(&b.run(200), V6), withdrawn);
}

fn at(iface: u32, peer: u16) -> NeighbourId {
    NeighbourId {
        iface,
        addr: ll(peer),
    }
}

/// The links that were reported as lost.
fn lost(outputs: &[Output]) -> Vec<NeighbourId> {
    let lost = |o: &Output| match o {
        Output::Link {
            neighbour,
            up: false,
            ..
        } => Some(*neighbour),
        _ => None,
    };
    outputs.iter().filter_map(lost).collect()
}

/// Neighbours on two links can have the same link-local address. Losing one of them
/// moves its routes to the other and leaves that one alone.
#[test]
fn a_neighbour_is_forgotten_on_its_own_interface_only() {
    for (failed, other) in [(IFACE, 2), (2, IFACE)] {
        let mut b = Bench::new();
        b.s.set_interface(2, Some(ll(1)), None, b.now);
        b.link_up(2, PEER);
        for iface in [IFACE, 2] {
            b.recv_from(iface, PEER, vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
        }
        b.run(500);
        b.s.forget(at(failed, PEER), b.now);
        let out = b.run(200);
        assert_eq!(lost(&out), [at(failed, PEER)]);
        let used: Vec<_> = b.s.selected_routes().map(|(_, r)| r.neighbour).collect();
        assert_eq!(used, [at(other, PEER)]);
    }
}

/// All neighbours on a removed interface are lost at once, and nobody else.
#[test]
fn a_removed_interface_takes_its_neighbours_with_it() {
    const OTHER: &str = "2001:db8:2::/64";
    let mut b = Bench::new();
    b.s.set_interface(2, Some(ll(1)), None, b.now);
    b.link_up(IFACE, 3);
    b.link_up(2, PEER);
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    b.recv_from(IFACE, 3, vec![Tlv::RouterId(rid(3)), update(OTHER, 1, 0)]);
    b.recv_from(2, PEER, vec![Tlv::RouterId(rid(2)), update(V6, 1, 50)]);
    b.run(500);
    b.s.remove_interface(IFACE, b.now);
    let out = b.run(200);
    assert_eq!(lost(&out), [at(IFACE, PEER), at(IFACE, 3)]);
    let left: Vec<_> = b.s.neighbours().ids().collect();
    assert_eq!(left, [at(2, PEER)]);
    let used: Vec<_> =
        b.s.selected_routes()
            .map(|(p, r)| (p, r.neighbour))
            .collect();
    assert_eq!(used, [(p(V6), at(2, PEER))]);
}

fn sent_on(outputs: &[Output], iface: u32) -> usize {
    let is_there = |o: &&Output| matches!(o, Output::Send { iface: i, .. } if *i == iface);
    outputs.iter().filter(is_there).count()
}

/// Nothing is sent on a removed interface, not even what was waiting. When it is back it
/// starts like a new one, with the usual cost unless another one is set.
#[test]
fn a_removed_interface_is_silent_until_it_is_back() {
    let mut b = Bench::new();
    b.s.set_rxcost(IFACE, 500);
    b.recv(vec![Tlv::RouteRequest { prefix: None }]);
    b.s.take_outputs();
    b.s.remove_interface(IFACE, b.now);
    assert_eq!(sent_on(&b.run(40_000), IFACE), 0);
    // A datagram that was still on its way.
    b.hello(IFACE, PEER);
    assert_eq!(b.s.neighbours().ids().count(), 0);

    b.s.set_interface(IFACE, Some(ll(1)), None, b.now);
    let out = b.run(300);
    let is_retraction = |o: &&Output| match o {
        Output::Send { data, .. } => {
            let body = Packet::decode(data).unwrap().body;
            matches!(body[..], [Tlv::RetractAll { .. }])
        }
        _ => false,
    };
    assert_eq!(out.iter().filter(is_retraction).count(), 3);
    b.link_up(IFACE, PEER);
    let id = at(IFACE, PEER);
    assert_eq!(b.s.neighbours().rxcost(&id), 256);
}

/// The neighbours on a removed interface cannot acknowledge anything. A prefix that waits
/// only for them is released, one that is lost together with them never waits, and one that
/// others may use goes on waiting for those.
#[test]
fn nobody_on_a_removed_interface_is_waited_for() {
    let withdrawn = vec![Output::Withdraw(p(V6))];
    let (mut b, out) = retracted_bench();
    assert_eq!(removals(&out, V6), vec![Output::Unreachable(p(V6))]);
    b.s.remove_interface(IFACE, b.now);
    assert_eq!(removals(&b.run(0), V6), withdrawn);

    for has_other in [false, true] {
        let mut b = Bench::new();
        b.link_up(IFACE, 3);
        b.s.set_interface(2, Some(ll(1)), None, b.now);
        if has_other {
            b.link_up(2, 4);
        }
        b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
        b.run(2000);
        b.s.remove_interface(IFACE, b.now);
        let out = b.run(200);
        if has_other {
            assert_eq!(removals(&out, V6), vec![Output::Unreachable(p(V6))]);
            assert_eq!(ack_requests(&out, 4, V6).len(), 1);
        } else {
            assert_eq!(removals(&out, V6), withdrawn);
        }
        assert_eq!(sent_on(&out, IFACE), 0);
        assert!(sent_on(&out, 2) > 0, "the retraction");
    }
}

/// A neighbour that sends our own route back uses us, even if it had retracted another
/// one before.
#[test]
fn a_neighbour_that_uses_our_route_is_waited_for() {
    let mut b = Bench::new();
    b.s.originate(p(V6), Origin::Redistributed, 0, b.now);
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    b.recv(vec![update(V6, 1, METRIC_INFINITY)]);
    b.run(500);
    b.recv(vec![Tlv::RouterId(rid(1)), update(V6, 1, 96)]);
    b.s.stop_originating(p(V6), Origin::Redistributed, b.now);
    let out = b.run(200);
    assert_eq!(removals(&out, V6), vec![Output::Unreachable(p(V6))]);
    assert_eq!(ack_requests(&out, PEER, V6).len(), 1);
}

/// A route that is found while the prefix is unreachable replaces that, and a late
/// acknowledgment does no harm, not even in the next hold time.
#[test]
fn a_new_route_ends_the_hold_time() {
    let (mut b, out) = retracted_bench();
    let nonce = ack_requests(&out, 3, V6)[0];
    b.recv(vec![Tlv::RouterId(rid(2)), update(V6, 1, 0)]);
    let out = b.run(2000);
    assert!(b.route(V6).is_some());
    assert_eq!(removals(&out, V6), vec![]);
    assert!(ack_requests(&out, 3, V6).is_empty());
    b.recv(vec![update(V6, 1, METRIC_INFINITY)]);
    b.recv_from(IFACE, 3, vec![Tlv::Ack { nonce }]);
    let out = b.run(200);
    assert_eq!(removals(&out, V6), vec![Output::Unreachable(p(V6))]);

    b.s.goodbye(b.now);
    let out = b.s.take_outputs();
    assert_eq!(removals(&out, V6), vec![Output::Withdraw(p(V6))]);
}

/// The loop of §3.5.4: 1 has a default route via 0 and a more specific one via 2. If
/// 2 goes away, 0 still sends the packets for it to 1, which must not send them back.
/// [`Net::run`] looks for loops at every step.
#[test]
fn a_lost_prefix_does_not_loop_through_the_default_route() {
    for loss in [0, 2, 3, 5] {
        let mut n = Net::new(&[&[0, 1], &[1, 2]]);
        n.nodes[0].originate(p(DEFAULT), Origin::Local, 0, 0);
        n.nodes[2].originate(p(V6), Origin::Local, 0, 0);
        n.run(12_000);
        assert_eq!(n.via(0, V6), Some((1, 512)));
        n.loss = loss;
        n.nodes[2].stop_originating(p(V6), Origin::Local, n.now);
        n.run(5000);
        n.loss = 0;
        n.run(60_000);
        assert_eq!(n.via(0, V6), None);
        assert!(n.held.iter().all(BTreeSet::is_empty));
        assert_eq!(
            n.lookup(1, &p(V6)),
            Some(ll(1).into()),
            "back to the default"
        );
    }
}
