//! What a speaker says before its first routes. Its neighbours may still hold routes
//! from before a crash, which it knows nothing about.

use super::*;

/// The updates and wildcard retractions sent on `iface`, by packet: `None` for a
/// retraction of everything.
fn told(outputs: &[Output], iface: u32) -> Vec<Vec<Option<Prefix>>> {
    let packet = |o: &Output| match o {
        Output::Send { iface: i, data, .. } if *i == iface => {
            let told = |t| match t {
                Tlv::RetractAll { .. } => Some(None),
                Tlv::Update { prefix, .. } => Some(Some(prefix)),
                _ => None,
            };
            let body = Packet::decode(data).unwrap().body;
            Some(body.into_iter().filter_map(told).collect())
        }
        _ => None,
    };
    let packets = outputs.iter().filter_map(packet);
    packets.filter(|p: &Vec<_>| !p.is_empty()).collect()
}

fn run_from(s: &mut Speaker, from: u64, until: u64) -> Vec<Output> {
    let mut now = from;
    while s.next_wakeup() <= until {
        now = now.max(s.next_wakeup());
        s.tick(now);
    }
    s.take_outputs()
}

/// The retraction goes out a few times, each in a packet of its own, and never after a
/// route, which it would take back.
#[test]
fn everything_is_retracted_before_the_first_route() {
    let mut s = Speaker::new(rid(1), 1, Limits::default(), 0);
    s.set_interface(IFACE, Some(ll(1)), None, 0);
    s.originate(p(V6), Origin::Local, 0, 0);
    let start = told(&run_from(&mut s, 0, 250), IFACE);
    let route = vec![Some(p(V6))];
    assert_eq!(start, [vec![None], vec![None], vec![None], route.clone()]);
    let later = told(&run_from(&mut s, 250, 60_000), IFACE);
    assert!(later.iter().all(|packet| *packet == route), "{later:?}");
}

/// The same on an interface that appears later, or gets its address later, without
/// disturbing the others.
#[test]
fn an_interface_that_appears_later_starts_with_a_retraction_too() {
    let mut b = Bench::new();
    b.s.originate(p(V6), Origin::Local, 0, b.now);
    b.run(20_000);
    b.s.set_interface(2, None, None, b.now);
    b.run(5000);
    b.s.set_interface(2, Some(ll(1)), None, b.now);
    let out = b.run(250);
    let route = vec![Some(p(V6))];
    assert_eq!(told(&out, 2), [vec![None], vec![None], vec![None], route]);
    assert!(told(&out, IFACE).iter().flatten().all(Option::is_some));
    // Learning the same address again is nothing new.
    b.s.set_interface(2, Some(ll(1)), None, b.now);
    assert!(told(&b.run(20_000), 2)
        .iter()
        .flatten()
        .all(Option::is_some));
}

/// A neighbour uses the link after two Hellos, so the first one does not wait for the next
/// round. It is not sent at once either: a neighbour that starts at the same time, as when a
/// cable is plugged in, would not be listening yet.
#[test]
fn an_interface_that_can_send_gets_a_hello_soon() {
    let hellos = |outputs: &[Output], iface: u32| {
        let is_hello = |t: &Tlv| matches!(t, Tlv::Hello { .. });
        let sent = outputs.iter().filter(|o| match o {
            Output::Send { iface: i, data, .. } if *i == iface => {
                Packet::decode(data).unwrap().body.iter().any(is_hello)
            }
            _ => false,
        });
        sent.count()
    };
    let mut s = Speaker::new(rid(1), 1, Limits::default(), 0);
    run_from(&mut s, 0, 500);
    s.set_interface(2, None, None, 500);
    assert_eq!(hellos(&run_from(&mut s, 500, 1000), 2), 0);
    s.set_interface(2, Some(ll(1)), None, 1000);
    assert_eq!(hellos(&run_from(&mut s, 1000, 1050), 2), 0);
    assert_eq!(hellos(&run_from(&mut s, 1050, 1200), 2), 1);
    // The next ones keep to the interval, also if the address is learned again.
    s.set_interface(2, Some(ll(1)), None, 1200);
    assert_eq!(hellos(&run_from(&mut s, 1200, 5000), 2), 0);
    assert_eq!(hellos(&run_from(&mut s, 5000, 5200), 2), 1);
}

/// A router crashes, is back at once and announces another prefix than before. The old
/// one is gone, and does not come back when the link is usable again after two Hellos.
#[test]
fn a_restarted_router_takes_back_what_it_announced_before() {
    const OLD: &str = "2001:db8:5::/64";
    let mut net = Net::new(&[&[0, 1], &[1, 2]]);
    let now = net.now;
    net.nodes[0].originate(p(V6), Origin::Local, 0, now);
    net.nodes[0].originate(p(OLD), Origin::Local, 0, now);
    net.run(9000);
    assert!(net.via(2, V6).is_some() && net.via(2, OLD).is_some());

    net.restart(0);
    let now = net.now;
    net.nodes[0].originate(p(V6), Origin::Local, 0, now);
    for _ in 0..85 {
        net.run(100);
        if net.now > now + 500 {
            assert_eq!((net.via(1, OLD), net.via(2, OLD)), (None, None));
        }
    }
    assert!(net.via(1, V6).is_some() && net.via(2, V6).is_some());
}

/// A restarted router has forgotten its distances. If it lost its route at the same
/// time, it must not take the one its neighbour still has through it.
/// ([`Net::check_loops`] sees that.)
#[test]
fn a_restarted_router_does_not_use_a_route_through_itself() {
    let mut net = Net::new(&[&[0, 1], &[1, 2]]);
    let now = net.now;
    net.nodes[0].originate(p(V6), Origin::Local, 0, now);
    net.run(9000);
    assert!(net.via(2, V6).is_some());
    net.links[0].1 = false;
    net.restart(1);
    net.run(120_000);
    assert_eq!((net.via(1, V6), net.via(2, V6)), (None, None));
}

/// A neighbour that asks for our routes while we are starting gets them once we have, and
/// does not keep us awake until then.
#[test]
fn a_request_while_starting_is_answered_after_it() {
    let mut s = Speaker::new(rid(1), 1, Limits::default(), 0);
    s.set_interface(IFACE, Some(ll(1)), None, 0);
    s.originate(p(V6), Origin::Local, 0, 0);
    let mut writer = PacketWriter::default();
    writer.push(&Tlv::RouteRequest { prefix: None });
    writer.push(&Tlv::RouteRequest {
        prefix: Some(p(V6)),
    });
    let request = writer.finish().remove(0);
    let mut out = Vec::new();
    let mut ticks = 0;
    let mut now = 0;
    s.receive(IFACE, ll(PEER), &request, 0).unwrap();
    while now < 900 {
        now = now.max(s.next_wakeup());
        s.tick(now);
        out.extend(s.take_outputs());
        ticks += 1;
    }
    assert!(ticks <= 6, "{ticks}");
    let route = vec![Some(p(V6))];
    assert_eq!(
        told(&out, IFACE),
        [vec![None], vec![None], vec![None], route]
    );
}

/// Like [`run_from`], on an interface where nothing can be sent.
fn run_failing(s: &mut Speaker, from: u64, until: u64) -> Vec<Output> {
    let mut now = from;
    let mut all = Vec::new();
    while s.next_wakeup() <= until {
        now = now.max(s.next_wakeup());
        s.tick(now);
        for output in s.take_outputs() {
            if matches!(output, Output::Send { to: None, .. }) {
                s.send_failed(IFACE, now);
            }
            all.push(output);
        }
    }
    all
}

/// An address that is still tentative cannot be used for sending. Those retractions do
/// not count, and no route goes out before three that do.
#[test]
fn retractions_that_were_not_sent_do_not_count() {
    let route = vec![Some(p(V6))];
    for sent in 0..=3 {
        let mut s = Speaker::new(rid(1), 1, Limits::default(), 0);
        s.set_interface(IFACE, Some(ll(1)), None, 0);
        s.originate(p(V6), Origin::Local, 0, 0);
        // The next one is on its way 100 ms after the last.
        let from = 100 * sent;
        if sent > 0 {
            run_from(&mut s, 0, from - 1);
        }
        let failed = told(&run_failing(&mut s, from, 20_000), IFACE);
        if sent < 3 {
            assert!(failed.iter().all(|t| *t == [None]), "{sent}: {failed:?}");
            assert!(
                (18..=22).contains(&failed.len()),
                "{sent}: {}",
                failed.len()
            );
        }
        let start = told(&run_from(&mut s, 20_000, 21_500), IFACE);
        let last = start
            .iter()
            .rposition(|t| *t == [None])
            .map_or(0, |i| i + 1);
        let missing = 3 - usize::try_from(sent).unwrap();
        assert!(last >= missing && last <= 3, "{sent}: {start:?}");
        if sent < 3 {
            assert!(start[last..].iter().eq([&route]), "{sent}: {start:?}");
        }
    }
}

/// Once the routes are out, a failure must not take them back.
#[test]
fn a_failure_after_the_start_retracts_nothing() {
    let mut s = Speaker::new(rid(1), 1, Limits::default(), 0);
    s.set_interface(IFACE, Some(ll(1)), None, 0);
    s.originate(p(V6), Origin::Local, 0, 0);
    run_from(&mut s, 0, 1000);
    let mut later = told(&run_failing(&mut s, 1000, 40_000), IFACE);
    later.extend(told(&run_from(&mut s, 40_000, 80_000), IFACE));
    assert!(later.len() >= 4);
    assert!(later.iter().flatten().all(Option::is_some), "{later:?}");
}
