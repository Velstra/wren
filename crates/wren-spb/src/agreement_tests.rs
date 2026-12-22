use std::collections::BTreeMap;

use super::*;
use crate::digest::{Convention, TopologyDigest};
use crate::state::TreePosition;

/// A distinct digest per `n`.
fn digest(n: u8) -> AgreementDigest {
    AgreementDigest::new(
        Convention::LoopFreeBoth,
        &TopologyDigest {
            edge_count: u16::from(n),
            computed: [n; 20],
        },
    )
}

/// The fields a port sends, as `(AN, DAN, digest number, V)`; digest number 0
/// is "none yet".
fn sent(p: &PortAgreement<u32>) -> (u8, u8, u8, bool) {
    let f = p.sent_fields();
    let d = f.digest.map_or(0, |d| d.0[2..4][1]);
    (f.an, f.dan, d, f.valid)
}

/// One bridge's port and its current computation (digest number, snapshot).
struct Side {
    port: PortAgreement<u32>,
    current: Option<(AgreementDigest, u32)>,
}

impl Side {
    fn new() -> Self {
        Side {
            port: PortAgreement::new(),
            current: None,
        }
    }

    /// Compute digest `n`, and have the forwarding conform at once.
    fn compute(&mut self, n: u8, snapshot: u32) {
        let d = digest(n);
        self.current = Some((d, snapshot));
        self.port.computed(&d, &snapshot);
        self.port.agree_spt(&d);
    }

    fn receive(&mut self, f: &Fields) {
        let cur = self.current.as_ref().map(|(d, s)| (d, s));
        self.port.receive(f, cur);
        if let Some((d, _)) = self.current {
            self.port.agree_spt(&d);
        }
    }
}

/// Both send what they have, then both receive the other's.
fn exchange(a: &mut Side, b: &mut Side) {
    let (fa, fb) = (a.port.sent_fields(), b.port.sent_fields());
    a.receive(&fb);
    b.receive(&fa);
}

// --- The handshake (802.1Q §13.29.14, §13.29.32) --------------------------------

#[test]
fn the_handshake_trace() {
    // Derived step by step from rcvAgreements and updtDigest, simultaneous
    // exchange at each step; (AN, DAN, digest, V) as sent.
    let (mut a, mut b) = (Side::new(), Side::new());
    assert_eq!(sent(&a.port), (1, 0, 0, false), "BEGIN");
    assert!(a.port.misordered());

    // Both compute D1 and their forwarding conforms; AN 1 is outstanding and
    // DAN 0 neither discards nor acknowledges it, so D1 is not taken yet.
    a.compute(1, 10);
    b.compute(1, 10);
    assert_eq!(sent(&a.port), (1, 0, 0, false));

    exchange(&mut a, &mut b); // each discards the other's AN 1
    assert_eq!(sent(&a.port), (1, 1, 0, false));
    assert_eq!(sent(&b.port), (1, 1, 0, false));

    exchange(&mut a, &mut b); // AN 1 discarded: D1 under AN 2, V once it conforms
    assert_eq!(sent(&a.port), (2, 1, 1, true));
    assert_eq!(sent(&b.port), (2, 1, 1, true));
    assert!(!a.port.topology_matched());

    exchange(&mut a, &mut b); // the digests match: acknowledge with AN + 1
    assert_eq!(sent(&a.port), (2, 3, 1, true));
    assert!(!a.port.topology_matched(), "ours is not acknowledged yet");

    exchange(&mut a, &mut b); // both see DAN = AN + 1
    assert!(a.port.topology_matched() && b.port.topology_matched());
    assert!(!a.port.misordered());
    assert_eq!(a.port.outstanding(), Vec::<u8>::new());

    // A computes D2: AN 3 (DAN 3 acknowledged AN 2), V clear, and it discards
    // B's agreement (DAN := B's AN).
    a.port.computed(&digest(2), &20);
    a.current = Some((digest(2), 20));
    assert_eq!(sent(&a.port), (3, 2, 2, false));
    assert!(!a.port.topology_matched());
    exchange(&mut a, &mut b);
    assert_eq!(
        sent(&b.port),
        (2, 3, 1, true),
        "B keeps DAN 3 and its match"
    );
    assert!(b.port.topology_matched());
    a.port.agree_spt(&digest(2)); // A's forwarding conforms to D2
    assert_eq!(sent(&a.port), (3, 2, 2, true));
    exchange(&mut a, &mut b);
    exchange(&mut a, &mut b);
    assert_eq!(
        sent(&a.port),
        (3, 2, 2, true),
        "nothing moves until B computes"
    );
    assert_eq!(sent(&b.port), (2, 3, 1, true));

    // B computes D2: A's DAN 2 discarded AN 2, so D2 goes under AN 3; it
    // matches A's D2 at once and acknowledges with 3 + 1 = 0.
    b.port.computed(&digest(2), &20);
    b.current = Some((digest(2), 20));
    assert_eq!(sent(&b.port), (3, 0, 2, false));
    b.port.agree_spt(&digest(2));
    assert!(!b.port.topology_matched());

    exchange(&mut a, &mut b);
    assert!(a.port.topology_matched(), "A saw DAN 0 = 3 + 1");
    assert!(
        !b.port.topology_matched(),
        "B saw DAN 2 from A's last Hello"
    );
    assert_eq!(sent(&a.port), (3, 0, 2, true));
    exchange(&mut a, &mut b);
    assert!(b.port.topology_matched());
}

#[test]
fn while_misordered_only_dan_an_plus_one_declares_a_match() {
    // agreedMisorder starts TRUE (Figure 13-16).
    let mut p: PortAgreement<u32> = PortAgreement::new();
    let d = digest(1);
    p.computed(&d, &1);
    let rx = |valid, dan, digest| Fields {
        valid,
        an: 1,
        dan,
        digest,
    };
    // The neighbour discards AN 1: D1 goes out under AN 2.
    p.receive(&rx(false, 1, None), Some((&d, &1)));
    assert_eq!(sent(&p), (2, 1, 1, false));
    assert!(p.misordered());
    // It computed D1 too and sends DAN = AN (2), the i) case: no match while
    // misordered...
    p.receive(&rx(true, 2, Some(d)), Some((&d, &1)));
    assert!(!p.topology_matched());
    // ... DAN = AN + 1, the j) case, matches and clears the flag ...
    p.receive(&rx(true, 3, Some(d)), Some((&d, &1)));
    assert!(p.topology_matched());
    assert!(!p.misordered());
    // ... after which DAN = AN matches as well.
    p.receive(&rx(true, 2, Some(d)), Some((&d, &1)));
    p.computed(&d, &2);
    assert!(p.topology_matched());
}

#[test]
fn a_hello_one_an_behind_is_ignored_unless_the_neighbour_keeps_to_it() {
    let mut p: PortAgreement<u32> = PortAgreement::new();
    let at = |an, dan| Fields {
        valid: false,
        an,
        dan,
        digest: None,
    };
    p.receive(&at(2, 0), None);
    assert_eq!(p.received_fields().an, 2);
    // AN 1 = agreedN + 3: overtaken by the Hello carrying AN 2. Flagged and
    // ignored, as if lost.
    p.receive(&at(1, 1), None);
    assert!(p.misordered());
    assert_eq!((p.received_fields().an, p.received_fields().dan), (2, 0));
    // A Hello in order in between starts the count again.
    p.receive(&at(2, 0), None);
    p.receive(&at(1, 1), None);
    p.receive(&at(1, 1), None);
    assert_eq!(p.received_fields().an, 2);
    // The third in a row is taken: the neighbour went back (it restarted).
    p.receive(&at(1, 1), None);
    assert_eq!((p.received_fields().an, p.received_fields().dan), (1, 1));
    p.receive(&at(1, 1), None);
    assert_eq!(p.received_fields().an, 1);
}

#[test]
fn a_neighbour_without_a_digest_leaves_nothing_outstanding() {
    let mut p: PortAgreement<u32> = PortAgreement::new();
    // Without a DAN from the neighbour, AN 1 stays outstanding and D1 waits.
    p.computed(&digest(1), &1);
    assert_eq!(sent(&p), (1, 0, 0, false));
    assert_eq!(p.outstanding(), vec![1, 0]);
    // The neighbour sends no SPB-Digest: agreeND := agreeN.
    p.peer_without_digest();
    assert_eq!(p.received_fields().dan, 1);
    p.computed(&digest(1), &1);
    assert_eq!(sent(&p), (2, 0, 1, false), "D1 taken at once");
    // And again for every later digest.
    p.peer_without_digest();
    p.computed(&digest(2), &2);
    assert_eq!(sent(&p).0, 3);
    assert!(!p.matched_ever(), "no match without a neighbour's digest");
}

#[test]
fn a_digest_of_another_format_never_matches_but_the_numbers_still_move() {
    let (mut a, mut b) = (Side::new(), Side::new());
    a.compute(1, 1);
    b.compute(1, 1);
    for _ in 0..8 {
        // B's digest as A receives it: the same topology, Format 1.
        let mut fb = b.port.sent_fields();
        if let Some(d) = &mut fb.digest {
            d.0[0] = 0x10;
        }
        let fa = a.port.sent_fields();
        a.receive(&fb);
        b.receive(&fa);
    }
    assert!(!a.port.topology_matched() && !a.port.matched_ever());
    // A keeps discarding B's agreement, which lets B take its digest.
    let fa = a.port.sent_fields();
    assert_eq!(fa.dan, b.port.sent_fields().an);
    assert_eq!(b.port.sent_fields().digest, Some(digest(1)));
}

#[test]
fn a_digest_of_the_wrong_length_never_matches() {
    let (mut a, mut b) = (Side::new(), Side::new());
    a.compute(1, 1);
    b.compute(1, 1);
    for _ in 0..8 {
        let fb = Fields {
            digest: None, // what a 31-byte field decodes to
            ..b.port.sent_fields()
        };
        let fa = a.port.sent_fields();
        a.receive(&fb);
        b.receive(&fa);
    }
    assert!(!a.port.matched_ever());
}

#[test]
fn outstanding_runs_from_the_received_dan_to_the_current_an() {
    let mut p: PortAgreement<u32> = PortAgreement::new();
    let d = digest(1);
    p.computed(&d, &1);
    let rx = |dan| Fields {
        valid: false,
        an: 0,
        dan,
        digest: None,
    };
    // AN 1, DAN 1: AN 1 outstanding; D1 is then taken under AN 2.
    p.receive(&rx(1), Some((&d, &1)));
    assert_eq!(p.sent_fields().an, 2);
    assert_eq!(p.outstanding(), vec![2, 1]);
    p.receive(&rx(2), Some((&d, &1)));
    assert_eq!(p.outstanding(), vec![2]);
    p.receive(&rx(3), Some((&d, &1)));
    assert_eq!(p.outstanding(), Vec::<u8>::new());
    // No match yet: everything is closed.
    assert!(p.constraints().is_none());
}

// --- Random delivery orders -------------------------------------------------------

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }
}

/// A Hello in flight, with what the test knows and the protocol does not:
/// the sender's absolute count of the ANs it took, and of the receiver's ANs
/// it had heard when it sent.
#[derive(Clone)]
struct Hello {
    fields: Fields,
    an_count: u64,
    heard_peer_an_count: u64,
}

/// One end in the simulation.
struct End {
    side: Side,
    /// How many times this end took a new AN.
    an_count: u64,
    /// The `an_count` of the peer's Hello it received last.
    heard: u64,
    snapshot: u32,
    /// Hellos triggered by a change of what this end sends (§13.29.32: a
    /// change of AN, DAN or V requests a Hello), not yet on the link.
    outbox: Vec<Hello>,
}

impl End {
    fn new() -> Self {
        End {
            side: Side::new(),
            an_count: 0,
            heard: 0,
            snapshot: 0,
            outbox: Vec::new(),
        }
    }

    /// Count a new AN, and queue a Hello if what this end sends changed.
    fn track(&mut self, before: Fields) {
        let now = self.side.port.sent_fields();
        if now.an != before.an {
            self.an_count += 1;
        }
        if now != before {
            let h = self.hello();
            self.outbox.push(h);
        }
    }

    fn compute(&mut self, n: u8) {
        let before = self.side.port.sent_fields();
        self.snapshot += 1;
        self.side.compute(n, self.snapshot);
        self.track(before);
    }

    fn hello(&self) -> Hello {
        Hello {
            fields: self.side.port.sent_fields(),
            an_count: self.an_count,
            heard_peer_an_count: self.heard,
        }
    }

    /// Receive `h`; panics on a false match: one declared on a Hello whose
    /// sender had not heard this end's current AN.
    fn receive(&mut self, h: &Hello, what: &str) {
        let before = self.side.port.sent_fields();
        let was = self.side.port.topology_matched();
        self.side.receive(&h.fields);
        // A Hello one AN behind is ignored: then it was not heard.
        if self.side.port.received_fields().an == h.fields.an {
            self.heard = h.an_count;
        }
        self.track(before);
        if !was && self.side.port.topology_matched() {
            assert_eq!(
                h.heard_peer_an_count, self.an_count,
                "false match ({what}): the sender had heard AN #{} of ours, we are at #{}",
                h.heard_peer_an_count, self.an_count
            );
            let ours = self.side.port.sent_fields().digest.unwrap();
            assert!(h.fields.valid && h.fields.digest.unwrap().matches(&ours));
        }
    }
}

/// Deliver the next Hello of `queue` to `to`, in one burst with no other
/// event in between: alone, twice (duplicated), or overtaken by the one after
/// it when that one carries another AN (misordered: the older one arrives
/// with AN = agreedN + 3; the newer one may be duplicated too, arriving on
/// both sides of it).
///
/// Two Hellos with the same AN are never swapped: the older one would carry
/// an older DAN under the same AN, which two-bit numbers cannot tell apart
/// from a new one. A point-to-point link does not reorder frames; the
/// misorder the standard guards against is the one modelled here.
fn deliver(rng: &mut Rng, queue: &mut Vec<Hello>, to: &mut End, what: &str) {
    if queue.is_empty() {
        return;
    }
    let first = queue.remove(0);
    let overtaken = queue
        .first()
        .is_some_and(|next| next.fields.an != first.fields.an);
    if overtaken && rng.below(3) == 0 {
        let second = queue.remove(0);
        to.receive(&second, what);
        to.receive(&first, what);
        if rng.below(3) == 0 {
            to.receive(&second, what);
        }
        return;
    }
    to.receive(&first, what);
    if rng.below(5) == 0 {
        to.receive(&first, what);
    }
}

#[test]
fn loss_duplication_and_misorder_never_yield_a_false_match() {
    let mut matches = 0;
    for seed in 0..400 {
        let mut rng = Rng(seed);
        let (mut a, mut b) = (End::new(), End::new());
        let (mut to_a, mut to_b): (Vec<Hello>, Vec<Hello>) = (Vec::new(), Vec::new());
        for step in 0..300 {
            let what = format!("seed {seed} step {step}");
            match rng.below(10) {
                0 => a.compute(1 + rng.below(3) as u8),
                1 => b.compute(1 + rng.below(3) as u8),
                2 | 3 => to_b.push(a.hello()),
                4 | 5 => to_a.push(b.hello()),
                6 => deliver(&mut rng, &mut to_a, &mut a, &what),
                7 => deliver(&mut rng, &mut to_b, &mut b, &what),
                8 if !to_a.is_empty() => {
                    to_a.remove(0); // lost
                }
                9 if !to_b.is_empty() => {
                    to_b.remove(0);
                }
                _ => {}
            }
            to_b.append(&mut a.outbox);
            to_a.append(&mut b.outbox);
            matches += usize::from(a.side.port.topology_matched());
        }
        // Then a quiet, reliable link: the same digest everywhere, Hellos in
        // order. Both must reach a match (nothing deadlocks).
        let n = 1 + rng.below(3) as u8;
        a.compute(n);
        b.compute(n);
        to_a.clear();
        to_b.clear();
        a.outbox.clear();
        b.outbox.clear();
        for round in 0..6 {
            let what = format!("seed {seed} settle {round}");
            let (ha, hb) = (a.hello(), b.hello());
            a.receive(&hb, &what);
            b.receive(&ha, &what);
        }
        assert!(
            a.side.port.topology_matched() && b.side.port.topology_matched(),
            "seed {seed}: no match after settling"
        );
    }
    assert!(
        matches > 1000,
        "the chaos phase matched only {matches} times"
    );
}

// --- Forwarding (802.1Q §13.17) ------------------------------------------------------

fn sys(n: u8) -> SystemId {
    SystemId([2, 0, 0, 0, 0, n])
}

const TREE: TreeKey = TreeKey {
    vid: 4051,
    root: SystemId([2, 0, 0, 0, 0, 9]),
};

/// This bridge at `cost` from the root with `parent` and `children` (each
/// with its cost).
fn at(cost: u64, parent: Option<u8>, children: &[(u8, u64)]) -> TreePositions {
    let pos = TreePosition {
        cost,
        parent: parent.map(sys),
        children: children.iter().map(|&(c, k)| (sys(c), k)).collect(),
    };
    BTreeMap::from([(TREE, pos)])
}

#[test]
fn a_root_port_may_not_forward_once_this_bridge_got_closer() {
    let now = at(20, Some(1), &[]);
    // Matched at 20 through the same parent: forwards.
    let same = at(20, Some(1), &[]);
    assert!(Gate::Check(vec![Some(&same)]).root_port(&TREE, &now));
    // Was farther (30) in an outstanding agreement: this bridge got closer.
    let farther = at(30, Some(1), &[]);
    assert!(!Gate::Check(vec![Some(&same), Some(&farther)]).root_port(&TREE, &now));
    // Was closer (10): it got farther, which is safe.
    let closer = at(10, Some(1), &[]);
    assert!(Gate::Check(vec![Some(&closer), Some(&same)]).root_port(&TREE, &now));
}

#[test]
fn a_role_change_blocks_a_root_port_until_the_next_match() {
    let now = at(20, Some(1), &[]);
    // Root Port through another neighbour, or this one a child (a Designated
    // Port), or the tree absent: blocked.
    for then in [
        at(20, Some(2), &[]),
        at(10, None, &[(1, 20)]),
        TreePositions::new(),
    ] {
        assert!(!Gate::Check(vec![Some(&then)]).root_port(&TREE, &now));
    }
    // An agreement sent before this bridge had a digest binds nothing it can
    // satisfy.
    assert!(!Gate::Check(vec![None]).root_port(&TREE, &now));
    // After the next match only the current topology binds.
    assert!(Gate::Check(vec![Some(&now)]).root_port(&TREE, &now));
    // The root itself has no Root Port.
    let root = at(0, None, &[(1, 10)]);
    assert!(!Gate::Check(vec![Some(&root)]).root_port(&TREE, &root));
}

#[test]
fn a_designated_port_may_not_forward_while_the_neighbour_was_as_close() {
    let now = at(20, Some(1), &[(3, 30)]);
    let same = now.clone();
    assert!(Gate::Check(vec![Some(&same)]).designated_port(&TREE, sys(3), &now));
    // In an outstanding agreement the neighbour was as close as this bridge
    // is now (20), or closer: blocked.
    for k in [20, 15] {
        let then = at(25, Some(1), &[(3, k)]);
        assert!(
            !Gate::Check(vec![Some(&same), Some(&then)]).designated_port(&TREE, sys(3), &now),
            "child at {k}"
        );
    }
    // Farther in every one: forwards, whatever this bridge's own distance was.
    let then = at(5, Some(1), &[(3, 21)]);
    assert!(Gate::Check(vec![Some(&same), Some(&then)]).designated_port(&TREE, sys(3), &now));
    // The port was the Root Port (or no child of ours): blocked.
    let was_root = at(40, Some(3), &[]);
    assert!(!Gate::Check(vec![Some(&was_root)]).designated_port(&TREE, sys(3), &now));
    // Only a child of ours in the computation now can be forwarded to.
    assert!(!Gate::Check(vec![Some(&same)]).designated_port(&TREE, sys(4), &now));
}

#[test]
fn open_and_closed_gates_ignore_the_trees() {
    let now = at(20, Some(1), &[(3, 30)]);
    assert!(Gate::Open.root_port(&TREE, &now));
    assert!(Gate::Open.designated_port(&TREE, sys(3), &now));
    assert!(Gate::Open.root_port(&TREE, &TreePositions::new()));
    assert!(!Gate::Closed.root_port(&TREE, &now));
    assert!(!Gate::Closed.designated_port(&TREE, sys(3), &now));
    assert!(matches!(Gate::of(None), Gate::Closed));
}

#[test]
fn the_port_machine_feeds_the_gate() {
    // A flap on the path: matched at distance 20 through neighbour 1; the
    // next computation puts this bridge at 10 (closer) under AN 3, which the
    // neighbour has not discarded yet.
    let (mut a, mut b) = (Side::new(), Side::new());
    let before = at(20, Some(1), &[]);
    let after = at(10, Some(1), &[]);
    let mut pa: PortAgreement<TreePositions> = PortAgreement::new();
    let d1 = digest(1);
    // Drive the numbers with u32 sides, mirror them into `pa`.
    a.compute(1, 1);
    b.compute(1, 1);
    pa.computed(&d1, &before);
    pa.agree_spt(&d1);
    for _ in 0..4 {
        let fb = b.port.sent_fields();
        exchange(&mut a, &mut b);
        pa.receive(&fb, Some((&d1, &before)));
        pa.agree_spt(&d1);
    }
    assert!(pa.topology_matched());
    assert!(Gate::of(pa.constraints()).root_port(&TREE, &before));
    let d2 = digest(2);
    pa.computed(&d2, &after);
    assert!(!Gate::of(pa.constraints()).root_port(&TREE, &after));
    // The neighbour computes D2 too and the match comes back: forwards.
    b.compute(2, 2);
    for _ in 0..4 {
        let fb = b.port.sent_fields();
        let fa = pa.sent_fields();
        pa.receive(&fb, Some((&d2, &after)));
        pa.agree_spt(&d2);
        b.receive(&fa);
    }
    assert!(pa.topology_matched());
    assert!(Gate::of(pa.constraints()).root_port(&TREE, &after));
}
