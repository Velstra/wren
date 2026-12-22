//! The Babel neighbour table and link-cost computation (RFC 8966 §3.4, Appendix A).
//!
//! For each neighbour we track a **Hello history** — which of the Hellos it promised
//! actually arrived — and the **txcost** the neighbour reports about us in its IHUs.
//! From those two we derive:
//!
//! * **rxcost** — how well *we* hear the neighbour, computed from the Hello history
//!   and advertised back to it in our own IHUs;
//! * the **link cost** — what it costs to send *to* the neighbour, used when
//!   composing route metrics.
//!
//! The strategy implemented is the classic wired **"2-out-of-3"** rule
//! (Appendix A.2.1): the link is usable when at least two of the last three
//! expected Hellos arrived, in which case the cost is the neighbour's reported
//! txcost; otherwise it is infinite. (The ETX rule for lossy/wireless links is a
//! later refinement.)
//!
//! Every timeout follows from the interval the neighbour announces, not from ours.
//! Like the rest of the crate this is pure: time is passed in as a count of
//! milliseconds.

use crate::budget::Budget;
use std::collections::BTreeMap;
use std::net::Ipv6Addr;

use crate::METRIC_INFINITY;

/// The receive cost of a working link on an interface without a cost of its own
/// (§3.4.3, Appendix A.2.1).
pub const NOMINAL_RXCOST: u16 = 256;

/// The longest Hello interval we go by, in milliseconds. A neighbour that announces a
/// longer one is lost when it misses this. Otherwise a single Hello could keep its
/// place in the table for hours.
const MAX_HELLO_INTERVAL_MS: u64 = 60_000;
/// The same for IHUs, which are sent with every third Hello or more often.
const MAX_IHU_INTERVAL_MS: u64 = 3 * MAX_HELLO_INTERVAL_MS;
/// How often a link may become usable or change its cost: this many times at once, and
/// once more in each [`COST_CHANGE_REFILL_MS`]. Each time we select again for all the
/// routes of the neighbour, which it can cause with a small packet.
const COST_CHANGE_BURST: u64 = 5;
const COST_CHANGE_REFILL_MS: u64 = 10_000;
/// How long a Hello without a promise about the next one counts (milliseconds).
const UNSCHEDULED_HELLO_MS: u64 = 60_000;
/// The IHU interval assumed if a neighbour sends 0, which it must not (§4.6.6).
const DEFAULT_IHU_INTERVAL_CS: u16 = 1200;
/// Forget a neighbour that has been silent this long (milliseconds), or for 3.5 of its
/// Hello intervals if that is longer.
const SILENT_NEIGHBOUR_MS: u64 = 60_000;

/// A neighbour: a link-local address on one of our interfaces (§3.2.4). The same
/// address on another interface is another neighbour.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct NeighbourId {
    /// The index of the interface it was heard on.
    pub iface: u32,
    /// Its link-local address there.
    pub addr: Ipv6Addr,
}

/// `cs` centiseconds, as used on the wire, in milliseconds.
pub(crate) fn cs_to_ms(cs: u16) -> u64 {
    u64::from(cs) * 10
}

/// The reception history of one kind of Hello (Appendix A.1).
#[derive(Clone, Copy, Default, Debug)]
struct HelloHistory {
    /// One bit per expected Hello, 1 if it arrived; bit 0 is the most recent.
    bits: u16,
    /// The sequence number the next Hello should carry.
    expected: u16,
    /// The interval last announced, in milliseconds.
    interval: u64,
    /// When the next Hello counts as missed. `None` before the first one.
    deadline: Option<u64>,
}

impl HelloHistory {
    fn on_hello(&mut self, seqno: u16, interval_cs: u16, now: u64) {
        let ahead = seqno.wrapping_sub(self.expected) as i16;
        self.bits = match (self.bits, ahead) {
            // Too far off: the neighbour has probably rebooted.
            (_, a) if a.unsigned_abs() > 16 => 0,
            // Hellos we had counted as missed are only sent now: undo.
            (bits, a) if a < 0 => bits.checked_shr(a.unsigned_abs().into()).unwrap_or(0),
            // Hellos were lost.
            (bits, a) => bits.checked_shl(a as u32).unwrap_or(0),
        };
        self.bits = self.bits << 1 | 1;
        self.expected = seqno.wrapping_add(1);
        if interval_cs != 0 {
            self.interval = cs_to_ms(interval_cs).min(MAX_HELLO_INTERVAL_MS);
            self.deadline = Some(now + self.interval * 3 / 2);
        } else if self.deadline.is_none() {
            self.interval = UNSCHEDULED_HELLO_MS;
            self.deadline = Some(now + self.interval);
        }
    }

    /// Count the Hellos that should have arrived by `now` as missed.
    fn expire(&mut self, now: u64) {
        while let Some(deadline) = self.deadline.filter(|d| *d <= now) {
            self.bits <<= 1;
            self.expected = self.expected.wrapping_add(1);
            self.deadline = (self.bits != 0).then_some(deadline + self.interval);
        }
    }

    /// The 2-out-of-3 rule (Appendix A.2.1).
    fn is_up(&self) -> bool {
        (self.bits & 0b111).count_ones() >= 2
    }
}

#[derive(Clone, Copy, Debug)]
struct Neighbour {
    multicast: HelloHistory,
    unicast: HelloHistory,
    /// The rxcost the neighbour last reported about us via IHU (infinite until the
    /// first IHU).
    txcost: u16,
    /// When the last IHU ceases to be valid.
    ihu_deadline: u64,
    /// When anything last arrived from it.
    last_heard: u64,
    /// The cost of the link as route selection knows it.
    cost: u16,
    cost_changes: Budget,
    /// Whether the link has ever been usable in both directions.
    two_way: bool,
}

impl Neighbour {
    fn new(now: u64) -> Self {
        Neighbour {
            multicast: HelloHistory::default(),
            unicast: HelloHistory::default(),
            txcost: METRIC_INFINITY,
            ihu_deadline: now,
            last_heard: now,
            cost: METRIC_INFINITY,
            cost_changes: Budget::new(COST_CHANGE_BURST, COST_CHANGE_REFILL_MS),
            two_way: false,
        }
    }

    /// Whether we hear it well enough to use the link.
    fn is_up(&self) -> bool {
        self.multicast.is_up() || self.unicast.is_up()
    }

    /// What the cost of the link is by the Hellos and IHUs. Never 0, whatever the
    /// neighbour reports: a cost has to be strictly positive (§3.4.3), or the metric
    /// stops growing along a loop.
    fn link_cost(&self) -> u16 {
        if self.is_up() {
            self.txcost.max(1)
        } else {
            METRIC_INFINITY
        }
    }

    /// When to forget it if it stays silent.
    fn silent_at(&self) -> u64 {
        let interval = self.multicast.interval.max(self.unicast.interval);
        self.last_heard + SILENT_NEIGHBOUR_MS.max(interval * 7 / 2)
    }

    fn has_hello(&self) -> bool {
        self.multicast.bits != 0 || self.unicast.bits != 0
    }
}

/// The cost of the link to a neighbour changed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CostChange {
    /// The neighbour.
    pub neighbour: NeighbourId,
    /// The cost until now.
    pub before: u16,
    /// The cost from now on.
    pub after: u16,
}

/// What becomes of a packet from a neighbour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Admission {
    /// The neighbour is in the table.
    Admitted,
    /// It is in the table now, in place of another one, whose routes have to go.
    InPlaceOf(NeighbourId),
    /// There is no room for it, so the packet should be ignored.
    Refused,
}

/// The neighbour table (§3.2.4).
#[derive(Default)]
pub struct NeighbourTable {
    neighbours: BTreeMap<NeighbourId, Neighbour>,
    /// The receive cost of the interfaces that do not have the nominal one.
    rxcosts: BTreeMap<u32, u16>,
    limit: usize,
    two_way_changes: u64,
}

impl NeighbourTable {
    /// An empty table with room for `limit` neighbours.
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    /// Set the receive cost of the working links on `iface`.
    pub fn set_rxcost(&mut self, iface: u32, rxcost: u16) {
        self.rxcosts.insert(iface, rxcost);
    }

    /// Go back to the usual cost on `iface`.
    pub fn reset_rxcost(&mut self, iface: u32) {
        self.rxcosts.remove(&iface);
    }

    /// Note that a packet arrived from `id`, creating its entry if there is none. If the
    /// table is full, that takes the place of the neighbour we have not heard from for
    /// the longest time among those the link was never usable to.
    pub fn on_packet(&mut self, id: NeighbourId, now: u64) -> Admission {
        if let Some(n) = self.neighbours.get_mut(&id) {
            n.last_heard = now;
            return Admission::Admitted;
        }
        let mut admission = Admission::Admitted;
        if self.neighbours.len() >= self.limit {
            let one_way = self.neighbours.iter().filter(|(_, n)| !n.two_way);
            let Some((oldest, _)) = one_way.min_by_key(|(_, n)| n.last_heard) else {
                return Admission::Refused;
            };
            let oldest = *oldest;
            self.neighbours.remove(&oldest);
            admission = Admission::InPlaceOf(oldest);
        }
        self.neighbours.insert(id, Neighbour::new(now));
        admission
    }

    /// Bring [`NeighbourTable::cost`] up to date with the Hellos and IHUs of `id`, and
    /// return the change if there is one. A lost link is lost at once. But one that
    /// comes and goes has to wait before it is usable again, or changes its cost.
    pub fn settle(&mut self, id: NeighbourId, now: u64) -> Option<CostChange> {
        let n = self.neighbours.get_mut(&id)?;
        let after = n.link_cost();
        if after == n.cost || (after != METRIC_INFINITY && !n.cost_changes.spend(1, now)) {
            return None;
        }
        let before = std::mem::replace(&mut n.cost, after);
        if !n.two_way {
            n.two_way = true;
            self.two_way_changes += 1;
        }
        Some(CostChange {
            neighbour: id,
            before,
            after,
        })
    }

    /// Whether there is a Hello in the history of `id`.
    pub fn is_heard(&self, id: &NeighbourId) -> bool {
        self.neighbours.get(id).is_some_and(Neighbour::has_hello)
    }

    /// Process a Hello from `id` (§3.4.1): `unicast` if its Unicast flag is set, and
    /// the `interval` it announces, in centiseconds.
    pub fn on_hello(
        &mut self,
        id: NeighbourId,
        unicast: bool,
        seqno: u16,
        interval: u16,
        now: u64,
    ) {
        let Some(n) = self.neighbours.get_mut(&id) else {
            return;
        };
        let history = if unicast {
            &mut n.unicast
        } else {
            &mut n.multicast
        };
        history.on_hello(seqno, interval, now);
    }

    /// Process an IHU from `id` (§3.4.2) reporting `rxcost`, its receive cost for us,
    /// and the `interval` it announces, in centiseconds.
    pub fn on_ihu(&mut self, id: NeighbourId, rxcost: u16, interval: u16, now: u64) {
        let Some(n) = self.neighbours.get_mut(&id) else {
            return;
        };
        n.txcost = rxcost;
        let interval = if interval == 0 {
            DEFAULT_IHU_INTERVAL_CS
        } else {
            interval
        };
        n.ihu_deadline = now + cs_to_ms(interval).min(MAX_IHU_INTERVAL_MS) * 7 / 2;
    }

    /// Our receive cost from `id` — the value to advertise in an IHU to it (infinite
    /// if unknown).
    pub fn rxcost(&self, id: &NeighbourId) -> u16 {
        if !self.neighbours.get(id).is_some_and(Neighbour::is_up) {
            return METRIC_INFINITY;
        }
        *self.rxcosts.get(&id.iface).unwrap_or(&NOMINAL_RXCOST)
    }

    /// The cost of sending to `id` as of the last [`NeighbourTable::settle`] (infinite if
    /// unknown or the link is down).
    pub fn cost(&self, id: &NeighbourId) -> u16 {
        self.neighbours.get(id).map_or(METRIC_INFINITY, |n| n.cost)
    }

    #[cfg(test)]
    fn link_cost(&self, id: &NeighbourId) -> u16 {
        self.neighbours[id].link_cost()
    }

    /// Every known neighbour, in order.
    pub fn ids(&self) -> impl Iterator<Item = NeighbourId> + '_ {
        self.neighbours.keys().copied()
    }

    /// The neighbours we have a usable link to.
    pub fn reachable(&self) -> impl Iterator<Item = NeighbourId> + '_ {
        let usable = |(_, n): &(_, &Neighbour)| n.cost != METRIC_INFINITY;
        self.neighbours.iter().filter(usable).map(|(id, _)| *id)
    }

    /// The neighbours that have a Hello in their history.
    pub fn heard(&self) -> impl Iterator<Item = NeighbourId> + '_ {
        self.neighbours
            .iter()
            .filter(|(_, n)| n.has_hello())
            .map(|(id, _)| *id)
    }

    /// The neighbours the link has been usable to since they are in the table.
    pub fn two_way(&self) -> impl Iterator<Item = NeighbourId> + '_ {
        let two_way = self.neighbours.iter().filter(|(_, n)| n.two_way);
        two_way.map(|(id, _)| *id)
    }

    /// A number that is another one whenever [`NeighbourTable::two_way`] is.
    pub fn two_way_changes(&self) -> u64 {
        self.two_way_changes
    }

    /// Forget a neighbour outright (e.g. a BFD-reported path failure).
    pub fn forget(&mut self, id: &NeighbourId) {
        self.neighbours.remove(id);
        self.two_way_changes += 1;
    }

    /// Run the Hello and IHU timers up to `now`: count missed Hellos, and set the
    /// txcost of a neighbour whose IHU has expired to infinity. Returns the
    /// neighbours that are gone altogether, which are removed.
    pub fn expire(&mut self, now: u64) -> Vec<NeighbourId> {
        let mut dead = Vec::new();
        let two_way_changes = &mut self.two_way_changes;
        self.neighbours.retain(|id, n| {
            n.multicast.expire(now);
            n.unicast.expire(now);
            if n.ihu_deadline <= now {
                n.txcost = METRIC_INFINITY;
            }
            let keep = now < n.silent_at();
            if !keep {
                *two_way_changes += u64::from(n.two_way);
                dead.push(*id);
            }
            keep
        });
        dead
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: NeighbourId = NeighbourId {
        iface: 1,
        addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    };

    /// A table that has heard multicast Hellos `seqnos` from [`N`], one every 4 s
    /// starting at 0, each announcing 4 s.
    fn heard(seqnos: &[u16]) -> NeighbourTable {
        let mut t = NeighbourTable::new(10);
        for (i, seqno) in seqnos.iter().enumerate() {
            t.on_packet(N, i as u64 * 4000);
            t.on_hello(N, false, *seqno, 400, i as u64 * 4000);
        }
        t
    }

    #[test]
    fn two_of_three_hellos_bring_rxcost_finite() {
        assert_eq!(heard(&[1]).rxcost(&N), METRIC_INFINITY);
        assert_eq!(heard(&[1, 2]).rxcost(&N), NOMINAL_RXCOST);
        assert_eq!(heard(&[1, 2, 4]).rxcost(&N), NOMINAL_RXCOST, "one missed");
        assert_eq!(heard(&[1, 2, 5]).rxcost(&N), METRIC_INFINITY, "two missed");
    }

    #[test]
    fn cost_needs_an_ihu_for_txcost_and_is_never_zero() {
        let mut t = heard(&[1, 2]);
        assert_eq!(t.link_cost(&N), METRIC_INFINITY);
        t.on_ihu(N, 96, 1200, 4000);
        assert_eq!(t.link_cost(&N), 96);
        t.on_ihu(N, 0, 1200, 4000);
        assert_eq!(t.link_cost(&N), 1);
    }

    #[test]
    fn a_restarted_neighbour_starts_a_new_history() {
        assert_eq!(heard(&[100, 101, 0]).rxcost(&N), METRIC_INFINITY);
        assert_eq!(heard(&[100, 101, 0, 1]).rxcost(&N), NOMINAL_RXCOST);
    }

    #[test]
    fn a_hello_that_was_only_late_undoes_the_miss() {
        let mut t = heard(&[1, 2]);
        // 3 and 4 are due by 10 s and 14 s, and arrive at 15 s and 16 s.
        t.expire(14_500);
        assert_eq!(t.rxcost(&N), METRIC_INFINITY);
        t.on_hello(N, false, 3, 400, 15_000);
        t.on_hello(N, false, 4, 400, 16_000);
        assert_eq!(t.rxcost(&N), NOMINAL_RXCOST);
    }

    /// Timeouts follow the neighbour's own interval: with a Hello every 20 s it is
    /// not gone after 16 s.
    #[test]
    fn hello_timeouts_follow_the_announced_interval() {
        let mut t = NeighbourTable::new(10);
        for (i, seqno) in [1, 2, 3].into_iter().enumerate() {
            let now = i as u64 * 20_000;
            t.expire(now);
            t.on_packet(N, now);
            t.on_hello(N, false, seqno, 2000, now);
        }
        assert_eq!(t.rxcost(&N), NOMINAL_RXCOST);
        t.expire(69_000);
        assert_eq!(t.rxcost(&N), NOMINAL_RXCOST);
        t.expire(90_000);
        assert_eq!(t.rxcost(&N), METRIC_INFINITY, "two misses: 70 s and 90 s");
    }

    /// An IHU is good for 3.5 times the interval it announces (Appendix B). FRR
    /// sends one every 12 s, so a fixed timeout of 12 s flapped.
    #[test]
    fn an_ihu_is_held_for_three_and_a_half_intervals() {
        let mut t = heard(&[1, 2]);
        t.on_ihu(N, 96, 1200, 4000);
        for (now, seqno) in (8..=44).step_by(4).zip(3u16..) {
            t.expire(now * 1000);
            t.on_hello(N, false, seqno, 400, now * 1000);
        }
        assert_eq!(t.link_cost(&N), 96);
        t.expire(46_000);
        assert_eq!(t.link_cost(&N), METRIC_INFINITY);
    }

    #[test]
    fn unicast_hellos_have_a_history_of_their_own() {
        let mut t = heard(&[1, 2]);
        t.on_hello(N, true, 7000, 0, 4000);
        assert_eq!(t.rxcost(&N), NOMINAL_RXCOST);
        t.on_hello(N, false, 3, 400, 8000);
        assert_eq!(t.rxcost(&N), NOMINAL_RXCOST);
        // An unscheduled Hello leaves the promise of the one before in place.
        t.on_hello(N, false, 4, 0, 8500);
        t.expire(18_500);
        assert_eq!(t.rxcost(&N), METRIC_INFINITY);
    }

    #[test]
    fn a_silent_neighbour_is_forgotten() {
        let mut t = heard(&[1, 2]);
        assert!(t.expire(60_000).is_empty());
        assert_eq!(t.expire(75_000), vec![N]);
        assert_eq!(t.ids().count(), 0);
        // One that never sent a Hello as well.
        t.on_packet(N, 80_000);
        assert!(t.expire(139_000).is_empty());
        assert_eq!(t.expire(140_000), vec![N]);
    }

    #[test]
    fn the_same_address_on_another_interface_is_another_neighbour() {
        let mut t = heard(&[1, 2]);
        let other = NeighbourId { iface: 2, ..N };
        t.on_hello(other, false, 900, 400, 4000);
        assert_eq!(t.rxcost(&N), NOMINAL_RXCOST);
        assert_eq!(t.rxcost(&other), METRIC_INFINITY);
        t.forget(&other);
        assert_eq!(t.ids().collect::<Vec<_>>(), vec![N]);
    }

    /// For the caller that keeps something per usable neighbour, such as a session.
    #[test]
    fn a_change_of_the_two_way_neighbours_can_be_told() {
        let mut t = NeighbourTable::new(10);
        let mut seen = t.two_way_changes();
        let mut changed = |t: &NeighbourTable| {
            std::mem::replace(&mut seen, t.two_way_changes()) != t.two_way_changes()
        };
        t.on_packet(N, 0);
        t.on_hello(N, false, 1, 400, 0);
        t.on_hello(N, false, 2, 400, 4000);
        assert!(!changed(&t), "it does not hear us yet");
        t.on_ihu(N, 96, 1200, 4000);
        assert!(t.settle(N, 4000).is_some());
        assert!(changed(&t));
        assert_eq!(t.two_way().collect::<Vec<_>>(), vec![N]);
        t.expire(20_000);
        assert_eq!(t.settle(N, 20_000).unwrap().after, METRIC_INFINITY);
        assert!(!changed(&t), "the link may come back");
        t.expire(200_000);
        assert_eq!(t.two_way().count(), 0);
        assert!(changed(&t));
    }
}
