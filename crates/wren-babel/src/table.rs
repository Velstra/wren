//! The Babel source and route tables and the feasibility condition (RFC 8966
//! §3.5–§3.6).
//!
//! * The **source table** keeps, per source `(prefix, router-id)`, the *feasibility
//!   distance*: the best `(seqno, metric)` **we have advertised** to anyone (§3.7.3).
//!   It is not the distance we received: an update is infeasible only if it could
//!   have come from a router that forwards to us, and such a router has a metric at
//!   least as large as the one it got from us.
//! * The **route table** keeps the route each neighbour offers for a prefix, with its
//!   expiry timer (§3.5.3), and picks for each prefix the feasible route of smallest
//!   metric (advertised metric plus the link cost to the neighbour).
//!
//! No sockets and no clock: time is passed in as a count of milliseconds.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use wren_core::Prefix;

use crate::limits::{Limit, Limits};
use crate::neighbor::NeighbourId;
use crate::METRIC_INFINITY;

/// The 8-octet identity of the router that originates a route (§4.1.3).
pub type RouterId = [u8; 8];

/// How long a source is remembered after we last advertised a route to it, in
/// milliseconds (Appendix B, "Source GC time").
pub const SOURCE_GC_MS: u64 = 180_000;

/// How long a retracted route is remembered, ours and those of our neighbours, in
/// milliseconds: 3.5 times our update interval (§3.5.4).
///
/// The same for all, whatever interval was announced. If the entry of a neighbour's
/// lost route went before our own retraction of it, its limit would not bound those.
pub const RETRACTED_MS: u64 = 56_000;

/// How many sources there may be for each route the [`Limits`] allow. A prefix whose
/// originator changes leaves a source behind each time.
const SOURCES_PER_ROUTE: usize = 2;

/// Whether sequence number `a` is strictly more recent than `b`, compared modulo
/// 2¹⁶ (§3.2.1): `a` is newer when `(a - b) mod 65536` lies in `1..=32767`.
pub fn seqno_newer(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
}

/// Add a link `cost` to an advertised `metric`, saturating at infinity (§3.5.2):
/// an infinite operand, or any sum that reaches `0xFFFF`, is infinity.
pub fn add_metric(metric: u16, cost: u16) -> u16 {
    metric.saturating_add(cost)
}

/// A feasibility distance and when to forget it.
#[derive(Clone, Copy, Debug)]
struct Source {
    seqno: u16,
    metric: u16,
    expires: u64,
    /// The neighbour whose route we advertised first, unless it was our own.
    cause: Option<NeighbourId>,
}

/// The source table: the feasibility distance per `(prefix, router-id)` (§3.2.5).
#[derive(Default)]
pub struct SourceTable {
    sources: BTreeMap<(Prefix, RouterId), Source>,
    /// How many sources each neighbour is the cause of.
    caused: BTreeMap<NeighbourId, usize>,
}

impl SourceTable {
    /// Whether an Update with `(seqno, metric)` for `(prefix, router_id)` satisfies
    /// the feasibility condition (§3.5.1). Retractions (`metric == infinity`) and
    /// updates for an unknown source are always feasible.
    pub fn is_feasible(
        &self,
        prefix: Prefix,
        router_id: RouterId,
        seqno: u16,
        metric: u16,
    ) -> bool {
        metric == METRIC_INFINITY
            || self.sources.get(&(prefix, router_id)).is_none_or(|s| {
                seqno_newer(seqno, s.seqno) || (seqno == s.seqno && metric < s.metric)
            })
    }

    /// Record that we are about to advertise `(seqno, metric)` for the source
    /// (§3.7.3). A retraction changes nothing. `cause` is the neighbour the route comes
    /// from, `None` if it is ours.
    pub fn on_advertise(
        &mut self,
        prefix: Prefix,
        router_id: RouterId,
        seqno: u16,
        metric: u16,
        cause: Option<NeighbourId>,
        now: u64,
    ) {
        if metric == METRIC_INFINITY {
            return;
        }
        let better = self.is_feasible(prefix, router_id, seqno, metric);
        let expires = now + SOURCE_GC_MS;
        let new = Source {
            seqno,
            metric,
            expires,
            cause,
        };
        match self.sources.entry((prefix, router_id)) {
            Entry::Occupied(mut known) => {
                let s = known.get_mut();
                if better {
                    (s.seqno, s.metric) = (seqno, metric);
                }
                s.expires = expires;
            }
            Entry::Vacant(place) => {
                place.insert(new);
                if let Some(neighbour) = cause {
                    *self.caused.entry(neighbour).or_default() += 1;
                }
            }
        }
    }

    #[cfg(test)]
    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    /// The sequence number of the feasibility distance for a source, if there is one.
    pub fn seqno(&self, prefix: Prefix, router_id: RouterId) -> Option<u16> {
        self.sources.get(&(prefix, router_id)).map(|s| s.seqno)
    }

    /// Forget the sources whose garbage-collection timer has run out.
    pub fn expire(&mut self, now: u64) {
        let caused = &mut self.caused;
        self.sources.retain(|_, s| {
            let keep = now < s.expires;
            if let Some(n) = s.cause.filter(|_| !keep) {
                *caused.entry(n).or_default() -= 1;
            }
            keep
        });
        caused.retain(|_, count| *count > 0);
    }
}

/// The content of an Update that offers a route.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Offer {
    /// The originator of the route.
    pub router_id: RouterId,
    /// The originator's sequence number.
    pub seqno: u16,
    /// The metric as the neighbour advertises it.
    pub metric: u16,
    /// The next hop to install if the route is selected.
    pub next_hop: IpAddr,
    /// How long the route is good for without another update, in milliseconds.
    pub hold: u64,
}

/// One entry of the route table: what a neighbour last told us about a prefix.
#[derive(Clone, Copy, Debug)]
struct RouteEntry {
    offer: Offer,
    expires: u64,
    /// Whether the neighbour itself has retracted the route.
    retracted: bool,
    /// Whether we have asked the neighbour to repeat the route before it expires.
    refresh_asked: bool,
}

/// What became of an offered route.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Learned {
    /// It is in the table and may be selected.
    Feasible,
    /// It fails the feasibility condition. It is in the table, but not selectable,
    /// unless it is an update of the selected route: then the route stays as it was,
    /// and expires unless a feasible update follows (§3.5.3).
    Unfeasible,
    /// The route or its originator is new and there is no room for it, so it is
    /// ignored.
    NoRoom(Limit),
}

/// The route selected for a prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Selected {
    /// The neighbour that offers it.
    pub neighbour: NeighbourId,
    /// The originator of the route.
    pub router_id: RouterId,
    /// The originator's sequence number.
    pub seqno: u16,
    /// Our metric: the neighbour's plus the link cost (§3.5.2).
    pub metric: u16,
    /// The next hop.
    pub next_hop: IpAddr,
}

/// What [`RouteTable::expire`] did.
#[derive(Default, PartialEq, Eq, Debug)]
pub struct Expired {
    /// Prefixes that lost a route, to be selected for again.
    pub changed: Vec<Prefix>,
    /// Selected routes about to expire, to be asked for (§3.8.2.3).
    pub refresh: Vec<(Prefix, NeighbourId)>,
}

/// The prefixes one neighbour has an entry for.
#[derive(Default)]
struct Entries {
    /// Those with a route.
    offered: BTreeSet<Prefix>,
    /// Those whose route was retracted or has expired.
    lost: BTreeSet<Prefix>,
}

impl Entries {
    fn len(&self) -> usize {
        self.offered.len() + self.lost.len()
    }

    fn offer(&mut self, prefix: Prefix) {
        self.lost.remove(&prefix);
        self.offered.insert(prefix);
    }

    fn lose(&mut self, prefix: Prefix) {
        self.offered.remove(&prefix);
        self.lost.insert(prefix);
    }
}

/// The route table (§3.2.6): one entry per prefix and neighbour, the selected route
/// per prefix, and the source table.
#[derive(Default)]
pub struct RouteTable {
    /// The feasibility distances.
    pub sources: SourceTable,
    routes: BTreeMap<(Prefix, NeighbourId), RouteEntry>,
    /// The keys of `routes`, by neighbour.
    entries: BTreeMap<NeighbourId, Entries>,
    selected: BTreeMap<Prefix, Selected>,
    limits: Limits,
}

impl RouteTable {
    /// An empty table.
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    /// The limit that keeps another route of `neighbour` out, if one does. Retracted
    /// routes count until they are flushed.
    fn limit_reached(&self, neighbour: NeighbourId) -> Option<Limit> {
        let entries = self.entries.get(&neighbour).map_or(0, Entries::len);
        if entries >= self.limits.routes_per_neighbour {
            Some(Limit::RoutesPerNeighbour)
        } else if self.routes.len() >= self.limits.routes {
            Some(Limit::Routes)
        } else {
            None
        }
    }

    /// The limit that keeps a new source out, if one does. We could not advertise the
    /// route without remembering its feasibility distance, so it is not learned either.
    fn source_limit_reached(
        &self,
        prefix: Prefix,
        router_id: RouterId,
        neighbour: NeighbourId,
    ) -> Option<Limit> {
        let sources = &self.sources;
        if sources.sources.contains_key(&(prefix, router_id)) {
            return None;
        }
        let caused = sources.caused.get(&neighbour).copied().unwrap_or(0);
        if caused >= SOURCES_PER_ROUTE.saturating_mul(self.limits.routes_per_neighbour) {
            Some(Limit::RoutesPerNeighbour)
        } else if sources.sources.len() >= SOURCES_PER_ROUTE.saturating_mul(self.limits.routes) {
            Some(Limit::Routes)
        } else {
            None
        }
    }

    /// Process an Update with a finite metric (§3.5.3).
    pub fn learn(
        &mut self,
        prefix: Prefix,
        neighbour: NeighbourId,
        offer: Offer,
        now: u64,
    ) -> Learned {
        if let Some(limit) = self.source_limit_reached(prefix, offer.router_id, neighbour) {
            return Learned::NoRoom(limit);
        }
        let feasible = self
            .sources
            .is_feasible(prefix, offer.router_id, offer.seqno, offer.metric);
        let of_selected = self
            .selected
            .get(&prefix)
            .is_some_and(|s| s.neighbour == neighbour && s.router_id == offer.router_id);
        if feasible || !of_selected {
            if !self.routes.contains_key(&(prefix, neighbour)) {
                if let Some(limit) = self.limit_reached(neighbour) {
                    return Learned::NoRoom(limit);
                }
            }
            let entry = RouteEntry {
                offer,
                expires: now + offer.hold,
                retracted: false,
                refresh_asked: false,
            };
            self.routes.insert((prefix, neighbour), entry);
            self.entries.entry(neighbour).or_default().offer(prefix);
        }
        if feasible {
            Learned::Feasible
        } else {
            Learned::Unfeasible
        }
    }

    /// Process a retraction of `prefix` by `neighbour`. The entry stays, with an
    /// infinite metric, for [`RETRACTED_MS`]. `false` if there was no route.
    pub fn retract(&mut self, prefix: Prefix, neighbour: NeighbourId, now: u64) -> bool {
        self.make_infinite(prefix, neighbour, true, now)
    }

    /// Do not use the route of `neighbour` to `prefix` any more: it leads back to us.
    /// Other than after a retraction, the neighbour has one. `false` if we had none.
    pub fn disregard(&mut self, prefix: Prefix, neighbour: NeighbourId, now: u64) -> bool {
        self.make_infinite(prefix, neighbour, false, now)
    }

    fn make_infinite(
        &mut self,
        prefix: Prefix,
        neighbour: NeighbourId,
        retracted: bool,
        now: u64,
    ) -> bool {
        let Some(r) = self.routes.get_mut(&(prefix, neighbour)) else {
            return false;
        };
        r.retracted = retracted;
        if r.offer.metric == METRIC_INFINITY {
            return false;
        }
        r.offer.metric = METRIC_INFINITY;
        r.expires = now + RETRACTED_MS;
        self.entries.entry(neighbour).or_default().lose(prefix);
        true
    }

    /// Whether the last thing `neighbour` said about `prefix` is that it has no route.
    pub fn has_retracted(&self, prefix: Prefix, neighbour: NeighbourId) -> bool {
        let entry = self.routes.get(&(prefix, neighbour));
        entry.is_some_and(|r| r.retracted)
    }

    #[cfg(test)]
    pub fn entry_count(&self) -> usize {
        self.routes.len()
    }

    /// What `neighbour` last offered for `prefix`. Its metric is infinite if it has
    /// retracted the route.
    pub fn offer(&self, prefix: Prefix, neighbour: NeighbourId) -> Option<&Offer> {
        self.routes.get(&(prefix, neighbour)).map(|r| &r.offer)
    }

    /// The prefixes `neighbour` offers a route to, retracted ones not included.
    pub fn prefixes_of(&self, neighbour: NeighbourId) -> Vec<Prefix> {
        let entries = self.entries.get(&neighbour);
        entries.map_or(Vec::new(), |e| e.offered.iter().copied().collect())
    }

    /// Drop every route through `neighbour`, returning the prefixes affected.
    pub fn drop_neighbour(&mut self, neighbour: NeighbourId) -> Vec<Prefix> {
        let Entries { offered, lost } = self.entries.remove(&neighbour).unwrap_or_default();
        for prefix in offered.iter().chain(&lost) {
            self.routes.remove(&(*prefix, neighbour));
        }
        offered.into_iter().collect()
    }

    /// Run the expiry timers (§3.5.3): a route that was not repeated in time is
    /// retracted, and a retracted one removed.
    pub fn expire(&mut self, now: u64) -> Expired {
        let mut out = Expired::default();
        let selected = &self.selected;
        let entries = &mut self.entries;
        self.routes.retain(|(prefix, neighbour), r| {
            let hold = r.offer.hold;
            if r.expires <= now {
                let of_neighbour = entries.entry(*neighbour).or_default();
                if r.offer.metric == METRIC_INFINITY {
                    of_neighbour.lost.remove(prefix);
                    return false;
                }
                r.offer.metric = METRIC_INFINITY;
                r.expires = now + RETRACTED_MS;
                of_neighbour.lose(*prefix);
                out.changed.push(*prefix);
                return true;
            }
            let is_selected = selected
                .get(prefix)
                .is_some_and(|s| s.neighbour == *neighbour);
            if is_selected && !r.refresh_asked && r.expires - now <= hold / 8 {
                r.refresh_asked = true;
                out.refresh.push((*prefix, *neighbour));
            }
            true
        });
        self.entries.retain(|_, e| e.len() > 0);
        self.sources.expire(now);
        out
    }

    /// The entries for `prefix` that are not retracted.
    fn offers(&self, prefix: Prefix) -> impl Iterator<Item = (NeighbourId, &Offer)> {
        let id = |iface, addr| NeighbourId { iface, addr };
        let first = id(0, Ipv6Addr::UNSPECIFIED);
        let last = id(u32::MAX, Ipv6Addr::from(u128::MAX));
        self.routes
            .range((prefix, first)..=(prefix, last))
            .map(|((_, n), r)| (*n, &r.offer))
            .filter(|(_, o)| o.metric != METRIC_INFINITY)
    }

    fn feasible(&self, prefix: Prefix, o: &Offer) -> bool {
        self.sources
            .is_feasible(prefix, o.router_id, o.seqno, o.metric)
    }

    /// The best route to `prefix` (§3.6): feasible, reachable at a finite metric, and
    /// of the smallest metric given the link `cost` of each neighbour. Between equal
    /// metrics the selected route stays.
    pub fn best(&self, prefix: Prefix, cost: impl Fn(&NeighbourId) -> u16) -> Option<Selected> {
        let current = self.selected.get(&prefix).map(|s| s.neighbour);
        self.offers(prefix)
            .filter(|(_, o)| self.feasible(prefix, o))
            .map(|(neighbour, o)| Selected {
                neighbour,
                router_id: o.router_id,
                seqno: o.seqno,
                metric: add_metric(o.metric, cost(&neighbour)),
                next_hop: o.next_hop,
            })
            .filter(|s| s.metric != METRIC_INFINITY)
            .min_by_key(|s| (s.metric, Some(s.neighbour) != current, s.neighbour))
    }

    /// The originators of the routes to `prefix` that are reachable but unfeasible.
    pub fn unfeasible(&self, prefix: Prefix, cost: impl Fn(&NeighbourId) -> u16) -> Vec<RouterId> {
        let mut ids: Vec<RouterId> = self
            .offers(prefix)
            .filter(|(n, o)| add_metric(o.metric, cost(n)) != METRIC_INFINITY)
            .filter(|(_, o)| !self.feasible(prefix, o))
            .map(|(_, o)| o.router_id)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// The neighbour to forward a seqno request for `prefix` to (§3.8.1.2): the best
    /// one offering a feasible route, else one offering an unfeasible route, but not
    /// `requester`.
    pub fn forward_to(
        &self,
        prefix: Prefix,
        requester: NeighbourId,
        cost: impl Fn(&NeighbourId) -> u16,
    ) -> Option<NeighbourId> {
        self.offers(prefix)
            .filter(|(n, _)| *n != requester)
            .map(|(n, o)| (!self.feasible(prefix, o), add_metric(o.metric, cost(&n)), n))
            .filter(|(_, metric, _)| *metric != METRIC_INFINITY)
            .min()
            .map(|(_, _, n)| n)
    }

    /// Record the outcome of a selection for `prefix`, returning the previous one.
    pub fn select(&mut self, prefix: Prefix, route: Option<Selected>) -> Option<Selected> {
        match route {
            Some(s) => self.selected.insert(prefix, s),
            None => self.selected.remove(&prefix),
        }
    }

    /// The selected route to `prefix`.
    pub fn selected(&self, prefix: Prefix) -> Option<&Selected> {
        self.selected.get(&prefix)
    }

    /// Every selected route, sorted by prefix.
    pub fn selected_routes(&self) -> impl Iterator<Item = (Prefix, &Selected)> {
        self.selected.iter().map(|(p, s)| (*p, s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RID: RouterId = [1; 8];

    fn dst() -> Prefix {
        "2001:db8:1::/48".parse().unwrap()
    }
    fn nb(n: u16) -> NeighbourId {
        let addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n);
        NeighbourId { iface: 1, addr }
    }
    fn offer(n: NeighbourId, seqno: u16, metric: u16) -> Offer {
        Offer {
            router_id: RID,
            seqno,
            metric,
            next_hop: n.addr.into(),
            hold: 56_000,
        }
    }
    /// Learn a route and select, with a link cost of 96, as the speaker does.
    fn learn(t: &mut RouteTable, n: NeighbourId, seqno: u16, metric: u16) -> Learned {
        let learned = t.learn(dst(), n, offer(n, seqno, metric), 0);
        let best = t.best(dst(), |_| 96);
        t.select(dst(), best);
        learned
    }
    fn selected(t: &RouteTable) -> Option<(NeighbourId, u16)> {
        t.selected(dst()).map(|s| (s.neighbour, s.metric))
    }

    #[test]
    fn seqno_comparison_wraps() {
        assert!(seqno_newer(5, 4));
        assert!(!seqno_newer(4, 5));
        assert!(!seqno_newer(4, 4));
        // Wraparound: 0 is newer than 65535.
        assert!(seqno_newer(0, 65535));
        assert!(!seqno_newer(65535, 0));
    }

    #[test]
    fn metric_addition_saturates() {
        assert_eq!(add_metric(100, 50), 150);
        assert_eq!(add_metric(METRIC_INFINITY, 1), METRIC_INFINITY);
        assert_eq!(add_metric(60000, 60000), METRIC_INFINITY);
    }

    /// §3.7.3: the feasibility distance is what we advertised, so the update that a
    /// neighbour repeats after an outage is as good as the first time.
    #[test]
    fn a_repeated_update_is_feasible_after_the_route_was_lost() {
        let mut t = RouteTable::new(Limits::default());
        assert_eq!(learn(&mut t, nb(1), 1, 0), Learned::Feasible);
        assert_eq!(selected(&t), Some((nb(1), 96)));
        t.sources.on_advertise(dst(), RID, 1, 96, None, 0);

        assert_eq!(t.drop_neighbour(nb(1)), vec![dst()]);
        assert_eq!(t.best(dst(), |_| 96), None);
        t.select(dst(), None);

        assert_eq!(learn(&mut t, nb(1), 1, 0), Learned::Feasible);
        assert_eq!(selected(&t), Some((nb(1), 96)));
    }

    #[test]
    fn feasibility_compares_with_the_best_distance_advertised() {
        let mut s = SourceTable::default();
        assert!(s.is_feasible(dst(), RID, 5, 9999), "unknown source");
        s.on_advertise(dst(), RID, 5, 200, None, 0);
        s.on_advertise(dst(), RID, 5, 300, None, 0); // worse: no change
        s.on_advertise(dst(), RID, 4, 10, None, 0); // older: no change
        s.on_advertise(dst(), RID, 9, METRIC_INFINITY, None, 0); // a retraction: no change
        assert!(s.is_feasible(dst(), RID, 5, 199));
        assert!(!s.is_feasible(dst(), RID, 5, 200), "equal is not better");
        assert!(!s.is_feasible(dst(), RID, 4, 0));
        assert!(s.is_feasible(dst(), RID, 6, 9999));
        assert!(s.is_feasible(dst(), RID, 4, METRIC_INFINITY));
        s.on_advertise(dst(), RID, 6, 400, None, 0); // a newer seqno raises the metric
        assert!(s.is_feasible(dst(), RID, 6, 399));
        assert!(s.is_feasible(dst(), [2; 8], 1, 9999), "another source");
    }

    #[test]
    fn a_source_is_forgotten_three_minutes_after_the_last_advertisement() {
        let mut s = SourceTable::default();
        s.on_advertise(dst(), RID, 5, 200, None, 0);
        s.on_advertise(dst(), RID, 5, 300, None, 100_000); // no change, but still in use
        s.expire(279_999);
        assert_eq!(s.seqno(dst(), RID), Some(5));
        s.expire(280_000);
        assert_eq!(s.seqno(dst(), RID), None);
    }

    /// An unfeasible route is kept, to send a request along, but never selected.
    #[test]
    fn an_unfeasible_route_is_kept_but_not_selected() {
        let mut t = RouteTable::new(Limits::default());
        t.sources.on_advertise(dst(), RID, 1, 100, None, 0);
        assert_eq!(learn(&mut t, nb(1), 1, 150), Learned::Unfeasible);
        assert_eq!(selected(&t), None);
        assert_eq!(t.unfeasible(dst(), |_| 96), vec![RID]);
        assert_eq!(t.unfeasible(dst(), |_| METRIC_INFINITY), vec![[0; 8]; 0]);
        assert_eq!(learn(&mut t, nb(1), 2, 150), Learned::Feasible);
        assert_eq!(selected(&t), Some((nb(1), 246)));
    }

    #[test]
    fn an_unfeasible_update_of_the_selected_route_is_ignored() {
        let mut t = RouteTable::new(Limits::default());
        learn(&mut t, nb(1), 1, 50);
        t.sources.on_advertise(dst(), RID, 1, 146, None, 0);
        assert_eq!(learn(&mut t, nb(1), 1, 500), Learned::Unfeasible);
        assert_eq!(selected(&t), Some((nb(1), 146)));
        // From another originator it replaces the route, which then is not selected.
        t.sources.on_advertise(dst(), [2; 8], 1, 10, None, 0);
        let other = Offer {
            router_id: [2; 8],
            ..offer(nb(1), 1, 50)
        };
        assert_eq!(t.learn(dst(), nb(1), other, 0), Learned::Unfeasible);
        assert_eq!(t.best(dst(), |_| 96), None);
    }

    /// The table has one route per prefix and neighbour (§3.2.6): when a neighbour
    /// switches to another originator, the old route is gone.
    #[test]
    fn a_new_router_id_replaces_the_neighbours_route() {
        let mut t = RouteTable::new(Limits::default());
        learn(&mut t, nb(1), 1, 50);
        let other = Offer {
            router_id: [2; 8],
            ..offer(nb(1), 7, 60)
        };
        t.learn(dst(), nb(1), other, 0);
        assert_eq!(t.best(dst(), |_| 96).unwrap().router_id, [2; 8]);
        assert!(t.retract(dst(), nb(1), 0));
        assert_eq!(t.best(dst(), |_| 96), None);
        assert!(!t.retract(dst(), nb(1), 0), "already retracted");
        assert!(!t.retract(dst(), nb(2), 0), "never offered");
    }

    #[test]
    fn the_smallest_metric_wins_and_ties_keep_the_selected_route() {
        let mut t = RouteTable::new(Limits::default());
        learn(&mut t, nb(2), 1, 100);
        learn(&mut t, nb(1), 1, 100);
        assert_eq!(selected(&t), Some((nb(2), 196)), "equal: no switch");
        learn(&mut t, nb(1), 1, 99);
        assert_eq!(selected(&t), Some((nb(1), 195)));
        // The seqno does not matter for the choice (§3.6).
        learn(&mut t, nb(2), 9, 100);
        assert_eq!(selected(&t), Some((nb(1), 195)));
        t.drop_neighbour(nb(1));
        assert_eq!(t.best(dst(), |_| 96).unwrap().neighbour, nb(2));
        // The cost counts.
        assert_eq!(t.best(dst(), |_| METRIC_INFINITY), None);
    }

    #[test]
    fn a_route_that_is_not_repeated_is_refreshed_then_retracted_then_removed() {
        let mut t = RouteTable::new(Limits::default());
        learn(&mut t, nb(1), 1, 0);
        assert_eq!(t.expire(48_999), Expired::default());
        assert_eq!(t.expire(49_000).refresh, vec![(dst(), nb(1))]);
        assert_eq!(t.expire(50_000), Expired::default(), "asked only once");
        assert_eq!(t.expire(56_000).changed, vec![dst()]);
        assert_eq!(t.best(dst(), |_| 96), None);
        assert!(t.offer(dst(), nb(1)).is_some());
        assert_eq!(t.expire(112_000), Expired::default());
        assert!(t.offer(dst(), nb(1)).is_none());
    }

    #[test]
    fn a_request_goes_to_a_feasible_route_first_and_never_back() {
        let mut t = RouteTable::new(Limits::default());
        t.sources.on_advertise(dst(), RID, 1, 100, None, 0);
        learn(&mut t, nb(1), 1, 200); // unfeasible
        learn(&mut t, nb(2), 1, 90);
        assert_eq!(t.forward_to(dst(), nb(3), |_| 96), Some(nb(2)));
        assert_eq!(t.forward_to(dst(), nb(2), |_| 96), Some(nb(1)));
        t.retract(dst(), nb(1), 0);
        assert_eq!(t.forward_to(dst(), nb(2), |_| 96), None);
    }
}
