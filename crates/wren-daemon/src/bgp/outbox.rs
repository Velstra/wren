//! The changes a session has yet to announce to its peer.
//!
//! The central BGP task serves every peer, so it may neither wait for a slow one nor
//! queue without bound for it. It writes what changed into the session's [`Outbox`] and
//! goes on. A table, not a queue, holds the changes: one entry per route with the latest
//! state, so a route that changes a hundred times while the peer is slow is announced
//! once, and a peer that takes nothing at all costs one entry per route until its
//! session is given up.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use wren_bgp::decision::Path;
use wren_bgp::evpn::{EvpnKey, EvpnNlri};
use wren_bgp::flowspec_rib::FlowSpecNlri;
use wren_bgp::link_state::{BgpLsAttribute, LinkStateNlri};
use wren_bgp::sr_policy::{SrPolicyEncoding, SrPolicyNlri};
use wren_bgp::vpn::VpnKey;

use super::pack::UnicastNlri;
use super::{EvpnOriginRoute, FlowSpecRuleCfg, OriginRoute, VpnAdvert};

/// How many routes of a whole table are written at a time.
const TABLE_PORTION: usize = 1000;

/// What is to be announced for a unicast route.
#[derive(Clone)]
pub(super) enum UnicastRoute {
    /// A route of this router: `network`, redistribution, an aggregate,
    /// `default-originate`.
    Originated(Arc<OriginRoute>),
    /// A path another BGP peer taught us.
    Learned(Arc<Path>),
}

/// What is to be announced for an EVPN route.
#[derive(Clone)]
pub(super) enum EvpnRoute {
    Originated(Arc<EvpnOriginRoute>),
    Learned(EvpnNlri, Arc<Path>),
}

/// The waiting changes of one address family, in the order their routes first changed.
pub(super) struct Lane<K, V> {
    /// Every key of `changes` once.
    order: VecDeque<K>,
    /// The route to announce, or `None` for one that is gone.
    changes: HashMap<K, Option<V>>,
    /// How many of the changes at the front complete the initial table.
    end_of_rib: Option<usize>,
}

impl<K, V> Default for Lane<K, V> {
    fn default() -> Self {
        Self {
            order: VecDeque::new(),
            changes: HashMap::new(),
            end_of_rib: None,
        }
    }
}

impl<K: Clone + Eq + Hash, V> Lane<K, V> {
    /// Record the new state of `key`, replacing one that is still waiting. The route
    /// keeps its place in line, so one that never stops changing is announced too.
    pub(super) fn put(&mut self, key: K, route: Option<V>) {
        if self.changes.insert(key.clone(), route).is_none() {
            self.order.push_back(key);
        }
    }

    /// The initial table is complete with what is waiting now. [`Self::take`] says when
    /// that has been taken, whatever changes come after it.
    pub(super) fn mark_end_of_rib(&mut self) {
        self.end_of_rib = Some(self.order.len());
    }

    /// Take up to `max` changes from the front, and whether the initial table is
    /// complete with them, so that the End-of-RIB marker follows.
    pub(super) fn take(&mut self, max: usize) -> (Vec<(K, Option<V>)>, bool) {
        let count = self.order.len().min(max);
        let count = self.end_of_rib.map_or(count, |rest| count.min(rest));
        let taken: Vec<(K, Option<V>)> = self
            .order
            .drain(..count)
            .filter_map(|key| self.changes.remove_entry(&key))
            .collect();
        let complete = match self.end_of_rib.as_mut() {
            Some(rest) => {
                *rest -= count;
                *rest == 0
            }
            None => false,
        };
        if complete {
            self.end_of_rib = None;
        }
        if self.order.is_empty() && self.order.capacity() > max {
            // A large table went through: give its memory back.
            *self = Self {
                end_of_rib: self.end_of_rib,
                ..Self::default()
            };
        }
        (taken, complete)
    }

    /// How many changes are waiting.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether [`Self::take`] has nothing to report.
    fn is_empty(&self) -> bool {
        self.order.is_empty() && self.end_of_rib.is_none()
    }
}

/// One [`Lane`] per address family.
#[derive(Default)]
pub(super) struct Lanes {
    pub(super) ipv4: Lane<UnicastNlri, UnicastRoute>,
    pub(super) ipv6: Lane<UnicastNlri, UnicastRoute>,
    pub(super) evpn: Lane<EvpnKey, EvpnRoute>,
    pub(super) flowspec: Lane<FlowSpecNlri, Arc<FlowSpecRuleCfg>>,
    pub(super) sr_policy: Lane<SrPolicyNlri, Arc<SrPolicyEncoding>>,
    pub(super) link_state: Lane<LinkStateNlri, Arc<BgpLsAttribute>>,
    pub(super) vpnv4: Lane<VpnKey, Arc<VpnAdvert>>,
    /// Something was written since the session was last woken.
    fresh: bool,
}

impl Lanes {
    /// The lane of a unicast route.
    pub(super) fn unicast(&mut self, nlri: &UnicastNlri) -> &mut Lane<UnicastNlri, UnicastRoute> {
        if nlri.prefix.is_ipv4() {
            &mut self.ipv4
        } else {
            &mut self.ipv6
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.ipv4.is_empty()
            && self.ipv6.is_empty()
            && self.evpn.is_empty()
            && self.flowspec.is_empty()
            && self.sr_policy.is_empty()
            && self.link_state.is_empty()
            && self.vpnv4.is_empty()
    }
}

/// The waiting changes of one session, shared between the central task, which writes
/// them, and the session, which takes them. The lock is held for a few entries at a
/// time and never across an `.await`.
#[derive(Default)]
pub(super) struct Outbox {
    lanes: Mutex<Lanes>,
    wake: Notify,
}

impl Outbox {
    /// Write changes. The session hears of them with [`Self::wake`].
    pub(super) fn write(&self, change: impl FnOnce(&mut Lanes)) {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut lanes);
        lanes.fresh = true;
    }

    /// Write a whole table with `put`, in portions, so that the session can take routes
    /// in between.
    pub(super) fn write_table<T>(
        &self,
        table: impl IntoIterator<Item = T>,
        put: impl Fn(&mut Lanes, T),
    ) {
        let mut table = table.into_iter();
        loop {
            let portion: Vec<T> = table.by_ref().take(TABLE_PORTION).collect();
            if portion.is_empty() {
                return;
            }
            self.write(|lanes| {
                for route in portion {
                    put(lanes, route);
                }
            });
        }
    }

    /// Take changes.
    pub(super) fn take<R>(&self, take: impl FnOnce(&mut Lanes) -> R) -> R {
        take(&mut self.lanes.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Wake the session if something was written since the last call. The central task
    /// calls it once per event it has handled, not per route: the routes of one received
    /// UPDATE are then taken together and leave in one UPDATE again.
    pub(super) fn wake(&self) {
        let mut lanes = self.lanes.lock().unwrap_or_else(PoisonError::into_inner);
        if std::mem::take(&mut lanes.fresh) {
            self.wake.notify_one();
        }
    }

    /// Wait until the session is woken. Cancel-safe, and a wake-up that comes while
    /// nobody waits is not lost.
    pub(super) async fn changed(&self) {
        self.wake.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;

    use wren_core::Prefix;

    use super::*;

    fn taken(lane: &mut Lane<u32, &'static str>, max: usize) -> Vec<(u32, Option<&'static str>)> {
        lane.take(max).0
    }

    #[test]
    fn only_the_last_state_of_a_route_is_taken() {
        let mut lane = Lane::default();
        lane.put(1, Some("a"));
        lane.put(2, Some("b"));
        for _ in 0..1000 {
            lane.put(1, None);
            lane.put(1, Some("c"));
        }
        assert_eq!(lane.order.len(), 2, "one entry per route");
        assert_eq!(taken(&mut lane, 10), [(1, Some("c")), (2, Some("b"))]);
        assert!(lane.is_empty());
    }

    #[test]
    fn a_route_that_keeps_changing_keeps_its_place() {
        let mut lane = Lane::default();
        for key in 0..10 {
            lane.put(key, Some("old"));
        }
        lane.put(0, Some("new"));
        assert_eq!(taken(&mut lane, 2), [(0, Some("new")), (1, Some("old"))]);
        // Taken and changed again: at the back, behind what has waited longer.
        lane.put(0, None);
        assert_eq!(taken(&mut lane, 100).last(), Some(&(0, None)));
    }

    #[test]
    fn the_end_of_rib_follows_the_initial_table_and_nothing_else() {
        let mut lane = Lane::default();
        for key in 0..5 {
            lane.put(key, Some("initial"));
        }
        lane.mark_end_of_rib();
        // Changes keep coming: to routes of the initial table, and new ones behind it.
        lane.put(3, None);
        for key in 5..100 {
            lane.put(key, Some("later"));
        }
        let (first, complete) = lane.take(3);
        assert_eq!((first.len(), complete), (3, false));
        lane.put(0, Some("again"));
        // It never takes a later change along, so the marker is exactly in between.
        let (rest, complete) = lane.take(50);
        assert_eq!(rest, [(3, None), (4, Some("initial"))]);
        assert!(complete);
        let (_, complete) = lane.take(200);
        assert!(!complete, "said once");
        assert!(lane.is_empty());
    }

    #[test]
    fn an_empty_initial_table_is_complete_at_once() {
        let mut lane: Lane<u32, &str> = Lane::default();
        lane.mark_end_of_rib();
        lane.put(1, Some("later"));
        assert_eq!(lane.take(10), (vec![], true));
        assert_eq!(lane.take(10), (vec![(1, Some("later"))], false));
    }

    #[test]
    fn a_table_is_written_in_portions() {
        let routes = 2 * TABLE_PORTION + 1;
        let outbox = Outbox::default();
        let waiting = || outbox.take(|lanes| lanes.ipv4.len());
        let mut seen = BTreeSet::new();
        let table = (0..routes as u32).map(|i| {
            seen.insert(waiting());
            UnicastNlri::from(Prefix::new(Ipv4Addr::from(i << 8).into(), 24).unwrap())
        });
        outbox.write_table(table, |lanes, nlri| lanes.ipv4.put(nlri, None));
        assert_eq!(waiting(), routes);
        let portions = [0, TABLE_PORTION, 2 * TABLE_PORTION];
        assert_eq!(
            seen,
            BTreeSet::from(portions),
            "the session is not shut out"
        );
    }

    #[tokio::test]
    async fn a_wake_up_without_a_waiting_session_is_kept() {
        let outbox = Outbox::default();
        outbox.write(|lanes| lanes.ipv4.mark_end_of_rib());
        outbox.wake();
        outbox.changed().await;
        // Nothing new: no wake-up.
        outbox.wake();
        let again = tokio::time::timeout(std::time::Duration::from_millis(20), outbox.changed());
        assert!(again.await.is_err());
        assert!(!outbox.take(|lanes| lanes.is_empty()));
    }
}
