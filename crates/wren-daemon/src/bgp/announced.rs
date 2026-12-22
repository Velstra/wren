//! What a session has announced to its peer (the Adj-RIB-Out of RFC 4271 §3.2).

use std::collections::HashMap;
use std::hash::Hash;

/// Where an announced route comes from. A prefix can have both kinds, but the peer
/// holds one route for it: the one announced last.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum RouteSource {
    /// This router: `network`, redistribution, an aggregate, `default-originate`, a
    /// local EVPN instance or VRF.
    Originated,
    /// Another BGP peer.
    Learned,
}

/// The routes of one address family the peer currently holds from us.
///
/// A route can stop being exportable without disappearing: its best path moves to the
/// peer itself, gains NO_EXPORT, is rejected by the export filter. Nothing is announced
/// then, and only this record tells that the peer still has the previous version and
/// needs a withdrawal.
#[derive(Debug)]
pub(super) struct Announced<K> {
    routes: HashMap<K, RouteSource>,
}

impl<K> Default for Announced<K> {
    fn default() -> Self {
        Self {
            routes: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash> Announced<K> {
    /// The peer has been sent `key` from `source`, replacing what it held.
    pub(super) fn insert(&mut self, key: K, source: RouteSource) {
        self.routes.insert(key, source);
    }

    /// Forget `key` if the peer holds the route of `source`; returns whether it did,
    /// that is, whether it must be sent a withdrawal. A route of the other source
    /// stays: it is not the one that went away.
    pub(super) fn remove(&mut self, key: &K, source: RouteSource) -> bool {
        let held = self.routes.get(key) == Some(&source);
        if held {
            self.routes.remove(key);
        }
        held
    }
}

#[cfg(test)]
mod tests {
    use super::RouteSource::{Learned, Originated};
    use super::*;

    #[test]
    fn only_a_held_route_of_the_same_source_needs_a_withdrawal() {
        let mut out = Announced::default();
        assert!(!out.remove(&1, Learned), "never announced");
        out.insert(1, Learned);
        assert!(!out.remove(&1, Originated), "the peer holds the other one");
        assert!(out.remove(&1, Learned));
        assert!(!out.remove(&1, Learned), "withdrawn once");
        out.insert(1, Learned);
        out.insert(1, Originated);
        assert!(!out.remove(&1, Learned), "replaced by the originated one");
        assert!(out.remove(&1, Originated));
    }
}
