//! Old → new forwarding state as ordered add / replace / remove updates, so a
//! runner can push only what changed to the data plane.
//!
//! Every table is diffed independently, in key order, so the same two states
//! always give the same update list. [`ForwardingDiff::apply`] replays an
//! update list onto a state and returns the result; `apply(old, diff(old,
//! new)) == new` for every table (diagnostics are not forwarding state and
//! are carried over from `new` only by the caller).

use std::collections::BTreeMap;

use crate::state::{
    ForwardingState, SpbmMulticastEntry, SpbmMulticastKey, SpbvMulticastEntry, SpbvMulticastKey,
    SpvidEntry, UnicastEntry, UnicastKey,
};

/// One update to one table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Change<K, V> {
    /// A key that was not installed.
    Add(K, V),
    /// An installed key whose entry changed; the new entry.
    Replace(K, V),
    /// An installed key that is gone.
    Remove(K),
}

impl<K, V> Change<K, V> {
    /// The key the update is about.
    pub fn key(&self) -> &K {
        match self {
            Change::Add(k, _) | Change::Replace(k, _) | Change::Remove(k) => k,
        }
    }
}

/// The updates of one table, in ascending key order.
pub fn diff_map<K: Ord + Clone, V: PartialEq + Clone>(
    old: &BTreeMap<K, V>,
    new: &BTreeMap<K, V>,
) -> Vec<Change<K, V>> {
    let mut out = Vec::new();
    let mut o = old.iter().peekable();
    let mut n = new.iter().peekable();
    loop {
        match (o.peek(), n.peek()) {
            (None, None) => break,
            (Some((ok, _)), None) => {
                out.push(Change::Remove((*ok).clone()));
                o.next();
            }
            (None, Some((nk, nv))) => {
                out.push(Change::Add((*nk).clone(), (*nv).clone()));
                n.next();
            }
            (Some((ok, ov)), Some((nk, nv))) => match ok.cmp(nk) {
                std::cmp::Ordering::Less => {
                    out.push(Change::Remove((*ok).clone()));
                    o.next();
                }
                std::cmp::Ordering::Greater => {
                    out.push(Change::Add((*nk).clone(), (*nv).clone()));
                    n.next();
                }
                std::cmp::Ordering::Equal => {
                    if ov != nv {
                        out.push(Change::Replace((*nk).clone(), (*nv).clone()));
                    }
                    o.next();
                    n.next();
                }
            },
        }
    }
    out
}

/// Apply one table's updates to a copy of `table`.
pub fn apply_map<K: Ord + Clone, V: Clone>(
    table: &BTreeMap<K, V>,
    changes: &[Change<K, V>],
) -> BTreeMap<K, V> {
    let mut out = table.clone();
    for c in changes {
        match c {
            Change::Add(k, v) | Change::Replace(k, v) => {
                out.insert(k.clone(), v.clone());
            }
            Change::Remove(k) => {
                out.remove(k);
            }
        }
    }
    out
}

/// The updates between two forwarding states, per table.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ForwardingDiff {
    pub spbm_unicast: Vec<Change<UnicastKey, UnicastEntry>>,
    pub spbm_multicast: Vec<Change<SpbmMulticastKey, SpbmMulticastEntry>>,
    pub spbv_spvid: Vec<Change<u16, SpvidEntry>>,
    pub spbv_multicast: Vec<Change<SpbvMulticastKey, SpbvMulticastEntry>>,
    pub spbv_unicast: Vec<Change<UnicastKey, UnicastEntry>>,
}

impl ForwardingDiff {
    /// The updates that turn `old` into `new`.
    pub fn between(old: &ForwardingState, new: &ForwardingState) -> Self {
        ForwardingDiff {
            spbm_unicast: diff_map(&old.spbm_unicast, &new.spbm_unicast),
            spbm_multicast: diff_map(&old.spbm_multicast, &new.spbm_multicast),
            spbv_spvid: diff_map(&old.spbv_spvid, &new.spbv_spvid),
            spbv_multicast: diff_map(&old.spbv_multicast, &new.spbv_multicast),
            spbv_unicast: diff_map(&old.spbv_unicast, &new.spbv_unicast),
        }
    }

    /// Whether nothing changed.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The number of updates over all tables.
    pub fn len(&self) -> usize {
        self.spbm_unicast.len()
            + self.spbm_multicast.len()
            + self.spbv_spvid.len()
            + self.spbv_multicast.len()
            + self.spbv_unicast.len()
    }

    /// `state` with these updates applied (diagnostics left as they were).
    pub fn apply(&self, state: &ForwardingState) -> ForwardingState {
        ForwardingState {
            spbm_unicast: apply_map(&state.spbm_unicast, &self.spbm_unicast),
            spbm_multicast: apply_map(&state.spbm_multicast, &self.spbm_multicast),
            spbv_spvid: apply_map(&state.spbv_spvid, &self.spbv_spvid),
            spbv_multicast: apply_map(&state.spbv_multicast, &self.spbv_multicast),
            spbv_unicast: apply_map(&state.spbv_unicast, &self.spbv_unicast),
            issues: state.issues.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_map_orders_adds_replaces_and_removes_by_key() {
        let old: BTreeMap<u8, char> = [(1, 'a'), (2, 'b'), (4, 'd')].into();
        let new: BTreeMap<u8, char> = [(2, 'B'), (3, 'c'), (4, 'd'), (5, 'e')].into();
        let d = diff_map(&old, &new);
        assert_eq!(
            d,
            vec![
                Change::Remove(1),
                Change::Replace(2, 'B'),
                Change::Add(3, 'c'),
                Change::Add(5, 'e'),
            ]
        );
        assert_eq!(apply_map(&old, &d), new);
        assert!(diff_map(&new, &new).is_empty());
        // From and to nothing.
        let empty = BTreeMap::new();
        assert_eq!(apply_map(&empty, &diff_map(&empty, &new)), new);
        assert_eq!(apply_map(&new, &diff_map(&new, &empty)), empty);
    }
}
