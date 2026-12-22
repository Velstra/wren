//! The hold time after a prefix was lost (RFC 8966 §3.5.4).
//!
//! A neighbour that has not heard of the loss yet still sends us packets for the
//! prefix. If they followed our route to a shorter prefix they could end up at that
//! neighbour again. So the prefix is unreachable until every neighbour that may use us
//! has acknowledged the retraction, or, if one does not, until its route has expired.

use std::collections::{BTreeMap, BTreeSet};

use wren_core::Prefix;

use crate::neighbor::NeighbourId;

/// How often a retraction is sent with a request to acknowledge it.
const TRIES: u8 = 4;
/// When to ask again for the first time (milliseconds); the delay doubles each time.
const RETRY_MS: u64 = 1000;
/// The most retractions one Acknowledgment Request covers. They have to fit into its
/// packet.
const PER_REQUEST: usize = 20;

/// One prefix that is held unreachable.
struct Hold {
    /// Tells it from an earlier hold of the same prefix.
    id: u64,
    /// The neighbours that have not acknowledged the retraction.
    waiting: BTreeSet<NeighbourId>,
    /// When it ends at the latest.
    until: u64,
    tries: u8,
    /// When to ask, while `tries` is not 0.
    due: u64,
    delay: u64,
}

/// The prefixes that are held unreachable.
#[derive(Default)]
pub(crate) struct Holds {
    holds: BTreeMap<Prefix, Hold>,
    /// What an acknowledgment of a neighbour with a nonce stands for: prefixes, and the
    /// ids of their holds.
    requests: BTreeMap<(NeighbourId, u16), Vec<(Prefix, u64)>>,
    last_id: u64,
    last_nonce: u16,
}

impl Holds {
    /// Hold `prefix` until all of `waiting` have acknowledged its retraction, but not
    /// beyond `until`. The first request is due at `due`.
    pub fn start(&mut self, prefix: Prefix, waiting: BTreeSet<NeighbourId>, due: u64, until: u64) {
        self.last_id += 1;
        let hold = Hold {
            id: self.last_id,
            waiting,
            until,
            tries: TRIES,
            due,
            delay: RETRY_MS,
        };
        self.holds.insert(prefix, hold);
    }

    /// End the hold of `prefix`. `false` if there is none.
    pub fn end(&mut self, prefix: Prefix) -> bool {
        self.holds.remove(&prefix).is_some()
    }

    pub fn contains(&self, prefix: Prefix) -> bool {
        self.holds.contains_key(&prefix)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.holds.len()
    }

    /// When the next request is due.
    pub fn next_due(&self) -> Option<u64> {
        let asking = self.holds.values().filter(|h| h.tries > 0);
        asking.map(|h| h.due).min()
    }

    /// The requests to send now: to whom, with which nonce, after which retractions.
    pub fn take_due(&mut self, now: u64) -> Vec<(NeighbourId, u16, Vec<Prefix>)> {
        let mut due: BTreeMap<NeighbourId, Vec<(Prefix, u64)>> = BTreeMap::new();
        for (prefix, h) in &mut self.holds {
            if h.tries == 0 || h.due > now {
                continue;
            }
            h.tries -= 1;
            h.due = now + h.delay;
            h.delay *= 2;
            for n in &h.waiting {
                due.entry(*n).or_default().push((*prefix, h.id));
            }
        }
        let mut out = Vec::new();
        for (neighbour, prefixes) in due {
            for chunk in prefixes.chunks(PER_REQUEST) {
                self.last_nonce = self.last_nonce.wrapping_add(1);
                let key = (neighbour, self.last_nonce);
                self.requests.insert(key, chunk.to_vec());
                let prefixes = chunk.iter().map(|(p, _)| *p).collect();
                out.push((neighbour, self.last_nonce, prefixes));
            }
        }
        out
    }

    /// Process an acknowledgment. Returns the prefixes whose hold it ends.
    pub fn acknowledged(&mut self, neighbour: NeighbourId, nonce: u16) -> Vec<Prefix> {
        let covered = self.requests.remove(&(neighbour, nonce));
        let mut ended = Vec::new();
        for (prefix, id) in covered.into_iter().flatten() {
            let Some(h) = self.holds.get_mut(&prefix).filter(|h| h.id == id) else {
                continue;
            };
            h.waiting.remove(&neighbour);
            if h.waiting.is_empty() {
                self.holds.remove(&prefix);
                ended.push(prefix);
            }
        }
        ended
    }

    /// Do not wait for `neighbour` any more: it is gone. Returns the prefixes whose
    /// hold that ends.
    pub fn release(&mut self, neighbour: NeighbourId) -> Vec<Prefix> {
        for h in self.holds.values_mut() {
            h.waiting.remove(&neighbour);
        }
        self.take_ended(0)
    }

    /// End the holds whose time is up at `now`, and return their prefixes.
    pub fn expire(&mut self, now: u64) -> Vec<Prefix> {
        let ended = self.take_ended(now);
        let holds = &self.holds;
        self.requests.retain(|_, prefixes| {
            let is_current = |(p, id): &(Prefix, u64)| holds.get(p).is_some_and(|h| h.id == *id);
            prefixes.iter().any(is_current)
        });
        ended
    }

    fn take_ended(&mut self, now: u64) -> Vec<Prefix> {
        let is_ended = |h: &Hold| h.waiting.is_empty() || h.until <= now;
        let ended = self.holds.iter().filter(|(_, h)| is_ended(h));
        let ended: Vec<Prefix> = ended.map(|(p, _)| *p).collect();
        for prefix in &ended {
            self.holds.remove(prefix);
        }
        ended
    }

    /// End every hold, and return the prefixes.
    pub fn clear(&mut self) -> Vec<Prefix> {
        self.requests.clear();
        std::mem::take(&mut self.holds).into_keys().collect()
    }
}
