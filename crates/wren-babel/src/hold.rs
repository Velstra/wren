//! The hold time after a prefix was lost (RFC 8966 §3.5.4).
//!
//! A neighbour that has not heard of the loss yet still sends us packets for the
//! prefix. If they followed our route to a shorter prefix they could end up at that
//! neighbour again. So the prefix is unreachable until every neighbour that may use us
//! has acknowledged the retraction, or, if one does not, until its route has expired.
//!
//! Waiting for acknowledgments takes memory and packets for each prefix and neighbour.
//! Once [`AWAITED_BURST`] of them are spent, or [`CAUSED_BURST`] on routes of the same
//! neighbour, a prefix is held for the whole time instead, which the RFC allows as well.

use std::collections::{BTreeMap, BTreeSet};

use wren_core::Prefix;

use crate::budget::Budget;
use crate::neighbor::NeighbourId;

/// How often a retraction is sent with a request to acknowledge it.
const TRIES: u8 = 4;
/// When to ask again for the first time (milliseconds); the delay doubles each time.
const RETRY_MS: u64 = 1000;
/// The most retractions one Acknowledgment Request covers. They have to fit into its
/// packet.
const PER_REQUEST: usize = 20;
/// How many acknowledgments to wait for, counted per prefix and neighbour: this many at
/// once, and one more in each [`AWAITED_REFILL_MS`]. They count even after they have
/// come. Otherwise a few routes that come and go all the time would cause a flood of
/// requests.
const AWAITED_BURST: u64 = 20_000;
const AWAITED_REFILL_MS: u64 = 5;
/// The same for the lost routes of one neighbour, so that one whose routes come and go
/// leaves something for the others. Enough for a thousand routes and ten neighbours.
const CAUSED_BURST: u64 = 10_000;
const CAUSED_REFILL_MS: u64 = 20;

/// One prefix that is held unreachable until its retraction is acknowledged.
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
pub(crate) struct Holds {
    holds: BTreeMap<Prefix, Hold>,
    awaited: Budget,
    /// What is left for the routes of each neighbour. One without an entry has it all.
    caused: BTreeMap<NeighbourId, Budget>,
    /// The prefixes that are held for the whole time, and when that ends.
    timed: BTreeMap<Prefix, u64>,
    /// What an acknowledgment of a neighbour with a nonce stands for: prefixes, and the
    /// ids of their holds.
    requests: BTreeMap<(NeighbourId, u16), Vec<(Prefix, u64)>>,
    last_id: u64,
    last_nonce: u16,
}

impl Default for Holds {
    fn default() -> Self {
        Holds {
            holds: BTreeMap::new(),
            awaited: Budget::new(AWAITED_BURST, AWAITED_REFILL_MS),
            caused: BTreeMap::new(),
            timed: BTreeMap::new(),
            requests: BTreeMap::new(),
            last_id: 0,
            last_nonce: 0,
        }
    }
}

impl Holds {
    /// Hold `prefix` until all of `waiting` have acknowledged its retraction, but not
    /// beyond `until`. The first request is due at `due`. If these are too many to wait
    /// for at `now`, hold it until `until`. `cause` is the neighbour whose route was lost,
    /// if it was not our own. Whether there will be requests.
    pub fn start(
        &mut self,
        prefix: Prefix,
        cause: Option<NeighbourId>,
        waiting: impl Iterator<Item = NeighbourId>,
        due: u64,
        until: u64,
        now: u64,
    ) -> bool {
        let share = || Budget::new(CAUSED_BURST, CAUSED_REFILL_MS);
        let mut share = cause.map(|n| self.caused.entry(n).or_insert_with(share));
        let total = self.awaited.left(now);
        let left = share.as_ref().map_or(total, |s| s.left(now));
        let room = total.min(left);
        let waiting: BTreeSet<_> = waiting.take(room as usize + 1).collect();
        let wanted = waiting.len() as u64;
        if wanted > room {
            // Leave nothing, or we would count them again for the next prefix.
            match &mut share {
                Some(share) if left < total => share.spend(left, now),
                _ => self.awaited.spend(total, now),
            };
            self.timed.insert(prefix, until);
            return false;
        }
        self.awaited.spend(wanted, now);
        if let Some(share) = share {
            share.spend(wanted, now);
        }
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
        true
    }

    /// End the hold of `prefix`. `false` if there is none.
    pub fn end(&mut self, prefix: Prefix) -> bool {
        self.holds.remove(&prefix).is_some() || self.timed.remove(&prefix).is_some()
    }

    pub fn contains(&self, prefix: Prefix) -> bool {
        self.holds.contains_key(&prefix) || self.timed.contains_key(&prefix)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.holds.len() + self.timed.len()
    }

    #[cfg(test)]
    pub fn is_awaited(&self, prefix: Prefix) -> bool {
        self.holds.contains_key(&prefix)
    }

    #[cfg(test)]
    pub fn awaited(&self) -> usize {
        self.holds.values().map(|h| h.waiting.len()).sum()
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

    /// Do not wait for the neighbours in `gone` any more. Returns the prefixes whose
    /// hold that ends.
    pub fn release(&mut self, gone: &BTreeSet<NeighbourId>) -> Vec<Prefix> {
        let mut ended = Vec::new();
        for (prefix, h) in &mut self.holds {
            h.waiting.retain(|n| !gone.contains(n));
            if h.waiting.is_empty() {
                ended.push(*prefix);
            }
        }
        for prefix in &ended {
            self.holds.remove(prefix);
        }
        ended
    }

    /// End the holds whose time is up at `now`, and return their prefixes.
    pub fn expire(&mut self, now: u64) -> Vec<Prefix> {
        let over = self.holds.iter().filter(|(_, h)| h.until <= now);
        let mut ended: Vec<Prefix> = over.map(|(p, _)| *p).collect();
        for prefix in &ended {
            self.holds.remove(prefix);
        }
        self.timed.retain(|prefix, until| {
            if *until <= now {
                ended.push(*prefix);
            }
            *until > now
        });
        self.caused
            .retain(|_, share| share.left(now) < CAUSED_BURST);
        let holds = &self.holds;
        self.requests.retain(|_, prefixes| {
            let is_current = |(p, id): &(Prefix, u64)| holds.get(p).is_some_and(|h| h.id == *id);
            prefixes.iter().any(is_current)
        });
        ended
    }

    /// End every hold, and return the prefixes.
    pub fn clear(&mut self) -> Vec<Prefix> {
        self.requests.clear();
        let holds = std::mem::take(&mut self.holds);
        let timed = std::mem::take(&mut self.timed);
        holds.into_keys().chain(timed.into_keys()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::net::Ipv6Addr;

    /// Finding out that there are too many neighbours to wait for costs something as
    /// well. It is done once, not for each of the prefixes that are lost together.
    #[test]
    fn neighbours_are_not_counted_again_for_every_prefix() {
        let looked_at = Cell::new(0);
        let neighbours = || {
            let id = |n| NeighbourId {
                iface: 1,
                addr: Ipv6Addr::from(n),
            };
            (0..900)
                .map(id)
                .inspect(|_| looked_at.set(looked_at.get() + 1))
        };
        let one = neighbours().next();
        // 900 at a time, up to the limit of one neighbour or of all.
        for (cause, awaited) in [(one, 9900), (None, 19_800)] {
            looked_at.set(0);
            let mut holds = Holds::default();
            for i in 0..10_000u32 {
                let prefix = Prefix::new(std::net::Ipv4Addr::from(i).into(), 32).unwrap();
                holds.start(prefix, cause, neighbours(), 100, 56_000, 0);
            }
            assert_eq!(holds.len(), 10_000);
            assert_eq!(holds.awaited(), awaited);
            assert!(looked_at.get() <= 35_000, "{}", looked_at.get());
            // What was spent is forgotten once it is refilled.
            holds.expire(56_000);
            assert_eq!(holds.caused.len(), usize::from(cause.is_some()));
            holds.expire(300_000);
            assert_eq!(holds.caused.len(), 0);
        }
    }
}
