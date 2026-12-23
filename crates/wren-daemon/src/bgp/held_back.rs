//! Neighbours whose session was reset because they took our route changes too slowly.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// How long a neighbour stays without a session after its first reset.
const FIRST_WAIT: Duration = Duration::from_secs(5);
/// The longest wait; each reset doubles the one before up to here.
const LONGEST_WAIT: Duration = Duration::from_secs(300);
/// A neighbour that kept up for this long after its last wait starts over.
const FORGIVEN_AFTER: Duration = Duration::from_secs(600);

/// The wait of each neighbour, which a reset lengthens. After a reset the neighbour gets
/// the whole table again. One that is always too slow would keep this router busy with
/// that and nothing else, so its session comes back later each time. The central task
/// writes this; the connectors and the accept loop refuse the neighbour while it waits.
#[derive(Default)]
pub(super) struct HeldBack(Mutex<HashMap<IpAddr, Wait>>);

struct Wait {
    length: Duration,
    ends: Instant,
}

impl HeldBack {
    fn waits(&self) -> MutexGuard<'_, HashMap<IpAddr, Wait>> {
        // Nothing can panic while the lock is held, but a poisoned map is usable anyway.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `peer` is being reset: hold it back, and say for how long.
    pub(super) fn hold(&self, peer: IpAddr, now: Instant) -> Duration {
        let mut waits = self.waits();
        let length = match waits.get(&peer) {
            Some(last) if now < last.ends + FORGIVEN_AFTER => (last.length * 2).min(LONGEST_WAIT),
            _ => FIRST_WAIT,
        };
        let ends = now + length;
        waits.insert(peer, Wait { length, ends });
        length
    }

    /// Whether `peer` has to wait for its next session.
    pub(super) fn is_held(&self, peer: IpAddr, now: Instant) -> bool {
        self.waits().get(&peer).is_some_and(|w| now < w.ends)
    }

    /// `peer` is no longer configured.
    pub(super) fn forget(&self, peer: IpAddr) {
        self.waits().remove(&peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reset_doubles_the_wait_until_the_peer_has_kept_up_for_a_while() {
        let (slow, other) = ([10, 0, 0, 1].into(), [10, 0, 0, 2].into());
        let held = HeldBack::default();
        let mut now = Instant::now();
        assert!(!held.is_held(slow, now));

        let mut waits = Vec::new();
        for _ in 0..8 {
            let wait = held.hold(slow, now);
            waits.push(wait.as_secs());
            assert!(held.is_held(slow, now + wait - Duration::from_millis(1)));
            assert!(!held.is_held(slow, now + wait));
            // It comes back and is too slow again a minute later.
            now += wait + Duration::from_secs(60);
        }
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300]);
        assert!(!held.is_held(other, now), "nobody else waits");

        now += FORGIVEN_AFTER;
        assert_eq!(held.hold(slow, now), FIRST_WAIT);
        held.forget(slow);
        assert!(!held.is_held(slow, now));
    }
}
