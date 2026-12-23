//! The state of the links, for the engines.
//!
//! One listener ([`crate::fibwatch::watch_kernel`]) follows the kernel for the router and
//! for all engines, and publishes here what it knows about every link. An engine asks
//! through [`Waiting`](crate::waiting::Waiting) and [`Receiver`](crate::waiting::Receiver),
//! and does so again whenever [`Changes::changed`] returns. What that guarantees:
//!
//! * **A link that goes down is lost at once**, whether it was set down or lost its
//!   carrier. Until it is back the interface does not exist for the protocol: no
//!   neighbours, no routes through it, and its networks are not advertised.
//! * **No drop is missed**, however short: a link that went down since the engine took it
//!   up is lost even if it is up again. A drop shorter than 100 ms, as some drivers cause
//!   by changing the MTU, is no exception. Waiting to see whether it is one would delay
//!   the reaction to every real failure as much, the neighbour sees the drop as well, and
//!   the first return is not held back.
//! * **A link that comes up can be used at once, unless it keeps going down.** If it was up
//!   for less than [`STABLE`] before, it is held back for a second, and twice as long each
//!   time, up to [`MAX_HOLD`].
//! * An interface that is deleted, or created again under the same name, is another one.
//! * [`Changes::changed`] reports links only. An engine that depends on addresses reads
//!   them on its housekeeping tick, so it follows them within a second.
//!
//! Where nothing listens to the kernel (the in-memory backend, or a failed subscription)
//! every link counts as up, and deleted interfaces are found by polling.

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::time::Interval;
use wren_netlink::Link;

/// How long a link has to stay up to be trusted again.
const STABLE: Duration = Duration::from_secs(30);
const FIRST_HOLD: Duration = Duration::from_secs(1);
/// The longest a link that is up is held back.
const MAX_HOLD: Duration = Duration::from_secs(30);

static LINKS: LazyLock<watch::Sender<LinkStates>> =
    LazyLock::new(|| watch::Sender::new(LinkStates::default()));

/// Publish what the kernel says about all links; `None` if it can't be followed any more.
pub(crate) fn publish(links: Option<Vec<Link>>) {
    LINKS.send_modify(|states| match links {
        Some(links) => states.update(links, Instant::now()),
        None => *states = LinkStates::default(),
    });
}

/// Tells an engine when to look at its interfaces.
pub(crate) struct Changes(watch::Receiver<LinkStates>);

impl Changes {
    pub(crate) fn new() -> Self {
        Changes(LINKS.subscribe())
    }

    /// Returns once any link changed since the last call.
    pub(crate) async fn changed(&mut self) {
        if self.0.changed().await.is_err() {
            // The sender is static.
            std::future::pending::<()>().await;
        }
    }
}

/// An engine's housekeeping timer, which also fires as soon as any link changed.
pub(crate) struct Housekeeping {
    interval: Interval,
    changes: Changes,
}

impl Housekeeping {
    pub(crate) fn new(interval: Interval) -> Self {
        Housekeeping {
            interval,
            changes: Changes::new(),
        }
    }

    pub(crate) async fn tick(&mut self) {
        tokio::select! {
            _ = self.interval.tick() => {}
            _ = self.changes.changed() => {}
        }
    }
}

/// Whether the interface `name`, in use since `since`, is down or was meanwhile.
pub(crate) fn went_down(name: &str, since: Instant) -> bool {
    LINKS.borrow().went_down(name, since)
}

/// Whether the interface `name` can be used now, or why not.
pub(crate) fn usable(name: &str) -> anyhow::Result<()> {
    LINKS.borrow().usable(name, Instant::now())
}

/// What is known about the links, by name. A link that is not listed counts as up.
#[derive(Debug, Default)]
struct LinkStates(HashMap<String, LinkState>);

#[derive(Debug)]
struct LinkState {
    index: u32,
    up: bool,
    last_down: Option<Instant>,
    /// When it can be used, after it last came up.
    usable_from: Instant,
    /// How long it is held back when it comes up.
    hold: Duration,
}

impl LinkStates {
    fn update(&mut self, links: Vec<Link>, now: Instant) {
        let mut before = std::mem::take(&mut self.0);
        for link in links {
            let known = before.remove(&link.name).filter(|s| s.index == link.index);
            let mut state = known.unwrap_or(LinkState {
                index: link.index,
                up: false,
                last_down: None,
                usable_from: now,
                hold: Duration::ZERO,
            });
            if state.up && (link.dropped || !link.up) {
                state.hold = if now.duration_since(state.usable_from) >= STABLE {
                    Duration::ZERO
                } else {
                    (state.hold * 2).clamp(FIRST_HOLD, MAX_HOLD)
                };
                state.last_down = Some(now);
                state.up = false;
            }
            if link.up && !state.up {
                state.usable_from = now + state.hold;
            }
            state.up = link.up;
            self.0.insert(link.name, state);
        }
    }

    fn went_down(&self, name: &str, since: Instant) -> bool {
        let state = self.0.get(name);
        state.is_some_and(|s| !s.up || s.last_down.is_some_and(|down| down > since))
    }

    fn usable(&self, name: &str, now: Instant) -> anyhow::Result<()> {
        let Some(state) = self.0.get(name) else {
            return Ok(());
        };
        anyhow::ensure!(state.up, "the link is down");
        anyhow::ensure!(
            now >= state.usable_from,
            "the link keeps going down; it is used once it has been up for {} s",
            state.hold.as_secs()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(index: u32, up: bool, dropped: bool) -> Vec<Link> {
        let name = "wan0".into();
        vec![Link {
            index,
            name,
            up,
            dropped,
        }]
    }

    #[test]
    fn a_link_counts_as_up_as_long_as_nothing_is_known() {
        let states = LinkStates::default();
        let now = Instant::now();
        assert!(!states.went_down("wan0", now));
        assert!(states.usable("wan0", now).is_ok());
    }

    #[test]
    fn a_link_is_lost_when_it_goes_down_and_usable_as_soon_as_it_is_back() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        let mut states = LinkStates::default();
        states.update(link(7, true, false), start);
        assert!(!states.went_down("wan0", start) && states.usable("wan0", start).is_ok());

        states.update(link(7, false, true), at(60));
        assert!(states.went_down("wan0", at(1)));
        assert!(states.usable("wan0", at(60)).is_err());

        states.update(link(7, true, false), at(61));
        assert!(states.usable("wan0", at(61)).is_ok());
        assert!(states.went_down("wan0", at(1)), "opened before the drop");
        assert!(!states.went_down("wan0", at(61)), "opened after it");
    }

    #[test]
    fn a_drop_that_is_over_already_counts() {
        let start = Instant::now();
        let mut states = LinkStates::default();
        states.update(link(7, true, false), start);
        let later = start + Duration::from_secs(60);
        states.update(link(7, true, true), later);
        assert!(states.went_down("wan0", start));
        assert!(states.usable("wan0", later).is_ok());
    }

    #[test]
    fn a_flapping_link_is_held_back_longer_each_time_until_it_is_stable() {
        let mut now = Instant::now();
        let mut states = LinkStates::default();
        states.update(link(7, true, false), now);
        now += STABLE;
        let mut holds = Vec::new();
        for _ in 0..8 {
            states.update(link(7, false, true), now);
            states.update(link(7, true, false), now);
            let hold = states.0["wan0"].hold;
            assert_eq!(states.usable("wan0", now).is_ok(), hold.is_zero());
            assert!(states.usable("wan0", now + hold).is_ok());
            holds.push(hold.as_secs());
            now += hold;
        }
        assert_eq!(holds, [0, 1, 2, 4, 8, 16, 30, 30]);
        // Time spent held back does not count as stable.
        now += STABLE;
        states.update(link(7, true, true), now);
        assert!(states.usable("wan0", now).is_ok());
    }

    #[test]
    fn an_interface_created_again_starts_afresh() {
        let now = Instant::now();
        let mut states = LinkStates::default();
        for (index, up) in [(7, true), (7, false), (7, true), (7, false)] {
            states.update(link(index, up, false), now);
        }
        states.update(link(9, true, false), now);
        assert!(states.usable("wan0", now).is_ok());
        states.update(Vec::new(), now);
        assert!(states.0.is_empty());
    }
}
