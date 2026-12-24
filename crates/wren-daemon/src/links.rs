//! The state of the links, and their addresses, for the engines.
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
//! * If the kernel had to drop notifications, all links are listed again. What was known
//!   stays valid until then, and a drop shows in the carrier counter. Only one without a
//!   loss of carrier (set down and up again) goes unnoticed if both were dropped.
//! * [`Changes::changed`] reports links only. An engine that depends on addresses reads
//!   them on its housekeeping tick, so it follows them within a second.
//! * **No engine waits for the kernel to list addresses**: [`addresses`] has them. Only if
//!   the kernel was too busy to list them within a second at the start, they are read
//!   separately until it has.
//!
//! Where nothing listens to the kernel (the in-memory backend, or a failed subscription)
//! every link counts as up, deleted interfaces are found by polling, and the addresses have
//! to be listed ([`crate::connected::all`]).

use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::time::Interval;
use wren_netlink::{interface_name, Address, InterfaceAddress, Link};

/// How long a link has to stay up to be trusted again.
const STABLE: Duration = Duration::from_secs(30);
const FIRST_HOLD: Duration = Duration::from_secs(1);
/// The longest a link that is up is held back.
const MAX_HOLD: Duration = Duration::from_secs(30);

static LINKS: LazyLock<watch::Sender<LinkStates>> =
    LazyLock::new(|| watch::Sender::new(LinkStates::default()));

/// Links that changed, by index; `None` for one that is gone.
type Changed = Vec<(u32, Option<Link>)>;

/// Publish what the kernel says about the links that changed, and all addresses of each
/// interface where any changed, or `None` if they were not listed yet.
pub(crate) fn publish(links: Changed, addresses: Option<Vec<(u32, Vec<Address>)>>) {
    LINKS.send_if_modified(|states| {
        // Nobody has to be woken for the addresses.
        let wake = !links.is_empty();
        states.update(links, Instant::now());
        if let Some(addresses) = addresses {
            states.update_addresses(addresses);
        }
        wake
    });
}

/// The addresses of all interfaces, or `None` if nothing listens to the kernel, or it has not
/// listed them yet.
pub(crate) fn addresses() -> Option<Vec<InterfaceAddress>> {
    LINKS.borrow().addresses()
}

/// Whether the interface `name` is up and has a carrier, if that is known.
#[cfg(any(feature = "ospf", feature = "ospf3"))]
pub(crate) fn is_up(name: &str) -> Option<bool> {
    LINKS.borrow().by_name.get(name).map(|link| link.up)
}

/// Whether the interface `name` is a loopback, if that is known.
#[cfg(feature = "_ifaddr")]
pub(crate) fn is_loopback(name: &str) -> Option<bool> {
    LINKS.borrow().by_name.get(name).map(|link| link.loopback)
}

/// The kernel can't be followed any more: nothing is known about any link.
pub(crate) fn forget() {
    LINKS.send_replace(LinkStates::default());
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

/// Returns at the time `at`, or never.
pub(crate) async fn reached(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

/// An engine's housekeeping timer, which also fires as soon as one of its links changed.
/// The links of a host with many containers change all the time.
pub(crate) struct Housekeeping {
    interval: Interval,
    changes: Changes,
    /// The interfaces of the engine, and what was known about each at the last look.
    used: Vec<(String, Option<Seen>)>,
}

impl Housekeeping {
    pub(crate) fn new<'a>(interval: Interval, names: impl IntoIterator<Item = &'a String>) -> Self {
        Housekeeping {
            interval,
            changes: Changes::new(),
            used: names.into_iter().map(|name| (name.clone(), None)).collect(),
        }
    }

    pub(crate) async fn tick(&mut self) {
        loop {
            tokio::select! {
                _ = self.interval.tick() => return,
                _ = self.changes.changed() => {}
            }
            if LINKS.borrow().differ(&mut self.used) {
                return;
            }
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

/// What is known about the links. One that is not listed counts as up.
#[derive(Debug, Default)]
struct LinkStates {
    by_name: HashMap<String, LinkState>,
    names: HashMap<u32, String>,
    /// The addresses by the index of their interface; `None` until they were published.
    addresses: Option<HashMap<u32, Vec<Address>>>,
}

/// What an engine acts on: the index, whether it is up, and when it last went down.
type Seen = (u32, bool, Option<Instant>);

#[derive(Debug)]
struct LinkState {
    index: u32,
    #[cfg_attr(not(feature = "_ifaddr"), allow(dead_code))]
    loopback: bool,
    up: bool,
    last_down: Option<Instant>,
    /// When it can be used, after it last came up.
    usable_from: Instant,
    /// How long it is held back when it comes up.
    hold: Duration,
}

impl LinkStates {
    fn update(&mut self, links: Changed, now: Instant) {
        // First those that are gone or have another name now, which another may have taken.
        for (index, link) in &links {
            let name = self.names.get(index);
            let Some(name) = name.filter(|name| link.as_ref().is_none_or(|l| l.name != **name))
            else {
                continue;
            };
            if self.by_name.get(name).is_some_and(|s| s.index == *index) {
                self.by_name.remove(name);
            }
            self.names.remove(index);
        }
        for link in links.into_iter().filter_map(|(_, link)| link) {
            let known = self.by_name.remove(&link.name);
            let known = known.filter(|s| s.index == link.index);
            let mut state = known.unwrap_or(LinkState {
                index: link.index,
                loopback: link.loopback,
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
            self.names.insert(link.index, link.name.clone());
            self.by_name.insert(link.name, state);
        }
    }

    fn update_addresses(&mut self, changed: Vec<(u32, Vec<Address>)>) {
        let known = self.addresses.get_or_insert_default();
        for (index, addresses) in changed {
            if addresses.is_empty() {
                known.remove(&index);
            } else {
                known.insert(index, addresses);
            }
        }
    }

    fn addresses(&self) -> Option<Vec<InterfaceAddress>> {
        let mut all = Vec::new();
        for (index, addresses) in self.addresses.as_ref()? {
            // An incomplete listing may lack the link. If the name is not to be had at all,
            // the interface was just deleted.
            let name = self.names.get(index).cloned();
            let Some(name) = name.or_else(|| interface_name(*index)) else {
                continue;
            };
            all.extend(addresses.iter().map(|a| a.clone().on(name.clone(), *index)));
        }
        // In the order the interfaces were created, as the kernel lists them.
        all.sort_by_key(|address| address.index);
        Some(all)
    }

    /// Whether any of these links is not as it was at the last look, which this one is now.
    fn differ(&self, used: &mut [(String, Option<Seen>)]) -> bool {
        let mut differ = false;
        for (name, before) in used {
            let now = self.by_name.get(name).map(|s| (s.index, s.up, s.last_down));
            differ |= *before != now;
            *before = now;
        }
        differ
    }

    fn went_down(&self, name: &str, since: Instant) -> bool {
        let state = self.by_name.get(name);
        state.is_some_and(|s| !s.up || s.last_down.is_some_and(|down| down > since))
    }

    fn usable(&self, name: &str, now: Instant) -> anyhow::Result<()> {
        let Some(state) = self.by_name.get(name) else {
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

    fn named(name: &str, index: u32, up: bool, dropped: bool) -> (u32, Option<Link>) {
        let link = Link {
            index,
            name: name.into(),
            up,
            dropped,
            loopback: name == "lo",
        };
        (index, Some(link))
    }

    fn link(index: u32, up: bool, dropped: bool) -> Changed {
        vec![named("wan0", index, up, dropped)]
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
            let hold = states.by_name["wan0"].hold;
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
    fn an_engine_is_only_called_for_its_own_links() {
        let now = Instant::now();
        let mut used = vec![("wan0".to_string(), None), ("lan0".to_string(), None)];
        let mut states = LinkStates::default();
        let mut differ = |states: &LinkStates| states.differ(&mut used);
        assert!(!differ(&states));
        states.update(link(7, true, false), now);
        assert!(differ(&states) && !differ(&states));
        states.update(vec![named("veth0", 8, true, false)], now);
        assert!(!differ(&states), "another link");
        states.update(link(7, true, true), now);
        assert!(differ(&states), "down and up again");
        states.update(link(7, false, true), now);
        assert!(differ(&states));
        states.update(link(9, false, false), now);
        assert!(differ(&states), "created again");
        states.update(vec![(9, None)], now);
        assert!(differ(&states), "deleted");
    }

    #[test]
    fn an_interface_created_again_starts_afresh() {
        let now = Instant::now();
        let mut states = LinkStates::default();
        for (index, up) in [(7, true), (7, false), (7, true), (7, false)] {
            states.update(link(index, up, false), now);
        }
        // The old one may be reported as gone after the new one is there.
        states.update(link(9, true, false), now);
        states.update(vec![(7, None)], now);
        assert!(states.usable("wan0", now).is_ok() && states.by_name.contains_key("wan0"));
        states.update(vec![(9, None)], now);
        assert!(states.by_name.is_empty() && states.names.is_empty());
    }

    #[test]
    fn addresses_are_known_by_the_present_name_of_their_interface() {
        let address = |addr: &str| Address {
            addr: addr.parse().unwrap(),
            other_end: None,
            len: 24,
            secondary: false,
        };
        let shown = |states: &LinkStates| -> Vec<String> {
            let all = states.addresses().expect("known").into_iter();
            all.map(|a| format!("{} {}", a.interface, a.addr)).collect()
        };
        let mut states = LinkStates::default();
        assert_eq!(states.addresses(), None, "nobody listens");
        states.update_addresses(Vec::new());
        assert_eq!(states.addresses(), Some(Vec::new()), "there are none");

        let (a, b) = (address("192.0.2.1"), address("192.0.2.2"));
        // No interface has this index, and none is listed with it.
        let nowhere = (u32::MAX / 2, vec![a.clone()]);
        states.update(vec![named("wan0", 7, true, false)], Instant::now());
        states.update_addresses(vec![(7, vec![b.clone(), a]), nowhere]);
        assert_eq!(shown(&states), ["wan0 192.0.2.2", "wan0 192.0.2.1"]);
        states.update(vec![named("wan1", 7, true, false)], Instant::now());
        states.update_addresses(vec![(7, vec![b])]);
        assert_eq!(shown(&states), ["wan1 192.0.2.2"]);
        states.update_addresses(vec![(7, Vec::new())]);
        assert!(shown(&states).is_empty());
    }

    #[test]
    fn links_can_swap_their_names() {
        let now = Instant::now();
        let mut states = LinkStates::default();
        let both = |a, b| vec![named(a, 7, true, false), named(b, 8, false, false)];
        states.update(both("wan0", "lan0"), now);
        states.update(both("lan0", "wan0"), now);
        assert_eq!(states.by_name["lan0"].index, 7);
        assert_eq!(states.by_name["wan0"].index, 8);
        states.update(both("old0", "wan0"), now);
        assert!(!states.by_name.contains_key("lan0"));
        assert_eq!((states.by_name.len(), states.names.len()), (2, 2));
    }
}
