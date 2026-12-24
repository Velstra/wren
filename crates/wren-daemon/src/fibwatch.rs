//! # When to compare the kernel with the RIB
//!
//! The kernel removes gateway routes when a link or an address goes away, and
//! refuses them until both are back. The router restores them in a reconciliation
//! pass (see [`crate::router`]). This module decides when such a pass is due besides
//! the periodic one:
//!
//! * [`watch_kernel`] follows link, address and route changes, for the engines as well
//!   (see [`crate::links`]);
//! * [`calls_for_pass`] drops those that cannot have cost or enabled a route, the
//!   router's own writes among them;
//! * [`Trigger`] folds a burst into one pass and bounds how often passes run;
//! * [`Throttle`] bounds what is logged about routes the kernel keeps refusing.

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::time::Instant;
use tracing::{info, warn};

use wren_core::{NextHop, Prefix, Route};
use wren_netlink::{same_kernel_route, KernelEvent, KernelMonitor, RouteChange, FIRST_LISTING};

use crate::links;
use crate::router::{ExportedRoutes, FIB_RECONCILE_INTERVAL};

/// A pass waits until the kernel has been quiet this long. One link change is a
/// series of notifications (link, addresses, connected routes), and the pass should
/// see the end of it.
const QUIET: Duration = Duration::from_millis(50);
/// … but no longer than this after the first change, however long the series is.
const MAX_WAIT: Duration = Duration::from_millis(250);
/// Passes that may follow each other without a pause. One interruption takes a few:
/// link down, link up, address usable.
const BURST: u32 = 10;
/// Beyond the burst, one pass per this interval: a flapping link, or another program
/// fighting over a route, costs one pass a second and a route is still back within
/// about a second of the change that permits it.
const SUSTAINED: Duration = Duration::from_secs(1);
/// The first retry after a pass that could not establish the kernel's state (a dump
/// interrupted by further changes, an interface that vanished meanwhile). Doubles up
/// to the periodic interval, which then takes over.
const FIRST_RETRY: Duration = Duration::from_millis(100);

/// Batches of kernel events that may wait for the router, which does not read them during
/// a pass. The engines depend on the links in between, so the monitor goes on reading: what
/// no longer fits is dropped, and reported as lost, which is answered with a full pass.
const EVENT_QUEUE: usize = 16;

/// Subscribe to kernel changes and return the stream of them. The subscription is in
/// place when this returns, so nothing that happens later is missed.
///
/// A subscription that fails is opened again at the periodic interval, and answered
/// with [`KernelEvent::Lost`] once it stands. Until then the periodic pass alone
/// repairs the kernel, as it does for the in-memory backend (which has no events).
pub fn watch_kernel() -> mpsc::Receiver<Vec<KernelEvent>> {
    let (events, receiver) = mpsc::channel(EVENT_QUEUE);
    let first = subscribe();
    tokio::spawn(async move {
        let mut subscription = first;
        let mut lost = false;
        loop {
            match subscription {
                Ok(monitor) => match forward(monitor, &events, lost).await {
                    Some(error) => {
                        links::forget();
                        warn!(%error, "kernel change subscription failed; opening it again")
                    }
                    None => return,
                },
                Err(error) => {
                    warn!(%error, "no kernel change subscription; routes are only checked periodically")
                }
            }
            tokio::time::sleep(FIB_RECONCILE_INTERVAL).await;
            subscription = subscribe();
            if subscription.is_ok() {
                info!("kernel change subscription opened again");
                lost = true;
            }
        }
    });
    receiver
}

/// Subscribe, and publish the links and addresses for the engines.
fn subscribe() -> anyhow::Result<AsyncFd<KernelMonitor>> {
    let mut monitor = KernelMonitor::open().map_err(|error| anyhow::anyhow!(error))?;
    if !monitor.knows_all_links() && !monitor.listings_fail() {
        info!(
            "the kernel has not listed all links and addresses after {} s; starting with those known and going on in the background",
            FIRST_LISTING.as_secs()
        );
    }
    links::publish(monitor.take_links(), monitor.take_addresses());
    // SAFETY: KernelMonitor exclusively owns the open descriptor and keeps it
    // unchanged until AsyncFd deregisters it and drops the owner.
    Ok(unsafe { AsyncFd::register(monitor) }?)
}

/// Hand on events until the subscription fails (the error) or the router is gone. `lost`
/// tells whether there were changes before that nobody has reported.
async fn forward(
    mut monitor: AsyncFd<KernelMonitor>,
    events: &mpsc::Sender<Vec<KernelEvent>>,
    mut lost: bool,
) -> Option<std::io::Error> {
    lost |= !hand_on(events, monitor.get_mut().take_early())?;
    let mut reported = false;
    loop {
        let next_listing = monitor.get_ref().next_listing();
        if monitor.get_ref().knows_all_links() {
            reported = false;
        } else if monitor.get_ref().listings_fail() && !reported {
            warn!("links change too often for a complete list of them; trying again later, and following their changes meanwhile");
            reported = true;
        }
        let batch = tokio::select! {
            room = events.reserve(), if lost => {
                room.ok()?.send(vec![KernelEvent::Lost]);
                lost = false;
                continue;
            }
            _ = links::reached(next_listing) => monitor.get_mut().read(),
            ready = monitor.readable_mut() => match ready {
                Ok(mut ready) => ready
                    .try_io(|monitor| monitor.get_mut().read())
                    .unwrap_or_else(|_| Err(ErrorKind::WouldBlock.into())),
                Err(error) => return Some(error),
            },
        };
        // The engines first: they do not wait for the router.
        let monitor = monitor.get_mut();
        links::publish(monitor.take_links(), monitor.take_addresses());
        match batch {
            // As good as lost after others were.
            Ok(_) if lost => {}
            Ok(batch) => lost = !hand_on(events, batch)?,
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Some(error),
        }
        // Without a pause in the changes there is none here either, and the timers of the
        // engines would not go off meanwhile.
        tokio::task::yield_now().await;
    }
}

/// Give the router `batch` if there is room for it: whether there was, or `None` if the
/// router is gone.
fn hand_on(events: &mpsc::Sender<Vec<KernelEvent>>, batch: Vec<KernelEvent>) -> Option<bool> {
    if batch.is_empty() {
        return Some(true);
    }
    match events.try_send(batch) {
        Ok(()) => Some(true),
        Err(TrySendError::Full(_)) => Some(false),
        Err(TrySendError::Closed(_)) => None,
    }
}

/// Whether what happened, in this order, calls for a pass. `partly_installed` tells
/// which of the `failed` routes the kernel has with some of their paths.
///
/// A route that is announced as gone and then again as the router installed it is in
/// place. That is what the router's own writes look like when a route gains a path.
pub fn calls_for_pass(
    events: &[KernelEvent],
    exported: &ExportedRoutes,
    failed: &BTreeSet<(u32, Prefix)>,
    partly_installed: impl Fn(&(u32, Prefix)) -> bool,
) -> bool {
    let mut displaced = BTreeSet::new();
    for event in events {
        let relevant = is_relevant(event, exported, failed, &partly_installed);
        let KernelEvent::Route(change) = event else {
            if relevant {
                return true;
            }
            continue;
        };
        let key = (change.table, change.prefix);
        if relevant {
            displaced.insert(key);
        } else if restores(change, exported.get(&key)) {
            displaced.remove(&key);
        }
    }
    !displaced.is_empty()
}

/// Whether `change` announces exactly the route installed for its prefix.
fn restores(change: &RouteChange, ours: Option<&Route>) -> bool {
    !change.removed
        && change
            .route
            .as_ref()
            .zip(ours)
            .is_some_and(|(new, ours)| same_kernel_route(ours, new))
}

/// Whether `event` can mean that the kernel no longer has what the router installed
/// (`exported`), or now accepts one of the routes it refused (`failed`).
///
/// The router's own writes are announced like everyone else's. They must not count,
/// or every pass that changes something would cause another. Nor does a route that is
/// already known not to be as wanted: if the kernel keeps storing it differently, each
/// pass would rewrite it and be called again by its own writes. One that only lacks
/// paths is not rewritten, and counts with the paths it has.
fn is_relevant(
    event: &KernelEvent,
    exported: &ExportedRoutes,
    failed: &BTreeSet<(u32, Prefix)>,
    partly_installed: &impl Fn(&(u32, Prefix)) -> bool,
) -> bool {
    match event {
        KernelEvent::Link | KernelEvent::Address | KernelEvent::Lost => true,
        KernelEvent::Route(change) => {
            let key = (change.table, change.prefix);
            if failed.contains(&key) && !partly_installed(&key) {
                return false;
            }
            // A new interface route can be what a refused gateway was waiting for.
            let enables = !change.removed && change.on_link && !failed.is_empty();
            enables
                || exported
                    .get(&key)
                    .is_some_and(|ours| displaces(change, ours))
        }
    }
}

/// Whether `change` can have removed `ours`, the route installed for its prefix.
fn displaces(change: &RouteChange, ours: &Route) -> bool {
    match (&change.route, change.removed) {
        // Our own replacement of an earlier route announces the earlier one as
        // removed. IPv6 may also announce the paths of one route separately.
        (Some(gone), true) => {
            let same_metric =
                gone.metric == ours.metric || (ours.prefix.addr().is_ipv6() && ours.metric == 0);
            gone.protocol == ours.protocol
                && same_metric
                && gone.nexthops.iter().all(|gone| {
                    ours.nexthops
                        .iter()
                        .any(|ours| ours.gateway == gone.gateway && same_interface(ours, gone))
                })
        }
        (Some(new), false) => !same_kernel_route(ours, new),
        // Someone else's route: its removal leaves ours alone, but it may have
        // replaced ours. The kernel does not announce the replaced one.
        (None, removed) => !removed || change.protocol == Some(ours.protocol),
    }
}

fn same_interface(ours: &NextHop, theirs: &NextHop) -> bool {
    ours.iface.is_none() || ours.iface == theirs.iface
}

/// Decides when the next event-driven pass runs. Time is passed in.
#[derive(Debug)]
pub struct Trigger {
    /// The first and the last unanswered request.
    pending: Option<(Instant, Instant)>,
    /// A retry scheduled after an inconclusive pass, and the delay before the next.
    retry: Option<Instant>,
    retry_delay: Duration,
    /// When the passes so far are paid off at one per [`SUSTAINED`]. A pass may run
    /// up to a burst ahead of it.
    paid_until: Instant,
    /// When the pass that is running started, if it was requested.
    running_since: Option<Instant>,
}

impl Trigger {
    pub fn new(now: Instant) -> Self {
        Self {
            pending: None,
            retry: None,
            retry_delay: FIRST_RETRY,
            paid_until: now,
            running_since: None,
        }
    }

    /// Something relevant changed.
    pub fn request(&mut self, now: Instant) {
        let first = self.pending.map_or(now, |(first, _)| first);
        self.pending = Some((first, now));
    }

    /// When a pass is due, if one is.
    pub fn due(&self) -> Option<Instant> {
        let settled = self
            .pending
            .map(|(first, last)| (last + QUIET).min(first + MAX_WAIT));
        let wanted = settled.into_iter().chain(self.retry).min()?;
        // The burst is spent once `paid_until` is BURST intervals ahead.
        Some(match self.paid_until.checked_sub(SUSTAINED * (BURST - 1)) {
            Some(allowed) => wanted.max(allowed),
            None => wanted,
        })
    }

    /// A pass starts now, for this trigger or for the periodic tick. Returns whether
    /// it answers what was requested; if not, that stays scheduled.
    pub fn start(&mut self, now: Instant) -> bool {
        if self.due().is_none_or(|due| due > now) {
            return false;
        }
        self.pending = None;
        self.retry = None;
        self.paid_until = self.paid_until.max(now) + SUSTAINED;
        self.running_since = Some(now);
        true
    }

    /// Any pass ended. `conclusive` is false if it could not tell what the kernel has.
    pub fn finish(&mut self, now: Instant, conclusive: bool) {
        // With a large table a pass takes seconds. The pause has to follow it, or
        // passes would run back to back.
        if let Some(started) = self.running_since.take() {
            self.paid_until += now.duration_since(started);
        }
        self.retry = None;
        if conclusive {
            self.retry_delay = FIRST_RETRY;
        } else if self.retry_delay < FIB_RECONCILE_INTERVAL {
            self.retry = Some(now + self.retry_delay);
            self.retry_delay *= 2;
        }
    }
}

/// How long a subject stays quiet in the log after it was mentioned.
const LOG_INTERVAL: Duration = Duration::from_secs(60);
/// Warnings per pass; a link carrying a full table would otherwise log every route.
const LOG_PER_PASS: usize = 10;

/// Limits repeated warnings: one per subject and [`LOG_INTERVAL`], and
/// [`LOG_PER_PASS`] per pass.
#[derive(Debug)]
pub struct Throttle<K> {
    mentioned: BTreeMap<K, Instant>,
    this_pass: usize,
    withheld: usize,
}

impl<K> Default for Throttle<K> {
    fn default() -> Self {
        Self {
            mentioned: BTreeMap::new(),
            this_pass: 0,
            withheld: 0,
        }
    }
}

impl<K: Ord> Throttle<K> {
    /// A pass begins: forget what was mentioned long enough ago.
    pub fn begin(&mut self, now: Instant) {
        self.mentioned
            .retain(|_, at| now.duration_since(*at) < LOG_INTERVAL);
        (self.this_pass, self.withheld) = (0, 0);
    }

    /// Whether to log about `subject` now.
    pub fn admit(&mut self, subject: K, now: Instant) -> bool {
        if self.mentioned.contains_key(&subject) {
            return false;
        }
        self.mentioned.insert(subject, now);
        self.this_pass += 1;
        if self.this_pass > LOG_PER_PASS {
            self.withheld += 1;
            return false;
        }
        true
    }

    /// Whether `subject` was logged (or withheld) recently.
    pub fn mentioned(&self, subject: &K) -> bool {
        self.mentioned.contains_key(subject)
    }

    /// How many first mentions the per-pass limit withheld in this pass.
    pub fn withheld(&self) -> usize {
        self.withheld
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_core::Protocol;

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    /// Run `trigger` against requests at the given offsets (ms) until it is idle;
    /// returns when passes ran.
    fn passes(requests: &[u64]) -> Vec<u64> {
        let start = Instant::now();
        let mut trigger = Trigger::new(start);
        let mut ran = Vec::new();
        let mut requests = requests.iter().map(|at| start + ms(*at)).peekable();
        loop {
            match (trigger.due(), requests.peek().copied()) {
                (Some(due), next) if next.is_none_or(|next| due <= next) => {
                    assert!(trigger.start(due));
                    trigger.finish(due, true);
                    ran.push(due.duration_since(start).as_millis() as u64);
                }
                (_, Some(next)) => {
                    requests.next();
                    trigger.request(next);
                }
                (None, None) => return ran,
                (Some(_), None) => unreachable!("a due pass always runs"),
            }
        }
    }

    #[test]
    fn a_burst_is_one_pass_shortly_after_its_end() {
        assert_eq!(passes(&[]), Vec::<u64>::new());
        assert_eq!(passes(&[0]), vec![50]);
        assert_eq!(passes(&[0, 5, 20, 45]), vec![95]);
    }

    #[test]
    fn changes_that_never_pause_do_not_postpone_the_pass_forever() {
        let requests: Vec<u64> = (0..50).map(|step| step * 10).collect();
        assert_eq!(passes(&requests), [250, 500]);
    }

    /// Down, up, address usable: each step gets its own prompt pass.
    #[test]
    fn the_steps_of_one_interruption_are_each_answered_promptly() {
        assert_eq!(passes(&[0, 3000, 3100, 4600]), vec![50, 3050, 3150, 4650]);
    }

    #[test]
    fn a_flapping_link_is_bounded_and_still_answered_within_about_a_second() {
        // A change every 100 ms for a minute.
        let requests: Vec<u64> = (0..600).map(|step| step * 100).collect();
        let ran = passes(&requests);
        assert!(ran.len() <= 10 + 60 + 1, "{} passes", ran.len());
        // The last change (59.9 s) is still answered within about a second.
        let last = *ran.last().unwrap();
        assert!((59_950..=60_950).contains(&last), "{last}");
        // No gap between passes is longer than that either.
        assert!(ran.windows(2).all(|pair| pair[1] - pair[0] <= 1050));
        // After a rest the burst is available again.
        let mut requests = requests;
        requests.extend([80_000, 80_100, 80_200]);
        let ran = passes(&requests);
        assert_eq!(ran[ran.len() - 3..], [80_050, 80_150, 80_250]);
    }

    #[test]
    fn long_passes_do_not_run_back_to_back() {
        let start = Instant::now();
        let mut trigger = Trigger::new(start);
        let mut now = start;
        let mut pauses = Vec::new();
        for _ in 0..30 {
            // The link flaps all the time, and each pass takes three seconds.
            trigger.request(now);
            let due = trigger.due().unwrap();
            pauses.push(due.duration_since(now));
            assert!(trigger.start(due));
            now = due + Duration::from_secs(3);
            trigger.finish(now, true);
        }
        assert_eq!(pauses[0], QUIET);
        assert!(pauses[15..].iter().all(|pause| *pause == SUSTAINED));
    }

    #[test]
    fn inconclusive_passes_are_retried_with_growing_delays_and_then_left_to_the_tick() {
        let start = Instant::now();
        let mut trigger = Trigger::new(start);
        let mut now = start;
        let mut delays = Vec::new();
        trigger.finish(now, false);
        while let Some(due) = trigger.due() {
            delays.push(due.duration_since(now).as_millis());
            now = due;
            assert!(trigger.start(now));
            trigger.finish(now, false);
            assert!(delays.len() < 20, "never gives up");
        }
        assert_eq!(delays, [100, 200, 400, 800, 1600, 3200, 6400, 12800]);
        // Further failures stay with the tick; a success makes retries quick again.
        trigger.finish(now, false);
        assert_eq!(trigger.due(), None);
        trigger.finish(now, true);
        trigger.finish(now, false);
        assert_eq!(trigger.due(), Some(now + FIRST_RETRY));
    }

    /// The periodic pass may run between a change and its pass. It might have been
    /// too early to see the outcome, so the change is still answered.
    #[test]
    fn a_periodic_pass_does_not_swallow_a_request_still_settling() {
        let start = Instant::now();
        let mut trigger = Trigger::new(start);
        assert!(!trigger.start(start), "nothing requested");
        trigger.request(start);
        assert!(!trigger.start(start + ms(10)));
        trigger.finish(start + ms(12), true);
        assert_eq!(trigger.due(), Some(start + QUIET));
        assert!(trigger.start(start + QUIET));
        assert_eq!(trigger.due(), None);
    }

    fn route(prefix: &str, gateway: &str) -> Route {
        Route::new(
            prefix.parse().unwrap(),
            Protocol::Bgp,
            vec![NextHop::via(gateway.parse().unwrap())],
            20,
        )
    }

    fn exported(routes: &[Route]) -> ExportedRoutes {
        routes
            .iter()
            .map(|route| ((route.table, route.prefix), route.clone()))
            .collect()
    }

    fn change(route: &Route, removed: bool) -> KernelEvent {
        // As the kernel reports it: with the interface the gateway resolved to.
        let mut route = route.clone();
        for hop in &mut route.nexthops {
            hop.iface.get_or_insert_with(|| "wan0".into());
        }
        KernelEvent::Route(RouteChange {
            removed,
            table: route.table,
            prefix: route.prefix,
            protocol: Some(route.protocol),
            on_link: route.nexthops.iter().all(|hop| hop.gateway.is_none()),
            route: Some(route),
        })
    }

    fn foreign(prefix: &str, table: u32, on_link: bool, removed: bool) -> KernelEvent {
        KernelEvent::Route(RouteChange {
            removed,
            table,
            prefix: prefix.parse().unwrap(),
            protocol: None,
            route: None,
            on_link,
        })
    }

    #[test]
    fn links_addresses_and_losses_always_count() {
        for event in [KernelEvent::Link, KernelEvent::Address, KernelEvent::Lost] {
            assert!(is_relevant(
                &event,
                &exported(&[]),
                &BTreeSet::new(),
                &|_| false
            ));
        }
    }

    #[test]
    fn the_routers_own_writes_do_not_count() {
        let none = BTreeSet::new();
        for prefix in ["0.0.0.0/0", "::/0"] {
            let (old, new) = match prefix {
                "::/0" => (route(prefix, "2001:db8::1"), route(prefix, "2001:db8::2")),
                _ => (route(prefix, "192.0.2.1"), route(prefix, "192.0.2.2")),
            };
            // Installed, and by the time the event is looked at, recorded as such.
            assert!(!is_relevant(
                &change(&new, false),
                &exported(std::slice::from_ref(&new)),
                &none,
                &|_| false
            ));
            // The route it replaced, and one withdrawn altogether.
            assert!(!is_relevant(
                &change(&old, true),
                &exported(std::slice::from_ref(&new)),
                &none,
                &|_| false
            ));
            assert!(!is_relevant(
                &change(&old, true),
                &exported(&[]),
                &none,
                &|_| false
            ));
        }
    }

    #[test]
    fn a_changed_metric_is_the_routers_own_replacement() {
        let none = BTreeSet::new();
        for (prefix, gateway) in [("0.0.0.0/0", "192.0.2.1"), ("::/0", "2001:db8::1")] {
            let old = route(prefix, gateway);
            let mut new = old.clone();
            new.metric = 30;
            assert!(!is_relevant(
                &change(&old, true),
                &exported(&[new]),
                &none,
                &|_| false
            ));
        }
        // The kernel stores an IPv6 metric of zero as 1024.
        let mut ours = route("::/0", "2001:db8::1");
        ours.metric = 0;
        let mut stored = ours.clone();
        stored.metric = 1024;
        assert!(is_relevant(
            &change(&stored, true),
            &exported(&[ours]),
            &none,
            &|_| false
        ));
    }

    /// {a} becomes {a, b}: the router removes the one and installs the other.
    #[test]
    fn a_route_that_gains_a_path_is_the_routers_own_replacement() {
        let none = BTreeSet::new();
        for (prefix, first, second) in [
            ("10.0.0.0/8", "192.0.2.1", "192.0.2.2"),
            ("2001:db8:1::/48", "2001:db8::1", "2001:db8::2"),
        ] {
            let old = route(prefix, first);
            let mut new = old.clone();
            new.nexthops.push(NextHop::via(second.parse().unwrap()));
            let installed = exported(std::slice::from_ref(&new));
            let (gone, back) = (change(&old, true), change(&new, false));
            assert!(!calls_for_pass(
                &[gone.clone(), back.clone()],
                &installed,
                &none,
                |_| false
            ));
            // In the other order the path went away afterwards.
            assert!(calls_for_pass(
                &[back.clone(), gone.clone()],
                &installed,
                &none,
                |_| false
            ));
            // Another prefix or a link change is not made good by it.
            let other = route("203.0.113.0/24", "192.0.2.1");
            let mut both = installed.clone();
            both.insert((other.table, other.prefix), other.clone());
            let events = [change(&other, true), gone.clone(), back.clone()];
            assert!(calls_for_pass(&events, &both, &none, |_| false));
            assert!(calls_for_pass(
                &[KernelEvent::Link, gone, back],
                &installed,
                &none,
                |_| false
            ));
        }
    }

    /// A route the kernel stores differently from what was asked for is rewritten by
    /// every pass. The announcements of that must not request the next one.
    #[test]
    fn a_route_that_is_never_as_wanted_does_not_keep_the_router_busy() {
        let stored = route("2001:db8:1::/48", "2001:db8::1");
        let failed = BTreeSet::from([(stored.table, stored.prefix)]);
        let installed = exported(std::slice::from_ref(&stored));
        for removed in [true, false] {
            assert!(!is_relevant(
                &change(&stored, removed),
                &installed,
                &failed,
                &|_| false
            ));
        }
        let connected = foreign("2001:db8:1::/48", 254, true, false);
        assert!(!is_relevant(&connected, &installed, &failed, &|_| false));
    }

    #[test]
    fn an_installed_route_that_someone_removes_or_replaces_counts() {
        let none = BTreeSet::new();
        for table in [254, 100] {
            for (prefix, gateway, other) in [
                ("0.0.0.0/0", "192.0.2.1", "192.0.2.9"),
                ("2001:db8:1::/48", "2001:db8::1", "2001:db8::9"),
            ] {
                let ours = route(prefix, gateway).with_table(table);
                let installed = exported(std::slice::from_ref(&ours));
                assert!(is_relevant(
                    &change(&ours, true),
                    &installed,
                    &none,
                    &|_| false
                ));
                let replacement = route(prefix, other).with_table(table);
                assert!(is_relevant(
                    &change(&replacement, false),
                    &installed,
                    &none,
                    &|_| false
                ));
                assert!(is_relevant(
                    &foreign(prefix, table, false, false),
                    &installed,
                    &none,
                    &|_| false
                ));
                // The same prefix elsewhere, or someone else's route going away.
                assert!(!is_relevant(
                    &foreign(prefix, 77, false, false),
                    &installed,
                    &none,
                    &|_| false
                ));
                assert!(!is_relevant(
                    &foreign(prefix, table, false, true),
                    &installed,
                    &none,
                    &|_| false
                ));
            }
        }
    }

    #[test]
    fn one_path_of_a_multipath_route_going_away_counts() {
        let mut ours = route("2001:db8:1::/48", "2001:db8::1");
        ours.nexthops
            .push(NextHop::via("2001:db8::2".parse().unwrap()));
        let path = route("2001:db8:1::/48", "2001:db8::2");
        assert!(is_relevant(
            &change(&path, true),
            &exported(&[ours]),
            &BTreeSet::new(),
            &|_| false
        ));
    }

    /// A removed route whose interface is gone cannot be compared; assume the worst.
    #[test]
    fn an_unreadable_removal_under_our_protocol_counts() {
        let ours = route("0.0.0.0/0", "192.0.2.1");
        let KernelEvent::Route(mut gone) = change(&ours, true) else {
            unreachable!()
        };
        gone.route = None;
        let installed = exported(&[ours]);
        assert!(is_relevant(
            &KernelEvent::Route(gone.clone()),
            &installed,
            &BTreeSet::new(),
            &|_| false
        ));
        gone.protocol = Some(Protocol::Rip);
        assert!(!is_relevant(
            &KernelEvent::Route(gone),
            &installed,
            &BTreeSet::new(),
            &|_| false
        ));
    }

    #[test]
    fn a_new_interface_route_counts_only_while_something_is_refused() {
        let refused = BTreeSet::from([(254, "0.0.0.0/0".parse().unwrap())]);
        let connected = foreign("192.0.2.0/24", 254, true, false);
        assert!(is_relevant(&connected, &exported(&[]), &refused, &|_| {
            false
        }));
        assert!(!is_relevant(
            &connected,
            &exported(&[]),
            &BTreeSet::new(),
            &|_| false
        ));
        // Neither a gateway route nor a removal can enable anything.
        for event in [
            foreign("192.0.2.0/24", 254, false, false),
            foreign("192.0.2.0/24", 254, true, true),
        ] {
            assert!(!is_relevant(&event, &exported(&[]), &refused, &|_| false));
        }
    }

    #[test]
    fn a_warning_is_repeated_once_a_minute_and_limited_per_pass() {
        let start = Instant::now();
        let mut throttle = Throttle::default();
        throttle.begin(start);
        let admitted = (0..25).filter(|key| throttle.admit(*key, start)).count();
        assert_eq!((admitted, throttle.withheld()), (LOG_PER_PASS, 15));
        // Refused again in every later pass of the same minute: silence.
        for second in 1..60 {
            let now = start + Duration::from_secs(second);
            throttle.begin(now);
            assert!((0..25).all(|key| !throttle.admit(key, now)));
            assert_eq!(throttle.withheld(), 0);
        }
        let now = start + LOG_INTERVAL;
        throttle.begin(now);
        assert!(throttle.admit(3, now));
    }
}
