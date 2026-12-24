//! # Full-configuration hot-reload (SIGHUP)
//!
//! Wren re-reads its configuration file on `SIGHUP` and applies the delta to the
//! running daemon *without* a restart. The router already reconciles static routes
//! and route filters live, and the BGP engine reconciles its neighbour set live
//! (see `router::reload_statics`, `router::FilterReload` and `bgp::BgpReconfig`).
//! This module generalises the same idea to the dynamic protocol engines
//! (OSPF/OSPFv3, RIP/RIPng, Babel, IS-IS) and VRRP, which cannot be reconfigured
//! mid-session as cheaply: for those a change is applied by cleanly **stopping and
//! restarting just that engine's task**, leaving every other engine untouched.
//!
//! ## What reconciles live vs restarts-per-engine
//!
//! | Config area              | On SIGHUP                                         |
//! |--------------------------|--------------------------------------------------|
//! | `[[static]]`             | live delta into the RIB/FIB (no engine involved) |
//! | `[[filter]]`/`[import]`  | live filter-set swap in the router               |
//! | BGP `[[neighbor]]`       | live add/remove of neighbours (session preserved)|
//! | OSPF/OSPFv3/RIP/RIPng/…  | **task restart** of that one engine              |
//! | VRRP `[[vrrp]]`          | **task restart** of the VRRP engine              |
//!
//! A restarted engine drops and re-forms its adjacencies (its routes are re-learned
//! as it reconverges); no other engine, session or the daemon process is disturbed.
//!
//! ## Reaching the running generation
//!
//! An engine the [`Supervisor`] (re)starts on SIGHUP runs with a fresh set of internal
//! channels. Whatever outside the engine must reach it goes through an endpoint the
//! generation [publishes](publish) when it starts and that is withdrawn again when the
//! supervisor stops it, so consumers always reach the generation running *now*:
//!
//! - `show <proto>` goes through a [query broker](crate::query::broker) that forwards
//!   each request to the running generation and answers "not enabled" while the
//!   protocol is stopped.
//! - Its `redistribute` registration is [entered](publish_keyed) in the router's
//!   redistribution targets, which seed a new target with the RIB's current eligible
//!   best routes; stopping the generation removes it again.
//! - Its BFD registrations carry a down channel of the generation's own, so BFD reports
//!   a peer's failure to the generation that registered it; once a generation has
//!   ended, the BFD engine retires its subscriptions. A generation that enables BFD
//!   starts the BFD engine if no protocol needed it before.

use std::any::Any;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::ended::{Fate, Reporter};

/// One managed engine's *reload signature*: the configuration a SIGHUP compares to
/// decide whether the engine must be (re)started. It covers the engine's **effective
/// settings** — its whole configuration section plus the shared top-level inputs its
/// resolver reads (router-id, VRF table, export filter, …) — so changing any knob the
/// running generation was built from restarts it, while an edit elsewhere in the file
/// (another protocol, a BGP neighbour, an unrelated filter) leaves it untouched.
/// Each entry is a tagged, canonically rendered setting; the list is normalised
/// (sorted, deduplicated) so it compares order-independently.
#[derive(Clone, PartialEq, Eq)]
pub struct Sig {
    /// Whether the protocol is enabled in this configuration.
    pub enabled: bool,
    /// The engine's effective settings, rendered and normalised.
    pub settings: Vec<String>,
}

impl Sig {
    /// Build a signature from an enabled flag and the engine's rendered settings,
    /// normalising the set so it compares order-independently.
    #[cfg_attr(
        not(any(
            feature = "ospf",
            feature = "ospf3",
            feature = "rip",
            feature = "babel",
            feature = "isis",
            feature = "vrrp"
        )),
        allow(dead_code)
    )]
    pub fn new<I, S>(enabled: bool, settings: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut v: Vec<String> = settings.into_iter().map(Into::into).collect();
        v.sort();
        v.dedup();
        Sig {
            enabled,
            settings: v,
        }
    }
}

/// The rendered settings can carry authentication keys, so a signature never prints
/// them — only how many there are.
impl std::fmt::Debug for Sig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sig")
            .field("enabled", &self.enabled)
            .field("settings", &self.settings.len())
            .finish()
    }
}

/// The action a SIGHUP implies for one managed engine, from its previously-running
/// signature (`None` = not running) and the freshly-read one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// No change — leave the engine exactly as it is.
    None,
    /// The protocol became enabled — start it.
    Start,
    /// The protocol became disabled — stop it.
    Stop,
    /// The protocol stayed enabled but its effective settings changed — restart it.
    Restart,
}

/// Decide what a SIGHUP must do to one engine: compare the running signature (if any)
/// against the newly-read one. A disabled engine is represented by `running = None`.
pub fn plan_action(running: Option<&Sig>, new: &Sig) -> Action {
    match (running.is_some(), new.enabled) {
        (false, false) => Action::None,
        (false, true) => Action::Start,
        (true, false) => Action::Stop,
        (true, true) => {
            if running == Some(new) {
                Action::None
            } else {
                Action::Restart
            }
        }
    }
}

/// The add/remove/change breakdown of a keyed configuration diff, used for the
/// human-readable reload log lines (and unit-tested against the router's own static
/// and filter reconcilers).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Delta {
    /// Keys present only in the new configuration.
    pub added: Vec<String>,
    /// Keys present only in the old configuration.
    pub removed: Vec<String>,
    /// Keys in both whose value changed.
    pub changed: Vec<String>,
}

impl Delta {
    /// Whether nothing changed at all (all three lists empty).
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Diff two keyed sets into an add/remove/change [`Delta`]. The keys are rendered
/// with `Display` (sorted, so the result is deterministic); values are compared with
/// `PartialEq` to detect an in-place change. This is the shape both the static-route
/// reload (keyed by prefix) and the filter reload (keyed by protocol) take.
pub fn diff_keyed<K, V>(
    old: &std::collections::BTreeMap<K, V>,
    new: &std::collections::BTreeMap<K, V>,
) -> Delta
where
    K: Ord + std::fmt::Display,
    V: PartialEq,
{
    let mut d = Delta::default();
    for (k, v) in new {
        match old.get(k) {
            None => d.added.push(k.to_string()),
            Some(old_v) if old_v != v => d.changed.push(k.to_string()),
            Some(_) => {}
        }
    }
    for k in old.keys() {
        if !new.contains_key(k) {
            d.removed.push(k.to_string());
        }
    }
    d.added.sort();
    d.removed.sort();
    d.changed.sort();
    d
}

/// Something an engine generation holds for exactly its lifetime and releases when the
/// supervisor stops it: a sender end of one of its channels, parked so the channel
/// stays open (a closed redist channel would otherwise leave a `select!` arm
/// permanently disabled), or the guard of an endpoint it [published](publish). Boxed as
/// `Any` because engines differ in their channel value types; the box is only ever
/// held, never downcast.
pub type Parked = Box<dyn Any + Send>;

/// Withdraws a generation's published endpoint when the generation is stopped: the
/// [`Parked`] guard [`publish`] returns runs its retire action on drop.
struct Retire(Option<Box<dyn FnOnce() + Send>>);

impl Drop for Retire {
    fn drop(&mut self) {
        if let Some(retire) = self.0.take() {
            retire();
        }
    }
}

/// Publish an endpoint of a starting generation — the sender other tasks use to reach
/// it — on `route`, which consumers outside the supervisor read (or watch) to find the
/// generation that is running *now*. Returns a guard to park with the generation: the
/// supervisor drops a generation's parked guards when it stops that generation, which
/// sets `route` back to `None`. The supervisor always stops a generation before it
/// starts the next one, so a retiring guard never clears its successor's endpoint.
pub fn publish<T: Send + Sync + 'static>(route: &watch::Sender<Option<T>>, value: T) -> Parked {
    route.send_replace(Some(value));
    let route = route.clone();
    Box::new(Retire(Some(Box::new(move || {
        route.send_replace(None);
    }))))
}

/// Like [`publish`], for an endpoint consumers find in a shared keyed registry (the
/// router's redistribution targets): enter `value` under `key`, and remove the entry
/// again when the returned guard is dropped with the stopped generation.
#[cfg_attr(
    not(any(
        feature = "ospf",
        feature = "ospf3",
        feature = "rip",
        feature = "babel",
        feature = "isis"
    )),
    allow(dead_code)
)]
pub fn publish_keyed<K, V>(
    registry: &watch::Sender<std::collections::BTreeMap<K, V>>,
    key: K,
    value: V,
) -> Parked
where
    K: Ord + Clone + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    registry.send_modify(|entries| {
        entries.insert(key.clone(), value);
    });
    let registry = registry.clone();
    Box::new(Retire(Some(Box::new(move || {
        registry.send_modify(|entries| {
            entries.remove(&key);
        });
    }))))
}

/// What a respawn closure returns after spawning a fresh engine generation: its task
/// handle and the parked sender ends that keep its fresh channels open.
pub struct SpawnOut {
    /// The spawned engine task.
    pub join: JoinHandle<anyhow::Result<()>>,
    /// Sender ends kept alive for the generation's lifetime.
    pub parked: Vec<Parked>,
}

/// Builds and spawns one fresh generation of an engine from a freshly-read config and
/// a per-engine stop signal. Returns `None` when the protocol is disabled in that
/// config or its configuration failed to resolve (already logged). Defined per
/// protocol in `main` so it can capture that engine's clonable wiring
/// (`updates_tx`, the BFD register/notify senders, the backend, …).
pub type Respawn =
    Box<dyn FnMut(&wren_config::Config, watch::Receiver<bool>) -> Option<SpawnOut> + Send>;

/// Computes an engine's reload signature from a configuration. Defined per protocol in
/// `main` alongside its [`Respawn`].
pub type SigOf = Box<dyn Fn(&wren_config::Config) -> Sig + Send>;

/// One supervised engine's live state within the [`Supervisor`].
struct Slot {
    /// Human name for logs (`"ospf"`, `"vrrp"`, …).
    name: &'static str,
    /// The signature of the running generation, or `None` when the engine is stopped.
    running: Option<Sig>,
    /// Stop signal for the running generation (flip to `true` to end it).
    stop: Option<watch::Sender<bool>>,
    /// What becomes of the latest generation, and with it of its routes.
    fate: Option<watch::Sender<Fate>>,
    /// Owned cancellation handle; replacing/stopping the generation must not
    /// leave its daemon-wide shutdown subscription behind.
    relay: Option<JoinHandle<()>>,
    /// Task that watches a generation *this supervisor* spawned (a reload restart). The
    /// startup generation's handle lives in `main`'s `proto_handles` instead, so it is
    /// awaited within the graceful-shutdown window; a reload-spawned generation is
    /// detached and stopped via its `stop` signal on shutdown.
    join: Option<JoinHandle<()>>,
    /// Parked sender ends keeping the running generation's fresh channels open.
    parked: Vec<Parked>,
    /// How to read this engine's signature from a config.
    sig_of: SigOf,
    /// How to (re)spawn this engine from a config.
    respawn: Respawn,
}

impl Drop for Slot {
    fn drop(&mut self) {
        stop_slot(self);
    }
}

/// Supervises the dynamic protocol engines across configuration hot-reloads. Holds a
/// per-engine stop signal and a respawn closure; on [`apply`](Supervisor::apply) it
/// diffs each engine's signature and starts / stops / restarts only the ones that
/// changed, leaving the rest — and every BGP session and static route — untouched.
pub struct Supervisor {
    slots: Vec<Slot>,
    /// The daemon-wide shutdown signal. Each spawned generation gets a per-engine stop
    /// that a small relay flips when this fires, so an engine still emits its protocol
    /// goodbye on Ctrl-C exactly as a startup-spawned one does.
    global: watch::Sender<bool>,
    /// Tells others how the engines end.
    reporter: Reporter,
}

impl Supervisor {
    /// Create an empty supervisor tied to the daemon-wide shutdown signal.
    pub fn new(global: watch::Sender<bool>, reporter: Reporter) -> Self {
        Supervisor {
            slots: Vec::new(),
            global,
            reporter,
        }
    }

    #[cfg_attr(
        not(any(
            feature = "ospf",
            feature = "ospf3",
            feature = "rip",
            feature = "babel",
            feature = "isis",
            feature = "vrrp"
        )),
        allow(dead_code)
    )]
    fn slot_mut(&mut self, name: &str) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|s| s.name == name)
    }

    /// Register a managed engine's reload behaviour. Called once per protocol at
    /// startup (before the reload loop), whether or not the protocol is enabled, so a
    /// protocol that is off at startup can still be started by a later SIGHUP. If the
    /// engine was already spawned at startup, attach the closures to that live slot via
    /// [`mark_started`](Supervisor::mark_started) first; otherwise this creates a
    /// stopped slot.
    #[cfg_attr(
        not(any(
            feature = "ospf",
            feature = "ospf3",
            feature = "rip",
            feature = "babel",
            feature = "isis",
            feature = "vrrp"
        )),
        allow(dead_code)
    )]
    pub fn register(&mut self, name: &'static str, sig_of: SigOf, respawn: Respawn) {
        if let Some(slot) = self.slot_mut(name) {
            slot.sig_of = sig_of;
            slot.respawn = respawn;
        } else {
            self.slots.push(Slot {
                name,
                running: None,
                stop: None,
                fate: None,
                relay: None,
                join: None,
                parked: Vec::new(),
                sig_of,
                respawn,
            });
        }
    }

    /// Record that a startup-spawned engine is running under `sig`, returning the stop
    /// receiver `main` must hand that engine in place of a direct `shutdown` subscribe.
    /// The returned receiver flips when either the daemon shuts down (relayed here) or a
    /// SIGHUP stops/restarts this engine. The startup generation's `JoinHandle` stays in
    /// `main`'s `proto_handles` for the graceful-shutdown window; `parked` holds its
    /// channel ends and [published](publish) endpoints, released when it is stopped.
    #[cfg_attr(
        not(any(
            feature = "ospf",
            feature = "ospf3",
            feature = "rip",
            feature = "babel",
            feature = "isis",
            feature = "vrrp"
        )),
        allow(dead_code)
    )]
    pub fn mark_started(
        &mut self,
        name: &'static str,
        sig: Sig,
        parked: Vec<Parked>,
    ) -> watch::Receiver<bool> {
        let (stop_tx, stop_rx) = watch::channel(false);
        let relay = spawn_shutdown_relay(&self.global, stop_tx.clone());
        let fate = Some(watch::Sender::new(Fate::Running));
        if let Some(slot) = self.slot_mut(name) {
            stop_slot(slot);
            slot.running = Some(sig);
            slot.stop = Some(stop_tx);
            slot.fate = fate;
            slot.relay = Some(relay);
            slot.parked = parked;
        } else {
            // Registered later; park the state in a placeholder slot.
            self.slots.push(Slot {
                name,
                running: Some(sig),
                stop: Some(stop_tx),
                fate,
                relay: Some(relay),
                join: None,
                parked,
                sig_of: Box::new(|_| Sig::new(false, Vec::<String>::new())),
                respawn: Box::new(|_, _| None),
            });
        }
        stop_rx
    }

    /// Watch the task of the engine that was [marked as started](Self::mark_started) as
    /// `name`. The returned task takes its place in `main`'s `proto_handles`.
    #[cfg_attr(
        not(any(
            feature = "ospf",
            feature = "ospf3",
            feature = "rip",
            feature = "babel",
            feature = "isis",
            feature = "vrrp"
        )),
        allow(dead_code)
    )]
    pub fn watch(
        &self,
        name: &'static str,
        task: JoinHandle<anyhow::Result<()>>,
    ) -> JoinHandle<()> {
        let slot = self.slots.iter().find(|slot| slot.name == name);
        match slot.and_then(|slot| slot.fate.as_ref()) {
            Some(fate) => self.reporter.watch_supervised(name, task, fate.clone()),
            None => self.reporter.watch(name, task),
        }
    }

    /// Apply a freshly-read configuration to every managed engine: start newly-enabled
    /// ones, stop newly-disabled ones, and restart ones whose effective settings changed
    /// or that ended with an error.
    /// Non-blocking — it only signals and spawns; a restarted engine reconverges on its
    /// own. Unaffected engines are left completely untouched. Returns whether it started any.
    pub fn apply(&mut self, cfg: &wren_config::Config) -> bool {
        // `global` is cloned out so each slot can be borrowed mutably in the loop while
        // the relay helper still reads the daemon shutdown signal.
        let global = self.global.clone();
        let mut has_started = false;
        for slot in &mut self.slots {
            let new_sig = (slot.sig_of)(cfg);
            let is_enabled = new_sig.enabled;
            let action = match plan_action(slot.running.as_ref(), &new_sig) {
                // Nothing changed, but this one ended with an error.
                Action::None if new_sig.enabled && self.reporter.has_failed(slot.name) => {
                    Action::Restart
                }
                action => action,
            };
            match action {
                Action::None => {}
                Action::Stop => {
                    stop_slot(slot);
                    if let Some(fate) = &slot.fate {
                        fate.send_replace(Fate::Removed);
                    }
                    info!(protocol = slot.name, "stopped (removed from configuration)");
                }
                Action::Start => {
                    if spawn_generation(&global, &self.reporter, slot, cfg) {
                        slot.running = Some(new_sig);
                        has_started = true;
                        info!(protocol = slot.name, "started (task spawn)");
                    }
                }
                Action::Restart => {
                    stop_slot(slot);
                    if spawn_generation(&global, &self.reporter, slot, cfg) {
                        slot.running = Some(new_sig);
                        has_started = true;
                        info!(protocol = slot.name, "reloaded (task restart)");
                    }
                }
            }
            if !is_enabled {
                self.reporter.forget_failure(slot.name);
            }
        }
        has_started
    }

    /// Await every reload-spawned generation's task within the graceful-shutdown
    /// deadline (the daemon-wide shutdown signal has already been flipped, so each has
    /// been asked to stop). Startup generations are awaited by `main` via
    /// `proto_handles`; this covers the ones the supervisor spawned on a later SIGHUP.
    pub async fn join_all(&mut self, deadline: tokio::time::Instant) {
        for slot in &mut self.slots {
            if let Some(join) = slot.join.take() {
                let _ = tokio::time::timeout_at(deadline, join).await;
            }
        }
    }
}

/// Flip a slot's running generation off: signal its stop, drop (detach) its task handle
/// and its parked channels. The task ends on its own once it observes the stop.
fn stop_slot(slot: &mut Slot) {
    // Before the engine hears of it: when it ends, it waits for the decision.
    if let Some(fate) = &slot.fate {
        fate.send_replace(Fate::Stopping);
    }
    if let Some(stop) = slot.stop.take() {
        let _ = stop.send(true);
    }
    if let Some(relay) = slot.relay.take() {
        relay.abort();
    }
    slot.join = None;
    slot.parked.clear();
    slot.running = None;
}

/// Spawn a fresh generation for a slot: mint a per-engine stop, relay the daemon
/// shutdown into it, and call the slot's respawn closure. Returns whether a generation
/// actually started (the closure returns `None` when its config failed to resolve — already
/// logged). If not, the engine is down and the generation before it loses its routes.
fn spawn_generation(
    global: &watch::Sender<bool>,
    reporter: &Reporter,
    slot: &mut Slot,
    cfg: &wren_config::Config,
) -> bool {
    let (stop_tx, stop_rx) = watch::channel(false);
    // A generation that was removed earlier may still be ending: it must not withdraw
    // what this one announces.
    let before = slot.fate.take();
    if let Some(fate) = &before {
        fate.send_replace(Fate::Stopping);
    }
    reporter.forget_failure(slot.name);
    let spawned = (slot.respawn)(cfg, stop_rx);
    if let Some(fate) = &before {
        fate.send_replace(match spawned {
            Some(_) => Fate::Replaced,
            None => Fate::Removed,
        });
    }
    match spawned {
        Some(out) => {
            let fate = watch::Sender::new(Fate::Running);
            slot.relay = Some(spawn_shutdown_relay(global, stop_tx.clone()));
            slot.stop = Some(stop_tx);
            slot.fate = Some(fate.clone());
            slot.join = Some(reporter.watch_supervised(slot.name, out.join, fate));
            slot.parked = out.parked;
            true
        }
        None => {
            warn!(protocol = slot.name, "not (re)started; keeping it stopped");
            let error = "its configuration was refused, see the log".into();
            reporter.set_failed(slot.name, error);
            false
        }
    }
}

/// Spawn a tiny task that flips `engine_stop` to `true` when the daemon-wide shutdown
/// signal fires, so an engine watching a per-engine stop still emits its protocol
/// goodbye on Ctrl-C. The slot aborts this task on replacement/stop/drop; an
/// engine that exits by itself also releases the subscription immediately.
fn spawn_shutdown_relay(
    global: &watch::Sender<bool>,
    engine_stop: watch::Sender<bool>,
) -> JoinHandle<()> {
    let mut g = global.subscribe();
    tokio::spawn(async move {
        loop {
            // Shutdown may have happened before this task was first polled.
            if *g.borrow() {
                let _ = engine_stop.send(true);
                break;
            }
            tokio::select! {
                _ = engine_stop.closed() => break,
                changed = g.changed() => {
                    if changed.is_err() {
                        let _ = engine_stop.send(true);
                        break;
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::{ReloadStatus, RouteUpdate};
    use std::collections::BTreeMap;
    use std::time::Duration;
    use tokio::sync::mpsc;
    use wren_core::{NextHop, Protocol, Route};

    async fn subscriptions(global: &watch::Sender<bool>, expected: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while global.receiver_count() != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("shutdown relay subscription leaked");
    }

    #[tokio::test]
    async fn repeated_generations_release_their_shutdown_relays() {
        let (global, _) = watch::channel(false);
        let mut supervisor = Supervisor::new(global.clone(), Reporter::unheard(&global));
        supervisor.register(
            "test-engine",
            Box::new(|cfg| Sig::new(cfg.router_id.is_some(), cfg.router_id.iter().cloned())),
            Box::new(|_, mut stop| {
                Some(SpawnOut {
                    join: tokio::spawn(async move {
                        while !*stop.borrow_and_update() {
                            if stop.changed().await.is_err() {
                                break;
                            }
                        }
                        Ok(())
                    }),
                    parked: vec![],
                })
            }),
        );
        for cycle in 0..100 {
            let mut cfg = wren_config::Config {
                router_id: Some(format!("192.0.2.{}", cycle + 1)),
                ..Default::default()
            };
            supervisor.apply(&cfg);
            subscriptions(&global, 1).await;
            cfg.router_id = Some(format!("198.51.100.{}", cycle + 1));
            supervisor.apply(&cfg);
            subscriptions(&global, 1).await;
            cfg.router_id = None;
            supervisor.apply(&cfg);
            subscriptions(&global, 0).await;
        }
        supervisor.apply(&wren_config::Config {
            router_id: Some("192.0.2.1".into()),
            ..Default::default()
        });
        let mut engine = supervisor.slots[0].stop.as_ref().unwrap().subscribe();
        global.send(true).unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            engine.wait_for(|stop| *stop),
        )
        .await
        .unwrap()
        .unwrap();
        supervisor
            .join_all(tokio::time::Instant::now() + std::time::Duration::from_secs(1))
            .await;
        subscriptions(&global, 0).await;
    }

    #[tokio::test]
    async fn exited_startup_engine_and_failed_spawn_do_not_keep_subscriptions() {
        let (global, _) = watch::channel(false);
        let mut supervisor = Supervisor::new(global.clone(), Reporter::unheard(&global));
        let startup = supervisor.mark_started("test-engine", Sig::new(true, ["eth0"]), Vec::new());
        assert_eq!(global.receiver_count(), 1);
        drop(startup);
        subscriptions(&global, 0).await;
        supervisor.register(
            "test-engine",
            Box::new(|_| Sig::new(true, ["eth1"])),
            Box::new(|_, _| None),
        );
        supervisor.apply(&wren_config::Config::default());
        subscriptions(&global, 0).await;
    }

    #[tokio::test]
    async fn dropping_supervisor_cancels_relays_and_stops_active_engine() {
        let (global, _) = watch::channel(false);
        let mut supervisor = Supervisor::new(global.clone(), Reporter::unheard(&global));
        let engine = supervisor.mark_started("test-engine", Sig::new(true, ["eth0"]), Vec::new());
        drop(supervisor);
        assert!(*engine.borrow());
        subscriptions(&global, 0).await;
    }

    #[tokio::test]
    async fn shutdown_already_set_before_relay_starts_is_delivered() {
        let (global, _) = watch::channel(true);
        let mut supervisor = Supervisor::new(global.clone(), Reporter::unheard(&global));
        let mut engine =
            supervisor.mark_started("test-engine", Sig::new(true, ["eth0"]), Vec::new());
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            engine.wait_for(|stop| *stop),
        )
        .await
        .unwrap()
        .unwrap();
        subscriptions(&global, 0).await;
    }

    /// The reload signature of the test engine: enabled while a router-id is set, and
    /// restarted whenever it changes.
    fn router_id_sig(cfg: &wren_config::Config) -> Sig {
        Sig::new(cfg.router_id.is_some(), cfg.router_id.iter().cloned())
    }

    fn router_id(id: Option<&str>) -> wren_config::Config {
        wren_config::Config {
            router_id: id.map(Into::into),
            ..Default::default()
        }
    }

    /// Ask a broker one query and return the answer.
    async fn ask(queries: &tokio::sync::mpsc::Sender<crate::query::QueryRequest<()>>) -> String {
        let (respond, answer) = tokio::sync::oneshot::channel();
        queries
            .send(crate::query::QueryRequest { query: (), respond })
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), answer)
            .await
            .expect("query answered")
            .unwrap()
    }

    /// Issue #33: a control query reaches the generation running *now*: the startup
    /// one, a restarted one, one started by a reload after being stopped — and a
    /// stopped protocol answers that it is not enabled instead of hanging.
    #[tokio::test]
    async fn control_queries_reach_the_running_generation() {
        let (global, _) = watch::channel(false);
        let mut supervisor = Supervisor::new(global.clone(), Reporter::unheard(&global));
        let (queries, route) =
            crate::query::broker::<()>(4, crate::query::Unrouted::protocol("test"));
        // Each generation answers with the router-id it was started from.
        fn serve(
            id: String,
            mut stop: watch::Receiver<bool>,
            mut requests: tokio::sync::mpsc::Receiver<crate::query::QueryRequest<()>>,
        ) -> JoinHandle<anyhow::Result<()>> {
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        request = requests.recv() => match request {
                            Some(request) => { let _ = request.respond.send(id.clone()); }
                            None => break,
                        },
                        _ = stop.wait_for(|stopped| *stopped) => break,
                    }
                }
                Ok(())
            })
        }
        assert_eq!(ask(&queries).await, "test is not enabled\n");
        // The startup generation, wired the way `main` wires it.
        let (requests, endpoint) = crate::query::open(&route, 4);
        let startup_sig = router_id_sig(&router_id(Some("startup")));
        let stop = supervisor.mark_started("test-engine", startup_sig, vec![endpoint]);
        let _startup = serve("startup".into(), stop.clone(), requests);
        assert_eq!(ask(&queries).await, "startup");
        let respawn_route = route.clone();
        supervisor.register(
            "test-engine",
            Box::new(router_id_sig),
            Box::new(move |cfg, stop| {
                let id = cfg.router_id.clone()?;
                let (requests, endpoint) = crate::query::open(&respawn_route, 4);
                Some(SpawnOut {
                    join: serve(id, stop, requests),
                    parked: vec![endpoint],
                })
            }),
        );
        supervisor.apply(&router_id(Some("192.0.2.1")));
        assert!(*stop.borrow(), "the startup generation was stopped");
        assert_eq!(ask(&queries).await, "192.0.2.1");
        supervisor.apply(&router_id(Some("192.0.2.2")));
        assert_eq!(ask(&queries).await, "192.0.2.2");
        supervisor.apply(&router_id(None));
        assert_eq!(ask(&queries).await, "test is not enabled\n");
        supervisor.apply(&router_id(Some("192.0.2.3")));
        assert_eq!(ask(&queries).await, "192.0.2.3");
    }

    /// An engine that announces one route when it starts, and ends when it is told to
    /// and `end` allows it. The routes carry the router-id as their next hop.
    fn announcing_engine(
        updates: mpsc::Sender<RouteUpdate>,
        end: std::sync::Arc<tokio::sync::Semaphore>,
    ) -> Respawn {
        Box::new(move |cfg, mut stop| {
            let id = cfg.router_id.clone().filter(|id| id != "refused")?;
            let (updates, end) = (updates.clone(), end.clone());
            let join = tokio::spawn(async move {
                let route = Route::new(
                    "10.0.0.0/24".parse()?,
                    Protocol::Rip,
                    vec![NextHop::via(id.parse()?)],
                    1,
                );
                updates.send(RouteUpdate::Announce(route)).await?;
                let _ = stop.wait_for(|stopped| *stopped).await;
                end.acquire().await?.forget();
                Ok(())
            });
            Some(SpawnOut {
                join,
                parked: Vec::new(),
            })
        })
    }

    /// The gateway of the next message, `None` for the end of an engine.
    async fn next(updates: &mut mpsc::Receiver<RouteUpdate>) -> Option<String> {
        let update = tokio::time::timeout(Duration::from_secs(1), updates.recv()).await;
        match update.expect("a message").unwrap() {
            RouteUpdate::Announce(route) => route.nexthops[0].gateway.map(|ip| ip.to_string()),
            RouteUpdate::Ended("rip") => None,
            other => panic!("unexpected {other:?}"),
        }
    }

    /// Only an engine without a successor withdraws its routes, also when the successor
    /// comes with a later reload but before the old one is done.
    #[tokio::test]
    async fn an_engine_withdraws_its_routes_unless_another_one_follows() {
        let (global, _) = watch::channel(false);
        let (updates_tx, mut updates) = mpsc::channel(8);
        let status = watch::Sender::new(ReloadStatus::startup());
        let reporter = Reporter::new(updates_tx.clone(), status, global.clone());
        let mut supervisor = Supervisor::new(global, reporter);
        let end = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
        let respawn = announcing_engine(updates_tx, end.clone());
        supervisor.register("rip", Box::new(router_id_sig), respawn);
        let quiet = Duration::from_millis(50);

        supervisor.apply(&router_id(Some("192.0.2.1")));
        assert_eq!(next(&mut updates).await.as_deref(), Some("192.0.2.1"));

        // Restarted.
        supervisor.apply(&router_id(Some("192.0.2.2")));
        end.add_permits(1);
        assert_eq!(next(&mut updates).await.as_deref(), Some("192.0.2.2"));
        assert!(tokio::time::timeout(quiet, updates.recv()).await.is_err());

        // Removed, and there again before the old one has ended.
        supervisor.apply(&router_id(None));
        supervisor.apply(&router_id(Some("192.0.2.3")));
        end.add_permits(1);
        assert_eq!(next(&mut updates).await.as_deref(), Some("192.0.2.3"));
        assert!(tokio::time::timeout(quiet, updates.recv()).await.is_err());

        // To be restarted, but the new one does not start.
        supervisor.apply(&router_id(Some("refused")));
        end.add_permits(1);
        assert_eq!(next(&mut updates).await, None);

        // Removed.
        supervisor.apply(&router_id(Some("192.0.2.4")));
        assert_eq!(next(&mut updates).await.as_deref(), Some("192.0.2.4"));
        supervisor.apply(&router_id(None));
        assert!(tokio::time::timeout(quiet, updates.recv()).await.is_err());
        end.add_permits(1);
        assert_eq!(next(&mut updates).await, None);
    }

    /// A reload starts an engine that ended with an error again, whether or not its
    /// settings changed, and leaves one that is well alone.
    #[tokio::test]
    async fn a_reload_starts_a_failed_engine_again() {
        let (global, _) = watch::channel(false);
        let (updates_tx, mut updates) = mpsc::channel(8);
        let status = watch::Sender::new(ReloadStatus::startup());
        let reporter = Reporter::new(updates_tx, status.clone(), global.clone());
        let mut supervisor = Supervisor::new(global.clone(), reporter);
        let cfg = router_id(Some("192.0.2.1"));
        // The startup engine fails, and so does the first one after it.
        supervisor.mark_started("rip", router_id_sig(&cfg), Vec::new());
        let failure = || async { anyhow::bail!("no socket") };
        drop(supervisor.watch("rip", tokio::spawn(failure())));
        let started = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = started.clone();
        supervisor.register(
            "rip",
            Box::new(router_id_sig),
            Box::new(move |_, mut stop| {
                let is_first = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
                let join = tokio::spawn(async move {
                    if is_first {
                        anyhow::bail!("no socket");
                    }
                    let _ = stop.wait_for(|stopped| *stopped).await;
                    Ok(())
                });
                Some(SpawnOut {
                    join,
                    parked: Vec::new(),
                })
            }),
        );
        let started = || started.load(std::sync::atomic::Ordering::SeqCst);
        let is_down = || status.borrow().failed_engines.contains_key("rip");
        let mut ended = async || {
            let update = tokio::time::timeout(Duration::from_secs(1), updates.recv()).await;
            let update = update.expect("a message").unwrap();
            assert!(matches!(update, RouteUpdate::Ended("rip")));
        };

        ended().await;
        assert!(is_down());
        // It is not down any more as soon as it is started.
        assert!(supervisor.apply(&cfg));
        assert_eq!((started(), is_down()), (1, false));
        ended().await;
        assert!(is_down());
        assert!(supervisor.apply(&cfg));
        assert_eq!((started(), is_down()), (2, false));
        assert!(!supervisor.apply(&cfg));
        assert_eq!((started(), is_down()), (2, false));
    }

    /// An engine that is configured but does not start is down until it does, or until it is
    /// not configured any more.
    #[tokio::test]
    async fn an_engine_that_is_refused_is_shown_and_tried_again() {
        let (global, _) = watch::channel(false);
        let status = watch::Sender::new(ReloadStatus::startup());
        let updates = mpsc::channel(8).0;
        let reporter = Reporter::new(updates.clone(), status.clone(), global.clone());
        let mut supervisor = Supervisor::new(global, reporter);
        let end = std::sync::Arc::new(tokio::sync::Semaphore::new(9));
        let respawn = announcing_engine(updates, end);
        supervisor.register("rip", Box::new(router_id_sig), respawn);
        let (good, refused) = (Some("192.0.2.1"), Some("refused"));
        for (id, is_down) in [
            (refused, true), // from the beginning
            (refused, true), // still
            (good, false),
            (refused, true), // instead of one that ran
            (None, false),
        ] {
            supervisor.apply(&router_id(id));
            let shown = status.borrow().render();
            let detail = "detail rip stopped: its configuration was refused, see the log; ";
            assert_eq!(
                shown.contains("state degraded\n"),
                is_down,
                "{id:?}: {shown}"
            );
            assert_eq!(shown.contains(detail), is_down, "{id:?}: {shown}");
        }
    }

    // --- protocol enable/disable/restart planning -------------------------------

    #[test]
    fn plan_action_starts_a_newly_enabled_protocol() {
        let new = Sig::new(true, ["veth0"]);
        assert_eq!(plan_action(None, &new), Action::Start);
    }

    #[test]
    fn plan_action_stops_a_newly_disabled_protocol() {
        // The engine was running on veth0; the new config disables it entirely.
        let running = Sig::new(true, ["veth0"]);
        let new = Sig::new(false, Vec::<String>::new());
        assert_eq!(plan_action(Some(&running), &new), Action::Stop);
    }

    #[test]
    fn plan_action_restarts_on_interface_set_change() {
        let running = Sig::new(true, ["veth0"]);
        let new = Sig::new(true, ["veth0", "veth1"]);
        assert_eq!(plan_action(Some(&running), &new), Action::Restart);
    }

    #[test]
    fn plan_action_is_a_noop_when_nothing_changed() {
        // Same enabled state and interface set (order-independent) — no bounce.
        let running = Sig::new(true, ["veth1", "veth0"]);
        let new = Sig::new(true, ["veth0", "veth1"]);
        assert_eq!(plan_action(Some(&running), &new), Action::None);
        // And a protocol that was and stays disabled.
        let off = Sig::new(false, Vec::<String>::new());
        assert_eq!(plan_action(None, &off), Action::None);
    }

    // --- static-route reload delta ---------------------------------------------

    #[test]
    fn static_delta_reports_added_removed_and_changed_prefixes() {
        // Old set: two statics. New set: one unchanged, one with a changed next hop,
        // one dropped, one added. `diff_keyed` must classify each exactly once.
        let mut old: BTreeMap<String, String> = BTreeMap::new();
        old.insert("10.0.0.0/24".into(), "via 10.0.0.1".into());
        old.insert("10.0.1.0/24".into(), "via 10.0.0.1".into());
        old.insert("10.0.2.0/24".into(), "via 10.0.0.1".into());

        let mut new: BTreeMap<String, String> = BTreeMap::new();
        new.insert("10.0.0.0/24".into(), "via 10.0.0.1".into()); // unchanged
        new.insert("10.0.1.0/24".into(), "via 10.0.0.2".into()); // changed next hop
        new.insert("10.0.3.0/24".into(), "via 10.0.0.1".into()); // added
                                                                 // 10.0.2.0/24 removed

        let d = diff_keyed(&old, &new);
        assert_eq!(d.added, vec!["10.0.3.0/24".to_string()]);
        assert_eq!(d.removed, vec!["10.0.2.0/24".to_string()]);
        assert_eq!(d.changed, vec!["10.0.1.0/24".to_string()]);
        assert!(!d.is_empty());
    }

    #[test]
    fn static_delta_is_empty_for_an_identical_set() {
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("192.168.0.0/24".into(), "via 10.0.0.9".into());
        assert!(diff_keyed(&m, &m).is_empty());
    }

    // --- filter reload delta ----------------------------------------------------

    #[test]
    fn filter_delta_reports_changed_and_added_protocol_filters() {
        use wren_filter::Filter;
        // Model the router's per-protocol import filters keyed by protocol name (as
        // `filter_delta` does in `main`). A flipped default action for BGP is a
        // "changed"; a brand-new OSPF filter is "added".
        let mut old: BTreeMap<String, Filter> = BTreeMap::new();
        old.insert("bgp".into(), Filter::accept_all());
        let mut new: BTreeMap<String, Filter> = BTreeMap::new();
        new.insert("bgp".into(), Filter::reject_all()); // changed default action
        new.insert("ospf".into(), Filter::accept_all()); // added

        let d = diff_keyed(&old, &new);
        assert_eq!(d.added, vec!["ospf".to_string()]);
        assert!(d.removed.is_empty());
        assert_eq!(d.changed, vec!["bgp".to_string()]);
    }
}
