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
//! ## Limits of a restarted engine (deferred)
//!
//! An engine the [`Supervisor`] (re)starts on SIGHUP runs with a fresh set of
//! internal channels, so two things a startup-spawned engine has are *not* rewired:
//! its `show <proto>` control-socket route (queries reach only the generation that
//! was spawned at startup) and its `redistribute` registration (a hot-started engine
//! advertises no redistributed routes until the next full restart). BFD for a
//! hot-started protocol likewise assumes BFD was enabled at startup. These are
//! documented deferrals, not silent failures — each is logged when it applies.

use std::any::Any;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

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

/// A sender end of a restarted engine's channel, parked so the channel stays open for
/// the engine's lifetime (a closed control/redist channel would otherwise leave a
/// `select!` arm permanently disabled). Boxed as `Any` because engines differ in their
/// channel value types; the box is only ever held, never downcast.
pub type Parked = Box<dyn Any + Send>;

/// What a respawn closure returns after spawning a fresh engine generation: its task
/// handle and the parked sender ends that keep its fresh channels open.
pub struct SpawnOut {
    /// The spawned engine task.
    pub join: JoinHandle<()>,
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
    /// Owned cancellation handle; replacing/stopping the generation must not
    /// leave its daemon-wide shutdown subscription behind.
    relay: Option<JoinHandle<()>>,
    /// Task handle of a generation *this supervisor* spawned (a reload restart). The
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
}

impl Supervisor {
    /// Create an empty supervisor tied to the daemon-wide shutdown signal.
    pub fn new(global: watch::Sender<bool>) -> Self {
        Supervisor {
            slots: Vec::new(),
            global,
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
    /// `main`'s `proto_handles` for the graceful-shutdown window.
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
    pub fn mark_started(&mut self, name: &'static str, sig: Sig) -> watch::Receiver<bool> {
        let (stop_tx, stop_rx) = watch::channel(false);
        let relay = spawn_shutdown_relay(&self.global, stop_tx.clone());
        if let Some(slot) = self.slot_mut(name) {
            stop_slot(slot);
            slot.running = Some(sig);
            slot.stop = Some(stop_tx);
            slot.relay = Some(relay);
        } else {
            // Registered later; park the state in a placeholder slot.
            self.slots.push(Slot {
                name,
                running: Some(sig),
                stop: Some(stop_tx),
                relay: Some(relay),
                join: None,
                parked: Vec::new(),
                sig_of: Box::new(|_| Sig::new(false, Vec::<String>::new())),
                respawn: Box::new(|_, _| None),
            });
        }
        stop_rx
    }

    /// Apply a freshly-read configuration to every managed engine: start newly-enabled
    /// ones, stop newly-disabled ones, and restart ones whose effective settings changed.
    /// Non-blocking — it only signals and spawns; a restarted engine reconverges on its
    /// own. Unaffected engines are left completely untouched.
    pub fn apply(&mut self, cfg: &wren_config::Config) {
        // `global` is cloned out so each slot can be borrowed mutably in the loop while
        // the relay helper still reads the daemon shutdown signal.
        let global = self.global.clone();
        for slot in &mut self.slots {
            let new_sig = (slot.sig_of)(cfg);
            match plan_action(slot.running.as_ref(), &new_sig) {
                Action::None => {}
                Action::Stop => {
                    stop_slot(slot);
                    info!(protocol = slot.name, "stopped (removed from configuration)");
                }
                Action::Start => {
                    if spawn_generation(&global, slot, cfg) {
                        slot.running = Some(new_sig);
                        info!(protocol = slot.name, "started (task spawn)");
                    }
                }
                Action::Restart => {
                    stop_slot(slot);
                    if spawn_generation(&global, slot, cfg) {
                        slot.running = Some(new_sig);
                        info!(protocol = slot.name, "reloaded (task restart)");
                    }
                }
            }
        }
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
/// actually started (the closure returns `None` when the protocol is disabled or its
/// config failed to resolve — already logged).
fn spawn_generation(
    global: &watch::Sender<bool>,
    slot: &mut Slot,
    cfg: &wren_config::Config,
) -> bool {
    let (stop_tx, stop_rx) = watch::channel(false);
    match (slot.respawn)(cfg, stop_rx) {
        Some(out) => {
            slot.relay = Some(spawn_shutdown_relay(global, stop_tx.clone()));
            slot.stop = Some(stop_tx);
            slot.join = Some(out.join);
            slot.parked = out.parked;
            true
        }
        None => {
            warn!(protocol = slot.name, "not (re)started; keeping it stopped");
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
    use std::collections::BTreeMap;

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
        let mut supervisor = Supervisor::new(global.clone());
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
        let mut supervisor = Supervisor::new(global.clone());
        let startup = supervisor.mark_started("test-engine", Sig::new(true, ["eth0"]));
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
        let mut supervisor = Supervisor::new(global.clone());
        let engine = supervisor.mark_started("test-engine", Sig::new(true, ["eth0"]));
        drop(supervisor);
        assert!(*engine.borrow());
        subscriptions(&global, 0).await;
    }

    #[tokio::test]
    async fn shutdown_already_set_before_relay_starts_is_delivered() {
        let (global, _) = watch::channel(true);
        let mut supervisor = Supervisor::new(global.clone());
        let mut engine = supervisor.mark_started("test-engine", Sig::new(true, ["eth0"]));
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            engine.wait_for(|stop| *stop),
        )
        .await
        .unwrap()
        .unwrap();
        subscriptions(&global, 0).await;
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
