//! What is left of a protocol engine when it ends.
//!
//! An engine that ends with an error, or that a reload removes, does not withdraw its
//! routes itself. The router does it as soon as it is told here, and the status shows the
//! error as long as the engine is down. An engine that a reload replaces hands its routes over to
//! its successor, and when the daemon stops all routes stay in the kernel.

use std::collections::{BTreeMap, BTreeSet};

use tokio::sync::{mpsc, watch};
use tokio::task::{JoinError, JoinHandle};
use tracing::{error, warn};
use wren_core::{FibChange, Prefix, Protocol, Rib, Route};

use crate::router::{ReloadStatus, RouteUpdate};

/// The source of the connected routes that `engine` announces. Several engines can be on
/// the same interface, and its network stays as long as one of them is.
pub fn connected_source(engine: &str) -> u64 {
    match engine {
        "rip" => 1,
        "ripng" => 2,
        "isis" => 3,
        "babel" => 4,
        _ => 0,
    }
}

/// Whether `route` comes from `engine`, which is the name of a section in the
/// configuration. There is only one of each, so all tables are its own.
fn announces(engine: &str, route: &Route) -> bool {
    let (protocol, is_ipv4) = (route.protocol, route.prefix.is_ipv4());
    if protocol == Protocol::Connected {
        return route.source != 0 && route.source == connected_source(engine);
    }
    match engine {
        "rip" => protocol == Protocol::Rip && is_ipv4,
        "ripng" => protocol == Protocol::Rip && !is_ipv4,
        "ospf" => protocol == Protocol::Ospf && is_ipv4,
        "ospf3" => protocol == Protocol::Ospf && !is_ipv4,
        "isis" => protocol == Protocol::Isis,
        "babel" => protocol == Protocol::Babel,
        "bgp" => protocol == Protocol::Bgp,
        _ => false,
    }
}

/// Withdraw the routes of `engine`. Returns the prefixes with a new best route, or with
/// none.
pub fn withdraw_routes(engine: &str, rib: &mut Rib) -> Vec<FibChange> {
    rib.withdraw_where(|route| announces(engine, route))
}

/// Withdraw the networks that an earlier run of `engine` was attached to and this one, with
/// `networks` in `table`, is not.
pub fn keep_attached(
    engine: &str,
    table: u32,
    networks: &BTreeSet<Prefix>,
    rib: &mut Rib,
) -> Vec<FibChange> {
    rib.withdraw_where(|route| {
        let is_kept = route.table == table && networks.contains(&route.prefix);
        route.protocol == Protocol::Connected && announces(engine, route) && !is_kept
    })
}

/// How much of an error the status shows. A receipt has room for 4 KiB.
const MAX_SHOWN_ERROR: usize = 160;

/// The engines that are configured but down, and why. The [`Reporter`] keeps them in the
/// [`ReloadStatus`].
pub type FailedEngines = BTreeMap<&'static str, String>;

/// What brings an engine back. A reload does not start those that it cannot stop.
fn remedy(engine: &str) -> &'static str {
    match engine {
        "bgp" | "igmp" | "mld" | "pim" => "restart wren",
        _ => "reload or restart wren",
    }
}

/// What the reload status says about `failed`. The other engines and the static routes
/// follow the configuration, so a generation that is done is `degraded`. A request that
/// was refused changed nothing, and its answer says why.
pub fn add_to_status(
    failed: &FailedEngines,
    state: &'static str,
    detail: Option<String>,
) -> (&'static str, Option<String>) {
    let state = match state {
        _ if failed.is_empty() => return (state, detail),
        "converged" | "degraded" => "degraded",
        "pending" => "pending",
        _ => return (state, detail),
    };
    let engines = failed.iter().map(|(engine, error)| {
        let error: String = error.chars().take(MAX_SHOWN_ERROR).collect();
        format!("{engine} stopped: {error}; {}", remedy(engine))
    });
    let parts: Vec<_> = detail.into_iter().chain(engines).collect();
    (state, Some(parts.join("; ")))
}

/// What the supervisor wants of an engine that it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// It goes on.
    Running,
    /// It was told to stop. What becomes of its routes is decided next.
    Stopping,
    /// A successor runs, which takes over its routes.
    Replaced,
    /// Nothing takes its place.
    Removed,
}

/// Tells the router which engines ended, and the status which ones failed.
#[derive(Clone)]
pub struct Reporter {
    updates: mpsc::Sender<RouteUpdate>,
    status: watch::Sender<ReloadStatus>,
    shutdown: watch::Sender<bool>,
}

impl Reporter {
    pub fn new(
        updates: mpsc::Sender<RouteUpdate>,
        status: watch::Sender<ReloadStatus>,
        shutdown: watch::Sender<bool>,
    ) -> Self {
        Reporter {
            updates,
            status,
            shutdown,
        }
    }

    /// `engine` is configured and does not run.
    pub fn set_failed(&self, engine: &'static str, error: String) {
        self.status.send_modify(|status| {
            status.failed_engines.insert(engine, error);
        });
    }

    /// `engine` is started again, or not configured any more. Whoever says so has ended the
    /// [`Fate::Running`] of the one before, so that cannot report a failure any more.
    pub fn forget_failure(&self, engine: &'static str) {
        self.status
            .send_if_modified(|status| status.failed_engines.remove(engine).is_some());
    }

    pub fn has_failed(&self, engine: &'static str) -> bool {
        self.status.borrow().failed_engines.contains_key(engine)
    }

    /// Watch an engine that runs until the daemon stops.
    pub fn watch(
        &self,
        engine: &'static str,
        task: JoinHandle<anyhow::Result<()>>,
    ) -> JoinHandle<()> {
        self.watch_supervised(engine, task, watch::Sender::new(Fate::Running))
    }

    /// Watch an engine that a reload can stop. The returned task ends after the engine.
    pub fn watch_supervised(
        &self,
        engine: &'static str,
        task: JoinHandle<anyhow::Result<()>>,
        fate: watch::Sender<Fate>,
    ) -> JoinHandle<()> {
        let reporter = self.clone();
        tokio::spawn(async move {
            let end = task.await;
            let mut shutdown = reporter.shutdown.subscribe();
            if let Some(error) = failure(end) {
                // Held until the failure is reported: see `forget_failure`.
                let fate = fate.borrow();
                if *shutdown.borrow() || *fate != Fate::Running {
                    warn!(
                        protocol = engine,
                        error, "engine failed while it was stopping"
                    );
                } else {
                    let remedy = remedy(engine);
                    error!(protocol = engine, error, remedy, "engine stopped");
                    reporter.set_failed(engine, error);
                }
            }
            tokio::select! {
                biased;
                // The routes stay in the kernel.
                _ = shutdown.wait_for(|stop| *stop) => {}
                () = reporter.withdraw(engine, fate.subscribe()) => {}
            }
        })
    }

    /// Have the routes of `engine` withdrawn, unless a successor takes them over.
    async fn withdraw(&self, engine: &'static str, mut fate: watch::Receiver<Fate>) {
        // Everything the engine had to say is in the queue by now.
        let Ok(place) = self.updates.reserve().await else {
            return;
        };
        // The supervisor starts no successor while this is borrowed, so the routes of the
        // successor come after the message.
        if let Ok(fate) = fate.wait_for(|fate| *fate != Fate::Stopping).await {
            if *fate != Fate::Replaced {
                place.send(RouteUpdate::Ended(engine));
            }
        };
    }
}

/// Why an engine ended, unless it had nothing left to do.
fn failure(end: Result<anyhow::Result<()>, JoinError>) -> Option<String> {
    match end {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(format!("{error:#}")),
        Err(error) => {
            let panic = error.try_into_panic().ok()?;
            let message = panic
                .downcast_ref::<&str>()
                .map(|message| (*message).to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned());
            Some(format!("panicked: {}", message.unwrap_or_default()))
        }
    }
}

#[cfg(test)]
impl Reporter {
    /// For engines without a router.
    pub fn unheard(shutdown: &watch::Sender<bool>) -> Self {
        let status = watch::Sender::new(ReloadStatus::startup());
        Reporter::new(mpsc::channel(1).0, status, shutdown.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use std::time::Duration;
    use wren_core::NextHop;

    const QUIET: Duration = Duration::from_millis(50);

    struct Bench {
        updates: mpsc::Receiver<RouteUpdate>,
        to_router: mpsc::Sender<RouteUpdate>,
        status: watch::Sender<ReloadStatus>,
        shutdown: watch::Sender<bool>,
        fate: watch::Sender<Fate>,
        reporter: Reporter,
    }

    fn bench() -> Bench {
        let (to_router, updates) = mpsc::channel(2);
        let status = watch::Sender::new(ReloadStatus::startup());
        let shutdown = watch::Sender::new(false);
        Bench {
            updates,
            reporter: Reporter::new(to_router.clone(), status.clone(), shutdown.clone()),
            to_router,
            status,
            shutdown,
            fate: watch::Sender::new(Fate::Running),
        }
    }

    impl Bench {
        /// Watch a RIP engine that ends with `end`.
        fn ending_with(&self, end: anyhow::Result<()>) -> JoinHandle<()> {
            let task = tokio::spawn(async move { end });
            self.reporter
                .watch_supervised("rip", task, self.fate.clone())
        }

        /// Whether the router is told to withdraw the routes of `engine`.
        async fn withdraws(&mut self, engine: &str) -> bool {
            let next = tokio::time::timeout(QUIET, self.updates.recv()).await;
            matches!(next, Ok(Some(RouteUpdate::Ended(ended))) if ended == engine)
        }

        fn failed(&self) -> Vec<(&'static str, String)> {
            let failed = self.status.borrow().failed_engines.clone();
            failed.into_iter().collect()
        }
    }

    async fn ends(watcher: JoinHandle<()>) -> bool {
        tokio::time::timeout(QUIET, watcher).await.is_ok()
    }

    #[tokio::test]
    async fn a_failure_is_shown_at_once_and_the_routes_go() {
        let mut bench = bench();
        // Also if the router is busy.
        let queue = bench.to_router.reserve_many(2).await.unwrap();
        let watcher = bench.ending_with(Err(anyhow!("no socket").context("eth0")));
        tokio::time::sleep(QUIET).await;
        assert_eq!(bench.failed(), [("rip", "eth0: no socket".to_string())]);
        assert!(bench.reporter.has_failed("rip") && !bench.reporter.has_failed("ripng"));
        drop(queue);
        assert!(bench.withdraws("rip").await);
        assert!(ends(watcher).await);
        bench.reporter.forget_failure("rip");
        assert_eq!(bench.failed(), []);
    }

    #[tokio::test]
    async fn a_panic_is_a_failure() {
        let mut bench = bench();
        let task = tokio::spawn(async { panic!("index {}", 7) });
        bench.reporter.watch("bgp", task);
        assert!(bench.withdraws("bgp").await);
        assert_eq!(bench.failed(), [("bgp", "panicked: index 7".to_string())]);
    }

    /// Whether it ended well does not matter then.
    #[tokio::test]
    async fn an_engine_that_was_told_to_stop_waits_for_the_decision() {
        for end in [Ok(()), Err(anyhow!("late"))] {
            let mut bench = bench();
            bench.fate.send_replace(Fate::Stopping);
            let watcher = bench.ending_with(end);
            assert!(!bench.withdraws("rip").await);
            bench.fate.send_replace(Fate::Removed);
            assert!(bench.withdraws("rip").await);
            assert!(ends(watcher).await);
            assert_eq!(bench.failed(), []);
        }
        let mut bench = bench();
        bench.fate.send_replace(Fate::Replaced);
        assert!(ends(bench.ending_with(Err(anyhow!("late")))).await);
        assert!(!bench.withdraws("rip").await);
        assert_eq!(bench.failed(), []);
    }

    #[tokio::test]
    async fn an_engine_with_nothing_to_do_did_not_fail() {
        let mut bench = bench();
        assert!(ends(bench.ending_with(Ok(()))).await);
        assert!(bench.withdraws("rip").await);
        assert_eq!(bench.failed(), []);
    }

    /// The routes stay when the daemon stops, and nothing waits for the router, which
    /// does not run any more then.
    #[tokio::test]
    async fn at_shutdown_nothing_is_withdrawn() {
        let mut bench = bench();
        let queue = bench.to_router.reserve_many(2).await.unwrap();
        let stuck = bench.ending_with(Ok(()));
        tokio::time::sleep(QUIET).await;
        bench.shutdown.send_replace(true);
        assert!(ends(stuck).await);
        drop(queue);
        assert!(ends(bench.ending_with(Err(anyhow!("late")))).await);
        assert!(!bench.withdraws("rip").await);
        assert_eq!(bench.failed(), []);
    }

    #[test]
    fn an_engine_withdraws_its_own_routes_only() {
        let protocols = [Protocol::Rip, Protocol::Ospf, Protocol::Isis, Protocol::Bgp];
        let others = [Protocol::Babel, Protocol::Connected, Protocol::Static];
        let prefixes: [Prefix; 2] = ["10.0.0.0/24", "2001:db8::/32"].map(|p| p.parse().unwrap());
        let mut full = Rib::new();
        for protocol in protocols.into_iter().chain(others) {
            for (prefix, table) in prefixes.into_iter().zip([wren_core::RT_TABLE_MAIN, 100]) {
                let route = Route::new(prefix, protocol, vec![NextHop::dev("eth0")], 1);
                full.update(route.with_table(table));
            }
        }
        let own = |engine| {
            let mut left = full.clone();
            withdraw_routes(engine, &mut left);
            // What is gone is what a second look cannot withdraw any more.
            let mut gone = Vec::new();
            for protocol in protocols.into_iter().chain(others) {
                for prefix in prefixes {
                    let is_it = |r: &Route| r.protocol == protocol && r.prefix == prefix;
                    let mut left = left.clone();
                    left.withdraw_where(|route| !is_it(route));
                    if left.is_empty() {
                        gone.push((protocol, prefix.is_ipv4()));
                    }
                }
            }
            gone
        };
        assert_eq!(own("rip"), [(Protocol::Rip, true)]);
        assert_eq!(own("ripng"), [(Protocol::Rip, false)]);
        assert_eq!(own("ospf"), [(Protocol::Ospf, true)]);
        assert_eq!(own("ospf3"), [(Protocol::Ospf, false)]);
        assert_eq!(
            own("isis"),
            [(Protocol::Isis, true), (Protocol::Isis, false)]
        );
        assert_eq!(
            own("babel"),
            [(Protocol::Babel, true), (Protocol::Babel, false)]
        );
        assert_eq!(own("bgp"), [(Protocol::Bgp, true), (Protocol::Bgp, false)]);
        for engine in ["vrrp", "spb", "igmp", "mld", "pim"] {
            assert_eq!(own(engine), []);
        }
    }

    /// Two engines on one interface, and one of them on another as well.
    #[test]
    fn a_network_stays_as_long_as_one_engine_is_attached() {
        let net = |net: &str| net.parse::<Prefix>().unwrap();
        let (both, one) = (net("10.0.0.0/24"), net("10.1.0.0/24"));
        let mut full = Rib::new();
        for (engine, prefix) in [("rip", both), ("isis", both), ("rip", one)] {
            let route = Route::new(prefix, Protocol::Connected, vec![NextHop::dev("eth0")], 0);
            full.update(route.with_source(connected_source(engine)));
        }
        let left = |rib: &Rib| rib.iter_best().map(|r| r.prefix).collect::<Vec<_>>();

        let mut rib = full.clone();
        withdraw_routes("rip", &mut rib);
        assert_eq!(left(&rib), [both]);
        withdraw_routes("ospf", &mut rib);
        assert_eq!(left(&rib), [both]);
        withdraw_routes("isis", &mut rib);
        assert_eq!(left(&rib), []);

        // RIP runs again, on one of them, and then in another table.
        let main = wren_core::RT_TABLE_MAIN;
        let mut rib = full.clone();
        assert!(keep_attached("rip", main, &[both, one].into(), &mut rib).is_empty());
        keep_attached("rip", main, &[both].into(), &mut rib);
        assert_eq!(left(&rib), [both]);
        withdraw_routes("isis", &mut rib);
        assert_eq!(left(&rib), [both]);
        keep_attached("rip", 100, &[both].into(), &mut rib);
        assert_eq!(left(&rib), []);
    }

    #[test]
    fn a_long_error_is_cut() {
        let failed = FailedEngines::from([("rip", "x".repeat(5000))]);
        let (state, detail) = add_to_status(&failed, "converged", None);
        assert_eq!(state, "degraded");
        assert!(detail.unwrap().len() < 200);
        let refused = Some("applied; 1 route pending".to_string());
        let (_, detail) = add_to_status(&failed, "degraded", refused.clone());
        assert!(detail
            .unwrap()
            .starts_with("applied; 1 route pending; rip stopped: x"));
        let (state, detail) = add_to_status(&failed, "pending", None);
        assert_eq!(state, "pending");
        assert!(detail.unwrap().starts_with("rip stopped: x"));
        assert_eq!(
            add_to_status(&failed, "rejected", refused.clone()),
            ("rejected", refused)
        );
    }
}
