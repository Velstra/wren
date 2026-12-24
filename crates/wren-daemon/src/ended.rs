//! What is left of a protocol engine when it ends.
//!
//! An engine that ends with an error, or that a reload removes, does not withdraw its
//! routes itself. The router does it as soon as it is told here, and shows the error as
//! long as the engine is down. An engine that a reload replaces hands its routes over to
//! its successor, and when the daemon stops all routes stay in the kernel.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{mpsc, watch};
use tokio::task::{JoinError, JoinHandle};
use tracing::{error, warn};
use wren_core::{FibChange, Protocol, Rib};

use crate::router::RouteUpdate;

/// One run of an engine, from its start to its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Run {
    /// The name of its section in the configuration.
    pub engine: &'static str,
    /// Tells it from the earlier runs of this engine.
    number: u64,
}

impl Run {
    pub fn new(engine: &'static str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Run {
            engine,
            number: NEXT.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Whether the routes of `protocol` to IPv4 or IPv6 prefixes come from this engine.
    /// There is only one of each, so all tables are its own. Connected routes do not
    /// count: several engines announce the same ones.
    fn announces(self, protocol: Protocol, is_ipv4: bool) -> bool {
        match self.engine {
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

    /// Withdraw the routes of this engine. Returns the prefixes with a new best route,
    /// or with none.
    pub fn withdraw_routes(self, rib: &mut Rib) -> Vec<FibChange> {
        rib.withdraw_where(|route| self.announces(route.protocol, route.prefix.is_ipv4()))
    }
}

/// How much of an error the status shows. A receipt has room for 4 KiB.
const MAX_SHOWN_ERROR: usize = 160;

/// The engines that ended with an error and were not started again, and their errors.
pub type FailedEngines = BTreeMap<Run, String>;

/// What brings an engine back. A reload does not start those that it cannot stop.
fn remedy(engine: &str) -> &'static str {
    match engine {
        "bgp" | "igmp" | "mld" | "pim" => "restart wren",
        _ => "reload or restart wren",
    }
}

/// What the reload status says about `failed`. The other engines and the static routes
/// follow the configuration, so the generation is `degraded`, unless it is worse.
pub fn add_to_status(
    failed: &FailedEngines,
    state: &'static str,
    detail: Option<String>,
) -> (&'static str, Option<String>) {
    if failed.is_empty() || state == "pending" {
        return (state, detail);
    }
    let engines = failed.iter().map(|(run, error)| {
        let error: String = error.chars().take(MAX_SHOWN_ERROR).collect();
        let engine = run.engine;
        format!("{engine} stopped: {error}; {}", remedy(engine))
    });
    let parts: Vec<_> = detail.into_iter().chain(engines).collect();
    ("degraded", Some(parts.join("; ")))
}

/// What the supervisor wants of a run, or what became of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// It goes on.
    Running,
    /// It ended with an error.
    Failed,
    /// It was told to stop. What becomes of its routes is decided next.
    Stopping,
    /// A successor runs, which takes over its routes.
    Replaced,
    /// Nothing takes its place.
    Removed,
}

/// Tells the router how engines end.
#[derive(Clone)]
pub struct Reporter {
    updates: mpsc::Sender<RouteUpdate>,
    shutdown: watch::Sender<bool>,
}

impl Reporter {
    pub fn new(updates: mpsc::Sender<RouteUpdate>, shutdown: watch::Sender<bool>) -> Self {
        Reporter { updates, shutdown }
    }

    /// Watch an engine that runs until the daemon stops.
    pub fn watch(
        &self,
        engine: &'static str,
        task: JoinHandle<anyhow::Result<()>>,
    ) -> JoinHandle<()> {
        self.watch_supervised(engine, task, watch::Sender::new(Fate::Running))
    }

    /// Watch an engine that a reload can stop. The returned task ends after the engine,
    /// or, if that failed, when nobody needs to know any more.
    pub fn watch_supervised(
        &self,
        engine: &'static str,
        task: JoinHandle<anyhow::Result<()>>,
        fate: watch::Sender<Fate>,
    ) -> JoinHandle<()> {
        let (reporter, run) = (self.clone(), Run::new(engine));
        tokio::spawn(async move {
            let error = failure(task.await);
            let mut shutdown = reporter.shutdown.subscribe();
            if let Some(error) = &error {
                if *shutdown.borrow() || *fate.borrow() != Fate::Running {
                    warn!(
                        protocol = engine,
                        error, "engine failed while it was stopping"
                    );
                } else {
                    let remedy = remedy(engine);
                    error!(protocol = engine, error, remedy, "engine stopped");
                }
            }
            tokio::select! {
                biased;
                // The routes stay in the kernel.
                _ = shutdown.wait_for(|stop| *stop) => {}
                () = reporter.report(run, error, fate) => {}
            }
        })
    }

    async fn report(&self, run: Run, error: Option<String>, fate: watch::Sender<Fate>) {
        let mut decision = fate.subscribe();
        // Everything the engine had to say is in the queue by now.
        let Ok(place) = self.updates.reserve().await else {
            return;
        };
        let failed = {
            // The supervisor starts no successor while this is borrowed, so the routes
            // of the successor come after the message.
            let Ok(fate) = decision.wait_for(|fate| *fate != Fate::Stopping).await else {
                return;
            };
            if *fate == Fate::Replaced {
                return;
            }
            let error = error.filter(|_| *fate == Fate::Running);
            let failed = error.is_some();
            place.send(RouteUpdate::Ended { run, error });
            failed
        };
        if !failed {
            return;
        }
        // A reload may have come in between.
        fate.send_if_modified(|fate| {
            let is_news = *fate == Fate::Running;
            if is_news {
                *fate = Fate::Failed;
            }
            is_news
        });
        let is_over = |fate: &Fate| matches!(fate, Fate::Replaced | Fate::Removed);
        if decision.wait_for(is_over).await.is_ok() {
            let _ = self.updates.send(RouteUpdate::Forget(run)).await;
        }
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
        Reporter::new(mpsc::channel(1).0, shutdown.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use std::time::Duration;
    use wren_core::{NextHop, Prefix, Route};

    const QUIET: Duration = Duration::from_millis(50);

    struct Bench {
        updates: mpsc::Receiver<RouteUpdate>,
        to_router: mpsc::Sender<RouteUpdate>,
        shutdown: watch::Sender<bool>,
        fate: watch::Sender<Fate>,
        reporter: Reporter,
    }

    fn bench() -> Bench {
        let (to_router, updates) = mpsc::channel(2);
        let shutdown = watch::Sender::new(false);
        Bench {
            updates,
            reporter: Reporter::new(to_router.clone(), shutdown.clone()),
            to_router,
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

        async fn next(&mut self) -> Option<RouteUpdate> {
            let next = tokio::time::timeout(QUIET, self.updates.recv()).await;
            next.ok().flatten()
        }
    }

    async fn ends(watcher: JoinHandle<()>) -> bool {
        tokio::time::timeout(QUIET, watcher).await.is_ok()
    }

    fn is_error(update: &Option<RouteUpdate>, text: &str) -> bool {
        matches!(update, Some(RouteUpdate::Ended { error: Some(error), .. }) if error == text)
    }

    fn is_withdrawal(update: &Option<RouteUpdate>) -> bool {
        matches!(update, Some(RouteUpdate::Ended { error: None, .. }))
    }

    #[tokio::test]
    async fn a_failure_is_reported_until_the_engine_is_replaced_or_removed() {
        for fate in [Fate::Replaced, Fate::Removed] {
            let mut bench = bench();
            let watcher = bench.ending_with(Err(anyhow!("no socket").context("eth0")));
            assert!(is_error(&bench.next().await, "eth0: no socket"));
            assert!(bench.next().await.is_none());
            assert_eq!(*bench.fate.borrow(), Fate::Failed);
            bench.fate.send_replace(Fate::Stopping);
            assert!(bench.next().await.is_none());
            bench.fate.send_replace(fate);
            assert!(matches!(bench.next().await, Some(RouteUpdate::Forget(_))));
            assert!(ends(watcher).await);
        }
    }

    #[tokio::test]
    async fn a_panic_is_a_failure() {
        let mut bench = bench();
        let task = tokio::spawn(async { panic!("index {}", 7) });
        bench.reporter.watch("bgp", task);
        assert!(is_error(&bench.next().await, "panicked: index 7"));
    }

    /// Whether it ended well does not matter then.
    #[tokio::test]
    async fn an_engine_that_was_told_to_stop_waits_for_the_decision() {
        for end in [Ok(()), Err(anyhow!("late"))] {
            let mut bench = bench();
            bench.fate.send_replace(Fate::Stopping);
            let watcher = bench.ending_with(end);
            assert!(bench.next().await.is_none());
            bench.fate.send_replace(Fate::Removed);
            assert!(is_withdrawal(&bench.next().await));
            assert!(ends(watcher).await);
        }
        let mut bench = bench();
        bench.fate.send_replace(Fate::Replaced);
        assert!(ends(bench.ending_with(Err(anyhow!("late")))).await);
        assert!(bench.next().await.is_none());
    }

    #[tokio::test]
    async fn an_engine_with_nothing_to_do_did_not_fail() {
        let mut bench = bench();
        assert!(ends(bench.ending_with(Ok(()))).await);
        assert!(is_withdrawal(&bench.next().await));
    }

    /// The routes stay when the daemon stops, and nothing waits for the router, which
    /// does not run any more then.
    #[tokio::test]
    async fn at_shutdown_nothing_is_withdrawn() {
        let mut bench = bench();
        let failed = bench.ending_with(Err(anyhow!("early")));
        assert!(is_error(&bench.next().await, "early"));
        let queue = bench.to_router.reserve_many(2).await.unwrap();
        let stuck = bench.ending_with(Ok(()));
        tokio::time::sleep(QUIET).await;
        bench.shutdown.send_replace(true);
        assert!(ends(failed).await);
        assert!(ends(stuck).await);
        drop(queue);
        assert!(ends(bench.ending_with(Ok(()))).await);
        assert!(bench.next().await.is_none());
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
            Run::new(engine).withdraw_routes(&mut left);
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

    #[test]
    fn a_long_error_is_cut() {
        let failed = FailedEngines::from([(Run::new("rip"), "x".repeat(5000))]);
        let (state, detail) = add_to_status(&failed, "converged", None);
        assert_eq!(state, "degraded");
        assert!(detail.unwrap().len() < 200);
        let refused = Some("applied; 1 route pending".to_string());
        let (_, detail) = add_to_status(&failed, "degraded", refused.clone());
        assert!(detail
            .unwrap()
            .starts_with("applied; 1 route pending; rip stopped: x"));
        assert_eq!(
            add_to_status(&failed, "pending", refused.clone()),
            ("pending", refused)
        );
    }
}
