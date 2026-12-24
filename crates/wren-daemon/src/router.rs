//! # The central router loop
//!
//! Wren's equivalent of FRR's *zebra*: a single owner of the [`Rib`] and the
//! forwarding plane. Protocol engines never touch the RIB directly — they run in
//! their own tasks and send [`RouteUpdate`]s down a channel, and this loop is the
//! only place that calls [`Rib::update`]/[`Rib::withdraw`] and drains the
//! resulting [`FibChange`]s into the [`Fib`]. That keeps best-path selection and
//! FIB programming single-threaded and serialized, however many protocols feed it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use wren_core::{FibChange, FibError, FibErrorKind, Prefix, Protocol, Rib, Route};
use wren_filter::{Decision, Filter};
use wren_netlink::KernelEvent;

use crate::ecmp::{self, installed_paths, Installed, PathStates};
use crate::ended::{self, FailedEngines};
use crate::fib::FibHandle;
use crate::fibwatch::{calls_for_pass, Throttle, Trigger};
use crate::monitor::{fanout, Feed, Subscriber};
use crate::redist::Relay;
use crate::refuse::Refusals;

/// How often the router compares the kernel with the RIB when nothing else asks for
/// it. A transient kernel error (ENOBUFS/EINTR — see the netlink backend's own bounded
/// retry) can still exhaust its retries and leave a best-path route out of the kernel
/// FIB; on each tick the router re-derives the desired state from the RIB and
/// re-applies it, so a dropped route self-heals within one interval instead of
/// lingering until its next independent change (review finding M8). This is the safety
/// net: a change the kernel announces is answered at once (see [`crate::fibwatch`]).
pub(crate) const FIB_RECONCILE_INTERVAL: Duration = Duration::from_secs(15);

/// Upper bound on how many queued protocol updates the router folds into the RIB
/// before it programs the forwarding plane. During a flap storm many updates for the
/// same prefixes pile up in the channel; draining them into the RIB first and then
/// writing only the *net* best-path change per prefix once collapses N blocking
/// netlink round-trips into one (review finding M7). The bound caps worst-case
/// latency: anything beyond it is programmed on the next loop iteration.
const MAX_COALESCE_BATCH: usize = 1024;

/// How many kernel events the router looks at together. A bound for a flood only; a
/// full update batch announces a few thousand.
const MAX_QUEUED_EVENTS: usize = 16 * MAX_COALESCE_BATCH;

/// Per-protocol import filters: applied to each route a protocol announces before
/// it enters the RIB. A protocol with no entry imports everything unchanged.
pub type ImportFilters = HashMap<Protocol, Filter>;

/// Exact post-export routes successfully installed before the router starts.
pub type ExportedRoutes = BTreeMap<(u32, Prefix), Route>;

/// Completion refers only to routing policy/static FIB reconciliation, not to
/// protocol adjacency establishment. A pending generation is never cancelled by
/// a control client's timeout or disconnection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadStatus {
    pub generation: u64,
    pub state: &'static str,
    pub pending_prefixes: usize,
    pub detail: Option<String>,
    /// The routes the kernel refused in the last completed reconciliation
    /// pass (retried on every reconcile tick). Empty when converged.
    pub failed_routes: Vec<FailedRoute>,
    /// Internal admission barrier; not part of the public receipt grammar.
    pub in_flight: bool,
    /// The engines that are configured but down. [`Self::shown`] adds them to `state` and
    /// `detail`, which describe the routes only.
    pub failed_engines: FailedEngines,
    /// The latest generation that the engines were told to follow. That comes after the
    /// router has adopted it.
    pub followed: u64,
    /// When engines were started for a reload the last time.
    pub started_at: Option<Instant>,
    /// The generation before this one, if it was done when this one was admitted: whoever
    /// waits for it may not have looked in time.
    pub previous: Option<Box<ReloadStatus>>,
}

/// A prefix the kernel FIB did not take in a completed reconciliation pass:
/// its install (or the removal of what replaced it) was refused, and the
/// readback confirmed the prefix is not in its desired state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailedRoute {
    pub table: u32,
    pub prefix: Prefix,
    /// Who the route belongs to: a refused `static` is the operator's own
    /// configuration not reaching the kernel; anything else was learned.
    pub protocol: Protocol,
}

/// How many refused routes a receipt names; the rest are counted. Keeps a
/// receipt well inside the control client's 4 KiB bound.
const MAX_REPORTED_FAILURES: usize = 16;

impl ReloadStatus {
    pub fn startup() -> Self {
        Self {
            generation: 0,
            state: "converged",
            pending_prefixes: 0,
            detail: None,
            failed_routes: Vec::new(),
            in_flight: false,
            failed_engines: FailedEngines::new(),
            followed: 0,
            started_at: None,
            previous: None,
        }
    }

    /// Admit the next generation.
    pub fn admit(&mut self, generation: u64, pending_prefixes: usize) {
        self.previous = self.is_done().then(|| {
            Box::new(ReloadStatus {
                previous: None,
                ..self.clone()
            })
        });
        self.generation = generation;
        self.state = "pending";
        self.pending_prefixes = pending_prefixes;
        self.detail = None;
        self.in_flight = true;
    }

    /// Whether everything that belongs to this generation has been applied, which only
    /// leaves out what is named.
    pub fn is_done(&self) -> bool {
        matches!(self.state, "converged" | "degraded") && self.followed == self.generation
    }

    /// The status of `generation`, unless that was replaced before it was done.
    pub fn of(&self, generation: u64) -> Option<Self> {
        if self.generation == generation {
            return Some(self.clone());
        }
        let previous = self.previous.as_ref();
        let done = previous.filter(|done| done.generation == generation)?;
        Some(Self {
            // Its engines run on.
            failed_engines: self.failed_engines.clone(),
            ..(**done).clone()
        })
    }

    /// State and detail as users see them.
    fn shown(&self) -> (&'static str, Option<String>) {
        let is_applied = matches!(self.state, "converged" | "degraded");
        // What failed before may be started right now.
        if is_applied && !self.is_done() {
            return ("pending", self.detail.clone());
        }
        ended::add_to_status(&self.failed_engines, self.state, self.detail.clone())
    }

    /// This generation after a pass. Routes the kernel refuses leave it `degraded`, which
    /// ends the reload; the status names them, static ones first. A static route that could
    /// not be written is a failure instead: a reload that waits goes on waiting.
    fn after(&self, failed: &BTreeSet<(u32, Prefix)>, pass: &Pass, statics: &Statics) -> Self {
        let pending = statics.missing(failed).len();
        let is_static = |route: &FailedRoute| route.protocol == Protocol::Static;
        let statics_first = |routes: &Vec<FailedRoute>| {
            let (mut first, others): (Vec<_>, Vec<_>) = routes.iter().partition(|r| is_static(r));
            first.extend(others);
            first
        };
        let (state, detail, failed_routes) = match pass {
            Pass::Converged => ("converged", None, Vec::new()),
            Pass::Unknown => (
                "pending",
                Some("forwarding-plane reconciliation incomplete; retry scheduled".into()),
                Vec::new(),
            ),
            Pass::Failed(routes) if self.state == "pending" => (
                "pending",
                Some("a static route could not be written; retry scheduled".into()),
                statics_first(routes),
            ),
            Pass::Refused(routes) | Pass::Failed(routes) => (
                "degraded",
                Some(match pending {
                    1 => "applied; 1 route pending".into(),
                    n => format!("applied; {n} routes pending"),
                }),
                statics_first(routes),
            ),
        };
        Self {
            state,
            pending_prefixes: pending,
            detail,
            failed_routes,
            in_flight: false,
            ..self.clone()
        }
    }

    /// Whether this generation's reconciliation has finished: `converged`, or
    /// `degraded` — everything is applied except for routes the kernel does not
    /// take (they stay queued for retry and are named in the receipt). Such a route
    /// must not hold a reload open: a peer that announces an impossible one could
    /// otherwise keep every commit from completing, and so could an unplugged uplink.
    #[cfg(test)]
    pub fn is_complete(&self) -> bool {
        matches!(self.state, "converged" | "degraded")
    }

    /// Whether the router follows this generation and knows what the kernel took of
    /// it, so that the protocols can follow it too.
    pub fn is_adopted(&self) -> bool {
        self.state != "pending" && !self.in_flight
    }

    pub fn render(&self) -> String {
        let (state, detail) = self.shown();
        let mut text = format!(
            "scope routing\ngeneration {}\nstate {state}\npending-prefixes {}\n",
            self.generation, self.pending_prefixes
        );
        if let Some(detail) = detail {
            // Fixed diagnostics and the errors of engines, never configuration contents.
            let _ = writeln!(text, "detail {}", detail.replace(['\n', '\r'], " "));
        }
        for failed in self.failed_routes.iter().take(MAX_REPORTED_FAILURES) {
            let _ = writeln!(
                text,
                "failed-route {} {} {}",
                failed.table,
                failed.prefix,
                failed.protocol.name()
            );
        }
        let omitted = self
            .failed_routes
            .len()
            .saturating_sub(MAX_REPORTED_FAILURES);
        if omitted > 0 {
            let _ = writeln!(text, "failed-routes-omitted {omitted}");
        }
        text
    }
}

/// The static routes by VRF table and prefix, before export policy.
#[derive(Debug, Default)]
struct Statics {
    /// Those of the running configuration.
    current: BTreeMap<(u32, Prefix), Route>,
    /// Those of `current` that the kernel refuses or was not asked about yet. They are not
    /// in the RIB, so that no protocol passes them on and a learned route can stand in.
    /// Every pass tries them.
    held_back: BTreeMap<(u32, Prefix), Route>,
}

impl Statics {
    fn at_startup(routes: &[Route]) -> Self {
        Self {
            current: by_key(routes.iter().cloned()),
            held_back: BTreeMap::new(),
        }
    }

    /// The prefixes the kernel lacks a route for: `failed` and those held back.
    fn missing(&self, failed: &BTreeSet<(u32, Prefix)>) -> BTreeSet<(u32, Prefix)> {
        failed
            .iter()
            .chain(self.held_back.keys())
            .copied()
            .collect()
    }

    /// Return the routes held back that the kernel takes by now to the RIB. This only
    /// asks: what is installed for their prefixes stays until the pass replaces it.
    async fn try_again(
        &mut self,
        rib: &mut Rib,
        fib: &FibHandle,
        export: impl Fn(&Route) -> Option<Route>,
        log: &mut PassLog,
        changes: &mut Changes,
    ) {
        let mut paths = PathStates::default();
        for (key, route) in std::mem::take(&mut self.held_back) {
            // Only the best route is installed, so only that one can be refused.
            let Some(change) = rib.update(route.clone()) else {
                continue;
            };
            let refusal = match export(&route) {
                Some(route) => ecmp::refusal(fib, &route, &mut paths).await,
                None => None,
            };
            if let Some(error) = refusal {
                log.refused("route installation pending", &route, &error);
                rib.withdraw(key.0, key.1, route.protocol, route.source);
                self.held_back.insert(key, route);
            } else {
                log.installed(&route);
                changes.insert(key, change);
            }
        }
    }

    /// Take the static routes that `pass` found refused, and of which the kernel has no
    /// path, out of the RIB. Returns the prefixes another route is best for now.
    fn hold_back(
        &mut self,
        rib: &mut Rib,
        pass: &Pass,
        exported: &ExportedRoutes,
        failed: &mut BTreeSet<(u32, Prefix)>,
        log: &PassLog,
        changes: &mut Changes,
    ) -> BTreeSet<(u32, Prefix)> {
        let Pass::Refused(routes) = pass else {
            return BTreeSet::new();
        };
        let mut replaced = BTreeSet::new();
        for refused in routes {
            let key = (refused.table, refused.prefix);
            // A route that is out of place without an error was changed by someone else
            // during the pass.
            let has_path = |route: &Route| route.protocol == Protocol::Static;
            if !log.errors.contains_key(&key) || exported.get(&key).is_some_and(has_path) {
                continue;
            }
            let best = rib.best_in(key.0, &key.1);
            let Some(route) = best.filter(|r| r.protocol == Protocol::Static).cloned() else {
                continue;
            };
            if let Some(change) = rib.withdraw(key.0, key.1, route.protocol, route.source) {
                if matches!(change, FibChange::Install(_)) {
                    replaced.insert(key);
                }
                changes.insert(key, change);
            }
            failed.remove(&key);
            self.held_back.insert(key, route);
        }
        replaced
    }

    /// `pass` with the routes held back among the refused ones.
    fn with_held_back(&self, pass: Pass, log: &PassLog) -> Pass {
        let mut routes = match pass {
            Pass::Unknown => return Pass::Unknown,
            Pass::Converged => Vec::new(),
            Pass::Refused(routes) | Pass::Failed(routes) => routes,
        };
        let is_held = |r: &FailedRoute| {
            r.protocol == Protocol::Static && self.held_back.contains_key(&(r.table, r.prefix))
        };
        routes.retain(|route| !is_held(route));
        routes.extend(self.held_back.values().map(|route| FailedRoute {
            table: route.table,
            prefix: route.prefix,
            protocol: route.protocol,
        }));
        routes.sort_by_key(|route| (route.table, route.prefix));
        let is_failure = |route: &FailedRoute| {
            let error = log.errors.get(&(route.table, route.prefix));
            route.protocol == Protocol::Static
                && error.is_some_and(|error| error.kind == FibErrorKind::Failed)
        };
        if routes.is_empty() {
            Pass::Converged
        } else if routes.iter().any(is_failure) {
            Pass::Failed(routes)
        } else {
            Pass::Refused(routes)
        }
    }
}

fn by_key(routes: impl IntoIterator<Item = Route>) -> BTreeMap<(u32, Prefix), Route> {
    let keyed = |route: Route| ((route.table, route.prefix), route);
    routes.into_iter().map(keyed).collect()
}

/// The last best-path change of each prefix.
type Changes = BTreeMap<(u32, Prefix), FibChange>;

/// One admitted generation: policy and statics must never arrive independently.
#[derive(Debug)]
pub struct RouterReload {
    pub generation: u64,
    pub statics: Vec<Route>,
    pub imports: ImportFilters,
    pub fib_export: Option<Filter>,
    pub vrf_exports: HashMap<u32, Filter>,
}

/// What startup left behind for the router loop to continue with.
#[derive(Debug, Default)]
pub struct StartupRoutes {
    /// The routes in the kernel.
    exported: ExportedRoutes,
    /// Those the kernel did not take, or not completely.
    failed: BTreeSet<(u32, Prefix)>,
    pass: Pass,
    log: PassLog,
    statics: Statics,
}

impl StartupRoutes {
    pub fn installed(&self) -> usize {
        self.exported.len()
    }

    pub fn pending(&self) -> usize {
        self.statics.missing(&self.failed).len()
    }

    /// The status of the configuration the daemon started with. There is no earlier one
    /// its routes could be compared with, so refused ones leave it `degraded`, and
    /// they do not make the first reload fail either.
    pub fn status(&self) -> ReloadStatus {
        ReloadStatus::startup().after(&self.failed, &self.pass, &self.statics)
    }
}

/// Seed admitted statics into the RIB, then program only its final best paths.
/// Export decisions never remove candidates from the RIB. The result is evidence of
/// successful writes, not a reconstruction from configured routes.
///
/// A route the kernel refuses is no error: its gateway may become reachable, or its
/// interface appear, long after the daemon started. An unknown forwarding plane is
/// one, and callers must propagate it before exposing a healthy daemon.
pub async fn seed_startup_routes(
    rib: &mut Rib,
    fib: &FibHandle,
    statics: &[Route],
    vrf_exports: &HashMap<u32, Filter>,
    fib_export: Option<&Filter>,
) -> anyhow::Result<StartupRoutes> {
    for route in statics {
        rib.update(route.clone());
    }
    let mut startup = StartupRoutes {
        statics: Statics::at_startup(statics),
        ..Default::default()
    };
    let StartupRoutes {
        exported,
        failed,
        pass,
        log,
        statics,
    } = &mut startup;
    *pass = reconcile_with_statics(
        rib,
        fib,
        vrf_exports,
        fib_export,
        exported,
        &mut Vec::new(),
        failed,
        Some(&BTreeSet::new()),
        &mut true,
        log,
        statics,
        // The protocols start with what is in the RIB then.
        &mut Changes::new(),
    )
    .await;
    let observed = fib
        .owned_routes()
        .await
        .map_err(|error| anyhow::anyhow!(error))?;
    // A route that has vanished since the pass is no reason to fail: the kernel has
    // announced its removal, and the router answers that with another pass.
    anyhow::ensure!(
        *pass != Pass::Unknown
            && observed.iter().all(|have| {
                exported
                    .get(&(have.table, have.prefix))
                    .is_some_and(|want| same_forwarding(want, have))
            }),
        "startup forwarding-plane readback does not match exported routes"
    );
    Ok(startup)
}

/// The first pause of [`start`]; each further one is twice as long.
const STARTUP_RETRY: Duration = Duration::from_millis(100);
const STARTUP_ATTEMPTS: usize = 5;

/// Bring the forwarding plane from whatever a previous instance left to the configured
/// routes: [`reconcile_startup`], then [`seed_startup_routes`].
///
/// Do not expose a healthy control socket while a previous instance's forwarding state
/// is unknown or still installed. A restart is also the management plane's rollback
/// boundary: warning and continuing here would falsely acknowledge restoration while
/// candidate-only routes remain live. So every exact owned identity is removed before
/// anything is installed: keeping routes by prefix could retain an old metric/protocol
/// sibling or an export-denied route. Unchanged owned routes briefly withdraw across a
/// restart; connected routes, and those of a protocol number that is not one of ours,
/// are never part of this.
///
/// The kernel's routes cannot be read while they change, and at boot they often do; or
/// someone adds one that looks like ours in between. Both steps are then repeated. An
/// error that lasts longer than about 1.5 s is final.
pub async fn start(
    rib: &mut Rib,
    fib: &FibHandle,
    statics: &[Route],
    vrf_exports: &HashMap<u32, Filter>,
    fib_export: Option<&Filter>,
) -> anyhow::Result<StartupRoutes> {
    let mut attempt = async || {
        reconcile_startup(fib).await?;
        seed_startup_routes(rib, fib, statics, vrf_exports, fib_export).await
    };
    let mut pause = STARTUP_RETRY;
    for _ in 1..STARTUP_ATTEMPTS {
        match attempt().await {
            Ok(startup) => return Ok(startup),
            Err(error) => warn!("startup routes not in place, trying again: {error:#}"),
        }
        tokio::time::sleep(pause).await;
        pause *= 2;
    }
    attempt().await
}

/// Connected routes belong to the kernel, and a RIB-only route (an imported
/// VPN-IPv4 route with no MPLS dataplane to carry it) is never programmed. Each
/// export boundary transforms an accepted route exactly once; rejection is not an
/// empty successful install.
fn export_route(route: &Route, filter: Option<&Filter>) -> Option<Route> {
    if route.protocol == Protocol::Connected || route.rib_only {
        return None;
    }
    match filter.map(|filter| filter.apply(route)) {
        Some(Decision::Reject) => None,
        Some(Decision::Accept(route)) => Some(route),
        None => Some(route.clone()),
    }
}

/// What of `route` belongs into the forwarding plane: after its VRF's export policy,
/// then the global one.
fn exported_form(
    route: &Route,
    vrf_exports: &HashMap<u32, Filter>,
    fib_export: Option<&Filter>,
) -> Option<Route> {
    export_route(route, vrf_exports.get(&route.table))
        .and_then(|route| export_route(&route, fib_export))
}

/// A route the router pushes *out* to a protocol engine for redistribution: the
/// engine re-originates it in its own protocol (e.g. a connected or static route
/// announced into BGP). The mirror image of [`RouteUpdate`], which flows *in*.
#[derive(Debug, Clone)]
pub enum Redistribution {
    /// Redistribute this RIB best-path route (re-originate it).
    Announce(Route),
    /// Stop redistributing this prefix (withdraw any prior origination).
    Withdraw(Prefix),
}

/// A protocol engine that wants RIB best-path routes pushed to it for
/// redistribution. The router consults each target on every best-path change and,
/// for routes whose origin protocol is in `sources` (never the target's own
/// protocol — that would loop), runs them through `filter` and sends the result
/// down `tx`.
#[derive(Clone)]
pub struct RedistTarget {
    /// The consuming protocol — excluded from its own `sources` to avoid a loop.
    pub protocol: Protocol,
    /// The origin protocols whose routes this target redistributes.
    pub sources: HashSet<Protocol>,
    /// An optional export filter applied to each redistributed route (reusing the
    /// same `wren-filter` engine as import/kernel-export).
    pub filter: Option<Filter>,
    /// The kernel table the consuming instance runs in. It hears of the routes of
    /// this table only; a change in another table is not even a withdrawal, as the
    /// same prefix may exist in both.
    pub table: u32,
    /// The channel to the consuming protocol's task.
    pub tx: mpsc::Sender<Redistribution>,
}

/// The redistribution targets the router fans best-path changes out to, keyed by the
/// consuming engine (`"ospf"`, `"ripng"`, `"bgp"`, …). It lives in a `watch` channel:
/// an engine generation registers its target when it starts and removes it when it is
/// stopped (see `reload::publish_keyed`), and the router follows every change — a
/// target that appears (or is replaced by a new generation's channel) is seeded with
/// the RIB's current eligible best routes; a removed one is no longer sent anything.
pub type RedistTargets = BTreeMap<&'static str, RedistTarget>;

/// A best-path change the router fans out to its redistribution targets, derived
/// from the [`FibChange`] the RIB produced (independently of the kernel export
/// filter — redistribution gates protocol origination, not the FIB).
enum RedistEvent {
    /// `prefix`'s best path appeared or changed to this route.
    Changed(Route),
    /// `prefix`'s best path in `table` disappeared.
    Gone {
        /// The VRF (kernel table) the prefix was in.
        table: u32,
        /// The destination whose best path is gone.
        prefix: Prefix,
    },
}

impl RedistEvent {
    /// The kernel table the change happened in.
    fn table(&self) -> u32 {
        match self {
            RedistEvent::Changed(route) => route.table,
            RedistEvent::Gone { table, .. } => *table,
        }
    }
}

/// A route change announced by a protocol engine for the router to reconcile.
#[derive(Debug)]
pub enum RouteUpdate {
    /// A protocol's best route to a prefix appeared or changed — offer it to the
    /// RIB as a candidate (replacing any prior route with the same
    /// `(protocol, source)`).
    Announce(Route),
    /// A protocol withdrew its route to a prefix — remove that candidate.
    Withdraw {
        /// The VRF (kernel table) the route was in — [`wren_core::RT_TABLE_MAIN`] for
        /// a protocol in the default VRF.
        table: u32,
        /// The destination whose route is gone.
        prefix: Prefix,
        /// The protocol that owned it.
        protocol: Protocol,
        /// The source discriminator within that protocol.
        source: u64,
    },
    /// An engine has just announced these networks as [`Protocol::Connected`], and there are
    /// no others: withdraw those of its predecessor. Sent once by each run.
    #[cfg_attr(not(feature = "_connected"), allow(dead_code))]
    Attached {
        engine: &'static str,
        table: u32,
        networks: BTreeSet<Prefix>,
    },
    /// The engine with this name ended and nothing takes its place: withdraw its routes.
    Ended(&'static str),
}

/// A read-only question for the router about its current state, posed over the
/// control socket and answered from the RIB the router owns — so operational
/// `show` commands never need shared access to the RIB.
#[derive(Debug)]
pub enum Query {
    /// Show the best routes, optionally filtered to one protocol.
    Routes {
        /// Restrict to this protocol, or `None` for every route.
        protocol: Option<Protocol>,
    },
    /// Render the RIB's Prometheus metrics (`show metrics`): best-route counts by
    /// origin protocol.
    Metrics,
    /// List the configured VRFs and the number of best routes in each (`show vrf`).
    Vrfs,
}

/// A configured VRF, as the router needs it to answer `show vrf`: its name, kernel
/// routing table and (optional) Route Distinguisher identity.
#[derive(Debug, Clone)]
pub struct VrfInfo {
    /// The VRF's name.
    pub name: String,
    /// Its kernel routing table.
    pub table: u32,
    /// Its Route Distinguisher, rendered (RFC 4364), if configured.
    pub rd: Option<String>,
}

/// A [`Query`] paired with the channel to deliver its rendered answer on.
pub type QueryRequest = crate::query::QueryRequest<Query>;

/// A change to the routes Wren is forwarding, streamed to a route-export
/// subscriber over the control socket (`wren monitor routes`). The stream mirrors
/// the FIB: a subscriber sees exactly the best-path routes the router programs
/// into the forwarding plane — first a snapshot of every current route (one
/// [`Update`](RouteEvent::Update) each, terminated by
/// [`EndOfDump`](RouteEvent::EndOfDump)), then live
/// [`Update`](RouteEvent::Update)/[`Withdraw`](RouteEvent::Withdraw) events as the
/// RIB changes. This is the model an external forwarding plane (e.g. the Velstra
/// eBPF datapath) consumes to mirror Wren's routing decisions — Wren's equivalent
/// of FRR zebra's Forwarding Plane Manager (FPM).
#[derive(Debug, Clone)]
pub enum RouteEvent {
    /// A best-path route appeared or changed — forward to this destination.
    Update(Route),
    /// A route was withdrawn — stop forwarding this `(table, prefix)`.
    Withdraw {
        /// The VRF (kernel table) the route was in.
        table: u32,
        /// The destination whose route is gone.
        prefix: Prefix,
    },
    /// Marks the end of the initial snapshot: every route that existed when the
    /// subscription opened has now been sent; subsequent events are live.
    EndOfDump,
}

/// A request to subscribe to the route-export stream, carrying the channel the
/// router pushes [`RouteEvent`]s down. The router replays the current forwarding
/// table as [`Update`](RouteEvent::Update)s followed by an
/// [`EndOfDump`](RouteEvent::EndOfDump), then delivers live changes until the
/// subscriber disconnects or falls behind (see [`crate::monitor`]).
#[derive(Debug)]
pub struct RouteSubscribe {
    /// Where to deliver the snapshot and subsequent live events. The snapshot is
    /// delivered with backpressure by the subscriber's own task (so it is never
    /// truncated, and the router never waits for it); a subscriber that falls
    /// [`SUBSCRIBER_CAP`] live events behind is sent [`Feed::FellBehind`] and
    /// dropped (it can reconnect and re-snapshot).
    pub events: mpsc::Sender<Feed<RouteEvent>>,
}

/// How many live route-export events may wait for one subscriber. Bounds the memory
/// a single slow/stuck `monitor routes` client can cause the router to hold.
pub(crate) const SUBSCRIBER_CAP: usize = 1024;

/// Run the router until the update channel closes (every sender dropped).
///
/// Borrows the `rib` and `fib` so the caller can keep them (e.g. to race this
/// against a shutdown signal in `tokio::select!`). Besides protocol `updates`, the
/// loop also answers read-only `queries` from the control socket out of the RIB it
/// owns — keeping best-path, FIB programming and `show` all single-threaded.
/// `kernel_events` says what changed in the kernel; the router answers what may have
/// cost or enabled a route with a reconciliation pass. A closed channel leaves only
/// the periodic pass.
#[allow(clippy::too_many_arguments)] // the router wires together every cross-cutting input
pub async fn run(
    rib: &mut Rib,
    fib: &FibHandle,
    mut updates: mpsc::Receiver<RouteUpdate>,
    imports: &ImportFilters,
    fib_export: Option<&Filter>,
    mut redist: watch::Receiver<RedistTargets>,
    vrfs: &[VrfInfo],
    mut queries: mpsc::Receiver<QueryRequest>,
    mut subscribes: mpsc::Receiver<RouteSubscribe>,
    startup: StartupRoutes,
    mut reloads: mpsc::Receiver<RouterReload>,
    status: watch::Sender<ReloadStatus>,
    vrf_exports: &HashMap<u32, Filter>,
    mut kernel_events: mpsc::Receiver<Vec<KernelEvent>>,
) {
    // Policy and admitted statics change together in the reload arm.
    let mut imports = imports.clone();
    let mut fib_export = fib_export.cloned();
    let mut vrf_exports = vrf_exports.clone();
    let mut generation = 0;
    // `failed`: prefixes the kernel does not have as wanted, retried by every pass
    // until it does (review finding M8). Startup may leave some.
    let StartupRoutes {
        mut exported,
        mut failed,
        mut log,
        mut statics,
        ..
    } = startup;
    let mut managed: BTreeSet<(u32, Prefix)> = exported.keys().chain(&failed).copied().collect();
    // Open route-export subscriptions (`wren monitor routes`); each receives live
    // RouteEvents. Closed ones are pruned lazily on the next fan-out.
    let mut subscribers: Vec<Subscriber<RouteEvent>> = Vec::new();
    let mut monitor_valid = true;
    // Periodic FIB reconciliation. The first `tick()` completes immediately, so
    // consume it up front — there is nothing to reconcile before the loop runs.
    let mut reconcile = tokio::time::interval(FIB_RECONCILE_INTERVAL);
    reconcile.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    reconcile.tick().await;
    let mut trigger = Trigger::new(Instant::now());
    let mut refusals = Refusals::default();
    // The redistribution targets registered so far. Routes seeded into the RIB before
    // the loop runs (the static routes, installed directly in `main`) never pass
    // through the fan-out, so every target starts with the current best routes.
    let mut targets = Redistributor::default();
    targets.follow(redist.borrow_and_update().clone(), rib);
    loop {
        tokio::select! {
            update = updates.recv(), if status.borrow().generation == generation => match update {
                Some(first) => {
                    // Coalesce a burst: fold this update and every other one already
                    // waiting in the channel into the RIB, keeping only the net
                    // best-path change per prefix (last write wins — each RIB change
                    // carries the absolute new best, so the last one is the desired
                    // state). Then program the forwarding plane once per prefix. In
                    // steady state `try_recv` returns empty immediately, so a lone
                    // update behaves exactly as before with no added latency.
                    let mut coalesced = Changes::new();
                    fold(rib, first, &imports, &mut refusals, &mut coalesced);
                    let mut drained = 0;
                    while drained < MAX_COALESCE_BATCH {
                        match updates.try_recv() {
                            Ok(u) => {
                                drained += 1;
                                fold(rib, u, &imports, &mut refusals, &mut coalesced);
                            }
                            Err(_) => break, // channel empty (or closed — recv() catches close)
                        }
                    }
                    if coalesced.is_empty() { continue; }
                    begin_attempt(&status, generation);
                    managed.extend(coalesced.keys().copied());
                    let pass = reconcile_with_statics(rib, fib, &vrf_exports, fib_export.as_ref(),
                        &mut exported, &mut subscribers, &mut failed, None, &mut monitor_valid,
                        &mut log, &mut statics, &mut coalesced).await;
                    for change in coalesced.values() {
                        targets.redistribute(&redist_event(change));
                    }
                    publish_completion(&status, generation, &failed, &pass, &statics);
                    trigger.finish(Instant::now(), log.settled(&pass));
                    managed.retain(|key| failed.contains(key) || exported.contains_key(key));
                    let_a_reload_in().await;
                }
                None => break, // every protocol sender dropped — shut the router down
            },
            Some(req) = queries.recv() => {
                let _ = req.respond.send(answer_query(rib, &statics, vrfs, &req.query, |route| {
                    let key = (route.table, route.prefix);
                    if !failed.contains(&key) && statics.held_back.get(&key) != Some(route) {
                        return None;
                    }
                    let want = exported_form(route, &vrf_exports, fib_export.as_ref())?;
                    let missing = missing_from_kernel(&want, exported.get(&key))?;
                    Some(match log.errors.get(&key) {
                        Some(error) => format!("{missing} ({})", error.message),
                        None => missing,
                    })
                }));
            }
            Ok(()) = redist.changed() => {
                let next = redist.borrow_and_update().clone();
                targets.follow(next, rib);
            }
            Some(sub) = subscribes.recv() => {
                if monitor_valid {
                    subscribe_routes(&exported, &mut subscribers, sub);
                }
                // Unknown or ambiguous FIB state: drop without EndOfDump. A
                // reconnect must not mistake uncertainty for a clean empty FIB.
            }
            Some(reload) = reloads.recv() => {
                // Stage all RIB changes before adopting the generation. Learned
                // candidates remain intact; admission already rejected import
                // changes which would require replaying their raw inputs.
                let mut staged = rib.clone();
                let next = by_key(reload.statics);
                managed.extend(statics.current.keys().copied());
                managed.extend(next.keys().copied());
                let mut changes = Changes::new();
                for (key, old) in &statics.current {
                    if next.get(key) != Some(old) {
                        statics.held_back.remove(key);
                        if let Some(change) = staged.withdraw(key.0, key.1, Protocol::Static, old.source) {
                            changes.insert(*key, change);
                        }
                    }
                }
                for (key, route) in &next {
                    // The pass asks the kernel first, so that a learned route keeps
                    // its place if this one is refused.
                    if statics.current.get(key) != Some(route) {
                        statics.held_back.insert(*key, route.clone());
                    }
                }
                *rib = staged;
                statics.current = next;
                imports = reload.imports;
                fib_export = reload.fib_export;
                vrf_exports = reload.vrf_exports;
                generation = reload.generation;
                let pass = reconcile_with_statics(rib, fib, &vrf_exports, fib_export.as_ref(),
                    &mut exported, &mut subscribers, &mut failed, Some(&managed), &mut monitor_valid,
                    &mut log, &mut statics, &mut changes).await;
                for change in changes.values() {
                    targets.redistribute(&redist_event(change));
                }
                publish_completion(&status, generation, &failed, &pass, &statics);
                trigger.finish(Instant::now(), log.settled(&pass));
                managed.retain(|key| failed.contains(key) || exported.contains_key(key));
                let_a_reload_in().await;
            }
            Some(mut events) = kernel_events.recv() => {
                // Take everything queued: a bulk update announces more routes per
                // iteration than one batch holds, and falling behind loses events.
                while events.len() < MAX_QUEUED_EVENTS {
                    match kernel_events.try_recv() {
                        Ok(more) => events.extend(more),
                        Err(_) => break,
                    }
                }
                if events.contains(&KernelEvent::Lost) {
                    debug!("kernel notifications lost");
                }
                let partly_installed = |key: &(u32, Prefix)| {
                    let want = rib
                        .best_in(key.0, &key.1)
                        .and_then(|route| exported_form(route, &vrf_exports, fib_export.as_ref()));
                    want.zip(exported.get(key))
                        .is_some_and(|(want, have)| installed_paths(&want, have).is_some())
                };
                if calls_for_pass(&events, &exported, &statics.missing(&failed), partly_installed) {
                    trigger.request(Instant::now());
                }
            }
            _ = next_pass(&mut reconcile, trigger.due()), if status.borrow().generation == generation => {
                let requested = trigger.start(Instant::now());
                debug!(requested, "forwarding-plane pass");
                begin_attempt(&status, generation);
                let mut changes = Changes::new();
                let pass = reconcile_with_statics(rib, fib, &vrf_exports, fib_export.as_ref(),
                    &mut exported, &mut subscribers, &mut failed, Some(&managed), &mut monitor_valid,
                    &mut log, &mut statics, &mut changes).await;
                for change in changes.values() {
                    targets.redistribute(&redist_event(change));
                }
                publish_completion(&status, generation, &failed, &pass, &statics);
                trigger.finish(Instant::now(), log.settled(&pass));
                managed.retain(|key| failed.contains(key) || exported.contains_key(key));
                let_a_reload_in().await;
            }
        }
    }
}

/// Wait for the periodic tick or for `due`, whichever comes first.
async fn next_pass(tick: &mut tokio::time::Interval, due: Option<Instant>) {
    let Some(due) = due else {
        tick.tick().await;
        return;
    };
    tokio::select! {
        _ = tick.tick() => {}
        _ = tokio::time::sleep_until(due) => {}
    }
}

/// What went wrong in a pass, and what is logged about it. Passes run as often as the
/// kernel changes, and a route it refuses is refused by each of them, so the log is
/// kept in proportion.
#[derive(Debug, Default)]
struct PassLog {
    /// The routes whose writes failed in this pass, and how.
    errors: BTreeMap<(u32, Prefix), FibError>,
    refused: Throttle<(u32, Prefix)>,
    restored: Throttle<(u32, Prefix)>,
    problems: Throttle<&'static str>,
}

impl PassLog {
    fn begin(&mut self) {
        let now = Instant::now();
        self.errors.clear();
        self.refused.begin(now);
        self.restored.begin(now);
        self.problems.begin(now);
    }

    /// The pass itself could not be completed.
    fn problem(&mut self, what: &'static str, error: &wren_core::FibError) {
        if self.problems.admit(what, Instant::now()) {
            warn!(%error, "{what}");
        } else {
            debug!(%error, "{what}");
        }
    }

    /// The kernel refused to install or remove one route.
    fn refused(&mut self, what: &'static str, route: &Route, error: &wren_core::FibError) {
        let (table, prefix) = (route.table, route.prefix);
        self.errors.insert((table, prefix), error.clone());
        if self.refused.admit((table, prefix), Instant::now()) {
            warn!(%error, %prefix, table, "{what}");
        } else {
            debug!(%error, %prefix, table, "{what}");
        }
    }

    fn installed(&mut self, route: &Route) {
        let key = (route.table, route.prefix);
        if self.refused.mentioned(&key) && self.restored.admit(key, Instant::now()) {
            info!(prefix = %route.prefix, table = route.table, "pending route installed");
        }
    }

    fn end(&self) {
        let more = self.refused.withheld();
        if more > 0 {
            warn!(more, "further route changes pending");
        }
        let more = self.restored.withheld();
        if more > 0 {
            info!(more, "further pending routes installed");
        }
    }

    /// Whether the kernel turned down what is wanted for `key`, so that asking again
    /// is of no use until something changes. A route that is out of place without an
    /// error was changed by someone else during the pass.
    fn turned_down(&self, key: &(u32, Prefix)) -> bool {
        let error = self.errors.get(key);
        error.is_some_and(|error| error.kind != FibErrorKind::Failed)
    }

    /// Whether the pass leaves nothing to look at again soon.
    fn settled(&self, pass: &Pass) -> bool {
        match pass {
            Pass::Converged => true,
            Pass::Unknown => false,
            Pass::Refused(routes) | Pass::Failed(routes) => routes
                .iter()
                .all(|route| self.turned_down(&(route.table, route.prefix))),
        }
    }
}

/// What one reconciliation pass established about the forwarding plane.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Pass {
    /// Every selected prefix is in its desired state.
    #[default]
    Converged,
    /// The pass completed — every write was followed by a readback — and the
    /// kernel did not take these routes. They stay in the failed set.
    Refused(Vec<FailedRoute>),
    /// The same, but a static route is missing for a reason other than its gateway or
    /// link: the kernel had no memory, or the daemon lacks a permission.
    Failed(Vec<FailedRoute>),
    /// An inventory or readback failed, or a write failed in a way the
    /// readback did not settle: the state of the selected prefixes is unknown.
    Unknown,
}

#[cfg(test)]
impl Pass {
    fn converged(&self) -> bool {
        *self == Pass::Converged
    }
}

/// No reload is admitted during a pass, and with enough updates one pass follows another at
/// once. The daemon runs the router and admits reloads in the same task, so it sees the end
/// of a pass only if the router pauses there. The engines follow a reload then, too.
async fn let_a_reload_in() {
    tokio::task::yield_now().await;
}

fn begin_attempt(status: &watch::Sender<ReloadStatus>, generation: u64) {
    status.send_modify(|current| {
        if current.generation == generation {
            current.in_flight = true;
        }
    });
}

/// Publish what a pass established (see [`ReloadStatus::after`]).
fn publish_completion(
    status: &watch::Sender<ReloadStatus>,
    generation: u64,
    failed: &BTreeSet<(u32, Prefix)>,
    pass: &Pass,
    statics: &Statics,
) {
    status.send_modify(|current| {
        // An older in-flight generation must not overwrite a newer admission.
        if current.generation == generation {
            *current = current.after(failed, pass, statics);
        }
    });
}

/// Kernel dumps canonicalize inferred interface, IPv6 metric and single-path weight. Do not
/// compare RIB-only source/distance fields which the kernel cannot represent.
fn same_forwarding(want: &Route, have: &Route) -> bool {
    wren_netlink::same_kernel_route(want, have)
}

/// What to say about a route the last pass could not install as wanted, given what the
/// kernel has for its prefix: `pending`, or how many of its paths are `installed`.
fn missing_from_kernel(want: &Route, have: Option<&Route>) -> Option<String> {
    if have.is_some_and(|have| same_forwarding(want, have)) {
        return None;
    }
    Some(match have.and_then(|have| installed_paths(want, have)) {
        Some(paths) => format!("installed {}/{}", paths.len(), want.nexthops.len()),
        None => "pending".into(),
    })
}

fn inventory_index(observed: &[Route]) -> BTreeMap<(u32, Prefix), Vec<&Route>> {
    let mut index = BTreeMap::<_, Vec<_>>::new();
    for route in observed {
        index
            .entry((route.table, route.prefix))
            .or_default()
            .push(route);
    }
    index
}

fn observed_exports(
    desired: &ExportedRoutes,
    observed: &[Route],
    keys: &BTreeSet<(u32, Prefix)>,
    exported: &mut ExportedRoutes,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
) -> bool {
    let mut confirmed = ExportedRoutes::new();
    let index = inventory_index(observed);
    for key in keys {
        if let Some(routes) = index.get(key) {
            if routes.len() != 1 {
                // This wire protocol has one route per prefix. Do not present
                // an arbitrary sibling as the complete forwarding inventory.
                subscribers.clear();
                return false;
            }
            let observed = routes[0];
            let route = desired
                .get(key)
                .filter(|want| same_forwarding(want, observed))
                .or_else(|| {
                    exported
                        .get(key)
                        .filter(|old| same_forwarding(old, observed))
                })
                .unwrap_or(observed);
            confirmed.insert(*key, route.clone());
        }
    }
    for key in keys.iter().filter(|key| !confirmed.contains_key(key)) {
        if exported.remove(key).is_some() {
            let (table, prefix) = *key;
            fanout(subscribers, RouteEvent::Withdraw { table, prefix });
        }
    }
    for (key, route) in confirmed {
        if exported.get(&key) != Some(&route) {
            fanout(subscribers, RouteEvent::Update(route.clone()));
            exported.insert(key, route);
        }
    }
    true
}

/// One pass, over every route and the `managed` prefixes, or without these over the
/// prefixes in `changes` and those in `failed`. The static routes held back take part (see
/// [`Statics::held_back`]). What that changes in the RIB is added to `changes`.
#[allow(clippy::too_many_arguments)]
async fn reconcile_with_statics(
    rib: &mut Rib,
    fib: &FibHandle,
    vrf_exports: &HashMap<u32, Filter>,
    fib_export: Option<&Filter>,
    exported: &mut ExportedRoutes,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
    managed: Option<&BTreeSet<(u32, Prefix)>>,
    monitor_valid: &mut bool,
    log: &mut PassLog,
    statics: &mut Statics,
    changes: &mut Changes,
) -> Pass {
    let export = |route: &Route| exported_form(route, vrf_exports, fib_export);
    let desired = |rib: &Rib, keys: &BTreeSet<(u32, Prefix)>| -> ExportedRoutes {
        let best = keys.iter().filter_map(|key| rib.best_in(key.0, &key.1));
        best.filter_map(export)
            .map(|route| ((route.table, route.prefix), route))
            .collect()
    };
    log.begin();
    statics.try_again(rib, fib, export, log, changes).await;
    let mut pass = if let Some(managed) = managed {
        reconcile_desired_checked(
            rib,
            fib,
            vrf_exports,
            fib_export,
            exported,
            subscribers,
            failed,
            managed,
            monitor_valid,
            log,
        )
        .await
    } else {
        let keys = changes.keys().chain(failed.iter()).copied().collect();
        let desired = desired(rib, &keys);
        reconcile_selected(
            &desired,
            fib,
            exported,
            subscribers,
            failed,
            &keys,
            monitor_valid,
            log,
        )
        .await
    };
    let mut keys = statics.hold_back(rib, &pass, exported, failed, log, changes);
    if !keys.is_empty() {
        // Install what stands in for them. A pass judges all that has failed.
        keys.extend(failed.iter().copied());
        let desired = desired(rib, &keys);
        pass = reconcile_selected(
            &desired,
            fib,
            exported,
            subscribers,
            failed,
            &keys,
            monitor_valid,
            log,
        )
        .await;
    }
    log.end();
    statics.with_held_back(pass, log)
}

/// Reconcile against actual owned identities, not the success cache. An install
/// may have reached the kernel even when its ACK failed. All withdrawals and a
/// complete readback precede expansions; no prefix-wide deletes are used. A route
/// that only changes is not withdrawn: see [`reconcile_selected`].
#[allow(clippy::too_many_arguments)]
async fn reconcile_desired_checked(
    rib: &Rib,
    fib: &FibHandle,
    vrf_exports: &HashMap<u32, Filter>,
    fib_export: Option<&Filter>,
    exported: &mut ExportedRoutes,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
    managed: &BTreeSet<(u32, Prefix)>,
    monitor_valid: &mut bool,
    log: &mut PassLog,
) -> Pass {
    let desired: ExportedRoutes = rib
        .iter_best()
        .filter_map(|route| {
            exported_form(route, vrf_exports, fib_export)
                .map(|route| ((route.table, route.prefix), route))
        })
        .collect();
    let keys: BTreeSet<_> = managed
        .iter()
        .chain(desired.keys())
        .chain(exported.keys())
        .chain(failed.iter())
        .copied()
        .chain(rib.iter_best().map(|route| (route.table, route.prefix)))
        .collect();
    reconcile_selected(
        &desired,
        fib,
        exported,
        subscribers,
        failed,
        &keys,
        monitor_valid,
        log,
    )
    .await
}

/// Remove each of `routes`, and only it. Whether all of the requests succeeded.
async fn remove_exactly(fib: &FibHandle, routes: Vec<&Route>, log: &mut PassLog) -> bool {
    let mut succeeded = true;
    for route in routes {
        if let Err(error) = fib.remove_owned(route.clone()).await {
            succeeded = false;
            log.refused("exact route withdrawal pending", route, &error);
        }
    }
    succeeded
}

/// Three steps, each judged by what the kernel says it holds afterwards:
///
/// 1. Withdraw the prefixes that are to have no route. Nothing is installed before
///    all of them are gone.
/// 2. Install what is missing or different. The kernel replaces a route of the same
///    metric in one step, so a prefix whose gateway changes always has a route.
/// 3. Remove what the new routes did not replace: those with another metric, and
///    those whose successor was refused. If a route was taken but reads back in a form
///    that is not recognised, it stays, and the prefix counts as failed.
#[allow(clippy::too_many_arguments)]
async fn reconcile_selected(
    desired: &ExportedRoutes,
    fib: &FibHandle,
    exported: &mut ExportedRoutes,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
    keys: &BTreeSet<(u32, Prefix)>,
    monitor_valid: &mut bool,
    log: &mut PassLog,
) -> Pass {
    *monitor_valid = false;
    failed.extend(keys.iter().copied());
    let obsolete = |have: &Route| {
        let key = (have.table, have.prefix);
        keys.contains(&key)
            // Fewer paths than wanted are extended, not withdrawn.
            && !desired.get(&key).is_some_and(|want| {
                same_forwarding(want, have) || installed_paths(want, have).is_some()
            })
    };
    let observed = match fib.owned_routes().await {
        Ok(routes) => routes,
        Err(error) => {
            subscribers.clear();
            log.problem("routing reconciliation inventory failed", &error);
            return Pass::Unknown;
        }
    };
    let withdrawn = |have: &&Route| {
        let key = (have.table, have.prefix);
        keys.contains(&key) && !desired.contains_key(&key)
    };
    let withdrawals: Vec<_> = observed.iter().filter(withdrawn).collect();
    let after_withdrawals = if withdrawals.is_empty() {
        observed
    } else {
        let succeeded = remove_exactly(fib, withdrawals, log).await;
        let left = match fib.owned_routes().await {
            Ok(routes) => routes,
            Err(error) => {
                subscribers.clear();
                log.problem("route withdrawal readback failed", &error);
                return Pass::Unknown;
            }
        };
        if !succeeded || left.iter().any(|have| withdrawn(&have)) {
            *monitor_valid = observed_exports(desired, &left, keys, exported, subscribers);
            return Pass::Unknown;
        }
        left
    };
    let mut writes_ok = true;
    let index = inventory_index(&after_withdrawals);
    let mut installed = false;
    let mut taken = BTreeSet::new();
    let mut paths = PathStates::default();
    for (key, route) in desired {
        if !index
            .get(key)
            .is_some_and(|routes| routes.iter().any(|have| same_forwarding(route, have)))
        {
            installed = true;
            let have = index.get(key).and_then(|routes| {
                let is_part = |have: &&&Route| installed_paths(route, have).is_some();
                routes.iter().find(is_part).copied()
            });
            let (what, error) = match ecmp::install(fib, route, have, &mut paths).await {
                Installed::All => {
                    taken.insert(*key);
                    log.installed(route);
                    continue;
                }
                Installed::Partly(error) => ("route installed without all of its paths", error),
                Installed::Unchanged(error) => ("route installation pending", error),
            };
            writes_ok = false;
            log.refused(what, route, &error);
        }
    }
    let after_installs = if installed {
        match fib.owned_routes().await {
            Ok(routes) => routes,
            Err(error) => {
                subscribers.clear();
                log.problem("route installation readback failed", &error);
                return Pass::Unknown;
            }
        }
    } else {
        after_withdrawals
    };
    let index = inventory_index(&after_installs);
    let unrecognised = |have: &Route| {
        let key = (have.table, have.prefix);
        let Some(want) = desired.get(&key).filter(|_| taken.contains(&key)) else {
            return false;
        };
        let default = want.metric == 0 && want.prefix.addr().is_ipv6() && have.metric == 1024;
        (have.metric == want.metric || default)
            && !index[&key].iter().any(|have| same_forwarding(want, have))
    };
    let leftovers: Vec<_> = after_installs
        .iter()
        .filter(|have| obsolete(have) && !unrecognised(have))
        .collect();
    let final_routes = if leftovers.is_empty() {
        after_installs
    } else {
        writes_ok &= remove_exactly(fib, leftovers, log).await;
        match fib.owned_routes().await {
            Ok(routes) => routes,
            Err(error) => {
                subscribers.clear();
                log.problem("replaced route readback failed", &error);
                return Pass::Unknown;
            }
        }
    };
    *monitor_valid = observed_exports(desired, &final_routes, keys, exported, subscribers);
    let index = inventory_index(&final_routes);
    let mut refused = Vec::new();
    failed.retain(|key| {
        if !keys.contains(key) {
            return true;
        }
        let actual = index.get(key).map_or(&[][..], Vec::as_slice);
        // The protocol of the route that is not where it should be: the one
        // wanted, or — for a withdrawal — the one still installed.
        let stuck = match desired.get(key) {
            Some(want) => {
                (actual.len() != 1 || !same_forwarding(want, actual[0])).then_some(want.protocol)
            }
            None => actual.first().map(|have| have.protocol),
        };
        if let Some(protocol) = stuck {
            refused.push(FailedRoute {
                table: key.0,
                prefix: key.1,
                protocol,
            });
        }
        stuck.is_some()
    });
    if writes_ok && failed.is_empty() && *monitor_valid {
        Pass::Converged
    } else if refused.is_empty() {
        // A write errored but the readback shows nothing out of place (a lost
        // ACK), or the only failures predate this pass: settle on the next tick.
        Pass::Unknown
    } else {
        Pass::Refused(refused)
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn reconcile_desired(
    rib: &Rib,
    fib: &FibHandle,
    vrf_exports: &HashMap<u32, Filter>,
    fib_export: Option<&Filter>,
    exported: &mut ExportedRoutes,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
    managed: &BTreeSet<(u32, Prefix)>,
) -> bool {
    reconcile_desired_checked(
        rib,
        fib,
        vrf_exports,
        fib_export,
        exported,
        subscribers,
        failed,
        managed,
        &mut true,
        &mut PassLog::default(),
    )
    .await
    .converged()
}

/// A successful install is not permanent: Linux removes gateway routes when a
/// link goes down. Read back owned routes, not our cached RIB, and restore only
/// successfully exported routes. Never flush another daemon's routes, refresh
/// connected routes or resurrect a pending withdrawal/replacement.
#[cfg(test)]
async fn repair_missing_routes(
    fib: &FibHandle,
    exported: &BTreeMap<(u32, Prefix), Route>,
    failed: &BTreeSet<(u32, Prefix)>,
) {
    let mut rib = Rib::new();
    for (key, route) in exported {
        if !failed.contains(key) {
            rib.update(route.clone());
        }
    }
    let mut confirmed = exported.clone();
    let mut pending = failed.clone();
    let keys = exported.keys().copied().collect();
    reconcile_desired(
        &rib,
        fib,
        &HashMap::new(),
        None,
        &mut confirmed,
        &mut Vec::new(),
        &mut pending,
        &keys,
    )
    .await;
}

/// Re-apply the desired forwarding state for every prefix whose last FIB write
/// failed. The desired state is re-derived from the RIB (the single source of
/// truth): a prefix that still has a best path is re-installed; one whose best path
/// has since disappeared is removed. A write that succeeds this time clears the
/// prefix from `failed` (via [`program_fib`]); one that fails again stays queued for
/// the next tick. Called only from the reconcile tick, so a healthy router with no
/// outstanding failures does no work here.
#[cfg(test)]
async fn retry_failed(
    rib: &Rib,
    fib: &FibHandle,
    fib_export: Option<&Filter>,
    exported: &mut BTreeMap<(u32, Prefix), Route>,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
) {
    let managed = failed.clone();
    reconcile_desired(
        rib,
        fib,
        &HashMap::new(),
        fib_export,
        exported,
        subscribers,
        failed,
        &managed,
    )
    .await;
}

/// Register a new route-export subscriber: take the current forwarding table as
/// [`RouteEvent::Update`]s — a consistent snapshot, since the single-threaded
/// router processes no route change while this runs — then a terminating
/// [`RouteEvent::EndOfDump`], and hand it to the subscriber's own task, which
/// delivers it before any live event. The router never waits for the client.
fn subscribe_routes(
    exported: &BTreeMap<(u32, Prefix), Route>,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    sub: RouteSubscribe,
) {
    let snapshot = exported
        .values()
        .cloned()
        .map(RouteEvent::Update)
        .chain([RouteEvent::EndOfDump])
        .collect();
    subscribers.push(Subscriber::spawn(snapshot, sub.events, SUBSCRIBER_CAP));
}

/// Apply a static-route reload (SIGHUP hot-reload): diff the new desired static set
/// against the one the router currently holds and carry only the delta into the RIB
/// and forwarding plane. A route that is gone from the new set is withdrawn from the
/// RIB; one that is new or whose definition changed is offered to the RIB; one that
/// is byte-for-byte unchanged is left untouched (its RIB entry, and any FIB write, is
/// not disturbed). Each resulting best-path change is programmed through
/// [`program_fib`], so an added route reaches the kernel and streams to `monitor
/// routes` subscribers exactly as a live protocol update would. Dynamically-learned
/// routes are never touched — and since no protocol engine is involved, every session
/// and adjacency stays up across the reload. `current` is replaced with the new set so
/// the next reload diffs against it.
#[allow(clippy::too_many_arguments)] // one delta step: the RIB, the FIB, and every fan-out sink
#[cfg(test)]
async fn reload_statics(
    rib: &mut Rib,
    fib: &FibHandle,
    fib_export: Option<&Filter>,
    exported: &mut BTreeMap<(u32, Prefix), Route>,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
    current: &mut BTreeMap<(u32, Prefix), Route>,
    new_statics: Vec<Route>,
) {
    let next: BTreeMap<_, _> = new_statics
        .into_iter()
        .map(|route| ((route.table, route.prefix), route))
        .collect();
    let managed = current.keys().chain(next.keys()).copied().collect();
    for (key, route) in current.iter() {
        if next.get(key) != Some(route) {
            rib.withdraw(key.0, key.1, Protocol::Static, route.source);
        }
    }
    for (key, route) in &next {
        if current.get(key) != Some(route) {
            rib.update(route.clone());
        }
    }
    *current = next;
    reconcile_desired(
        rib,
        fib,
        &HashMap::new(),
        fib_export,
        exported,
        subscribers,
        failed,
        &managed,
    )
    .await;
}

/// The redistribution targets the router currently feeds, each behind a [`Relay`] so
/// that handing a target a best-path change never waits on its engine (#68).
#[derive(Default)]
struct Redistributor {
    active: BTreeMap<&'static str, (RedistTarget, Relay)>,
}

impl Redistributor {
    /// Adopt a new set of redistribution targets. A target that is new — or whose
    /// engine generation was replaced, so its channel differs — gets a fresh relay
    /// seeded with the RIB's current best routes it redistributes, as a freshly
    /// started engine has originated nothing yet; targets that are gone drop out, and
    /// their relays with them.
    fn follow(&mut self, next: RedistTargets, rib: &Rib) {
        let mut previous = std::mem::take(&mut self.active);
        for (name, target) in next {
            let kept = previous
                .remove(name)
                .filter(|(old, _)| old.tx.same_channel(&target.tx));
            let relay = match kept {
                Some((_, relay)) => relay,
                None => seed_redist_target(&target, rib),
            };
            self.active.insert(name, (target, relay));
        }
    }

    /// Fan a best-path change out to every redistribution target of its table. For each,
    /// a route whose origin protocol is one of the target's `sources` (and not the
    /// target's own protocol) is run through its filter and announced; any other
    /// best-path change (a non-source protocol now winning, or the prefix gone) sends
    /// a withdraw so a previously-redistributed prefix cannot linger. The consuming
    /// engine treats a withdraw for a prefix it never originated as a no-op.
    fn redistribute(&self, event: &RedistEvent) {
        for (target, relay) in self.active.values() {
            if let Some(message) = redistribution_for(target, event) {
                relay.push(message);
            }
        }
    }
}

/// Start a relay to `target` carrying every RIB best route it redistributes (its
/// sources, through its filter).
fn seed_redist_target(target: &RedistTarget, rib: &Rib) -> Relay {
    let relay = Relay::spawn(target.tx.clone());
    for route in rib.iter_best() {
        let message = redistribution_for(target, &RedistEvent::Changed(route.clone()));
        if let Some(message @ Redistribution::Announce(_)) = message {
            relay.push(message);
        }
    }
    relay
}

/// What one target is told about a best-path change: an announce for a route it
/// redistributes and its filter accepts, a withdraw otherwise — or nothing at all
/// when it happened in another table than the target's.
fn redistribution_for(t: &RedistTarget, event: &RedistEvent) -> Option<Redistribution> {
    if t.table != event.table() {
        return None;
    }
    Some(match event {
        RedistEvent::Changed(route) => {
            let is_source = route.protocol != t.protocol && t.sources.contains(&route.protocol);
            if is_source && !route.is_hold_down() {
                match &t.filter {
                    Some(f) => match f.apply(route) {
                        Decision::Accept(r) => Redistribution::Announce(r),
                        Decision::Reject => Redistribution::Withdraw(route.prefix),
                    },
                    None => Redistribution::Announce(route.clone()),
                }
            } else {
                // Best path now held by a protocol this target does not
                // redistribute (or its own), or the prefix is only held unreachable:
                // retract any prior origination.
                Redistribution::Withdraw(route.prefix)
            }
        }
        RedistEvent::Gone { prefix, .. } => Redistribution::Withdraw(*prefix),
    })
}

/// Render the answer to a [`Query`] as the text the control client prints.
/// `missing` says what of a route the kernel lacks (see [`missing_from_kernel`]).
fn answer_query(
    rib: &Rib,
    statics: &Statics,
    vrfs: &[VrfInfo],
    query: &Query,
    missing: impl Fn(&Route) -> Option<String>,
) -> String {
    match query {
        Query::Routes { protocol } => {
            let routes = rib.iter_best().chain(statics.held_back.values());
            let mut routes: Vec<&Route> = routes.collect();
            routes.sort_by_key(|route| (route.table, route.prefix));
            render_routes(routes, *protocol, missing)
        }
        Query::Metrics => render_router_metrics(rib),
        Query::Vrfs => render_vrfs(rib, vrfs),
    }
}

/// Render `show vrf`: every configured VRF with its table, Route Distinguisher and
/// the number of best routes the RIB currently holds in its table.
pub fn render_vrfs(rib: &Rib, vrfs: &[VrfInfo]) -> String {
    if vrfs.is_empty() {
        return "no vrfs configured\n".to_string();
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{:<16} {:>8} {:<20} {:>6}",
        "vrf", "table", "rd", "routes"
    );
    for v in vrfs {
        let count = rib.iter_best().filter(|r| r.table == v.table).count();
        let _ = writeln!(
            out,
            "{:<16} {:>8} {:<20} {:>6}",
            v.name,
            v.table,
            v.rd.as_deref().unwrap_or("-"),
            count,
        );
    }
    out
}

/// Render the RIB as Prometheus metrics: the number of best routes by origin
/// protocol (`wren_rib_routes{protocol="…"}`). Because every installed route
/// carries its origin protocol, this single family gives per-protocol visibility
/// for all of them (bgp, ospf, isis, babel, rip, static, connected) from the one
/// task that owns the merged RIB.
pub fn render_router_metrics(rib: &Rib) -> String {
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for route in rib.iter_best() {
        *counts.entry(route.protocol.name()).or_default() += 1;
    }
    let mut out = String::new();
    crate::metrics::family(
        &mut out,
        "wren_rib_routes",
        "Best routes in the RIB by origin protocol.",
        "gauge",
    );
    for (proto, n) in &counts {
        crate::metrics::sample(&mut out, "wren_rib_routes", &[("protocol", proto)], n);
    }
    crate::metrics::family(
        &mut out,
        "wren_log_lines_dropped_total",
        "Log lines dropped because the log output (journald) was not reading.",
        "counter",
    );
    crate::metrics::sample(
        &mut out,
        "wren_log_lines_dropped_total",
        &[],
        crate::logwriter::dropped(),
    );
    out
}

/// Format the RIB's best routes one per line, à la `ip route`, optionally filtered
/// to a single protocol. Empty output becomes a friendly "no routes" line. A route the
/// kernel lacks ends with what `missing` says about it.
fn render_routes<'a>(
    routes: impl IntoIterator<Item = &'a Route>,
    protocol: Option<Protocol>,
    missing: impl Fn(&Route) -> Option<String>,
) -> String {
    let mut out = String::new();
    for route in routes {
        if protocol.is_some_and(|p| route.protocol != p) {
            continue;
        }
        let _ = write!(out, "{}", route.prefix);
        for (i, nh) in route.nexthops.iter().enumerate() {
            if i > 0 {
                out.push_str(" ,");
            }
            if let Some(gw) = nh.gateway {
                let _ = write!(out, " via {gw}");
            }
            if let Some(dev) = &nh.iface {
                let _ = write!(out, " dev {dev}");
            }
            if nh.onlink {
                out.push_str(" onlink");
            }
        }
        if route.table != wren_core::RT_TABLE_MAIN {
            let _ = write!(out, " table {}", route.table);
        }
        let _ = write!(
            out,
            " proto {} metric {}",
            route.protocol.name(),
            route.metric
        );
        // Selected but deliberately kept out of the forwarding plane.
        if route.rib_only {
            out.push_str(" rib-only");
        }
        if route.is_hold_down() {
            out.push_str(" hold-down");
        }
        if let Some(missing) = missing(route) {
            let _ = write!(out, " {missing}");
        }
        out.push('\n');
    }
    if out.is_empty() {
        match protocol {
            Some(p) => format!("no {} routes\n", p.name()),
            None => "no routes\n".to_string(),
        }
    } else {
        out
    }
}

/// Fold one update into the RIB and its best-path changes into `changes`.
fn fold(
    rib: &mut Rib,
    update: RouteUpdate,
    imports: &ImportFilters,
    refusals: &mut Refusals,
    changes: &mut Changes,
) {
    let keyed = |change: FibChange| (fib_key(&change), change);
    let engine = match update {
        RouteUpdate::Ended(engine) => engine,
        RouteUpdate::Attached {
            engine,
            table,
            networks,
        } => {
            let gone = ended::keep_attached(engine, table, &networks, rib);
            changes.extend(gone.into_iter().map(keyed));
            return;
        }
        update => {
            changes.extend(ingest(rib, update, imports, refusals).map(keyed));
            return;
        }
    };
    let withdrawn = ended::withdraw_routes(engine, rib);
    if !withdrawn.is_empty() {
        info!(
            protocol = engine,
            routes = withdrawn.len(),
            "routes of the stopped engine withdrawn"
        );
    }
    changes.extend(withdrawn.into_iter().map(keyed));
}

/// Fold one protocol update into the RIB and, if the best path changed, program
/// the forwarding plane. An announced route is first run through its protocol's
/// import filter (if any): a rejected route is dropped — and any prior candidate
/// for the same `(prefix, protocol, source)` is withdrawn, so re-announcing a
/// now-rejected route cannot leave a stale entry behind. The resulting best-path
/// change is then run through the FIB **export** filter before programming.
/// Fold one protocol update into the RIB, returning the resulting best-path change
/// (or `None` if the installed best route did not change). This is the RIB half of
/// the pipeline, split out from FIB programming so a burst of updates can be folded
/// into the RIB first and programmed once per prefix (see [`run`]'s coalescing).
/// A learned route that no router may forward never gets in (see [`Refusals`]).
fn ingest(
    rib: &mut Rib,
    update: RouteUpdate,
    imports: &ImportFilters,
    refusals: &mut Refusals,
) -> Option<FibChange> {
    match update {
        RouteUpdate::Announce(route) => {
            let (table, prefix, protocol, source) =
                (route.table, route.prefix, route.protocol, route.source);
            // A filter may reject a hold-down, but not make it better than it is.
            let hold_down = route.is_hold_down().then(|| route.clone());
            match apply_import(imports, route) {
                Decision::Accept(route) if refusals.refuse(&route) => None,
                Decision::Accept(route) => rib.update(hold_down.unwrap_or(route)),
                Decision::Reject => {
                    debug!(%prefix, protocol = protocol.name(), "route rejected by import filter");
                    rib.withdraw(table, prefix, protocol, source)
                }
            }
        }
        // The withdraw names its VRF (the default VRF / main table for a protocol not
        // bound to a VRF).
        RouteUpdate::Withdraw {
            table,
            prefix,
            protocol,
            source,
        } => rib.withdraw(table, prefix, protocol, source),
        // For `fold`: these are not about one route.
        RouteUpdate::Attached { .. } | RouteUpdate::Ended(_) => None,
    }
}

/// The `(table, prefix)` a best-path change is keyed by — the coalescing key.
fn fib_key(change: &FibChange) -> (u32, Prefix) {
    match change {
        FibChange::Install(route) => (route.table, route.prefix),
        FibChange::Remove { table, prefix } => (*table, *prefix),
    }
}

/// The redistribution event a best-path change produces (connected and export-
/// rejected routes are still redistributed even though they are not programmed).
fn redist_event(change: &FibChange) -> RedistEvent {
    match change {
        FibChange::Install(route) => RedistEvent::Changed(route.clone()),
        FibChange::Remove { table, prefix } => RedistEvent::Gone {
            table: *table,
            prefix: *prefix,
        },
    }
}

/// Fold one protocol update into the RIB and, if the best path changed, program the
/// forwarding plane and return the redistribution event. Retained for the unit tests
/// (which drive one update at a time); both paths use the production readback
/// reconciler, while [`run`] additionally coalesces bursts.
#[cfg(test)]
#[allow(clippy::too_many_arguments)] // the router threads every cross-cutting input through
async fn apply(
    rib: &mut Rib,
    fib: &crate::fib::FibHandle,
    update: RouteUpdate,
    imports: &ImportFilters,
    fib_export: Option<&Filter>,
    exported: &mut BTreeMap<(u32, Prefix), Route>,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
) -> Option<RedistEvent> {
    let change = ingest(rib, update, imports, &mut Refusals::default())?;
    let event = redist_event(&change);
    reconcile_desired(
        rib,
        fib,
        &HashMap::new(),
        fib_export,
        exported,
        subscribers,
        failed,
        &BTreeSet::from([fib_key(&change)]),
    )
    .await;
    Some(event)
}

/// Carry the best-path change into the forwarding plane: program a new/changed
/// best route (subject to the FIB export filter and the connected-route special
/// case) or remove a withdrawn one.
#[cfg(test)]
async fn program_fib(
    fib: &FibHandle,
    change: FibChange,
    fib_export: Option<&Filter>,
    exported: &mut BTreeMap<(u32, Prefix), Route>,
    subscribers: &mut Vec<Subscriber<RouteEvent>>,
    failed: &mut BTreeSet<(u32, Prefix)>,
) {
    let key = fib_key(&change);
    let mut rib = Rib::new();
    // Test adapter only: exercise the production reconciliation machinery.
    // Other exported keys are included to avoid unrelated test fixture deletion.
    for (previous_key, route) in exported.iter() {
        if *previous_key != key {
            rib.update(route.clone());
        }
    }
    if let FibChange::Install(route) = change {
        rib.update(route);
    }
    reconcile_desired(
        &rib,
        fib,
        &HashMap::new(),
        fib_export,
        exported,
        subscribers,
        failed,
        &BTreeSet::from([key]),
    )
    .await;
}

/// Run `route` through its protocol's import filter, if one is configured. With no
/// filter for the protocol the route is accepted unchanged.
pub(crate) fn apply_import(imports: &ImportFilters, route: Route) -> Decision {
    match imports.get(&route.protocol) {
        Some(filter) => filter.apply(&route),
        None => Decision::Accept(route),
    }
}

/// Complete startup readback before any readiness/control endpoint is exposed.
/// An unreadable inventory is unknown, not an empty set of stale routes.
pub async fn reconcile_startup(fib: &FibHandle) -> anyhow::Result<usize> {
    use anyhow::Context;
    let owned = fib
        .owned_routes()
        .await
        .context("reading existing owned routes for startup reconciliation")?;
    reconcile_owned(fib, owned).await
}

/// How many of the routes removed at the start are named in the log; the rest are counted.
const NAMED_REMOVALS: usize = 10;

/// Reconcile leftover routes at startup: remove every forwarding-plane route this
/// daemon owns (read back via [`Fib::owned_routes`]), even when a new static uses
/// the same prefix: metric/protocol siblings and export-denied routes must not
/// survive by prefix coincidence. The protocol number alone says what is owned, so the
/// log names what goes: it can be a route that another program added with that number.
/// Static routes are synchronously reinstalled before readiness; dynamic routes
/// return as protocols reconverge. Unchanged owned routes briefly withdraw on
/// restart, a deliberate fail-closed tradeoff rather than stale preservation. Returns
/// the number of routes removed. Any failed exact removal prevents startup;
/// partially completed cleanup is retried from a fresh inventory next start.
pub async fn reconcile_owned(fib: &FibHandle, owned: Vec<Route>) -> anyhow::Result<usize> {
    use anyhow::Context;
    let mut removed = 0;
    for route in owned {
        fib.remove_owned(route.clone()).await.with_context(|| {
            format!(
                "removing stale owned route {} in table {}",
                route.prefix, route.table
            )
        })?;
        let (prefix, table) = (route.prefix, route.table);
        let protocol = route.protocol.name();
        let number = wren_netlink::rtprot(route.protocol);
        if removed < NAMED_REMOVALS {
            info!(%prefix, table, protocol, number, "removed a route at the start");
        } else {
            debug!(%prefix, table, protocol, number, "removed a route at the start");
        }
        removed += 1;
    }
    if removed > 0 {
        info!(
            removed,
            not_named = removed.saturating_sub(NAMED_REMOVALS),
            "removed every route with a protocol number of wren, also those of other programs",
        );
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_core::{Fib, MemoryFib, NextHop};
    use wren_filter::{Action, Match, Modify, PrefixList, Rule};

    /// A small harness: a RIB + a FIB handle + import/export filters + programmed set.
    struct Harness {
        rib: Rib,
        fib: crate::fib::FibHandle,
        imports: ImportFilters,
        export: Option<Filter>,
        exported: BTreeMap<(u32, Prefix), Route>,
        failed: BTreeSet<(u32, Prefix)>,
    }

    impl Harness {
        fn new() -> Self {
            Harness {
                rib: Rib::new(),
                fib: crate::fib::spawn(Box::new(MemoryFib::default())),
                imports: ImportFilters::new(),
                export: None,
                exported: BTreeMap::new(),
                failed: BTreeSet::new(),
            }
        }

        async fn feed(&mut self, update: RouteUpdate) {
            apply(
                &mut self.rib,
                &self.fib,
                update,
                &self.imports,
                self.export.as_ref(),
                &mut self.exported,
                &mut Vec::new(),
                &mut self.failed,
            )
            .await;
        }

        async fn announce(&mut self, route: Route) {
            self.feed(RouteUpdate::Announce(route)).await;
        }

        /// The route programmed for `prefix` in the main table, read back from the
        /// FIB worker thread (the FIB now lives off-task, so we can't peek a field).
        async fn installed(&self, prefix: &str) -> Option<Route> {
            let key = (wren_core::RT_TABLE_MAIN, prefix.parse().unwrap());
            self.fib
                .owned_routes()
                .await
                .unwrap()
                .into_iter()
                .find(|r| (r.table, r.prefix) == key)
        }

        /// Whether the FIB currently holds any programmed route.
        async fn is_empty(&self) -> bool {
            self.fib.owned_routes().await.unwrap().is_empty()
        }
    }

    fn bgp_route(prefix: &str, metric: u32) -> Route {
        Route::new(
            prefix.parse().unwrap(),
            Protocol::Bgp,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            metric,
        )
    }

    #[tokio::test]
    async fn lost_forwarding_routes_are_restored_without_a_protocol_restart() {
        let mut h = Harness::new();
        let expected = bgp_route("203.0.113.0/24", 42);
        h.announce(expected.clone()).await;
        // Simulate the kernel deleting a previously successful gateway route
        // during a link bounce. The RIB and exported cache still hold it.
        h.fib.remove_owned(expected.clone()).await.unwrap();
        assert!(h.installed("203.0.113.0/24").await.is_none());
        let unrelated = bgp_route("192.0.2.0/24", 77);
        h.fib
            .apply(FibChange::Install(unrelated.clone()))
            .await
            .unwrap();
        repair_missing_routes(&h.fib, &h.exported, &h.failed).await;
        assert_eq!(h.installed("203.0.113.0/24").await, Some(expected.clone()));
        assert_eq!(h.installed("192.0.2.0/24").await, Some(unrelated));
        // A failed replacement/withdrawal must not reinstall obsolete intent.
        h.fib.remove_owned(expected.clone()).await.unwrap();
        h.failed.insert((expected.table, expected.prefix));
        repair_missing_routes(&h.fib, &h.exported, &h.failed).await;
        assert!(h.installed("203.0.113.0/24").await.is_none());
    }

    /// A filter rejecting RFC 1918 BGP routes and bumping the metric of the rest.
    fn rfc1918_then_tag() -> Filter {
        Filter {
            rules: vec![
                Rule {
                    matcher: Match::prefix("10.0.0.0/8+".parse::<PrefixList>().unwrap()),
                    modify: Modify::default(),
                    action: Action::Reject,
                },
                Rule {
                    matcher: Match::any(),
                    modify: Modify {
                        add_metric: Some(100),
                        ..Modify::default()
                    },
                    action: Action::Accept,
                },
            ],
            default: Action::Accept,
        }
    }

    /// A connected route is the kernel's, and withdrawing our view of the same
    /// prefix must not delete it.
    ///
    /// Install already refused to reprogram one; Remove did not, and only
    /// skipped unprogrammed prefixes when an export filter happened to exist.
    /// So a protocol that learned the segment it was speaking on, and then
    /// withdrew it, deleted the interface's own route out of the kernel — after
    /// which the box could not reach its own subnet.
    #[tokio::test]
    async fn withdrawing_a_prefix_we_never_installed_leaves_the_kernel_alone() {
        let mut h = Harness::new();
        let connected = Route::new(
            "10.0.0.0/24".parse().unwrap(),
            Protocol::Connected,
            vec![NextHop::dev("eth0")],
            0,
        );
        h.announce(connected.clone()).await;
        // Tracked in the RIB, never programmed: the kernel made it.
        assert!(
            h.is_empty().await,
            "a connected route must not be programmed"
        );

        h.feed(RouteUpdate::Withdraw {
            prefix: "10.0.0.0/24".parse().unwrap(),
            protocol: Protocol::Connected,
            table: wren_core::RT_TABLE_MAIN,
            source: 0,
        })
        .await;
        // And the withdrawal must not have issued a delete for it either.
        assert!(
            !h.failed
                .contains(&(wren_core::RT_TABLE_MAIN, "10.0.0.0/24".parse().unwrap())),
            "removing a route we never installed must not even be attempted"
        );
        assert!(h.is_empty().await);
    }

    #[tokio::test]
    async fn import_filter_rejects_drops_and_accepts_installs_modified() {
        let mut h = Harness::new();
        h.imports.insert(Protocol::Bgp, rfc1918_then_tag());

        // A martian is rejected: nothing reaches the RIB/FIB.
        h.announce(bgp_route("10.1.0.0/16", 1)).await;
        assert!(h.rib.best(&"10.1.0.0/16".parse().unwrap()).is_none());
        assert!(h.is_empty().await);

        // A public route is accepted and installed with the modified metric.
        h.announce(bgp_route("8.8.8.0/24", 1)).await;
        let best = h
            .rib
            .best(&"8.8.8.0/24".parse().unwrap())
            .expect("installed");
        assert_eq!(best.metric, 101); // 1 + add-metric 100
        assert_eq!(h.installed("8.8.8.0/24").await.unwrap().metric, 101);
    }

    #[tokio::test]
    async fn a_learned_loopback_route_stays_out_and_a_static_one_goes_in() {
        let mut h = Harness::new();
        h.announce(bgp_route("127.0.0.1/32", 0)).await;
        h.announce(bgp_route("fe80::/64", 0)).await;
        assert!(h.is_empty().await && h.rib.is_empty());
        h.announce(static_route("127.0.0.53/32")).await;
        assert!(h.installed("127.0.0.53/32").await.is_some());
        // The protocol takes back what never got in.
        h.feed(RouteUpdate::Withdraw {
            table: wren_core::RT_TABLE_MAIN,
            prefix: "127.0.0.1/32".parse().unwrap(),
            protocol: Protocol::Bgp,
            source: 0,
        })
        .await;
        assert!(h.installed("127.0.0.53/32").await.is_some());
    }

    /// Prefixes that cover special addresses, and 169.254.0.0/16, which many tunnels
    /// are numbered from.
    #[tokio::test]
    async fn default_routes_and_tunnel_networks_are_learned() {
        let mut h = Harness::new();
        for prefix in ["0.0.0.0/0", "0.0.0.0/1", "169.254.7.0/30", "169.254.0.0/16"] {
            h.announce(bgp_route(prefix, 0)).await;
            assert!(h.installed(prefix).await.is_some(), "{prefix}");
        }
    }

    #[tokio::test]
    async fn reannouncing_a_now_rejected_route_withdraws_the_prior_one() {
        let mut h = Harness::new();
        // Start with an accept-all filter so the route installs.
        h.imports.insert(Protocol::Bgp, Filter::accept_all());
        h.announce(bgp_route("203.0.113.0/24", 5)).await;
        assert!(h.rib.best(&"203.0.113.0/24".parse().unwrap()).is_some());

        // Now a stricter filter rejects it: re-announcing must withdraw the prior.
        h.imports.insert(Protocol::Bgp, Filter::reject_all());
        h.announce(bgp_route("203.0.113.0/24", 5)).await;
        assert!(h.rib.best(&"203.0.113.0/24".parse().unwrap()).is_none());
    }

    #[tokio::test]
    async fn export_filter_gates_fib_but_not_the_rib() {
        let mut h = Harness::new();
        // Export only public prefixes to the kernel.
        h.export = Some(Filter {
            rules: vec![Rule {
                matcher: Match::prefix("10.0.0.0/8+".parse::<PrefixList>().unwrap()),
                modify: Modify::default(),
                action: Action::Reject,
            }],
            default: Action::Accept,
        });

        // A private route: in the RIB (best-path), but not programmed into the FIB.
        h.announce(bgp_route("10.9.0.0/16", 1)).await;
        assert!(h.rib.best(&"10.9.0.0/16".parse().unwrap()).is_some());
        assert!(h.installed("10.9.0.0/16").await.is_none());

        // A public route: programmed.
        h.announce(bgp_route("8.8.8.0/24", 1)).await;
        assert!(h.installed("8.8.8.0/24").await.is_some());
    }

    #[tokio::test]
    async fn export_filter_modifies_the_programmed_route() {
        let mut h = Harness::new();
        h.export = Some(Filter {
            rules: vec![Rule {
                matcher: Match::any(),
                modify: Modify {
                    set_metric: Some(500),
                    ..Modify::default()
                },
                action: Action::Accept,
            }],
            default: Action::Accept,
        });
        h.announce(bgp_route("8.8.8.0/24", 1)).await;
        // The RIB keeps the original metric; the FIB carries the rewritten one.
        assert_eq!(
            h.rib.best(&"8.8.8.0/24".parse().unwrap()).unwrap().metric,
            1
        );
        assert_eq!(h.installed("8.8.8.0/24").await.unwrap().metric, 500);
    }

    #[test]
    fn render_routes_formats_like_ip_route_and_filters_by_protocol() {
        let mut rib = Rib::new();
        rib.update(Route::new(
            "10.0.0.0/24".parse().unwrap(),
            Protocol::Ospf,
            vec![NextHop::via_dev("192.0.2.1".parse().unwrap(), "eth0")],
            20,
        ));
        rib.update(Route::new(
            "0.0.0.0/0".parse().unwrap(),
            Protocol::Static,
            vec![NextHop::via("192.0.2.254".parse().unwrap())],
            0,
        ));

        let all = render_routes(rib.iter_best(), None, |_| None);
        assert!(all.contains("10.0.0.0/24 via 192.0.2.1 dev eth0 proto ospf metric 20"));
        assert!(all.contains("0.0.0.0/0 via 192.0.2.254 proto static metric 0"));

        let only_ospf = render_routes(rib.iter_best(), Some(Protocol::Ospf), |_| None);
        assert!(only_ospf.contains("proto ospf"));
        assert!(!only_ospf.contains("proto static"));

        // No matching routes yields the friendly per-protocol message.
        let only_bgp = render_routes(rib.iter_best(), Some(Protocol::Bgp), |_| None);
        assert_eq!(only_bgp, "no bgp routes\n");
    }

    #[tokio::test]
    async fn startup_removes_owned_routes_before_reinstalling_current_ones() {
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        // A previous instance left two routes: a static we still want, and a RIP
        // route the current config no longer covers.
        let still_wanted = "10.0.0.0/24".parse::<Prefix>().unwrap();
        let stale = "10.9.0.0/16".parse::<Prefix>().unwrap();
        fib.apply(FibChange::Install(Route::new(
            still_wanted,
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            0,
        )))
        .await
        .unwrap();
        fib.apply(FibChange::Install(Route::new(
            stale,
            Protocol::Rip,
            vec![NextHop::via("192.0.2.2".parse().unwrap())],
            5,
        )))
        .await
        .unwrap();

        let removed = reconcile_startup(&fib).await.unwrap();

        assert_eq!(removed, 2);
        assert!(fib.owned_routes().await.unwrap().is_empty());
        let desired = static_route("10.0.0.0/24");
        fib.apply(FibChange::Install(desired.clone()))
            .await
            .unwrap();
        assert_eq!(fib.owned_routes().await.unwrap(), vec![desired]);
    }

    fn static_route(prefix: &str) -> Route {
        Route::new(
            prefix.parse().unwrap(),
            Protocol::Static,
            vec![NextHop::via("192.0.2.1".parse().unwrap())],
            0,
        )
    }

    #[tokio::test]
    async fn the_log_names_the_first_routes_removed_at_the_start_and_counts_the_rest() {
        #[derive(Clone, Default)]
        struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, part: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().write(part)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        for i in 0..NAMED_REMOVALS + 3 {
            let mut route = static_route(&format!("10.60.{i}.0/24"));
            route.table = 100;
            fib.apply(FibChange::Install(route)).await.unwrap();
        }

        reconcile_startup(&fib).await.unwrap();
        reconcile_startup(&fib).await.unwrap();

        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let named = log.matches("removed a route at the start").count();
        assert_eq!(named, NAMED_REMOVALS, "{log}");
        assert!(
            log.contains("prefix=10.60.0.0/24 table=100 protocol=\"static\" number=4"),
            "{log}"
        );
        // Nothing to remove, nothing to say: the second start adds no line.
        assert_eq!(log.matches("removed=13 not_named=3").count(), 1, "{log}");
        assert_eq!(log.lines().count(), NAMED_REMOVALS + 1, "{log}");
    }

    #[tokio::test]
    async fn startup_export_rejections_never_reappear_in_repair_or_snapshots() {
        for reject_at_vrf in [false, true] {
            let mut route = static_route("198.51.100.0/24");
            route.table = 100;
            let mut rib = Rib::new();
            let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
            let vrf_exports = if reject_at_vrf {
                HashMap::from([(100, Filter::reject_all())])
            } else {
                HashMap::new()
            };
            let global = (!reject_at_vrf).then(Filter::reject_all);
            let exported = seed_startup_routes(
                &mut rib,
                &fib,
                std::slice::from_ref(&route),
                &vrf_exports,
                global.as_ref(),
            )
            .await
            .unwrap()
            .exported;
            assert_eq!(rib.iter_best().cloned().collect::<Vec<_>>(), vec![route]);
            assert!(exported.is_empty());
            assert!(fib.owned_routes().await.unwrap().is_empty());
            repair_missing_routes(&fib, &exported, &BTreeSet::new()).await;
            assert!(fib.owned_routes().await.unwrap().is_empty());
            let (tx, mut rx) = mpsc::channel(4);
            subscribe_routes(&exported, &mut Vec::new(), RouteSubscribe { events: tx });
            assert!(matches!(
                rx.recv().await,
                Some(Feed::Event(RouteEvent::EndOfDump))
            ));
            assert!(rx.recv().await.is_none());
        }
    }

    fn rewriting_export(modify: Modify) -> Filter {
        Filter {
            rules: vec![Rule {
                matcher: Match::any(),
                modify,
                action: Action::Accept,
            }],
            default: Action::Reject,
        }
    }

    #[tokio::test]
    async fn startup_export_rewrites_once_in_order_and_preserves_exact_repair_snapshot() {
        let mut route = static_route("198.51.100.0/24");
        route.table = 100;
        let vrf_exports = HashMap::from([(
            100,
            rewriting_export(Modify {
                set_metric: Some(30),
                set_next_hop: Some("192.0.2.2".parse().unwrap()),
                ..Modify::default()
            }),
        )]);
        let global = rewriting_export(Modify {
            add_metric: Some(7),
            ..Modify::default()
        });
        let mut rib = Rib::new();
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let exported = seed_startup_routes(
            &mut rib,
            &fib,
            std::slice::from_ref(&route),
            &vrf_exports,
            Some(&global),
        )
        .await
        .unwrap()
        .exported;
        let mut expected = route.clone();
        expected.metric = 37;
        expected.nexthops = vec![NextHop::via("192.0.2.2".parse().unwrap())];
        assert_eq!(rib.iter_best().cloned().collect::<Vec<_>>(), vec![route]);
        assert_eq!(
            exported.values().cloned().collect::<Vec<_>>(),
            vec![expected.clone()]
        );
        assert_eq!(fib.owned_routes().await.unwrap(), vec![expected.clone()]);
        fib.remove_owned(expected.clone()).await.unwrap();
        repair_missing_routes(&fib, &exported, &BTreeSet::new()).await;
        assert_eq!(fib.owned_routes().await.unwrap(), vec![expected.clone()]);
        let (tx, mut rx) = mpsc::channel(4);
        subscribe_routes(&exported, &mut Vec::new(), RouteSubscribe { events: tx });
        assert!(
            matches!(rx.recv().await, Some(Feed::Event(RouteEvent::Update(route))) if route == expected)
        );
        assert!(matches!(
            rx.recv().await,
            Some(Feed::Event(RouteEvent::EndOfDump))
        ));
    }

    struct StartupInstallFib {
        inner: MemoryFib,
        attempts: std::sync::Arc<std::sync::Mutex<Vec<Route>>>,
        fail: bool,
    }

    impl Fib for StartupInstallFib {
        fn apply(&mut self, change: &FibChange) -> Result<(), wren_core::FibError> {
            if let FibChange::Install(route) = change {
                self.attempts.lock().unwrap().push(route.clone());
                if self.fail {
                    return Err(wren_core::FibError::new("injected startup install failure"));
                }
            }
            self.inner.apply(change)
        }

        fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
            self.inner.owned_routes()
        }
    }

    #[tokio::test]
    async fn startup_exports_final_duplicate_best_only_and_never_connected_routes() {
        let first = static_route("198.51.100.0/24");
        let mut last = first.clone();
        last.metric = 42;
        last.nexthops = vec![NextHop::via("192.0.2.2".parse().unwrap())];
        let mut connected = static_route("192.0.2.0/24");
        connected.protocol = Protocol::Connected;
        let attempts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let fib = crate::fib::spawn(Box::new(StartupInstallFib {
            inner: MemoryFib::default(),
            attempts: attempts.clone(),
            fail: false,
        }));
        let mut rib = Rib::new();
        let exported = seed_startup_routes(
            &mut rib,
            &fib,
            &[first, last.clone(), connected],
            &HashMap::new(),
            None,
        )
        .await
        .unwrap()
        .exported;
        assert_eq!(*attempts.lock().unwrap(), vec![last.clone()]);
        assert_eq!(
            exported.values().cloned().collect::<Vec<_>>(),
            vec![last.clone()]
        );
        assert_eq!(fib.owned_routes().await.unwrap(), vec![last]);
        assert_eq!(rib.iter_best().count(), 2);
    }

    #[tokio::test]
    async fn startup_reports_a_refused_route_as_pending_and_installs_the_others() {
        let refused = static_route("198.51.100.0/24");
        let accepted = static_route("203.0.113.0/24");
        let fib = crate::fib::spawn(Box::new(RefusingFib {
            inner: MemoryFib::default(),
            kind: FibErrorKind::Refused,
            refuse: vec![refused.prefix],
        }));
        let mut rib = Rib::new();
        let statics = [refused.clone(), accepted.clone()];
        let startup = seed_startup_routes(&mut rib, &fib, &statics, &HashMap::new(), None)
            .await
            .unwrap();
        assert_eq!((startup.installed(), startup.pending()), (1, 1));
        assert_eq!(fib.owned_routes().await.unwrap(), vec![accepted.clone()]);
        assert_eq!(rib.iter_best().collect::<Vec<_>>(), [&accepted]);
        let status = startup.status();
        assert_eq!((status.generation, status.state), (0, "degraded"));
        assert!(!status.in_flight, "a reload must be admitted meanwhile");
        assert_eq!(status.failed_routes.len(), 1);
        assert_eq!(status.failed_routes[0].prefix, refused.prefix);
    }

    #[tokio::test]
    async fn startup_reads_the_kernel_again_if_it_changed_meanwhile() {
        for (interrupted_dumps, starts) in [(3, true), (usize::MAX, false)] {
            let kernel = SharedKernel::default();
            kernel.with(|kernel| kernel.interrupted_dumps = interrupted_dumps);
            let fib = crate::fib::spawn(Box::new(kernel));
            let statics = [static_route("198.51.100.0/24")];
            let startup = start(&mut Rib::new(), &fib, &statics, &HashMap::new(), None).await;
            assert_eq!(startup.is_ok(), starts);
            if let Ok(startup) = startup {
                assert_eq!((startup.installed(), startup.pending()), (1, 0));
            }
        }
    }

    #[tokio::test]
    async fn startup_removes_a_route_like_ours_that_appears_after_the_cleanup() {
        let foreign = static_route("203.0.113.0/24");
        let ours = static_route("198.51.100.0/24");
        let kernel = SharedKernel::default();
        kernel.with(|kernel| kernel.added_meanwhile = Some(foreign));
        let fib = crate::fib::spawn(Box::new(kernel));
        let statics = std::slice::from_ref(&ours);
        start(&mut Rib::new(), &fib, statics, &HashMap::new(), None)
            .await
            .unwrap();
        assert_eq!(fib.owned_routes().await.unwrap(), vec![ours]);
    }

    #[tokio::test]
    async fn startup_does_not_continue_on_an_unknown_forwarding_plane() {
        let kernel = SharedKernel::default();
        kernel.with(|kernel| kernel.interrupted_dumps = 1);
        let fib = crate::fib::spawn(Box::new(kernel));
        let statics = [static_route("198.51.100.0/24")];
        seed_startup_routes(&mut Rib::new(), &fib, &statics, &HashMap::new(), None)
            .await
            .unwrap_err();
    }

    #[tokio::test]
    async fn startup_router_loop_uses_successful_exports_not_static_intent() {
        let accepted = static_route("198.51.100.0/24");
        let denied = static_route("203.0.113.0/24");
        let filter = Filter {
            rules: vec![Rule {
                matcher: Match::prefix("198.51.100.0/24".parse::<PrefixList>().unwrap()),
                modify: Modify {
                    add_metric: Some(9),
                    ..Modify::default()
                },
                action: Action::Accept,
            }],
            default: Action::Reject,
        };
        let statics = vec![accepted.clone(), denied];
        let mut rib = Rib::new();
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let exported =
            seed_startup_routes(&mut rib, &fib, &statics, &HashMap::new(), Some(&filter))
                .await
                .unwrap();
        let (utx, urx) = mpsc::channel(4);
        let (_qtx, qrx) = mpsc::channel(4);
        let (stx, srx) = mpsc::channel(4);
        let (_rtx, rrx) = mpsc::channel(4);
        let (status, _status_rx) = watch::channel(ReloadStatus::startup());
        let vrf_exports = HashMap::new();
        let imports = ImportFilters::new();
        let router = run(
            &mut rib,
            &fib,
            urx,
            &imports,
            Some(&filter),
            watch::channel(RedistTargets::new()).1,
            &[],
            qrx,
            srx,
            exported,
            rrx,
            status,
            &vrf_exports,
            mpsc::channel(1).1,
        );
        let driver = async move {
            let (tx, mut rx) = mpsc::channel(4);
            stx.send(RouteSubscribe { events: tx }).await.unwrap();
            let event = tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap();
            let mut expected = accepted;
            expected.metric = 9;
            assert!(
                matches!(event, Some(Feed::Event(RouteEvent::Update(route))) if route == expected)
            );
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(1), rx.recv())
                    .await
                    .unwrap(),
                Some(Feed::Event(RouteEvent::EndOfDump))
            ));
            // Ending the update stream exits the real central loop.
            drop(utx);
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(router, driver);
        })
        .await
        .unwrap();
    }

    struct StartupFaultFib {
        inner: MemoryFib,
        fail_inventory: bool,
        fail_delete: bool,
        removed: std::sync::Arc<std::sync::Mutex<Vec<Route>>>,
    }

    impl Fib for StartupFaultFib {
        fn apply(&mut self, change: &FibChange) -> Result<(), wren_core::FibError> {
            self.inner.apply(change)
        }

        fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
            if std::mem::take(&mut self.fail_inventory) {
                return Err(wren_core::FibError::new("injected inventory failure"));
            }
            self.inner.owned_routes()
        }

        fn remove_owned(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
            if std::mem::take(&mut self.fail_delete) {
                return Err(wren_core::FibError::new("injected exact delete failure"));
            }
            self.removed.lock().unwrap().push(route.clone());
            self.inner.remove_owned(route)
        }
    }

    #[tokio::test]
    async fn startup_inventory_failure_is_not_an_empty_healthy_inventory() {
        let stale = static_route("10.8.0.0/16");
        let mut inner = MemoryFib::default();
        inner.apply(&FibChange::Install(stale.clone())).unwrap();
        let removed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let fib = crate::fib::spawn(Box::new(StartupFaultFib {
            inner,
            fail_inventory: true,
            fail_delete: false,
            removed: removed.clone(),
        }));
        let error = reconcile_startup(&fib).await.unwrap_err();
        assert!(format!("{error:#}").contains("injected inventory failure"));
        assert!(removed.lock().unwrap().is_empty());
        assert_eq!(fib.owned_routes().await.unwrap(), vec![stale.clone()]);
        // A new start observes the real inventory and completes cleanup.
        assert_eq!(reconcile_startup(&fib).await.unwrap(), 1);
        assert_eq!(*removed.lock().unwrap(), vec![stale]);
        assert!(fib.owned_routes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn startup_delete_failure_blocks_readiness_until_complete_cleanup() {
        let kept = static_route("10.0.0.0/24");
        let stale = static_route("10.9.0.0/16");
        let mut inner = MemoryFib::default();
        for route in [&kept, &stale] {
            inner.apply(&FibChange::Install(route.clone())).unwrap();
        }
        let removed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let fib = crate::fib::spawn(Box::new(StartupFaultFib {
            inner,
            fail_inventory: false,
            fail_delete: true,
            removed: removed.clone(),
        }));
        let error = reconcile_startup(&fib).await.unwrap_err();
        assert!(format!("{error:#}").contains("injected exact delete failure"));
        assert!(removed.lock().unwrap().is_empty());
        assert_eq!(fib.owned_routes().await.unwrap().len(), 2);
        assert_eq!(reconcile_startup(&fib).await.unwrap(), 2);
        assert_eq!(*removed.lock().unwrap(), vec![kept, stale]);
        assert!(fib.owned_routes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn startup_cleans_metric_protocol_siblings_and_denied_routes_not_foreign_routes() {
        // Model the kernel's multiple identities at one prefix; MemoryFib's
        // one-route-per-prefix map cannot represent this important case.
        struct ExactFib {
            owned: Vec<Route>,
            installed: std::sync::Arc<std::sync::Mutex<Vec<Route>>>,
        }
        impl Fib for ExactFib {
            fn apply(&mut self, _: &FibChange) -> Result<(), wren_core::FibError> {
                panic!("cleanup must use exact owned removal, never broad prefix mutation")
            }
            fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
                Ok(self.owned.clone())
            }
            fn remove_owned(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
                assert!(
                    self.owned.contains(route),
                    "foreign identity offered for deletion"
                );
                self.installed
                    .lock()
                    .unwrap()
                    .retain(|entry| entry != route);
                self.owned.retain(|entry| entry != route);
                Ok(())
            }
        }
        let old_static = static_route("10.20.0.0/24");
        let mut old_metric = old_static.clone();
        old_metric.metric = 99;
        let mut old_protocol = old_static.clone();
        old_protocol.protocol = Protocol::Bgp;
        let export_denied = static_route("10.30.0.0/24");
        let mut foreign = old_static.clone();
        foreign.metric = 77;
        let owned = vec![old_static, old_metric, old_protocol, export_denied];
        let mut all = owned.clone();
        all.push(foreign.clone());
        let installed = std::sync::Arc::new(std::sync::Mutex::new(all));
        let fib = crate::fib::spawn(Box::new(ExactFib {
            owned,
            installed: installed.clone(),
        }));
        assert_eq!(reconcile_startup(&fib).await.unwrap(), 4);
        assert_eq!(*installed.lock().unwrap(), vec![foreign]);
        assert!(fib.owned_routes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn render_router_metrics_counts_routes_by_protocol() {
        let mut h = Harness::new();
        h.announce(bgp_route("10.1.0.0/24", 0)).await;
        h.announce(bgp_route("10.2.0.0/24", 0)).await;
        h.announce(static_route("10.3.0.0/24")).await;
        let out = render_router_metrics(&h.rib);
        assert!(out.contains("# TYPE wren_rib_routes gauge"));
        assert!(out.contains("wren_rib_routes{protocol=\"bgp\"} 2"));
        assert!(out.contains("# TYPE wren_log_lines_dropped_total counter"));
        assert!(out.contains("wren_rib_routes{protocol=\"static\"} 1"));
        // An empty RIB still emits the family header, with no samples.
        let empty = render_router_metrics(&Rib::new());
        assert!(empty.contains("# TYPE wren_rib_routes gauge"));
        assert!(!empty.contains("wren_rib_routes{"));
    }

    /// A redistributor feeding just `target`.
    fn redistributor(target: RedistTarget) -> Redistributor {
        let mut redistributor = Redistributor::default();
        redistributor.follow(RedistTargets::from([("test", target)]), &Rib::new());
        redistributor
    }

    /// The next redistribution message an engine receives.
    async fn next_redistribution(rx: &mut mpsc::Receiver<Redistribution>) -> Redistribution {
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("a redistribution arrives")
            .unwrap()
    }

    #[tokio::test]
    async fn redistribution_announces_sources_and_withdraws_others() {
        let (tx, mut rx) = mpsc::channel(16);
        let sources: HashSet<Protocol> = [Protocol::Static, Protocol::Connected]
            .into_iter()
            .collect();
        let targets = redistributor(RedistTarget {
            protocol: Protocol::Bgp,
            sources,
            filter: None,
            table: wren_core::RT_TABLE_MAIN,
            tx,
        });

        // A static route (a source) is announced verbatim.
        targets.redistribute(&RedistEvent::Changed(static_route("10.0.0.0/24")));
        match next_redistribution(&mut rx).await {
            Redistribution::Announce(r) => assert_eq!(r.prefix.to_string(), "10.0.0.0/24"),
            other => panic!("expected announce, got {other:?}"),
        }

        // A BGP route — the target's own protocol — is never re-announced; the
        // target is told to withdraw instead (loop prevention).
        targets.redistribute(&RedistEvent::Changed(bgp_route("10.1.0.0/24", 0)));
        assert!(matches!(
            next_redistribution(&mut rx).await,
            Redistribution::Withdraw(_)
        ));

        // A prefix going away withdraws everywhere.
        targets.redistribute(&RedistEvent::Gone {
            table: wren_core::RT_TABLE_MAIN,
            prefix: "10.0.0.0/24".parse().unwrap(),
        });
        assert!(matches!(
            next_redistribution(&mut rx).await,
            Redistribution::Withdraw(_)
        ));
    }

    /// RFC 8966 §3.5.4: the placeholder keeps packets off a shorter prefix. It must not
    /// displace a real route to the prefix, whatever a filter does to Babel routes, nor
    /// be announced as one.
    #[tokio::test]
    async fn a_hold_down_yields_to_every_route_and_is_not_redistributed() {
        let mut h = Harness::new();
        let prefer = Filter {
            rules: vec![],
            default: Action::Accept,
        };
        let mut rule = Rule {
            matcher: Match::default(),
            modify: Modify::default(),
            action: Action::Accept,
        };
        rule.modify.set_preference = Some(500);
        h.imports.insert(
            Protocol::Babel,
            Filter {
                rules: vec![rule],
                ..prefer
            },
        );
        let prefix: Prefix = "10.1.0.0/24".parse().unwrap();
        let hold_down = Route::hold_down(prefix, Protocol::Babel);
        h.announce(hold_down.clone()).await;
        assert_eq!(h.rib.best(&prefix), Some(&hold_down));
        assert_eq!(h.exported.values().collect::<Vec<_>>(), vec![&hold_down]);
        let shown = render_routes(h.rib.iter_best(), None, |_| None);
        assert_eq!(shown, "10.1.0.0/24 proto babel metric 65535 hold-down\n");

        let (tx, _rx) = mpsc::channel(1);
        let target = RedistTarget {
            protocol: Protocol::Ospf,
            sources: HashSet::from([Protocol::Babel]),
            filter: None,
            table: wren_core::RT_TABLE_MAIN,
            tx,
        };
        let message = redistribution_for(&target, &RedistEvent::Changed(hold_down));
        assert!(matches!(message, Some(Redistribution::Withdraw(p)) if p == prefix));

        h.announce(bgp_route("10.1.0.0/24", 0)).await;
        assert_eq!(h.rib.best(&prefix).unwrap().protocol, Protocol::Bgp);
    }

    #[tokio::test]
    async fn redistribution_export_filter_turns_rejects_into_withdraws() {
        let (tx, mut rx) = mpsc::channel(16);
        let sources: HashSet<Protocol> = [Protocol::Static].into_iter().collect();
        // Reject RFC 1918 10/8, accept everything else.
        let filter = Filter {
            rules: vec![Rule {
                matcher: Match::prefix("10.0.0.0/8+".parse::<PrefixList>().unwrap()),
                modify: Modify::default(),
                action: Action::Reject,
            }],
            default: Action::Accept,
        };
        let targets = redistributor(RedistTarget {
            protocol: Protocol::Bgp,
            sources,
            filter: Some(filter),
            table: wren_core::RT_TABLE_MAIN,
            tx,
        });

        targets.redistribute(&RedistEvent::Changed(static_route("10.9.0.0/16")));
        assert!(matches!(
            next_redistribution(&mut rx).await,
            Redistribution::Withdraw(_)
        ));

        targets.redistribute(&RedistEvent::Changed(static_route("8.8.8.0/24")));
        assert!(matches!(
            next_redistribution(&mut rx).await,
            Redistribution::Announce(_)
        ));
    }

    /// The instances of two tables with the same prefix in both: each is seeded with
    /// the routes of its own table, static and learned ones.
    #[tokio::test]
    async fn a_starting_instance_is_seeded_from_its_own_table() {
        let mut rib = Rib::new();
        for route in [
            static_route("10.1.0.0/24"),
            static_route("10.2.0.0/24"),
            static_route("10.2.0.0/24").with_table(100),
            bgp_route("10.3.0.0/24", 0).with_table(100),
        ] {
            rib.update(route);
        }
        for (table, expected) in [
            (wren_core::RT_TABLE_MAIN, ["10.1.0.0/24", "10.2.0.0/24"]),
            (100, ["10.2.0.0/24", "10.3.0.0/24"]),
        ] {
            let (tx, mut rx) = mpsc::channel(16);
            let target = RedistTarget {
                protocol: Protocol::Ospf,
                sources: HashSet::from([Protocol::Static, Protocol::Bgp]),
                filter: None,
                table,
                tx,
            };
            let mut redistributor = Redistributor::default();
            redistributor.follow(RedistTargets::from([("ospf", target)]), &rib);
            for prefix in expected {
                match next_redistribution(&mut rx).await {
                    Redistribution::Announce(r) => {
                        assert_eq!((r.table, r.prefix.to_string()), (table, prefix.to_string()))
                    }
                    other => panic!("expected an announce, got {other:?}"),
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(rx.try_recv().is_err(), "a route of another table");
        }
    }

    #[tokio::test]
    async fn a_target_hears_only_of_its_own_table() {
        let (tx, mut rx) = mpsc::channel(16);
        let targets = redistributor(RedistTarget {
            protocol: Protocol::Bgp,
            sources: HashSet::from([Protocol::Static]),
            filter: None,
            table: 100,
            tx,
        });
        // The same prefix changes in the main table and in table 100: only the VRF's
        // change reaches the target — not even as a withdrawal — so two VRFs can
        // carry one prefix without overwriting each other downstream.
        targets.redistribute(&RedistEvent::Changed(static_route("10.0.0.0/24")));
        targets.redistribute(&RedistEvent::Gone {
            table: wren_core::RT_TABLE_MAIN,
            prefix: "10.0.0.0/24".parse().unwrap(),
        });
        targets.redistribute(&RedistEvent::Changed(
            static_route("10.0.0.0/24").with_table(100),
        ));
        match next_redistribution(&mut rx).await {
            Redistribution::Announce(r) => assert_eq!(r.table, 100),
            other => panic!("expected the VRF announce, got {other:?}"),
        }
        targets.redistribute(&RedistEvent::Gone {
            table: 100,
            prefix: "10.0.0.0/24".parse().unwrap(),
        });
        assert!(matches!(
            next_redistribution(&mut rx).await,
            Redistribution::Withdraw(_)
        ));
        assert!(rx.try_recv().is_err(), "nothing from the main table leaked");
    }

    #[tokio::test]
    async fn a_rib_only_route_is_selected_but_never_programmed() {
        let mut h = Harness::new();
        // An installable route is programmed...
        h.announce(bgp_route("10.9.0.0/24", 1)).await;
        assert!(h.installed("10.9.0.0/24").await.is_some());
        // ...and when the best path turns RIB-only (an imported VPN route), it stays
        // the selected route but leaves the forwarding plane.
        h.announce(bgp_route("10.9.0.0/24", 1).with_rib_only(true))
            .await;
        let best = h.rib.best(&"10.9.0.0/24".parse().unwrap()).unwrap();
        assert!(best.rib_only);
        assert!(h.installed("10.9.0.0/24").await.is_none());
        // `show routes` marks it.
        assert!(render_routes(h.rib.iter_best(), None, |_| None)
            .contains("10.9.0.0/24 via 192.0.2.1 proto bgp metric 1 rib-only"));
    }

    #[tokio::test]
    async fn best_path_changing_to_a_rejected_route_withdraws_from_the_fib() {
        let mut h = Harness::new();
        // Reject anything with metric ≥ 100 on export.
        h.export = Some(Filter {
            rules: vec![Rule {
                matcher: Match {
                    metric_ge: Some(100),
                    ..Match::default()
                },
                modify: Modify::default(),
                action: Action::Reject,
            }],
            default: Action::Accept,
        });

        // A good route is installed.
        h.announce(bgp_route("8.8.8.0/24", 1)).await;
        assert!(h.installed("8.8.8.0/24").await.is_some());

        // The same source re-announces with a now-rejected metric: the best path
        // changes, export rejects it, and the prior FIB entry is withdrawn.
        h.announce(bgp_route("8.8.8.0/24", 200)).await;
        assert!(h.rib.best(&"8.8.8.0/24".parse().unwrap()).is_some());
        assert!(h.installed("8.8.8.0/24").await.is_none());
    }

    #[tokio::test]
    async fn route_export_snapshots_then_streams_live_updates_and_withdraws() {
        use std::time::Duration;
        use tokio::time::timeout;

        let (utx, urx) = mpsc::channel(16);
        let (qtx, qrx) = mpsc::channel::<QueryRequest>(16);
        let (stx, srx) = mpsc::channel::<RouteSubscribe>(16);
        let (_rtx, rrx) = mpsc::channel::<RouterReload>(16);
        let (status, _status_rx) = watch::channel(ReloadStatus::startup());

        // `run` borrows a `&mut Rib` for its whole lifetime, so it can't be
        // `tokio::spawn`ed (production runs it in `select!`, not spawned). Drive it
        // and the test interactions concurrently on one task with `join!` instead.
        // The FIB lives on its own worker thread behind the handle; the loop ends
        // when the driver drops every update sender.
        let router = async move {
            let mut rib = Rib::new();
            let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
            let imports = ImportFilters::new();
            run(
                &mut rib,
                &fib,
                urx,
                &imports,
                None,
                watch::channel(RedistTargets::new()).1,
                &[],
                qrx,
                srx,
                StartupRoutes::default(),
                rrx,
                status,
                &HashMap::new(),
                mpsc::channel(1).1,
            )
            .await;
        };

        let driver = async move {
            // Hold the query/subscribe `_tx` ends so those select arms never see a
            // closed channel while the test runs.
            let _qtx = qtx;
            // A short timeout turns a hang (a missing event) into a test failure.
            async fn next(rx: &mut mpsc::Receiver<Feed<RouteEvent>>) -> RouteEvent {
                match timeout(Duration::from_secs(1), rx.recv()).await.unwrap() {
                    Some(Feed::Event(event)) => event,
                    other => panic!("expected an event, got {other:?}"),
                }
            }

            // Subscribe before any route exists: the snapshot is empty — just
            // EndOfDump.
            let (etx, mut erx) = mpsc::channel(SUBSCRIBER_CAP);
            stx.send(RouteSubscribe { events: etx }).await.unwrap();
            assert!(matches!(next(&mut erx).await, RouteEvent::EndOfDump));

            // A new best route streams live as an Update…
            utx.send(RouteUpdate::Announce(bgp_route("203.0.113.0/24", 10)))
                .await
                .unwrap();
            match next(&mut erx).await {
                RouteEvent::Update(r) => assert_eq!(r.prefix.to_string(), "203.0.113.0/24"),
                other => panic!("expected update, got {other:?}"),
            }

            // …and withdrawing it streams a Withdraw for the same prefix.
            utx.send(RouteUpdate::Withdraw {
                table: wren_core::RT_TABLE_MAIN,
                prefix: "203.0.113.0/24".parse().unwrap(),
                protocol: Protocol::Bgp,
                source: 0,
            })
            .await
            .unwrap();
            match next(&mut erx).await {
                RouteEvent::Withdraw { prefix, .. } => {
                    assert_eq!(prefix.to_string(), "203.0.113.0/24")
                }
                other => panic!("expected withdraw, got {other:?}"),
            }

            // A late subscriber sees the now-current table replayed in its
            // snapshot. Re-announce a route and wait until subscriber #1 sees it
            // live — that confirms the router has processed the announce (so it is
            // in `exported`) before subscriber #2 subscribes, avoiding an
            // announce-vs-subscribe race.
            utx.send(RouteUpdate::Announce(bgp_route("198.51.100.0/24", 5)))
                .await
                .unwrap();
            match next(&mut erx).await {
                RouteEvent::Update(r) => assert_eq!(r.prefix.to_string(), "198.51.100.0/24"),
                other => panic!("expected live update on subscriber #1, got {other:?}"),
            }
            let (etx2, mut erx2) = mpsc::channel(SUBSCRIBER_CAP);
            stx.send(RouteSubscribe { events: etx2 }).await.unwrap();
            match next(&mut erx2).await {
                RouteEvent::Update(r) => assert_eq!(r.prefix.to_string(), "198.51.100.0/24"),
                other => panic!("expected snapshot update, got {other:?}"),
            }
            assert!(matches!(next(&mut erx2).await, RouteEvent::EndOfDump));
            // Dropping utx/stx/_qtx here closes every router input → the loop ends.
        };

        tokio::join!(router, driver);
    }

    #[tokio::test]
    async fn static_reload_applies_delta_and_leaves_learned_routes_untouched() {
        let mut rib = Rib::new();
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let mut exported: BTreeMap<(u32, Prefix), Route> = BTreeMap::new();
        let mut subs: Vec<Subscriber<RouteEvent>> = Vec::new();
        let mut failed = BTreeSet::new();

        // A learned BGP route and an initial static are already in the RIB/FIB —
        // the state a running daemon holds before a SIGHUP.
        let learned = bgp_route("203.0.113.0/24", 10);
        rib.update(learned.clone());
        fib.apply(FibChange::Install(learned.clone()))
            .await
            .unwrap();
        exported.insert((learned.table, learned.prefix), learned.clone());
        let old_static = static_route("10.0.0.0/24");
        rib.update(old_static.clone());
        fib.apply(FibChange::Install(old_static.clone()))
            .await
            .unwrap();
        exported.insert((old_static.table, old_static.prefix), old_static.clone());

        let mut current: BTreeMap<(u32, Prefix), Route> = BTreeMap::new();
        current.insert((old_static.table, old_static.prefix), old_static.clone());

        // Reload: drop 10.0.0.0/24, add 172.16.0.0/24. The BGP route is not part of
        // the static set, so it must be left exactly in place.
        let new_static = static_route("172.16.0.0/24");
        reload_statics(
            &mut rib,
            &fib,
            None,
            &mut exported,
            &mut subs,
            &mut failed,
            &mut current,
            vec![new_static.clone()],
        )
        .await;

        let owned = fib.owned_routes().await.unwrap();
        // The added static is the best path for its prefix and is programmed.
        assert!(rib.best_in(new_static.table, &new_static.prefix).is_some());
        assert!(owned.iter().any(|r| r.prefix == new_static.prefix));
        // The removed static is gone from both the RIB and the FIB.
        assert!(rib.best_in(old_static.table, &old_static.prefix).is_none());
        assert!(!owned.iter().any(|r| r.prefix == old_static.prefix));
        // The learned BGP route is untouched — same protocol, still in the FIB.
        let b = rib.best(&learned.prefix).expect("bgp route still present");
        assert_eq!(b.protocol, Protocol::Bgp);
        assert!(owned.iter().any(|r| r.prefix == learned.prefix));
        // `current` now reflects the new desired set.
        assert_eq!(current.len(), 1);
        assert!(current.contains_key(&(new_static.table, new_static.prefix)));
    }

    #[tokio::test]
    async fn static_reload_leaves_an_unchanged_route_in_place() {
        // A reload whose static set is identical to the running one must be a no-op
        // for the RIB: the unchanged route keeps its exact RIB entry.
        let mut rib = Rib::new();
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let mut exported: BTreeMap<(u32, Prefix), Route> = BTreeMap::new();
        let mut subs: Vec<Subscriber<RouteEvent>> = Vec::new();
        let mut failed = BTreeSet::new();

        let kept = static_route("10.0.0.0/24");
        rib.update(kept.clone());
        let mut current: BTreeMap<(u32, Prefix), Route> = BTreeMap::new();
        current.insert((kept.table, kept.prefix), kept.clone());

        reload_statics(
            &mut rib,
            &fib,
            None,
            &mut exported,
            &mut subs,
            &mut failed,
            &mut current,
            vec![kept.clone()],
        )
        .await;

        // Still exactly one static, unchanged, and no route-export churn happened.
        assert_eq!(current.len(), 1);
        assert_eq!(rib.best_in(kept.table, &kept.prefix), Some(&kept));
    }

    /// A [`Fib`] whose first `fail_installs` install attempts return a transient
    /// error, then succeed — modelling an ENOBUFS burst that clears.
    struct FlakyFib {
        inner: MemoryFib,
        fail_installs: u32,
        fail_removes: u32,
    }

    impl Fib for FlakyFib {
        fn remove_owned(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
            if self.fail_removes > 0 {
                self.fail_removes -= 1;
                return Err(wren_core::FibError::new("transient ENOBUFS on remove"));
            }
            self.inner.remove_owned(route)
        }
        fn apply(&mut self, change: &FibChange) -> Result<(), wren_core::FibError> {
            if matches!(change, FibChange::Install(_)) && self.fail_installs > 0 {
                self.fail_installs -= 1;
                return Err(wren_core::FibError::new("transient ENOBUFS"));
            }
            self.inner.apply(change)
        }

        fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
            self.inner.owned_routes()
        }
    }

    #[tokio::test]
    async fn failed_fib_install_is_queued_and_healed_by_reconcile() {
        // A route whose first install attempt fails: it lands in `failed`, not the
        // FIB, and is not lost.
        let mut rib = Rib::new();
        let fib = crate::fib::spawn(Box::new(FlakyFib {
            inner: MemoryFib::default(),
            fail_installs: 1,
            fail_removes: 0,
        }));
        let mut exported = BTreeMap::new();
        let mut subs = Vec::new();
        let mut failed = BTreeSet::new();

        apply(
            &mut rib,
            &fib,
            RouteUpdate::Announce(bgp_route("198.51.100.0/24", 5)),
            &ImportFilters::new(),
            None,
            &mut exported,
            &mut subs,
            &mut failed,
        )
        .await;
        let key = (wren_core::RT_TABLE_MAIN, "198.51.100.0/24".parse().unwrap());
        assert!(
            fib.owned_routes().await.unwrap().is_empty(),
            "install should have failed"
        );
        assert!(
            failed.contains(&key),
            "failed prefix must be queued for retry"
        );

        // The reconcile tick re-derives the desired state from the RIB and, now that
        // the kernel error has cleared, installs the route and clears the queue.
        retry_failed(&rib, &fib, None, &mut exported, &mut subs, &mut failed).await;
        assert!(
            fib.owned_routes()
                .await
                .unwrap()
                .iter()
                .any(|r| (r.table, r.prefix) == key),
            "route should self-heal"
        );
        assert!(failed.is_empty(), "queue must clear once the write lands");
    }

    #[tokio::test]
    async fn reconcile_removes_a_failed_prefix_whose_best_path_vanished() {
        // A prefix queued as failed whose RIB best path has since disappeared must be
        // reconciled as a removal, not re-installed.
        let rib = Rib::new();
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let mut exported = BTreeMap::new();
        let mut subs: Vec<Subscriber<RouteEvent>> = Vec::new();
        let mut failed = BTreeSet::new();
        let key = (wren_core::RT_TABLE_MAIN, "203.0.113.0/24".parse().unwrap());
        failed.insert(key);

        // RIB has no best path for the prefix → reconcile issues a remove and clears
        // the queue (MemoryFib remove of an absent key is a no-op success).
        retry_failed(&rib, &fib, None, &mut exported, &mut subs, &mut failed).await;
        assert!(
            failed.is_empty(),
            "vanished prefix must leave the retry queue"
        );
        assert!(fib.owned_routes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_exact_withdraw_keeps_identity_until_retry_succeeds() {
        let route = bgp_route("203.0.113.0/24", 20);
        let key = (route.table, route.prefix);
        let mut inner = MemoryFib::default();
        inner.apply(&FibChange::Install(route.clone())).unwrap();
        let fib = crate::fib::spawn(Box::new(FlakyFib {
            inner,
            fail_installs: 0,
            fail_removes: 1,
        }));
        let mut exported = BTreeMap::from([(key, route)]);
        let mut failed = BTreeSet::new();
        let (tx, mut rx) = mpsc::channel(2);
        let mut subs = vec![Subscriber::direct(tx)];
        program_fib(
            &fib,
            FibChange::Remove {
                table: key.0,
                prefix: key.1,
            },
            None,
            &mut exported,
            &mut subs,
            &mut failed,
        )
        .await;
        assert!(failed.contains(&key));
        assert!(
            exported.contains_key(&key),
            "do not lose exact deletion identity on failure"
        );
        assert_eq!(fib.owned_routes().await.unwrap().len(), 1);
        assert!(
            rx.try_recv().is_err(),
            "do not report a withdrawal that failed"
        );
        retry_failed(
            &Rib::new(),
            &fib,
            None,
            &mut exported,
            &mut subs,
            &mut failed,
        )
        .await;
        assert!(exported.is_empty() && failed.is_empty());
        assert!(fib.owned_routes().await.unwrap().is_empty());
        assert!(
            matches!(rx.try_recv().unwrap(), Feed::Event(RouteEvent::Withdraw { table, prefix })
            if (table, prefix) == key)
        );
    }

    #[derive(Default)]
    struct LiveFaultFib {
        routes: Vec<Route>,
        fail_remove: bool,
        error_after_install: bool,
        fail_read_after_install: bool,
        fail_next_read: bool,
        refuse_install: bool,
        /// Reads back every gateway as another one.
        misread: bool,
        operations: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
    }

    impl Fib for LiveFaultFib {
        fn apply(&mut self, change: &FibChange) -> Result<(), wren_core::FibError> {
            let FibChange::Install(route) = change else {
                panic!("broad deletion forbidden")
            };
            self.operations.lock().unwrap().push("install");
            if self.refuse_install {
                return Err(wren_core::FibError::new("injected refusal"));
            }
            // Like Linux: whatever has this prefix and metric is replaced.
            self.routes.retain(|old| {
                !(old.table == route.table
                    && old.prefix == route.prefix
                    && old.metric == route.metric)
            });
            self.routes.push(route.clone());
            self.fail_next_read = std::mem::take(&mut self.fail_read_after_install);
            if std::mem::take(&mut self.error_after_install) {
                return Err(wren_core::FibError::new("injected lost ACK after effect"));
            }
            Ok(())
        }
        fn remove_owned(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
            self.operations.lock().unwrap().push("remove");
            if std::mem::take(&mut self.fail_remove) {
                return Err(wren_core::FibError::new("injected failed withdrawal"));
            }
            let misread = self.misread;
            self.routes.retain(|old| {
                old != route
                    && !(misread && old.prefix == route.prefix && old.metric == route.metric)
            });
            Ok(())
        }
        fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
            self.operations.lock().unwrap().push("read");
            if std::mem::take(&mut self.fail_next_read) {
                return Err(wren_core::FibError::new("injected failed readback"));
            }
            let mut routes = self.routes.clone();
            if self.misread {
                for hop in routes.iter_mut().flat_map(|route| &mut route.nexthops) {
                    hop.gateway = Some("192.0.2.200".parse().unwrap());
                }
            }
            Ok(routes)
        }
    }

    /// A kernel with `routes`, a RIB that wants `wanted`, and one pass at a time.
    struct Pending {
        fib: FibHandle,
        operations: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
        rib: Rib,
        exported: ExportedRoutes,
        failed: BTreeSet<(u32, Prefix)>,
        subscribers: Vec<Subscriber<RouteEvent>>,
        events: mpsc::Receiver<Feed<RouteEvent>>,
    }

    impl Pending {
        /// Everything in the kernel except BGP routes was exported before.
        fn new(kernel: LiveFaultFib, wanted: &[&Route]) -> Self {
            let mut rib = Rib::new();
            for route in wanted {
                rib.update((*route).clone());
            }
            let (tx, events) = mpsc::channel(10);
            Self {
                operations: kernel.operations.clone(),
                exported: by_key(
                    kernel
                        .routes
                        .iter()
                        .rev()
                        .filter(|route| route.protocol != Protocol::Bgp)
                        .cloned(),
                ),
                fib: crate::fib::spawn(Box::new(kernel)),
                rib,
                failed: BTreeSet::new(),
                subscribers: vec![Subscriber::direct(tx)],
                events,
            }
        }

        async fn pass(&mut self) -> (bool, Vec<&'static str>) {
            self.operations.lock().unwrap().clear();
            let managed = self.exported.keys().copied().collect();
            let converged = reconcile_desired(
                &self.rib,
                &self.fib,
                &HashMap::new(),
                None,
                &mut self.exported,
                &mut self.subscribers,
                &mut self.failed,
                &managed,
            )
            .await;
            (converged, self.operations.lock().unwrap().clone())
        }

        fn events(&mut self) -> Vec<String> {
            std::iter::from_fn(|| self.events.try_recv().ok())
                .map(|event| match event {
                    Feed::Event(RouteEvent::Update(route)) => {
                        format!("{} metric {}", route.prefix, route.metric)
                    }
                    Feed::Event(RouteEvent::Withdraw { prefix, .. }) => format!("{prefix} gone"),
                    _ => "other".into(),
                })
                .collect()
        }
    }

    #[tokio::test]
    async fn withdrawals_precede_installs_and_the_monitor_reports_what_the_kernel_has() {
        let withdrawn = static_route("192.0.2.0/24");
        let original = static_route("198.51.100.0/24");
        let mut sibling = original.clone();
        sibling.metric = 40;
        let mut wanted = original.clone();
        wanted.metric = 27;
        let foreign_key = bgp_route("203.0.113.0/24", 99);
        let mut pending = Pending::new(
            LiveFaultFib {
                routes: vec![
                    withdrawn.clone(),
                    original.clone(),
                    sibling,
                    foreign_key.clone(),
                ],
                fail_remove: true,
                ..Default::default()
            },
            &[&wanted],
        );
        let key = (original.table, original.prefix);

        let (converged, operations) = pending.pass().await;
        assert!(!converged);
        assert_eq!(
            operations,
            ["read", "remove", "read"],
            "a failed withdrawal prohibits every installation"
        );
        assert_eq!(pending.exported.get(&key), Some(&original));

        let (tx, events) = mpsc::channel(10);
        (pending.subscribers, pending.events) = (vec![Subscriber::direct(tx)], events);
        let (converged, operations) = pending.pass().await;
        assert!(converged);
        assert_eq!(
            operations,
            ["read", "remove", "read", "install", "read", "remove", "remove", "read"]
        );
        assert_eq!(
            pending.fib.owned_routes().await.unwrap(),
            vec![foreign_key, wanted.clone()]
        );
        assert_eq!(pending.exported.get(&key), Some(&wanted));
        assert_eq!(
            pending.events(),
            ["192.0.2.0/24 gone", "198.51.100.0/24 metric 27"]
        );
    }

    #[tokio::test]
    async fn a_changed_gateway_is_replaced_and_never_removed() {
        let old = static_route("198.51.100.0/24");
        let mut new = old.clone();
        new.nexthops = vec![NextHop::via("192.0.2.99".parse().unwrap())];
        let kernel = LiveFaultFib {
            routes: vec![old],
            ..Default::default()
        };
        let mut pending = Pending::new(kernel, &[&new]);
        let (converged, operations) = pending.pass().await;
        assert!(converged);
        assert_eq!(operations, ["read", "install", "read"]);
        assert_eq!(pending.fib.owned_routes().await.unwrap(), vec![new]);
        assert_eq!(pending.events(), ["198.51.100.0/24 metric 0"]);
    }

    #[tokio::test]
    async fn a_route_the_kernel_took_stays_even_if_it_is_not_recognised() {
        let new = static_route("198.51.100.0/24");
        let mut sibling = new.clone();
        sibling.metric = 40;
        let kernel = LiveFaultFib {
            routes: vec![sibling],
            misread: true,
            ..Default::default()
        };
        let mut pending = Pending::new(kernel, &[&new]);
        let (converged, operations) = pending.pass().await;
        assert!(!converged);
        assert_eq!(operations, ["read", "install", "read", "remove", "read"]);
        let metrics: Vec<_> = pending.fib.owned_routes().await.unwrap();
        let metrics: Vec<_> = metrics.iter().map(|route| route.metric).collect();
        assert_eq!(metrics, [0], "only the other metric goes");
    }

    #[tokio::test]
    async fn a_route_that_is_no_longer_wanted_goes_even_if_its_successor_is_refused() {
        let old = static_route("198.51.100.0/24");
        let mut new = old.clone();
        new.nexthops = vec![NextHop::via("192.0.2.99".parse().unwrap())];
        let kernel = LiveFaultFib {
            routes: vec![old],
            refuse_install: true,
            ..Default::default()
        };
        let mut pending = Pending::new(kernel, &[&new]);
        let (converged, operations) = pending.pass().await;
        assert!(!converged);
        assert_eq!(operations, ["read", "install", "read", "remove", "read"]);
        assert_eq!(pending.fib.owned_routes().await.unwrap(), vec![]);
        assert_eq!(pending.events(), ["198.51.100.0/24 gone"]);
    }

    #[tokio::test]
    async fn applied_despite_error_is_owned_and_withdrawn_by_subsequent_reject_or_connected_best() {
        for connected in [false, true] {
            let route = static_route("198.51.100.0/24");
            let key = (route.table, route.prefix);
            let fib = crate::fib::spawn(Box::new(LiveFaultFib {
                routes: vec![],
                fail_remove: false,
                error_after_install: true,
                operations: Default::default(),
                ..Default::default()
            }));
            let mut rib = Rib::new();
            rib.update(route.clone());
            let mut exported = BTreeMap::new();
            let mut failed = BTreeSet::new();
            let managed = BTreeSet::from([key]);
            let mut subscribers = vec![];
            assert!(
                !reconcile_desired(
                    &rib,
                    &fib,
                    &HashMap::new(),
                    None,
                    &mut exported,
                    &mut subscribers,
                    &mut failed,
                    &managed
                )
                .await
            );
            assert_eq!(fib.owned_routes().await.unwrap(), vec![route.clone()]);
            let reject = Filter::reject_all();
            if connected {
                let mut local = route;
                local.protocol = Protocol::Connected;
                local.preference = Protocol::Connected.default_preference();
                rib.update(local);
                assert_eq!(
                    rib.best_in(key.0, &key.1).unwrap().protocol,
                    Protocol::Connected
                );
            }
            assert!(
                reconcile_desired(
                    &rib,
                    &fib,
                    &HashMap::new(),
                    (!connected).then_some(&reject),
                    &mut exported,
                    &mut subscribers,
                    &mut failed,
                    &managed
                )
                .await
            );
            assert!(fib.owned_routes().await.unwrap().is_empty());
            assert!(exported.is_empty());
        }
    }

    #[tokio::test]
    async fn lost_ack_and_readback_then_failed_denial_never_produces_a_clean_empty_monitor() {
        let route = static_route("198.51.100.0/24");
        let key = (route.table, route.prefix);
        let fib = crate::fib::spawn(Box::new(LiveFaultFib {
            error_after_install: true,
            fail_read_after_install: true,
            fail_remove: true,
            ..Default::default()
        }));
        let desired = BTreeMap::from([(key, route.clone())]);
        let keys = BTreeSet::from([key]);
        let mut exported = BTreeMap::new();
        let mut failed = BTreeSet::new();
        let (tx, mut rx) = mpsc::channel(10);
        let mut subs = vec![Subscriber::direct(tx)];
        let mut valid = true;
        assert!(!reconcile_selected(
            &desired,
            &fib,
            &mut exported,
            &mut subs,
            &mut failed,
            &keys,
            &mut valid,
            &mut PassLog::default()
        )
        .await
        .converged());
        assert!(!valid && exported.is_empty());
        assert!(
            rx.recv().await.is_none(),
            "unknown inventory closes rather than fabricating an empty dump"
        );
        assert_eq!(fib.owned_routes().await.unwrap(), vec![route.clone()]);
        assert!(!reconcile_selected(
            &BTreeMap::new(),
            &fib,
            &mut exported,
            &mut subs,
            &mut failed,
            &keys,
            &mut valid,
            &mut PassLog::default()
        )
        .await
        .converged());
        assert!(
            valid,
            "sole observed old route is representable even when never cached"
        );
        assert_eq!(exported.get(&key), Some(&route));
        assert!(reconcile_selected(
            &BTreeMap::new(),
            &fib,
            &mut exported,
            &mut subs,
            &mut failed,
            &keys,
            &mut valid,
            &mut PassLog::default()
        )
        .await
        .converged());
        assert!(valid && exported.is_empty());
    }

    #[test]
    fn a_batch_reports_withdrawals_then_changes_and_leaves_other_prefixes_alone() {
        let with_metric = |prefix: &str, metric| {
            let mut route = static_route(prefix);
            route.metric = metric;
            ((route.table, route.prefix), route)
        };
        let gone = with_metric("10.0.2.0/24", 1);
        let same = with_metric("10.0.3.0/24", 1);
        let changed = with_metric("10.0.1.0/24", 2);
        let new = with_metric("10.0.4.0/24", 1);
        let other = with_metric("10.0.0.0/24", 1);
        let old = with_metric("10.0.1.0/24", 1);
        let mut exported = ExportedRoutes::from([old, gone.clone(), same.clone(), other.clone()]);
        let desired = ExportedRoutes::from([changed.clone(), same.clone(), new.clone()]);
        let keys = BTreeSet::from([changed.0, gone.0, same.0, new.0]);
        // The kernel lost the prefix that is not in this batch. That is for its own pass.
        let observed: Vec<_> = desired.values().cloned().collect();
        let (tx, mut rx) = mpsc::channel(10);
        let mut subs = vec![Subscriber::direct(tx)];

        assert!(observed_exports(
            &desired,
            &observed,
            &keys,
            &mut exported,
            &mut subs
        ));

        let mut messages = Vec::new();
        while let Ok(event) = rx.try_recv() {
            use crate::monitor::Feed;
            messages.push(match event {
                Feed::Event(RouteEvent::Withdraw { prefix, .. }) => format!("- {prefix}"),
                Feed::Event(RouteEvent::Update(route)) => {
                    format!("+ {} {}", route.prefix, route.metric)
                }
                other => panic!("unexpected {other:?}"),
            });
        }
        assert_eq!(
            messages,
            ["- 10.0.2.0/24", "+ 10.0.1.0/24 2", "+ 10.0.4.0/24 1"]
        );
        assert_eq!(exported, ExportedRoutes::from([changed, same, new, other]));
    }

    #[test]
    fn a_prefix_with_two_routes_leaves_the_exports_of_the_whole_batch_untouched() {
        let gone = static_route("10.0.1.0/24");
        let twice = static_route("10.0.2.0/24");
        let mut sibling = twice.clone();
        sibling.metric = 99;
        let key = |route: &Route| (route.table, route.prefix);
        let before = ExportedRoutes::from([(key(&gone), gone.clone())]);
        let mut exported = before.clone();
        let desired = ExportedRoutes::from([(key(&twice), twice.clone())]);
        let keys = BTreeSet::from([key(&gone), key(&twice)]);
        let (tx, mut rx) = mpsc::channel(10);
        let mut subs = vec![Subscriber::direct(tx)];
        let observed = [twice, sibling];

        assert!(!observed_exports(
            &desired,
            &observed,
            &keys,
            &mut exported,
            &mut subs
        ));

        assert_eq!(exported, before);
        assert!(subs.is_empty());
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn ambiguous_sibling_inventory_drops_monitor_until_readback_proves_one_identity() {
        let route = static_route("198.51.100.0/24");
        let key = (route.table, route.prefix);
        let mut sibling = route.clone();
        sibling.metric = 99;
        let fib = crate::fib::spawn(Box::new(LiveFaultFib {
            routes: vec![route.clone(), sibling],
            fail_remove: true,
            ..Default::default()
        }));
        let desired = BTreeMap::from([(key, route.clone())]);
        let keys = BTreeSet::from([key]);
        let mut exported = desired.clone();
        let mut failed = BTreeSet::new();
        let (tx, mut rx) = mpsc::channel(10);
        let mut subs = vec![Subscriber::direct(tx)];
        let mut valid = true;
        assert!(!reconcile_selected(
            &desired,
            &fib,
            &mut exported,
            &mut subs,
            &mut failed,
            &keys,
            &mut valid,
            &mut PassLog::default()
        )
        .await
        .converged());
        assert!(!valid);
        assert!(rx.recv().await.is_none());
        assert!(reconcile_selected(
            &desired,
            &fib,
            &mut exported,
            &mut subs,
            &mut failed,
            &keys,
            &mut valid,
            &mut PassLog::default()
        )
        .await
        .converged());
        assert!(valid);
        assert_eq!(exported, desired);
    }

    #[tokio::test]
    async fn runtime_vrf_then_global_exports_rewrite_once_in_repair_and_deny_unchanged_static() {
        let mut route = static_route("198.51.100.0/24");
        route.table = 100;
        route.metric = 10;
        let key = (route.table, route.prefix);
        let increment = |amount| Filter {
            rules: vec![Rule {
                matcher: Match::default(),
                modify: Modify {
                    add_metric: Some(amount),
                    ..Modify::default()
                },
                action: Action::Accept,
            }],
            default: Action::Accept,
        };
        let vrf = HashMap::from([(100, increment(7))]);
        let global = increment(10);
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let mut rib = Rib::new();
        rib.update(route);
        let mut exported = BTreeMap::new();
        let mut failed = BTreeSet::new();
        let mut subs = vec![];
        for _ in 0..3 {
            assert!(
                reconcile_desired(
                    &rib,
                    &fib,
                    &vrf,
                    Some(&global),
                    &mut exported,
                    &mut subs,
                    &mut failed,
                    &BTreeSet::from([key])
                )
                .await
            );
            assert_eq!(exported[&key].metric, 27);
            fib.remove_owned(exported[&key].clone()).await.unwrap();
        }
        // Restore once, then change only policy: static/RIB input is identical.
        assert!(
            reconcile_desired(
                &rib,
                &fib,
                &vrf,
                Some(&global),
                &mut exported,
                &mut subs,
                &mut failed,
                &BTreeSet::from([key])
            )
            .await
        );
        assert!(
            reconcile_desired(
                &rib,
                &fib,
                &HashMap::from([(100, Filter::reject_all())]),
                Some(&global),
                &mut exported,
                &mut subs,
                &mut failed,
                &BTreeSet::from([key])
            )
            .await
        );
        assert!(exported.is_empty());
        assert!(fib.owned_routes().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn full_reconcile_removes_drift_at_current_denied_rib_prefix_without_history() {
        let route = static_route("198.51.100.0/24");
        let mut rib = Rib::new();
        rib.update(route.clone());
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let reject = Filter::reject_all();
        let mut exported = BTreeMap::new();
        let mut failed = BTreeSet::new();
        let mut subs = vec![];
        assert!(
            reconcile_desired(
                &rib,
                &fib,
                &HashMap::new(),
                Some(&reject),
                &mut exported,
                &mut subs,
                &mut failed,
                &BTreeSet::new()
            )
            .await
        );
        // Both cache and historical keys are empty after confirmed denial.
        fib.apply(FibChange::Install(route)).await.unwrap();
        assert!(
            reconcile_desired(
                &rib,
                &fib,
                &HashMap::new(),
                Some(&reject),
                &mut exported,
                &mut subs,
                &mut failed,
                &BTreeSet::new()
            )
            .await
        );
        assert!(fib.owned_routes().await.unwrap().is_empty());
    }

    #[test]
    fn old_completion_cannot_overwrite_new_generation_and_unknown_empty_inventory_is_not_converged()
    {
        let (status, _) = watch::channel(ReloadStatus {
            generation: 2,
            state: "pending",
            pending_prefixes: 0,
            detail: None,
            failed_routes: Vec::new(),
            ..ReloadStatus::startup()
        });
        publish_completion(
            &status,
            1,
            &BTreeSet::new(),
            &Pass::Converged,
            &Statics::default(),
        );
        assert_eq!(status.borrow().state, "pending");
        publish_completion(
            &status,
            2,
            &BTreeSet::new(),
            &Pass::Unknown,
            &Statics::default(),
        );
        assert_eq!(status.borrow().state, "pending");
        publish_completion(
            &status,
            2,
            &BTreeSet::new(),
            &Pass::Converged,
            &Statics::default(),
        );
        assert_eq!(status.borrow().state, "converged");
        assert_eq!(
            ReloadStatus::startup().render(),
            "scope routing\ngeneration 0\nstate converged\npending-prefixes 0\n"
        );
    }

    #[tokio::test]
    async fn real_loop_skips_rejected_updates_commits_duplicate_last_and_forgets_verified_withdrawals(
    ) {
        let operations = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let fib = crate::fib::spawn(Box::new(LiveFaultFib {
            operations: operations.clone(),
            ..Default::default()
        }));
        let (updates, updates_rx) = mpsc::channel(16);
        let (_queries, queries_rx) = mpsc::channel(4);
        let (subscribe, subscribe_rx) = mpsc::channel(4);
        let (reloads, reload_rx) = mpsc::channel(1);
        let (status, progress) = watch::channel(ReloadStatus::startup());
        let imports = HashMap::from([(Protocol::Bgp, Filter::reject_all())]);
        let router = async {
            run(
                &mut Rib::new(),
                &fib,
                updates_rx,
                &imports,
                None,
                watch::channel(RedistTargets::new()).1,
                &[],
                queries_rx,
                subscribe_rx,
                StartupRoutes::default(),
                reload_rx,
                status.clone(),
                &HashMap::new(),
                mpsc::channel(1).1,
            )
            .await;
        };
        let driver = async {
            for _ in 0..100 {
                updates
                    .send(RouteUpdate::Announce(bgp_route("203.0.113.0/24", 10)))
                    .await
                    .unwrap();
            }
            // Full capacity proves all updates were received; a rejected batch
            // has no awaiting FIB work after its final recv.
            while updates.capacity() != 16 {
                tokio::task::yield_now().await;
            }
            assert!(
                operations.lock().unwrap().is_empty(),
                "no-op input must not dump or write FIB"
            );
            async fn commit(
                tx: &mpsc::Sender<RouterReload>,
                status: &watch::Sender<ReloadStatus>,
                progress: &mut watch::Receiver<ReloadStatus>,
                generation: u64,
                routes: Vec<Route>,
            ) {
                let mut receipt = ReloadStatus::startup();
                receipt.generation = generation;
                receipt.state = "pending";
                receipt.in_flight = true;
                tx.try_send(RouterReload {
                    generation,
                    statics: routes,
                    imports: HashMap::from([(Protocol::Bgp, Filter::reject_all())]),
                    fib_export: None,
                    vrf_exports: HashMap::new(),
                })
                .unwrap();
                status.send_replace(receipt);
                progress
                    .wait_for(|value| value.generation == generation && value.state == "converged")
                    .await
                    .unwrap();
                assert!(!status.borrow().in_flight);
            }
            let mut progress = progress;
            let first = static_route("198.51.100.0/24");
            let mut last = first.clone();
            last.metric = 27;
            commit(
                &reloads,
                &status,
                &mut progress,
                1,
                vec![first, last.clone()],
            )
            .await;
            assert_eq!(fib.owned_routes().await.unwrap(), vec![last.clone()]);
            let (events, mut stream) = mpsc::channel(4);
            subscribe.send(RouteSubscribe { events }).await.unwrap();
            assert!(
                matches!(stream.recv().await.unwrap(), Feed::Event(RouteEvent::Update(route)) if route == last)
            );
            assert!(matches!(
                stream.recv().await.unwrap(),
                Feed::Event(RouteEvent::EndOfDump)
            ));
            commit(&reloads, &status, &mut progress, 2, vec![]).await;
            assert!(fib.owned_routes().await.unwrap().is_empty());
            assert!(matches!(
                stream.recv().await.unwrap(),
                Feed::Event(RouteEvent::Withdraw { .. })
            ));
            // A historical prefix no longer configured/failed/exported must not
            // grant this router perpetual ownership over a later writer's route.
            fib.apply(FibChange::Install(last.clone())).await.unwrap();
            let next = static_route("192.0.2.128/25");
            commit(&reloads, &status, &mut progress, 3, vec![next.clone()]).await;
            let routes = fib.owned_routes().await.unwrap();
            assert_eq!(routes.len(), 2);
            assert!(routes.contains(&last) && routes.contains(&next));
            drop(updates);
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(router, driver);
        })
        .await
        .unwrap();
    }

    /// A [`Fib`] that refuses every install of the prefixes in `refuse`, with
    /// the error netlink gives a route it cannot express — what OSPFv3's
    /// on-link route for a shared /64 met on a real kernel.
    struct RefusingFib {
        inner: MemoryFib,
        refuse: Vec<Prefix>,
        kind: FibErrorKind,
    }

    impl Fib for RefusingFib {
        fn apply(&mut self, change: &FibChange) -> Result<(), wren_core::FibError> {
            if let FibChange::Install(route) = change {
                if self.refuse.contains(&route.prefix) {
                    let error = "route nexthop has neither gateway nor interface";
                    return Err(wren_core::FibError::new(error).of_kind(self.kind));
                }
            }
            self.inner.apply(change)
        }
        fn remove_owned(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
            self.inner.remove_owned(route)
        }
        fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
            self.inner.owned_routes()
        }
    }

    fn on_link_ospf_route(prefix: &str) -> Route {
        Route::new(
            prefix.parse().unwrap(),
            Protocol::Ospf,
            vec![NextHop {
                gateway: None,
                iface: None,
                weight: 1,
                onlink: false,
            }],
            1,
        )
    }

    /// Drive the real router loop over `fib`: announce `learned`, then admit
    /// routing generation 1 carrying `statics`, and return the status the
    /// generation settles on (or the still-pending one after two seconds,
    /// well inside the 15 s retry tick).
    async fn reload_outcome(
        fib: RefusingFib,
        learned: Vec<Route>,
        statics: Vec<Route>,
    ) -> (ReloadStatus, Vec<Route>) {
        let fib = crate::fib::spawn(Box::new(fib));
        let (updates, updates_rx) = mpsc::channel(16);
        let (_queries, queries_rx) = mpsc::channel(4);
        let (_subscribe, subscribe_rx) = mpsc::channel(4);
        let (reloads, reload_rx) = mpsc::channel(1);
        let (status, mut progress) = watch::channel(ReloadStatus::startup());
        let mut rib = Rib::new();
        let (imports, vrf_exports) = (ImportFilters::new(), HashMap::new());
        let router = run(
            &mut rib,
            &fib,
            updates_rx,
            &imports,
            None,
            watch::channel(RedistTargets::new()).1,
            &[],
            queries_rx,
            subscribe_rx,
            StartupRoutes::default(),
            reload_rx,
            status.clone(),
            &vrf_exports,
            mpsc::channel(1).1,
        );
        let driver = async {
            for route in learned {
                updates.send(RouteUpdate::Announce(route)).await.unwrap();
            }
            while updates.capacity() != 16 || status.borrow().in_flight {
                tokio::task::yield_now().await;
            }
            let mut receipt = status.borrow().clone();
            receipt.generation = 1;
            receipt.state = "pending";
            receipt.in_flight = true;
            reloads
                .try_send(RouterReload {
                    generation: 1,
                    statics,
                    imports: ImportFilters::new(),
                    fib_export: None,
                    vrf_exports: HashMap::new(),
                })
                .unwrap();
            status.send_replace(receipt);
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                progress.wait_for(|v| v.generation == 1 && !v.in_flight && v.state != "pending"),
            )
            .await;
            let outcome = status.borrow().clone();
            drop(updates);
            outcome
        };
        let (_, outcome) = tokio::join!(router, driver);
        let installed = fib.owned_routes().await.unwrap();
        (outcome, installed)
    }

    /// One learned route the kernel refuses must not hold a routing reload
    /// open: the generation's own static is installed, the reload completes as
    /// `degraded`, and the receipt names the refused route. Before, the
    /// refused route stayed in the failed set, the generation stayed `pending`
    /// for good, `wren reload` timed out after 30 s and every Sentinel commit
    /// failed while OSPFv3 ran on a shared /64.
    #[tokio::test]
    async fn a_refused_learned_route_completes_the_reload_as_degraded_and_names_it() {
        let shared = on_link_ospf_route("2001:db8::/64");
        let configured = static_route("198.51.100.0/24");
        let fib = RefusingFib {
            inner: MemoryFib::default(),
            kind: FibErrorKind::Failed,
            refuse: vec![shared.prefix],
        };
        let (outcome, installed) =
            reload_outcome(fib, vec![shared], vec![configured.clone()]).await;
        assert_eq!(outcome.state, "degraded", "{}", outcome.render());
        assert!(outcome.is_complete());
        assert_eq!(installed, vec![configured]);
        assert_eq!(
            outcome.failed_routes,
            vec![FailedRoute {
                table: wren_core::RT_TABLE_MAIN,
                prefix: "2001:db8::/64".parse().unwrap(),
                protocol: Protocol::Ospf,
            }]
        );
        assert!(outcome
            .render()
            .contains("failed-route 254 2001:db8::/64 ospf\n"));
    }

    /// A refused static route ends the reload too, and the receipt names it.
    #[tokio::test]
    async fn a_refused_static_route_completes_the_reload_as_degraded_and_names_it() {
        let configured = static_route("198.51.100.0/24");
        let fib = RefusingFib {
            inner: MemoryFib::default(),
            kind: FibErrorKind::Unreachable,
            refuse: vec![configured.prefix],
        };
        let (outcome, installed) = reload_outcome(fib, vec![], vec![configured]).await;
        assert_eq!(outcome.state, "degraded", "{}", outcome.render());
        assert!(installed.is_empty());
        assert!(outcome
            .render()
            .contains("failed-route 254 198.51.100.0/24 static\n"));
    }

    #[test]
    fn a_receipt_names_at_most_sixteen_refused_routes_and_counts_the_rest() {
        let mut status = ReloadStatus::startup();
        status.state = "degraded";
        status.failed_routes = (0..20u8)
            .map(|i| FailedRoute {
                table: 254,
                prefix: format!("10.{i}.0.0/16").parse().unwrap(),
                protocol: Protocol::Bgp,
            })
            .collect();
        let text = status.render();
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("failed-route "))
                .count(),
            16
        );
        assert!(text.ends_with("failed-routes-omitted 4\n"), "{text}");
    }

    /// A [`Fib`] that counts install writes — to prove a coalesced burst hits the
    /// forwarding plane once, not once per intermediate best-path change. The count
    /// lives behind a shared `Arc` so the test can read it after the FIB moves onto
    /// its worker thread.
    struct CountingFib {
        inner: MemoryFib,
        installs: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Fib for CountingFib {
        fn remove_owned(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
            self.inner.remove_owned(route)
        }
        fn apply(&mut self, change: &FibChange) -> Result<(), wren_core::FibError> {
            if matches!(change, FibChange::Install(_)) {
                self.installs
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            self.inner.apply(change)
        }

        fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
            self.inner.owned_routes()
        }
    }

    #[tokio::test]
    async fn coalescing_collapses_a_prefix_burst_into_one_fib_write() {
        // Three announces for the same prefix, each strictly better (lower metric):
        // driven one at a time this is three FIB installs; coalesced as run() does,
        // it is a single install of the final best path (M7).
        let mut rib = Rib::new();
        let installs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fib = crate::fib::spawn(Box::new(CountingFib {
            inner: MemoryFib::default(),
            installs: installs.clone(),
        }));
        let mut exported = BTreeMap::new();
        let mut subs = Vec::new();
        let mut failed = BTreeSet::new();
        let imports = ImportFilters::new();

        // Fold the whole burst into the RIB first, keeping the net change per prefix.
        let mut coalesced: BTreeMap<(u32, Prefix), FibChange> = BTreeMap::new();
        for metric in [30, 20, 10] {
            if let Some(change) = ingest(
                &mut rib,
                RouteUpdate::Announce(bgp_route("203.0.113.0/24", metric)),
                &imports,
                &mut Refusals::default(),
            ) {
                coalesced.insert(fib_key(&change), change);
            }
        }
        // Each better metric changed the best path, so the RIB produced three changes…
        // …but they collapse onto one prefix key.
        assert_eq!(coalesced.len(), 1, "one prefix → one coalesced change");
        for (_k, change) in coalesced {
            program_fib(&fib, change, None, &mut exported, &mut subs, &mut failed).await;
        }
        assert_eq!(
            installs.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "the burst became a single FIB write"
        );
        let key = (wren_core::RT_TABLE_MAIN, "203.0.113.0/24".parse().unwrap());
        let installed = fib.owned_routes().await.unwrap();
        assert_eq!(
            installed
                .iter()
                .find(|r| (r.table, r.prefix) == key)
                .unwrap()
                .metric,
            10,
            "final best path installed"
        );
    }

    /// Fold redistribution messages into the per-prefix state an engine ends up with.
    fn fold_redistribution(state: &mut BTreeMap<Prefix, bool>, message: Redistribution) {
        match message {
            Redistribution::Announce(route) => state.insert(route.prefix, true),
            Redistribution::Withdraw(prefix) => state.insert(prefix, false),
        };
    }

    #[tokio::test]
    async fn an_engine_that_stops_draining_redistribution_never_stalls_the_router() {
        use std::time::Duration;
        use tokio::time::timeout;

        // Two engines redistribute static routes. "stuck" has a one-slot queue it
        // does not read while it keeps sending updates to the router (#68); "live"
        // drains normally.
        let target = |tx| RedistTarget {
            protocol: Protocol::Ospf,
            sources: HashSet::from([Protocol::Static]),
            filter: None,
            table: wren_core::RT_TABLE_MAIN,
            tx,
        };
        let (stuck_tx, mut stuck_rx) = mpsc::channel(1);
        let (live_tx, mut live_rx) = mpsc::channel(1);
        let mut registry = RedistTargets::new();
        registry.insert("stuck", target(stuck_tx));
        registry.insert("live", target(live_tx));
        let (_registry, redist) = watch::channel(registry);

        let (utx, urx) = mpsc::channel(4);
        let (qtx, qrx) = mpsc::channel::<QueryRequest>(4);
        let (_stx, srx) = mpsc::channel::<RouteSubscribe>(4);
        let (_rtx, rrx) = mpsc::channel::<RouterReload>(4);
        let (status, _status_rx) = watch::channel(ReloadStatus::startup());
        let router = async move {
            let mut rib = Rib::new();
            let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
            run(
                &mut rib,
                &fib,
                urx,
                &ImportFilters::new(),
                None,
                redist,
                &[],
                qrx,
                srx,
                StartupRoutes::default(),
                rrx,
                status,
                &HashMap::new(),
                mpsc::channel(1).1,
            )
            .await;
        };

        let driver = async move {
            let flapped: Prefix = "10.99.0.0/24".parse().unwrap();
            let mut expected: BTreeMap<Prefix, bool> = BTreeMap::new();
            let mut sent = 0usize;
            // The stuck engine floods the router: far more updates than either queue
            // holds, including a prefix that flaps and ends withdrawn.
            let mut live = BTreeMap::new();
            let live_engine = async {
                let seen = &mut live;
                while *seen != expected_final() {
                    let message = timeout(Duration::from_secs(5), live_rx.recv())
                        .await
                        .expect("the live engine keeps receiving redistribution")
                        .unwrap();
                    fold_redistribution(seen, message);
                }
            };
            fn expected_final() -> BTreeMap<Prefix, bool> {
                let mut state: BTreeMap<Prefix, bool> = (0..40)
                    .map(|i| (format!("10.0.{i}.0/24").parse().unwrap(), true))
                    .collect();
                state.insert("10.99.0.0/24".parse().unwrap(), false);
                state
            }
            let flood = async {
                for i in 0..40 {
                    let route = static_route(&format!("10.0.{i}.0/24"));
                    expected.insert(route.prefix, true);
                    timeout(
                        Duration::from_secs(5),
                        utx.send(RouteUpdate::Announce(route)),
                    )
                    .await
                    .expect("the router keeps accepting updates")
                    .unwrap();
                    sent += 1;
                }
                for _ in 0..50 {
                    for update in [
                        RouteUpdate::Announce(static_route("10.99.0.0/24")),
                        RouteUpdate::Withdraw {
                            table: wren_core::RT_TABLE_MAIN,
                            prefix: flapped,
                            protocol: Protocol::Static,
                            source: 0,
                        },
                    ] {
                        timeout(Duration::from_secs(5), utx.send(update))
                            .await
                            .expect("the router keeps accepting updates")
                            .unwrap();
                        sent += 1;
                    }
                }
                expected.insert(flapped, false);
            };
            tokio::join!(flood, live_engine);
            assert_eq!(expected, expected_final());
            // The live engine may have matched mid-flap; it ends on the final state.
            while let Ok(Some(message)) = timeout(Duration::from_millis(300), live_rx.recv()).await
            {
                fold_redistribution(&mut live, message);
            }
            assert_eq!(live, expected);

            // Route installation kept going for everybody.
            let (respond, answer) = tokio::sync::oneshot::channel();
            qtx.send(QueryRequest {
                query: Query::Routes { protocol: None },
                respond,
            })
            .await
            .unwrap();
            let routes = timeout(Duration::from_secs(5), answer)
                .await
                .expect("the router answers queries")
                .unwrap();
            assert!(routes.contains("10.0.39.0/24"), "{routes}");
            assert!(!routes.contains("10.99.0.0/24"), "{routes}");

            // When the stuck engine finally drains, it converges on the final state
            // per prefix, coalesced rather than replaying every flap.
            let mut seen = BTreeMap::new();
            let mut received = 0usize;
            while let Ok(Some(message)) = timeout(Duration::from_millis(300), stuck_rx.recv()).await
            {
                received += 1;
                fold_redistribution(&mut seen, message);
            }
            assert_eq!(seen, expected, "the stuck engine converges on the RIB");
            assert!(
                received < sent / 2,
                "redistribution was coalesced: {received} messages for {sent} updates"
            );
            drop(utx);
        };

        timeout(Duration::from_secs(30), async {
            tokio::join!(router, driver)
        })
        .await
        .expect("router and engines make progress");
    }

    /// A router fed by one engine that redistributes static routes into "ospf",
    /// and the handles a test drives it with.
    struct MonitoredRouter {
        updates: mpsc::Sender<RouteUpdate>,
        subscribe: mpsc::Sender<RouteSubscribe>,
        redistributed: mpsc::Receiver<Redistribution>,
        fib: FibHandle,
        _queries: mpsc::Sender<QueryRequest>,
        _reloads: mpsc::Sender<RouterReload>,
        _registry: watch::Sender<RedistTargets>,
    }

    /// Run [`run`] alongside `driver`, which gets the handles to the router.
    async fn with_monitored_router<D, F>(driver: D)
    where
        D: FnOnce(MonitoredRouter) -> F,
        F: std::future::Future<Output = ()>,
    {
        let (engine_tx, redistributed) = mpsc::channel(SUBSCRIBER_CAP * 2);
        let registry = RedistTargets::from([(
            "ospf",
            RedistTarget {
                protocol: Protocol::Ospf,
                sources: HashSet::from([Protocol::Static]),
                filter: None,
                table: wren_core::RT_TABLE_MAIN,
                tx: engine_tx,
            },
        )]);
        let (registry, redist) = watch::channel(registry);
        let (updates, urx) = mpsc::channel(4);
        let (queries, qrx) = mpsc::channel::<QueryRequest>(4);
        let (subscribe, srx) = mpsc::channel::<RouteSubscribe>(4);
        let (reloads, rrx) = mpsc::channel::<RouterReload>(4);
        let (status, _status_rx) = watch::channel(ReloadStatus::startup());
        let fib = crate::fib::spawn(Box::new(MemoryFib::default()));
        let handles = MonitoredRouter {
            updates,
            subscribe,
            redistributed,
            fib: fib.clone(),
            _queries: queries,
            _reloads: reloads,
            _registry: registry,
        };
        let router = async move {
            let mut rib = Rib::new();
            run(
                &mut rib,
                &fib,
                urx,
                &ImportFilters::new(),
                None,
                redist,
                &[],
                qrx,
                srx,
                StartupRoutes::default(),
                rrx,
                status,
                &HashMap::new(),
                mpsc::channel(1).1,
            )
            .await;
        };
        // Dropping the handles at the end of `driver` closes the update channel,
        // which ends the router.
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::join!(router, driver(handles))
        })
        .await
        .expect("the router makes progress");
    }

    /// Announce a static route and wait until the router has redistributed it.
    async fn install(router: &mut MonitoredRouter, prefix: &str) -> Route {
        let route = static_route(prefix);
        router
            .updates
            .send(RouteUpdate::Announce(route.clone()))
            .await
            .unwrap();
        match next_redistribution(&mut router.redistributed).await {
            Redistribution::Announce(announced) => assert_eq!(announced.prefix, route.prefix),
            other => panic!("expected an announce for {prefix}, got {other:?}"),
        }
        route
    }

    #[tokio::test]
    async fn a_routes_monitor_that_never_reads_never_stalls_installation_or_redistribution() {
        with_monitored_router(|mut router| async move {
            // A forwarding table larger than the monitor client's queue.
            for i in 0..3 {
                install(&mut router, &format!("10.0.{i}.0/24")).await;
            }
            // A `wren monitor routes` client that connects and never reads.
            let (stuck, _never_read) = mpsc::channel(1);
            router
                .subscribe
                .send(RouteSubscribe { events: stuck })
                .await
                .unwrap();
            // The router has taken the subscription before anything else is sent.
            while router.subscribe.capacity() != router.subscribe.max_capacity() {
                tokio::task::yield_now().await;
            }
            // Another engine's route still reaches the kernel and is redistributed.
            let later = install(&mut router, "10.1.0.0/24").await;
            assert!(router.fib.owned_routes().await.unwrap().contains(&later));
        })
        .await;
    }

    #[tokio::test]
    async fn a_routes_monitor_that_falls_behind_is_disconnected_with_the_reason() {
        with_monitored_router(|mut router| async move {
            let (slow, mut stream) = mpsc::channel(1);
            router
                .subscribe
                .send(RouteSubscribe { events: slow })
                .await
                .unwrap();
            assert!(matches!(
                stream.recv().await,
                Some(Feed::Event(RouteEvent::EndOfDump))
            ));
            // More route changes than may wait for a client that stopped reading:
            // the queue, the one its task holds, and the one in the client's buffer.
            let mut pending = BTreeSet::new();
            for i in 0..SUBSCRIBER_CAP + 3 {
                let route = static_route(&format!("10.{}.{}.0/24", i / 256, i % 256));
                pending.insert(route.prefix);
                router
                    .updates
                    .send(RouteUpdate::Announce(route))
                    .await
                    .unwrap();
            }
            // Routing carries on regardless.
            while !pending.is_empty() {
                if let Redistribution::Announce(route) =
                    next_redistribution(&mut router.redistributed).await
                {
                    pending.remove(&route.prefix);
                }
            }
            // The client gets what it was sent before it fell behind, then the
            // reason, and then the stream ends.
            let mut items = Vec::new();
            while let Some(item) = tokio::time::timeout(Duration::from_secs(1), stream.recv())
                .await
                .expect("the stream ends")
            {
                items.push(item);
            }
            assert!(matches!(items.pop(), Some(Feed::FellBehind)));
            assert!((SUBSCRIBER_CAP..=SUBSCRIBER_CAP + 2).contains(&items.len()));
            let prefixes: BTreeSet<_> = items
                .iter()
                .map(|item| match item {
                    Feed::Event(RouteEvent::Update(route)) => route.prefix,
                    other => panic!("expected an update, got {other:?}"),
                })
                .collect();
            assert_eq!(prefixes.len(), items.len(), "nothing was sent twice");
        })
        .await;
    }

    /// A kernel that loses routes, refuses them while its link is down, and counts
    /// how often it is asked.
    #[derive(Default)]
    struct Kernel {
        inner: MemoryFib,
        link_down: bool,
        interrupted_dumps: usize,
        /// A route someone deletes right after the next install.
        deleted_meanwhile: Option<Route>,
        /// A route someone else adds after the first dump.
        added_meanwhile: Option<Route>,
        /// Links that are gone: a route with a path over one of them is refused.
        missing_links: Vec<&'static str>,
        /// Wren may not write routes, whatever they are.
        denied: bool,
        dumps: usize,
        installs: usize,
        removals: usize,
    }

    fn unreachable(message: &str) -> wren_core::FibError {
        wren_core::FibError::new(message).of_kind(FibErrorKind::Unreachable)
    }

    impl Kernel {
        fn reachable(&self, route: &Route) -> Result<(), wren_core::FibError> {
            if self.denied {
                return Err(wren_core::FibError::new("Operation not permitted"));
            }
            let missing = |hop: &NextHop| {
                let link = hop.iface.as_deref().unwrap_or_default();
                self.missing_links.contains(&link)
            };
            if route.nexthops.iter().any(missing) {
                return Err(unreachable("route interface is absent"));
            }
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct SharedKernel(std::sync::Arc<std::sync::Mutex<Kernel>>);

    impl SharedKernel {
        fn with<T>(&self, change: impl FnOnce(&mut Kernel) -> T) -> T {
            change(&mut self.0.lock().unwrap())
        }

        fn link_down(&self) {
            self.with(|kernel| {
                kernel.inner = MemoryFib::default();
                kernel.link_down = true;
            });
        }

        async fn holds(&self, want: &[Route], limit: Duration) -> bool {
            let held = || {
                let have = self.with(|kernel| kernel.inner.owned_routes().unwrap());
                want.iter().all(|route| have.contains(route))
            };
            let wait = async {
                while !held() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(limit, wait).await.is_ok()
        }
    }

    impl Fib for SharedKernel {
        fn apply(&mut self, change: &FibChange) -> Result<(), wren_core::FibError> {
            self.with(|kernel| {
                kernel.installs += 1;
                if kernel.link_down {
                    return Err(unreachable("Network is unreachable"));
                }
                if let FibChange::Install(route) = change {
                    kernel.reachable(route)?;
                }
                kernel.inner.apply(change)?;
                match kernel.deleted_meanwhile.take() {
                    Some(route) => kernel.inner.remove_owned(&route),
                    None => Ok(()),
                }
            })
        }

        fn owned_routes(&mut self) -> Result<Vec<Route>, wren_core::FibError> {
            self.with(|kernel| {
                kernel.dumps += 1;
                if kernel.interrupted_dumps > 0 {
                    kernel.interrupted_dumps -= 1;
                    return Err(wren_core::FibError::new("interrupted netlink dump"));
                }
                let routes = kernel.inner.owned_routes();
                if let Some(route) = kernel.added_meanwhile.take() {
                    kernel.inner.apply(&FibChange::Install(route))?;
                }
                routes
            })
        }

        fn accepts(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
            self.with(|kernel| {
                if kernel.link_down {
                    return Err(unreachable("Network is unreachable"));
                }
                kernel.reachable(route)
            })
        }

        fn remove_owned(&mut self, route: &Route) -> Result<(), wren_core::FibError> {
            self.with(|kernel| {
                kernel.removals += 1;
                kernel.inner.remove_owned(route)
            })
        }
    }

    /// Well below the periodic interval, and what an operator would call prompt.
    const PROMPT: Duration = Duration::from_secs(1);

    /// IPv4 and IPv6, static and learned, main table and VRF.
    fn installed_routes() -> Vec<Route> {
        let route = |prefix: &str, gateway: &str, protocol, table| {
            Route::new(
                prefix.parse().unwrap(),
                protocol,
                vec![NextHop::via(gateway.parse().unwrap())],
                10,
            )
            .with_table(table)
        };
        let main = wren_core::RT_TABLE_MAIN;
        vec![
            route("0.0.0.0/0", "192.0.2.1", Protocol::Static, main),
            route("::/0", "2001:db8::1", Protocol::Static, main),
            route("0.0.0.0/0", "198.51.100.1", Protocol::Bgp, 100),
            route("2001:db8:9::/48", "2001:db8::1", Protocol::Ospf, 100),
        ]
    }

    /// The ends of a running router loop that a test drives.
    struct Driver {
        kernel: SharedKernel,
        updates: mpsc::Sender<RouteUpdate>,
        events: mpsc::Sender<Vec<KernelEvent>>,
        queries: mpsc::Sender<QueryRequest>,
        reloads: mpsc::Sender<RouterReload>,
        admission: watch::Sender<ReloadStatus>,
        status: watch::Receiver<ReloadStatus>,
        /// What a protocol that redistributes static routes is told.
        redistributed: mpsc::Receiver<Redistribution>,
    }

    impl Driver {
        /// Whether the static route is announced to the other protocol now, and whether
        /// it ever was since the last call. Every message says how the prefix stands.
        async fn announced(&mut self, prefix: Prefix) -> (bool, bool) {
            let told = self.told(prefix).await;
            (told.last() == Some(&true), told.contains(&true))
        }

        /// What the other protocol is told about `prefix` since the last call: whether it
        /// is announced or withdrawn, message by message.
        async fn told(&mut self, prefix: Prefix) -> Vec<bool> {
            let mut told = Vec::new();
            let quiet = Duration::from_millis(100);
            while let Ok(message) = tokio::time::timeout(quiet, self.redistributed.recv()).await {
                match message.expect("the router runs") {
                    Redistribution::Announce(route) if route.prefix == prefix => told.push(true),
                    Redistribution::Withdraw(gone) if gone == prefix => told.push(false),
                    _ => {}
                }
            }
            told
        }

        /// Reload with `statics` configured, up to the state after the first pass.
        async fn reload(&mut self, statics: &[Route]) -> ReloadStatus {
            let mut receipt = self.status.borrow().clone();
            receipt.admit(receipt.generation + 1, statics.len());
            let reload = RouterReload {
                generation: receipt.generation,
                statics: statics.to_vec(),
                imports: ImportFilters::new(),
                fib_export: None,
                vrf_exports: HashMap::new(),
            };
            self.reloads.try_send(reload).unwrap();
            self.admission.send_replace(receipt);
            let done = self.status.wait_for(|status| !status.in_flight);
            let done = tokio::time::timeout(PROMPT, done).await;
            done.unwrap().unwrap().clone()
        }

        /// The interface goes, and Linux takes the routes over it along.
        fn lose_link(&self, link: &'static str) {
            self.kernel.with(|kernel| {
                kernel.missing_links.push(link);
                let over = |route: &Route| route.nexthops[0].iface.as_deref() == Some(link);
                kernel.inner.installed.retain(|_, route| !over(route));
            });
        }

        async fn show_routes(&self) -> String {
            let (respond, answer) = tokio::sync::oneshot::channel();
            let query = Query::Routes { protocol: None };
            self.queries
                .send(QueryRequest { query, respond })
                .await
                .unwrap();
            answer.await.unwrap()
        }

        async fn reaches(&mut self, state: &str) -> bool {
            let wait = self.status.wait_for(|status| status.state == state);
            tokio::time::timeout(PROMPT, wait).await.is_ok()
        }
    }

    /// Start with `routes` configured and run the real router loop, with `driver`
    /// playing the kernel's part.
    async fn with_router<F, D>(kernel: SharedKernel, routes: &[Route], driver: D)
    where
        F: std::future::Future<Output = ()>,
        D: FnOnce(Driver) -> F,
    {
        let fib = crate::fib::spawn(Box::new(kernel.clone()));
        let mut rib = Rib::new();
        let startup = seed_startup_routes(&mut rib, &fib, routes, &HashMap::new(), None)
            .await
            .unwrap();
        let (updates, updates_rx) = mpsc::channel(4);
        let (queries, queries_rx) = mpsc::channel(4);
        let (_subscribe, subscribe_rx) = mpsc::channel(4);
        let (reloads, reload_rx) = mpsc::channel(4);
        let (status, progress) = watch::channel(startup.status());
        let (events, events_rx) = mpsc::channel(4);
        let (redist_tx, redistributed) = mpsc::channel(64);
        let target = RedistTarget {
            protocol: Protocol::Rip,
            sources: HashSet::from([Protocol::Static]),
            filter: None,
            table: wren_core::RT_TABLE_MAIN,
            tx: redist_tx,
        };
        let (_targets, targets) = watch::channel(RedistTargets::from([("rip", target)]));
        let (imports, vrf_exports) = (ImportFilters::new(), HashMap::new());
        let router = run(
            &mut rib,
            &fib,
            updates_rx,
            &imports,
            None,
            targets,
            &[],
            queries_rx,
            subscribe_rx,
            startup,
            reload_rx,
            status.clone(),
            &vrf_exports,
            events_rx,
        );
        let driver = async {
            driver(Driver {
                kernel,
                updates: updates.clone(),
                events,
                queries,
                reloads,
                admission: status.clone(),
                status: progress,
                redistributed,
            })
            .await;
            drop(updates);
        };
        tokio::join!(router, driver);
    }

    /// The routes of an engine that ends go, those of others stay. Its failure is shown as
    /// long as it is down, whatever else happens to the routes.
    #[tokio::test]
    async fn an_ended_engine_leaves_no_routes_and_its_failure_is_shown() {
        with_router(
            SharedKernel::default(),
            &installed_routes(),
            |mut ends| async move {
                let kernel = ends.kernel.clone();
                let protocols = || {
                    kernel.with(|kernel| {
                        let installed = kernel.inner.installed.values();
                        installed.map(|route| route.protocol).collect::<Vec<_>>()
                    })
                };
                let reporter = ended::Reporter::new(
                    ends.updates.clone(),
                    ends.admission.clone(),
                    watch::Sender::new(false),
                );
                let end = |engine, result| reporter.watch(engine, tokio::spawn(async { result }));

                // OSPF for IPv4 has no routes here, the ones of OSPFv3 are not its own.
                end("ospf", Ok(())).await.unwrap();
                ends.show_routes().await;
                assert!(protocols().contains(&Protocol::Ospf));
                assert!(ends.status.borrow().render().contains("state converged\n"));

                let no_socket = Err(anyhow::anyhow!("no socket\nfor eth0"));
                end("ospf3", no_socket).await.unwrap();
                let shown = "state degraded\npending-prefixes 0\n\
                detail ospf3 stopped: no socket for eth0; reload or restart wren\n";
                assert!(ends.status.borrow().render().ends_with(shown));
                let left = [Protocol::Bgp, Protocol::Static, Protocol::Static];
                let gone = async {
                    loop {
                        let mut installed = protocols();
                        installed.sort_by_key(|protocol| protocol.name());
                        if installed == left {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                tokio::time::timeout(PROMPT, gone).await.unwrap();

                // One that had no routes is shown as well.
                end("pim", Err(anyhow::anyhow!("no"))).await.unwrap();
                let both = "for eth0; reload or restart wren; pim stopped: no; restart wren\n";
                assert!(ends.status.borrow().render().ends_with(both));

                // While a reload is under way as well, which is not done before the engines
                // follow it.
                let mut status = ends.reload(&installed_routes()[..1]).await;
                assert!(status.is_adopted() && !status.is_done());
                assert!(status.render().contains("state pending\n"));
                status.followed = status.generation;
                assert!(status.render().contains("state degraded\n"));
                assert!(status.render().ends_with(both));
            },
        )
        .await;
    }

    /// A later generation does not hide how the one before it ended.
    #[test]
    fn a_finished_generation_is_known_until_the_next_but_one() {
        let mut status = ReloadStatus::startup();
        status.admit(1, 0);
        assert_eq!(status.of(0).unwrap().state, "converged");
        status.state = "converged";
        status.failed_engines.insert("rip", "no socket".into());
        // The engines did not follow it.
        let mut unfinished = status.clone();
        unfinished.admit(2, 0);
        assert_eq!(unfinished.of(1), None);

        status.followed = 1;
        status.admit(2, 0);
        // Its failure is repaired by now.
        status.failed_engines.clear();
        let first = status.of(1).unwrap();
        assert!(first.is_done());
        assert!(first.render().contains("generation 1\nstate converged\n"));
        assert_eq!(status.of(2).unwrap().state, "pending");
        status.admit(3, 0);
        assert_eq!((status.of(1), status.of(2)), (None, None));
    }

    /// [`with_router`] with `installed_routes` in RIB and kernel.
    async fn with_kernel_events<F, D>(driver: D)
    where
        F: std::future::Future<Output = ()>,
        D: FnOnce(SharedKernel, mpsc::Sender<Vec<KernelEvent>>) -> F,
    {
        with_router(SharedKernel::default(), &installed_routes(), |ends| {
            driver(ends.kernel, ends.events)
        })
        .await;
    }

    #[tokio::test]
    async fn routes_missing_since_startup_are_shown_and_installed_with_the_link() {
        let kernel = SharedKernel::default();
        kernel.with(|kernel| kernel.link_down = true);
        with_router(kernel, &installed_routes(), |mut ends| async move {
            let shown = ends.show_routes().await;
            assert_eq!(shown.lines().count(), installed_routes().len());
            assert!(shown
                .lines()
                .all(|line| line.ends_with(" pending (Network is unreachable)")));
            assert_eq!(ends.status.borrow().state, "degraded");

            ends.kernel.with(|kernel| kernel.link_down = false);
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert!(ends.kernel.holds(&installed_routes(), PROMPT).await);
            assert!(ends.reaches("converged").await);
            assert!(!ends.show_routes().await.contains("pending"));
        })
        .await;
    }

    /// Static routes over the LAN, over the WAN, and with a gateway nobody has.
    fn lan_wan_and_mistake() -> [Route; 3] {
        ["lan", "wan", "typo"].map(|link| {
            let prefix = match link {
                "lan" => "10.1.0.0/16",
                "wan" => "0.0.0.0/0",
                _ => "10.3.0.0/16",
            };
            let hop = NextHop::via_dev("192.0.2.1".parse().unwrap(), link);
            Route::new(prefix.parse().unwrap(), Protocol::Static, vec![hop], 0)
        })
    }

    fn without(links: &[&'static str]) -> SharedKernel {
        let kernel = SharedKernel::default();
        kernel.with(|kernel| kernel.missing_links = links.to_vec());
        kernel
    }

    fn refused(status: &ReloadStatus) -> Vec<Prefix> {
        status.failed_routes.iter().map(|r| r.prefix).collect()
    }

    #[tokio::test]
    async fn an_unplugged_uplink_does_not_make_a_reload_fail() {
        let [lan, wan, _] = lan_wan_and_mistake();
        let statics = [lan.clone(), wan.clone()];
        with_router(without(&["wan"]), &statics, |mut ends| async move {
            // Nothing changes but a protocol, then another static route.
            for statics in [vec![wan.clone()], vec![lan, wan.clone()]] {
                let status = ends.reload(&statics).await;
                assert_eq!(status.state, "degraded");
                assert_eq!(status.detail.as_deref(), Some("applied; 1 route pending"));
                assert_eq!(refused(&status), [wan.prefix]);
                assert!(status.is_adopted());
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_reload_that_brings_a_refused_static_route_succeeds_and_names_it() {
        let [lan, wan, typo] = lan_wan_and_mistake();
        let statics = [lan.clone(), wan.clone()];
        with_router(
            without(&["wan", "typo"]),
            &statics.clone(),
            |mut ends| async move {
                let changed = Route {
                    nexthops: typo.nexthops.clone(),
                    ..lan.clone()
                };
                let mistakes = [
                    (vec![lan.clone(), wan.clone(), typo.clone()], typo.prefix),
                    (vec![changed, wan.clone()], lan.prefix),
                ];
                for (statics, mistake) in mistakes {
                    let status = ends.reload(&statics).await;
                    assert_eq!(status.state, "degraded");
                    let mut expected = vec![mistake, wan.prefix];
                    expected.sort();
                    assert_eq!(refused(&status), expected);
                    assert!(status.is_adopted());
                }
                let status = ends.reload(&statics).await;
                assert_eq!(refused(&status), [wan.prefix]);
            },
        )
        .await;
    }

    #[tokio::test]
    async fn a_route_lost_between_two_reloads_does_not_make_the_second_one_fail() {
        let [lan, wan, _] = lan_wan_and_mistake();
        let statics = [lan.clone()];
        with_router(without(&[]), &statics, |mut ends| async move {
            let statics = [lan, wan.clone()];
            assert_eq!(ends.reload(&statics).await.state, "converged");
            ends.lose_link("wan");
            let status = ends.reload(&statics).await;
            assert_eq!(status.state, "degraded");
            assert_eq!(refused(&status), [wan.prefix]);
        })
        .await;
    }

    #[tokio::test]
    async fn a_static_route_is_passed_on_only_while_the_kernel_has_it() {
        let [lan, wan, typo] = lan_wan_and_mistake();
        let statics = [lan.clone(), wan.clone()];
        with_router(without(&["wan", "typo"]), &statics, |mut ends| async move {
            // At start.
            assert_eq!(ends.announced(wan.prefix).await, (false, false));
            // With the link, and without it again.
            ends.kernel
                .with(|kernel| kernel.missing_links = vec!["typo"]);
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert_eq!(ends.announced(wan.prefix).await, (true, true));
            ends.lose_link("wan");
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert_eq!(ends.announced(wan.prefix).await, (false, false));
            // New with a reload.
            let status = ends.reload(&[lan, wan.clone(), typo.clone()]).await;
            assert_eq!(status.state, "degraded");
            assert_eq!(ends.announced(typo.prefix).await, (false, false));
            let shown = ends.show_routes().await;
            for prefix in [wan.prefix, typo.prefix] {
                let line = shown
                    .lines()
                    .find(|line| line.starts_with(&format!("{prefix} ")));
                let line = line.expect("the route is shown");
                assert!(line.ends_with(" pending (route interface is absent)"));
            }
        })
        .await;
    }

    #[tokio::test]
    async fn a_learned_route_stands_in_for_a_static_one_that_is_refused() {
        let [_, wan, _] = lan_wan_and_mistake();
        let learned = Route::new(
            wan.prefix,
            Protocol::Bgp,
            vec![NextHop::via_dev("198.51.100.1".parse().unwrap(), "lan")],
            10,
        );
        let statics = [wan.clone()];
        with_router(without(&["wan"]), &statics, |mut ends| async move {
            let update = RouteUpdate::Announce(learned.clone());
            ends.updates.send(update).await.unwrap();
            let learned = [learned];
            assert!(ends.kernel.holds(&learned, PROMPT).await);
            // The static route stays wanted, and is tried without disturbing the other.
            let removals = ends.kernel.with(|kernel| kernel.removals);
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert_eq!(ends.announced(wan.prefix).await, (false, false));
            assert_eq!(ends.kernel.with(|kernel| kernel.removals), removals);
            let status = ends.status.borrow().clone();
            assert_eq!(
                (status.state, refused(&status)),
                ("degraded", vec![wan.prefix])
            );
            let shown = ends.show_routes().await;
            assert_eq!(shown.lines().count(), 2, "{shown}");
            // It takes over as soon as it can, and hands back when its link goes.
            ends.kernel.with(|kernel| kernel.missing_links.clear());
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert!(ends.kernel.holds(std::slice::from_ref(&wan), PROMPT).await);
            assert!(ends.reaches("converged").await);
            ends.lose_link("wan");
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert!(ends.kernel.holds(&learned, PROMPT).await);
        })
        .await;
    }

    #[tokio::test]
    async fn a_route_of_another_table_changes_nothing_for_the_same_prefix() {
        let [_, wan, _] = lan_wan_and_mistake();
        let hop = NextHop::via_dev("198.51.100.1".parse().unwrap(), "blue");
        let blue = Route::new(wan.prefix, Protocol::Static, vec![hop], 0).with_table(100);
        let statics = [wan.clone(), blue.clone()];
        with_router(without(&[]), &statics, |mut ends| async move {
            // The protocol runs in the main table.
            assert_eq!(ends.told(wan.prefix).await, [true]);
            ends.lose_link("blue");
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert!(ends.told(wan.prefix).await.is_empty());
            assert_eq!(
                ends.reload(std::slice::from_ref(&wan)).await.state,
                "converged"
            );
            assert!(ends.told(wan.prefix).await.is_empty());
            // The other way round.
            ends.kernel.with(|kernel| kernel.missing_links.clear());
            ends.lose_link("wan");
            assert_eq!(ends.reload(&[wan.clone(), blue]).await.state, "degraded");
            assert_eq!(ends.told(wan.prefix).await, [false]);
        })
        .await;
    }

    #[tokio::test]
    async fn a_new_static_route_that_is_refused_leaves_the_learned_one() {
        let [lan, _, typo] = lan_wan_and_mistake();
        let hop = NextHop::via_dev("192.0.2.7".parse().unwrap(), "lan");
        let learned = Route::new(typo.prefix, Protocol::Bgp, vec![hop], 10);
        for denied in [false, true] {
            let (learned, statics) = ([learned.clone()], [lan.clone(), typo.clone()]);
            with_router(
                without(&["typo"]),
                std::slice::from_ref(&lan),
                |mut ends| async move {
                    let update = RouteUpdate::Announce(learned[0].clone());
                    ends.updates.send(update).await.unwrap();
                    assert!(ends.kernel.holds(&learned, PROMPT).await);
                    ends.kernel.with(|kernel| kernel.denied = denied);
                    let status = ends.reload(&statics).await;
                    assert_eq!(refused(&status), [typo.prefix]);
                    assert_eq!(ends.announced(typo.prefix).await, (false, false));
                    assert!(ends.kernel.holds(&learned, PROMPT).await);
                },
            )
            .await;
        }
    }

    /// A gateway or link that is missing now can come. Anything else is a failure.
    #[tokio::test]
    async fn a_reload_whose_static_route_could_not_be_written_is_not_done() {
        let [lan, wan, _] = lan_wan_and_mistake();
        let both = [lan.clone(), wan.clone()];
        with_router(without(&[]), &[lan], |mut ends| async move {
            ends.kernel.with(|kernel| kernel.denied = true);
            let status = ends.reload(&both).await;
            assert_eq!(
                (status.state, refused(&status)),
                ("pending", vec![wan.prefix])
            );
            assert!(!status.is_adopted());
            assert_eq!(ends.announced(wan.prefix).await, (false, false));
            ends.kernel.with(|kernel| kernel.denied = false);
            assert!(ends.reaches("converged").await);
            assert_eq!(ends.announced(wan.prefix).await, (true, true));
            // What fails later does not take a reload back.
            ends.kernel.with(|kernel| kernel.denied = true);
            ends.lose_link("wan");
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert!(ends.reaches("degraded").await);
        })
        .await;
    }

    #[tokio::test]
    async fn a_refused_static_route_can_be_removed_and_added_again() {
        let [lan, wan, _] = lan_wan_and_mistake();
        let both = [lan.clone(), wan.clone()];
        with_router(without(&["wan"]), &both.clone(), |mut ends| async move {
            assert_eq!(ends.reload(&[lan]).await.state, "converged");
            assert!(!ends.show_routes().await.contains("pending"));
            ends.kernel.with(|kernel| kernel.missing_links.clear());
            ends.events.send(vec![KernelEvent::Address]).await.unwrap();
            assert_eq!(ends.announced(wan.prefix).await, (false, false));
            assert_eq!(ends.reload(&both).await.state, "converged");
            assert_eq!(ends.announced(wan.prefix).await, (true, true));
        })
        .await;
    }

    /// IPv4 and IPv6, three paths each, by link.
    fn multipath_routes() -> Vec<Route> {
        let route = |prefix: &str, gateways: [&str; 3]| {
            let hop = |(i, gateway): (usize, &str)| {
                NextHop::via_dev(gateway.parse().unwrap(), format!("v{i}"))
            };
            let hops = gateways.into_iter().enumerate().map(hop).collect();
            Route::new(prefix.parse().unwrap(), Protocol::Bgp, hops, 10)
        };
        vec![
            route("10.99.0.0/24", ["10.0.0.1", "10.0.1.1", "10.0.2.1"]),
            route(
                "2001:db8:99::/48",
                ["2001:db8::1", "2001:db8:1::1", "2001:db8:2::1"],
            ),
        ]
    }

    fn over(links: &[&str]) -> Vec<Route> {
        let mut routes = multipath_routes();
        for route in &mut routes {
            let used = |hop: &NextHop| links.contains(&hop.iface.as_deref().unwrap());
            route.nexthops.retain(used);
        }
        routes
    }

    #[tokio::test]
    async fn a_multipath_route_keeps_the_paths_that_are_left_and_regains_the_others() {
        let kernel = SharedKernel::default();
        with_router(kernel, &multipath_routes(), |mut ends| async move {
            assert!(ends.kernel.holds(&multipath_routes(), PROMPT).await);
            // The interface is deleted: Linux removes the IPv4 route, and one path of
            // the IPv6 route.
            ends.kernel.with(|kernel| {
                kernel.missing_links = vec!["v1"];
                kernel.inner = MemoryFib::default();
                let left = over(&["v0", "v2"]).remove(1);
                kernel.inner.apply(&FibChange::Install(left)).unwrap();
            });
            ends.events.send(vec![KernelEvent::Link]).await.unwrap();
            assert!(ends.kernel.holds(&over(&["v0", "v2"]), PROMPT).await);
            assert!(ends.reaches("degraded").await);
            assert_eq!(ends.kernel.with(|kernel| kernel.removals), 0);
            let shown = ends.show_routes().await;
            assert!(shown.lines().all(|line| line.contains(" installed 2/3 (")));

            // Another one follows, and the first returns.
            ends.kernel.with(|kernel| kernel.missing_links = vec!["v0"]);
            ends.events.send(vec![KernelEvent::Link]).await.unwrap();
            assert!(ends.kernel.holds(&over(&["v1", "v2"]), PROMPT).await);

            ends.kernel.with(|kernel| kernel.missing_links.clear());
            ends.events.send(vec![KernelEvent::Link]).await.unwrap();
            assert!(ends.kernel.holds(&multipath_routes(), PROMPT).await);
            assert!(ends.reaches("converged").await);
            assert!(!ends.show_routes().await.contains("installed"));
            assert_eq!(ends.kernel.with(|kernel| kernel.removals), 0);
        })
        .await;
    }

    #[tokio::test]
    async fn a_partly_installed_route_deleted_by_someone_else_is_put_back() {
        let kernel = SharedKernel::default();
        kernel.with(|kernel| kernel.missing_links = vec!["v1"]);
        with_router(kernel, &multipath_routes(), |ends| async move {
            let left = over(&["v0", "v2"]);
            assert!(ends.kernel.holds(&left, PROMPT).await);
            ends.kernel.with(|kernel| {
                for route in &left {
                    kernel.inner.remove_owned(route).unwrap();
                }
            });
            let gone = |route: &Route| {
                KernelEvent::Route(wren_netlink::RouteChange {
                    removed: true,
                    table: route.table,
                    prefix: route.prefix,
                    protocol: Some(route.protocol),
                    route: Some(route.clone()),
                    on_link: false,
                })
            };
            let events = left.iter().map(gone).collect();
            ends.events.send(events).await.unwrap();
            assert!(ends.kernel.holds(&left, PROMPT).await);
        })
        .await;
    }

    #[tokio::test]
    async fn startup_installs_the_paths_that_are_possible() {
        let kernel = SharedKernel::default();
        kernel.with(|kernel| kernel.missing_links = vec!["v0", "v1"]);
        with_router(kernel, &multipath_routes(), |ends| async move {
            assert!(ends.kernel.holds(&over(&["v2"]), PROMPT).await);
            let shown = ends.show_routes().await;
            assert!(shown.lines().all(|line| line.contains(" installed 1/3 (")));
        })
        .await;
    }

    #[tokio::test]
    async fn routes_the_kernel_dropped_return_as_soon_as_the_link_does() {
        with_kernel_events(|kernel, events| async move {
            kernel.link_down();
            events.send(vec![KernelEvent::Link]).await.unwrap();
            // Refused while the link is down, and not tried over and over.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let refused = kernel.with(|kernel| kernel.installs);
            assert_eq!(refused, 2 * installed_routes().len());
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(kernel.with(|kernel| kernel.installs), refused);

            kernel.with(|kernel| kernel.link_down = false);
            events
                .send(vec![KernelEvent::Link, KernelEvent::Address])
                .await
                .unwrap();
            assert!(kernel.holds(&installed_routes(), PROMPT).await);
        })
        .await;
    }

    #[tokio::test]
    async fn a_route_removed_by_hand_returns_and_the_repair_is_not_repaired_again() {
        with_kernel_events(|kernel, events| async move {
            for route in installed_routes() {
                kernel.with(|kernel| kernel.inner.remove_owned(&route).unwrap());
                let change = |removed| {
                    vec![KernelEvent::Route(wren_netlink::RouteChange {
                        removed,
                        table: route.table,
                        prefix: route.prefix,
                        protocol: Some(route.protocol),
                        route: Some(route.clone()),
                        on_link: false,
                    })]
                };
                events.send(change(true)).await.unwrap();
                assert!(kernel.holds(&installed_routes(), PROMPT).await);
                tokio::time::sleep(Duration::from_millis(50)).await;
                let dumps = kernel.with(|kernel| kernel.dumps);
                // The kernel announces the router's own repair, too.
                events.send(change(false)).await.unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(kernel.with(|kernel| kernel.dumps), dumps);
            }
        })
        .await;
    }

    /// Deleted between a pass's first look and its last: the pass did not restore it,
    /// and its announcement arrives when the route already counts as missing.
    #[tokio::test]
    async fn a_route_removed_during_a_pass_returns_too() {
        with_kernel_events(|kernel, events| async move {
            let routes = installed_routes();
            kernel.with(|kernel| {
                kernel.inner.remove_owned(&routes[0]).unwrap();
                kernel.deleted_meanwhile = Some(routes[1].clone());
            });
            events.send(vec![KernelEvent::Lost]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert!(kernel.holds(&routes, PROMPT).await);
            assert!(kernel.with(|kernel| kernel.deleted_meanwhile.is_none()));
        })
        .await;
    }

    #[tokio::test]
    async fn lost_notifications_and_an_interrupted_dump_still_end_in_a_repair() {
        with_kernel_events(|kernel, events| async move {
            kernel.with(|kernel| {
                kernel.inner = MemoryFib::default();
                kernel.interrupted_dumps = 2;
            });
            events.send(vec![KernelEvent::Lost]).await.unwrap();
            assert!(kernel.holds(&installed_routes(), PROMPT).await);
        })
        .await;
    }
}
