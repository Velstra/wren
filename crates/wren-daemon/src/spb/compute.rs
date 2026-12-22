//! The forwarding computation, off the runner task.
//!
//! The runner hands a snapshot of the database and its up adjacencies to a
//! worker over a watch channel, so a snapshot not yet picked up is replaced by
//! the next and a burst of changes costs one computation. The worker computes
//! on the blocking pool, within hard [`Limits`] on what the database may ask
//! of it, resolves the state to ports, diffs it against the previous one and
//! sends the result back, with the Agreement Digest of the snapshot and where
//! the bridge sits on every tree. The runner keeps it and streams the changes
//! the agreement protocol allows to `monitor spb` subscribers as one batch
//! (see [`publish`] and [`super::agree`]).

use std::collections::{BTreeMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tracing::{error, warn};
use wren_isis::lsdb::Lsdb;
use wren_isis::SystemId;
use wren_spb::digest::{topology_digest, TopologyDigest};
use wren_spb::{ForwardingState, Issue, SpbTopology, TreePositions};

use super::feed::{self, FeedState, LocalInfo, SpbEvent};
use super::{Runner, SPB_MAX_PENDING_EVENTS, SPB_SUBSCRIBER_CAP};
use crate::monitor::{fanout, Subscriber};

/// What the computation may be asked to do. Beyond any of these the database
/// is refused, the previous forwarding state stands, and `show spb` says why.
#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    /// Bridges in the instance.
    pub bridges: usize,
    /// I-SID memberships plus SPBV MACs, summed over all bridges.
    pub services: usize,
    /// Issues kept (and shown) per computation.
    pub issues: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            bridges: 1000,
            services: 200_000,
            issues: 64,
        }
    }
}

/// One snapshot to compute from.
pub(super) struct ComputeInput {
    pub db: Lsdb,
    pub ports: BTreeMap<String, SystemId>,
    pub mt_id: u16,
    pub me: SystemId,
    /// The SPSourceID held when the snapshot was taken (0: none), for a `db`
    /// that does not say.
    pub sp_source_id: u32,
}

impl ComputeInput {
    /// This bridge as `topo` (this snapshot's) has it: the SPSourceID its
    /// trees are computed with.
    fn local(&self, topo: &SpbTopology) -> LocalInfo {
        let own = topo.index_of(self.me).map(|i| topo.node(i));
        LocalInfo {
            system_id: self.me,
            sp_source_id: own.map_or(self.sp_source_id, |n| n.instance.sp_source_id),
            mt_id: self.mt_id,
        }
    }
}

/// A computation that was not refused.
pub(super) struct Computed {
    pub state: ForwardingState,
    pub feed: FeedState,
    /// The changes from the previous result, in stream order, before the
    /// agreement protocol holds anything back (the runner streams its own;
    /// these are for the tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub events: Vec<SpbEvent>,
    /// Where the bridge sits on every tree of `state`.
    pub trees: Arc<TreePositions>,
    /// The topology digest of the database `state` was computed from
    /// (802.1Q §28.4).
    pub topology: TopologyDigest,
}

/// What the worker sends back for one snapshot.
pub(super) struct ComputeOutput {
    /// The forwarding state to use. When the snapshot exceeded the [`Limits`]
    /// it is the previous state, re-resolved to the ports up now, so entries
    /// through a port whose adjacency went down are still withdrawn. `None` only
    /// when the computation failed.
    pub result: Option<Computed>,
    /// Why the snapshot was refused.
    pub over_limit: Option<String>,
    /// Why the computation failed (it panicked).
    pub failed: Option<String>,
    /// Issues not reported by the previous computation, at most
    /// [`Limits::issues`].
    pub new_issues: Vec<Issue>,
    /// Issues found beyond [`Limits::issues`].
    pub issues_dropped: usize,
    pub millis: u128,
}

/// What the worker remembers between computations: what the runner last
/// accepted from it.
#[derive(Default)]
pub(super) struct Previous {
    state: ForwardingState,
    feed: FeedState,
    issues: HashSet<Issue>,
    trees: Arc<TreePositions>,
    topology: TopologyDigest,
}

impl Previous {
    /// Seed a (restarted) worker with the computation the runner holds, so
    /// its first difference is against it.
    pub(super) fn of(
        state: &ForwardingState,
        feed: &FeedState,
        trees: &Arc<TreePositions>,
        topology: TopologyDigest,
    ) -> Self {
        Previous {
            state: state.clone(),
            feed: feed.clone(),
            issues: state.issues.iter().cloned().collect(),
            trees: trees.clone(),
            topology,
        }
    }
}

/// One computation: a snapshot against the previous result.
type ComputeFn = fn(&ComputeInput, &mut Previous, Limits) -> ComputeOutput;

/// The longest wait before the computation runs again after it failed (seconds).
const MAX_FAILURE_BACKOFF: u64 = 60;

/// Start a worker that computes, from `prev` on, every snapshot sent to the
/// returned watch channel, after waiting `delay`, and sends each result to the
/// returned receiver. It ends when the runner drops the sender.
pub(super) fn start(
    limits: Limits,
    prev: Previous,
    delay: Duration,
) -> (
    watch::Sender<Option<Arc<ComputeInput>>>,
    mpsc::Receiver<ComputeOutput>,
) {
    start_with(limits, prev, delay, compute)
}

fn start_with(
    limits: Limits,
    mut prev: Previous,
    delay: Duration,
    run: ComputeFn,
) -> (
    watch::Sender<Option<Arc<ComputeInput>>>,
    mpsc::Receiver<ComputeOutput>,
) {
    let (input_tx, mut input) = watch::channel::<Option<Arc<ComputeInput>>>(None);
    let (output, results) = mpsc::channel(4);
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        let mut failures: u32 = 0;
        while input.changed().await.is_ok() {
            let Some(job) = input.borrow_and_update().clone() else {
                continue;
            };
            let done = tokio::task::spawn_blocking(move || {
                // `run` only writes `prev` once it has its result, so after a
                // panic `prev` still holds the last good one.
                let out = catch_unwind(AssertUnwindSafe(|| run(&job, &mut prev, limits)));
                (out, prev)
            })
            .await;
            let Ok((out, kept)) = done else {
                return; // the runtime is shutting down
            };
            prev = kept;
            let out = match out {
                Ok(out) => {
                    failures = 0;
                    out
                }
                Err(panic) => {
                    failures += 1;
                    let why = panic_message(&*panic);
                    let wait = (1u64 << (failures - 1).min(6)).min(MAX_FAILURE_BACKOFF);
                    error!(reason = %why, failures, retry_in_secs = wait,
                        "SPB computation failed; the forwarding state is unchanged");
                    if output.send(failed(why)).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    continue;
                }
            };
            if output.send(out).await.is_err() {
                return;
            }
        }
    });
    (input_tx, results)
}

fn failed(why: String) -> ComputeOutput {
    ComputeOutput {
        result: None,
        over_limit: None,
        failed: Some(why),
        new_issues: Vec::new(),
        issues_dropped: 0,
        millis: 0,
    }
}

pub(super) fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = panic.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = panic.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".to_string()
    }
}

/// Compute one snapshot against what the previous computation produced.
pub(super) fn compute(job: &ComputeInput, prev: &mut Previous, limits: Limits) -> ComputeOutput {
    let started = Instant::now();
    let topo = SpbTopology::from_lsdb(&job.db, job.mt_id);
    if let Some(why) = over_limit(&topo, job.me, limits) {
        // Keep the last state, but only through ports that are still up, and
        // the digest it was computed from: the forwarding conforms to that.
        let mut feed = feed::resolve(&prev.state, &job.ports);
        // The kept trees carry the SPSourceID they were computed with.
        feed.local = prev.feed.local.or_else(|| Some(job.local(&topo)));
        let events = feed::events_between(&prev.feed, &feed);
        prev.feed = feed.clone();
        return ComputeOutput {
            result: Some(Computed {
                state: prev.state.clone(),
                feed,
                events,
                trees: prev.trees.clone(),
                topology: prev.topology,
            }),
            over_limit: Some(why),
            failed: None,
            new_issues: Vec::new(),
            issues_dropped: 0,
            millis: started.elapsed().as_millis(),
        };
    }
    let (mut state, trees) = wren_spb::compute_with_trees(&topo, job.me);
    let trees = Arc::new(trees);
    let topology = topology_digest(&job.db, job.mt_id);
    let issues_dropped = state.issues.len().saturating_sub(limits.issues);
    state.issues.truncate(limits.issues);
    let issues: HashSet<Issue> = state.issues.iter().cloned().collect();
    let new_issues = state
        .issues
        .iter()
        .filter(|i| !prev.issues.contains(*i))
        .cloned()
        .collect();
    let mut feed = feed::resolve(&state, &job.ports);
    feed.local = Some(job.local(&topo));
    let events = feed::events_between(&prev.feed, &feed);
    prev.state = state.clone();
    prev.feed = feed.clone();
    prev.issues = issues;
    prev.trees = trees.clone();
    prev.topology = topology;
    ComputeOutput {
        result: Some(Computed {
            state,
            feed,
            events,
            trees,
            topology,
        }),
        over_limit: None,
        failed: None,
        new_issues,
        issues_dropped,
        millis: started.elapsed().as_millis(),
    }
}

/// The bridges with a two-way path to `me`. Only they can be on a tree this
/// bridge forwards for, so only they count against the [`Limits`]: bridges
/// nobody reaches (injected, say, by an unauthenticated neighbour that floods
/// LSPs it made up) cannot freeze the computation.
fn reachable(topo: &SpbTopology, me: SystemId) -> Vec<usize> {
    let Some(start) = topo.index_of(me) else {
        return Vec::new();
    };
    let mut seen = vec![false; topo.len()];
    seen[start] = true;
    let mut order = vec![start];
    let mut next = 0;
    while let Some(&i) = order.get(next) {
        next += 1;
        for &(j, _) in topo.neighbors(i) {
            if !seen[j] {
                seen[j] = true;
                order.push(j);
            }
        }
    }
    order
}

/// Why `topo` is more than the computation takes on, if it is.
fn over_limit(topo: &SpbTopology, me: SystemId, limits: Limits) -> Option<String> {
    let reached = reachable(topo, me);
    if reached.len() > limits.bridges {
        return Some(format!(
            "{} bridges reachable in the instance; at most {} are computed",
            reached.len(),
            limits.bridges
        ));
    }
    let services: usize = reached
        .iter()
        .map(|&i| {
            let n = topo.node(i);
            n.services.iter().map(|s| s.isids.len()).sum::<usize>()
                + n.spbv_addrs.iter().map(|a| a.macs.len()).sum::<usize>()
        })
        .sum();
    (services > limits.services).then(|| {
        format!(
            "{services} I-SID memberships and SPBV MACs on reachable bridges; at most {} are computed",
            limits.services
        )
    })
}

/// How much one item of the `monitor spb` stream weighs against
/// [`SPB_MAX_PENDING_EVENTS`]: a batch its events, anything else one.
fn event_weight(e: &SpbEvent) -> usize {
    match e {
        SpbEvent::Batch(events) => events.len(),
        _ => 1,
    }
}

/// Serve a `monitor spb` subscriber: `snapshot`, then the live batches. At most
/// [`SPB_SUBSCRIBER_CAP`] batches and [`SPB_MAX_PENDING_EVENTS`] events may
/// wait for it (one batch, however large, always may); beyond either it has
/// fallen behind and is disconnected, to reconnect for a fresh snapshot.
pub(super) fn subscribe(
    snapshot: Vec<SpbEvent>,
    client: mpsc::Sender<crate::monitor::Feed<SpbEvent>>,
) -> Subscriber<SpbEvent> {
    Subscriber::spawn_weighted(
        snapshot,
        client,
        SPB_SUBSCRIBER_CAP,
        SPB_MAX_PENDING_EVENTS,
        event_weight,
    )
}

/// Stream one computation's changes to every subscriber as a single queue
/// item. However large one change is, it never disconnects a consumer that
/// keeps reading.
pub(super) fn publish(subscribers: &mut Vec<Subscriber<SpbEvent>>, events: Vec<SpbEvent>) {
    if events.is_empty() {
        return;
    }
    fanout(subscribers, SpbEvent::Batch(Arc::new(events)));
}

/// How often issue warnings and refusals may be logged (seconds).
const ISSUE_LOG_SECS: u64 = 60;
/// The most issues one warning lists.
const ISSUES_PER_LOG: usize = 5;
/// A computation slower than this is logged.
const SLOW_MILLIS: u128 = 1000;

impl Runner {
    /// Log what a computation found, at most once per [`ISSUE_LOG_SECS`].
    pub(super) fn log_compute(&mut self, out: &ComputeOutput) {
        if out.millis > SLOW_MILLIS {
            warn!(millis = out.millis as u64, "SPB computation was slow");
        }
        let noteworthy = out.over_limit.is_some() || !out.new_issues.is_empty();
        if !noteworthy || !self.issue_log.allow(self.now, ISSUE_LOG_SECS) {
            return;
        }
        let left_out = self.issue_log.take_suppressed();
        if let Some(why) = &out.over_limit {
            error!(reason = %why, left_out,
                "SPB computation refused; the last state is kept, through ports still up only");
            return;
        }
        for issue in out.new_issues.iter().take(ISSUES_PER_LOG) {
            warn!(?issue, "SPB computation issue");
        }
        let more = out.new_issues.len().saturating_sub(ISSUES_PER_LOG) + out.issues_dropped;
        if more > 0 || left_out > 0 {
            warn!(more, left_out, "further SPB computation issues not logged");
        }
    }
}

#[cfg(test)]
#[path = "compute_tests.rs"]
mod tests;
