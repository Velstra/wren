//! The forwarding computation, off the runner task.
//!
//! The runner hands a snapshot of the database and its up adjacencies to a
//! worker over a watch channel, so a snapshot not yet picked up is replaced by
//! the next and a burst of changes costs one computation. The worker computes
//! on the blocking pool, within hard [`Limits`] on what the database may ask
//! of it, resolves the state to ports, diffs it against the previous one and
//! sends the result back. The runner keeps it and streams the changes to
//! `monitor spb` subscribers as one batch (see [`publish`]).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{mpsc, watch};
use tracing::{error, warn};
use wren_isis::lsdb::Lsdb;
use wren_isis::SystemId;
use wren_spb::{ForwardingState, Issue, SpbTopology};

use super::feed::{self, FeedState, SpbEvent};
use super::Runner;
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
}

/// A computation that was not refused.
pub(super) struct Computed {
    pub state: ForwardingState,
    pub feed: FeedState,
    /// The changes from the previous result, in stream order.
    pub events: Vec<SpbEvent>,
}

/// What the worker sends back for one snapshot.
pub(super) struct ComputeOutput {
    /// `None` when the snapshot exceeded the [`Limits`].
    pub result: Option<Computed>,
    /// Why the snapshot was refused.
    pub over_limit: Option<String>,
    /// Issues not reported by the previous computation, at most
    /// [`Limits::issues`].
    pub new_issues: Vec<Issue>,
    /// Issues found beyond [`Limits::issues`].
    pub issues_dropped: usize,
    pub millis: u128,
}

/// What the worker remembers between computations.
#[derive(Default)]
struct Previous {
    feed: FeedState,
    issues: HashSet<Issue>,
}

/// Start the worker: it computes every snapshot `input` receives and sends the
/// result to `output`, until either side is gone.
pub(super) fn spawn_worker(
    mut input: watch::Receiver<Option<Arc<ComputeInput>>>,
    output: mpsc::Sender<ComputeOutput>,
    limits: Limits,
) {
    tokio::spawn(async move {
        let mut prev = Previous::default();
        while input.changed().await.is_ok() {
            let Some(job) = input.borrow_and_update().clone() else {
                continue;
            };
            let done = tokio::task::spawn_blocking(move || {
                let out = compute(&job, &mut prev, limits);
                (out, prev)
            })
            .await;
            let Ok((out, kept)) = done else {
                error!("SPB computation panicked; the forwarding state is unchanged");
                return;
            };
            prev = kept;
            if output.send(out).await.is_err() {
                return;
            }
        }
    });
}

/// Compute one snapshot against what the previous computation produced.
fn compute(job: &ComputeInput, prev: &mut Previous, limits: Limits) -> ComputeOutput {
    let started = Instant::now();
    let topo = SpbTopology::from_lsdb(&job.db, job.mt_id);
    if let Some(why) = over_limit(&topo, limits) {
        return ComputeOutput {
            result: None,
            over_limit: Some(why),
            new_issues: Vec::new(),
            issues_dropped: 0,
            millis: started.elapsed().as_millis(),
        };
    }
    let mut state = wren_spb::compute(&topo, job.me);
    let issues_dropped = state.issues.len().saturating_sub(limits.issues);
    state.issues.truncate(limits.issues);
    let issues: HashSet<Issue> = state.issues.iter().cloned().collect();
    let new_issues = state
        .issues
        .iter()
        .filter(|i| !prev.issues.contains(*i))
        .cloned()
        .collect();
    let feed = feed::resolve(&state, &job.ports);
    let events = feed::events_between(&prev.feed, &feed);
    prev.feed = feed.clone();
    prev.issues = issues;
    ComputeOutput {
        result: Some(Computed {
            state,
            feed,
            events,
        }),
        over_limit: None,
        new_issues,
        issues_dropped,
        millis: started.elapsed().as_millis(),
    }
}

/// Why `topo` is more than the computation takes on, if it is.
fn over_limit(topo: &SpbTopology, limits: Limits) -> Option<String> {
    if topo.len() > limits.bridges {
        return Some(format!(
            "{} bridges in the instance; at most {} are computed",
            topo.len(),
            limits.bridges
        ));
    }
    let services: usize = topo
        .nodes()
        .iter()
        .map(|n| {
            n.services.iter().map(|s| s.isids.len()).sum::<usize>()
                + n.spbv_addrs.iter().map(|a| a.macs.len()).sum::<usize>()
        })
        .sum();
    (services > limits.services).then(|| {
        format!(
            "{services} I-SID memberships and SPBV MACs in the instance; at most {} are computed",
            limits.services
        )
    })
}

/// Stream one computation's changes to every subscriber as a single queue
/// item. A subscriber's backlog counts computations, not entries, so however
/// large one change is, it never disconnects a consumer that keeps reading.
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
            error!(reason = %why, left_out, "SPB computation refused; the forwarding state is frozen");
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
