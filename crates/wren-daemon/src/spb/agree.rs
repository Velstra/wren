//! The agreement protocol on the SPB ports (IEEE 802.1Q-2022 §13.17, §28.4,
//! §28.12.3): what the SPB-Digest sub-TLV of each Hello says, and what the
//! published forwarding holds back until a neighbour agrees.
//!
//! Every computation yields, besides the forwarding state, the Agreement
//! Digest of the database it ran on and where this bridge sits on every tree
//! ([`wren_spb::compute_with_trees`]). Each port's neighbour runs a
//! [`PortAgreement`] machine ([`wren_spb::agreement`]) fed by its Hellos and
//! by each computation; its sent fields go into the port's next Hello, which
//! goes out at once (within [`super::PACE_MILLIS`]) whenever they change.
//!
//! What subscribers and `show spb fdb` get is the computation **gated** per
//! port ([`gated`]):
//!
//! * a multicast tree (SPBM, SPBV group) whose ingress port may not forward
//!   on it yet is published with no replicate-to ports and no local delivery
//!   (`out - local no`): frames arriving on the tree are dropped. An SPVID
//!   tree, which has no local flag, is withheld instead. Otherwise each
//!   replicate-to port that may not forward on it yet is left out of the set;
//! * with the `loop-free-both` convention, a unicast entry whose port may not
//!   forward on the destination's tree yet is withheld.
//!
//! A port forwards on a tree as [`Gate`] decides from the agreements still
//! outstanding on it. A port gets [`Gate::Open`] when the convention is
//! `off`, or when the neighbour's Hello carries no SPB-Digest (RFC 6329
//! §13.2: loop prevention by Agreement Digest is then done by neither side),
//! so a neighbour without the agreement protocol is never held back.
//!
//! Gating walks the whole computation (some 120 ms at the computation
//! limits), so a worker does it off the runner's task ([`start_gating`]):
//! after every computation, and after Hellos that changed what a port may
//! forward at most once per pace tick, however many arrived. Until the
//! worker is done, the previous publication stands.
//!
//! Within a batch every multicast change comes before every unicast change
//! (802.1Q §27.14.1 b; see [`super::feed::events_between`]). Once a batch is
//! published, every port whose agreement carries the digest it was computed
//! for sets V (AGREE_SPT): this bridge's forwarding now conforms to it. That
//! holds only if the batch was gated with the port's gate as it is now: each
//! agreement has an epoch, replaced whenever its gate may have narrowed (a
//! new agreement, the neighbour starting or stopping to send a digest, a new
//! constraint), and a batch sets V only on ports whose epoch it was gated
//! with (§13.17 f). The data plane does not acknowledge a batch; V is set
//! when the batch reaches the subscribers.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use wren_config::spb::SpbDigestConvention;
use wren_isis::spb::SpbDigest;
use wren_isis::SystemId;
use wren_spb::agreement::{Fields, Gate, PortAgreement};
use wren_spb::digest::{AgreementDigest, Convention, TopologyDigest};
use wren_spb::{TreeKey, TreePositions};

use super::feed::{self, FeedState, Hop, SpbEvent};
use super::{compute, Runner};

/// Where this bridge sat on every tree when an agreement was sent or matched.
pub(super) type Snapshot = Arc<TreePositions>;

/// The agreement with the neighbour heard on one port. Starts afresh with
/// every neighbour and whenever its adjacency goes down.
#[derive(Debug)]
pub(super) struct NbrAgreement {
    pub(super) machine: PortAgreement<Snapshot>,
    /// Changes whenever what the port may forward may have narrowed (a new
    /// agreement, the neighbour starting or stopping to send a digest, a
    /// constraint that binds more): V is set only on a publication gated
    /// with this epoch (§13.17 f: V says the forwarding conforms). Unique
    /// for the process, so a reset agreement never takes an old one.
    pub(super) epoch: u64,
    /// Whether the neighbour's last Hello carried an SPB-Digest sub-TLV.
    pub(super) peer_sends: bool,
    /// Since when (runner seconds) the neighbour's digest has differed from
    /// this bridge's, while it sends one.
    pub(super) mismatch_since: Option<u64>,
    /// Whether this mismatch was logged already (once per episode).
    pub(super) mismatch_logged: bool,
}

impl Default for NbrAgreement {
    fn default() -> Self {
        NbrAgreement {
            machine: PortAgreement::default(),
            epoch: next_epoch(),
            peer_sends: false,
            mismatch_since: None,
            mismatch_logged: false,
        }
    }
}

/// A gate epoch no agreement has had.
fn next_epoch() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What a port's gate is made of, by identity: whether the neighbour sends a
/// digest, and the snapshots it is checked against.
type GateInputs = (bool, Option<Vec<Option<usize>>>);

fn gate_inputs(a: &NbrAgreement) -> GateInputs {
    let ptrs = a.machine.constraints().map(|c| {
        c.into_iter()
            .map(|s| s.map(|t| Arc::as_ptr(t) as usize))
            .collect()
    });
    (a.peer_sends, ptrs)
}

/// Whether going from `before` to `after` may have narrowed what the port
/// may forward, with `current` the snapshot of the last computation (a
/// constraint by it binds nothing the computation does not).
fn narrowed(before: &GateInputs, after: &GateInputs, current: usize) -> bool {
    if before.0 != after.0 {
        return true;
    }
    match (&before.1, &after.1) {
        (Some(_), None) => true,
        (None, _) => false,
        (Some(b), Some(a)) => a.iter().any(|c| !b.contains(c) && *c != Some(current)),
    }
}

/// How many Hello intervals the digests may differ before `show spb
/// adjacency` and the log say so: a handshake takes a few triggered Hellos,
/// a recomputation at most a few seconds.
pub(super) const MISMATCH_HELLOS: u64 = 3;

/// The convention a `digest-convention` setting names.
pub(super) fn convention(c: SpbDigestConvention) -> Convention {
    match c {
        SpbDigestConvention::LoopFreeBoth => Convention::LoopFreeBoth,
        SpbDigestConvention::LoopFreeMcastOnly => Convention::LoopFreeMcastOnly,
        SpbDigestConvention::Off => Convention::Off,
    }
}

/// The agreement fields of a received SPB-Digest sub-TLV. A digest that is
/// not 32 bytes is kept as none: it never matches.
pub(super) fn received(d: &SpbDigest) -> Fields {
    Fields {
        valid: d.valid,
        an: d.agreement_number & 3,
        dan: d.discarded_agreement_number & 3,
        digest: AgreementDigest::from_bytes(&d.digest),
    }
}

/// The SPB-Digest sub-TLV for `f`. Before this bridge has a digest to send
/// it sends an empty topology under `convention`, with V clear.
pub(super) fn sub_tlv(f: &Fields, convention: Convention) -> SpbDigest {
    let digest = f
        .digest
        .unwrap_or_else(|| AgreementDigest::new(convention, &TopologyDigest::default()));
    SpbDigest {
        reserved: 0,
        valid: f.valid,
        agreement_number: f.an,
        discarded_agreement_number: f.dan,
        digest: digest.0.to_vec(),
    }
}

/// The gate of each port with a neighbour, by port name.
pub(super) type Gates<'a> = BTreeMap<String, Gate<'a>>;

/// Look up a port's gate; a port without one is closed.
fn gate<'g, 'a>(gates: &'g Gates<'a>, port: &str) -> &'g Gate<'a> {
    const CLOSED: &Gate<'static> = &Gate::Closed;
    gates.get(port).unwrap_or(CLOSED)
}

/// Cut a multicast tree's replicate-to set down to what the gates allow;
/// `false` (and the set emptied) if the ingress may not forward on the tree
/// yet.
fn gate_tree(
    tree: &TreeKey,
    incoming: &Option<String>,
    outgoing: &mut BTreeSet<String>,
    ctx: &mut Ctx<'_, '_>,
) -> bool {
    if let Some(port) = incoming {
        if !ctx.root_port(tree, port) {
            outgoing.clear();
            return false;
        }
    }
    outgoing.retain(|port| ctx.designated_port(tree, port));
    true
}

/// What gating looks at, and the answers so far: every I-SID of a source
/// shares its tree, so a tree's ports are checked once.
struct Ctx<'g, 'a> {
    gates: &'g Gates<'a>,
    trees: &'g TreePositions,
    ports: &'g BTreeMap<String, SystemId>,
    root: HashMap<(TreeKey, &'g str), bool>,
    designated: HashMap<(TreeKey, &'g str), bool>,
}

impl<'g, 'a> Ctx<'g, 'a> {
    /// Whether `port`, towards the root of `tree`, may forward on it.
    fn root_port(&mut self, tree: &TreeKey, port: &str) -> bool {
        let Some((name, _)) = self.ports.get_key_value(port) else {
            return false;
        };
        let (gates, trees) = (self.gates, self.trees);
        *self
            .root
            .entry((*tree, name.as_str()))
            .or_insert_with(|| gate(gates, port).root_port(tree, trees))
    }

    /// Whether `port`, towards a child on `tree`, may forward on it.
    fn designated_port(&mut self, tree: &TreeKey, port: &str) -> bool {
        let Some((name, &child)) = self.ports.get_key_value(port) else {
            return false;
        };
        let (gates, trees) = (self.gates, self.trees);
        *self
            .designated
            .entry((*tree, name.as_str()))
            .or_insert_with(|| gate(gates, port).designated_port(tree, child, trees))
    }
}

/// Whether a unicast entry of `vid` may be published.
fn unicast_ok(vid: u16, hop: &Hop, ctx: &mut Ctx<'_, '_>) -> bool {
    let tree = TreeKey {
        vid,
        root: hop.owner,
    };
    ctx.root_port(&tree, &hop.port)
}

/// `feed` (one computation, resolved to ports) as the agreements on the ports
/// allow it to be published (see the module docs). `trees` is where the
/// computation put this bridge; `unicast` whether unicast waits too.
pub(super) fn gated(
    feed: &FeedState,
    trees: &TreePositions,
    gates: &Gates<'_>,
    unicast: bool,
) -> FeedState {
    let mut ctx = Ctx {
        gates,
        trees,
        ports: &feed.ports,
        root: HashMap::new(),
        designated: HashMap::new(),
    };
    let mut out = feed.clone();
    for (k, t) in &mut out.spbm_multicast {
        let tree = TreeKey {
            vid: k.bvid,
            root: k.source,
        };
        if !gate_tree(&tree, &t.incoming, &mut t.outgoing, &mut ctx) {
            t.local = false;
        }
    }
    // An SPVID entry has no local flag, and a data plane may deliver what
    // arrives on it: a tree whose ingress may not forward is withheld, so
    // frames on the SPVID are dropped, as `out - local no` does for the
    // others.
    out.spbv_spvid.retain(|_, t| {
        let tree = TreeKey {
            vid: t.base_vid,
            root: t.source,
        };
        gate_tree(&tree, &t.incoming, &mut t.outgoing, &mut ctx)
    });
    for t in out.spbv_multicast.values_mut() {
        let tree = TreeKey {
            vid: t.base_vid,
            root: t.source,
        };
        if !gate_tree(&tree, &t.incoming, &mut t.outgoing, &mut ctx) {
            t.local = false;
        }
    }
    if unicast {
        out.spbm_unicast
            .retain(|k, h| unicast_ok(k.vid, h, &mut ctx));
        out.spbv_unicast
            .retain(|k, h| unicast_ok(k.vid, h, &mut ctx));
    }
    out
}

/// How many entries of `computed` the published `feed` holds back (left out,
/// or with fewer ports).
pub(super) fn withheld(computed: &FeedState, feed: &FeedState) -> usize {
    fn count<K: Ord, V: PartialEq>(a: &BTreeMap<K, V>, b: &BTreeMap<K, V>) -> usize {
        a.iter().filter(|(k, v)| b.get(*k) != Some(*v)).count()
    }
    count(&computed.spbm_unicast, &feed.spbm_unicast)
        + count(&computed.spbm_multicast, &feed.spbm_multicast)
        + count(&computed.spbv_spvid, &feed.spbv_spvid)
        + count(&computed.spbv_multicast, &feed.spbv_multicast)
        + count(&computed.spbv_unicast, &feed.spbv_unicast)
}

/// The gate of one port as the gating worker gets it: owning the snapshots
/// it checks against.
#[derive(Clone, Debug)]
pub(super) enum PortGate {
    /// The convention is `off`, or the neighbour sends no SPB-Digest.
    Open,
    /// [`PortAgreement::constraints`]: `None` before the first match.
    Check(Option<Vec<Option<Snapshot>>>),
}

impl PortGate {
    fn gate(&self) -> Gate<'_> {
        match self {
            PortGate::Open => Gate::Open,
            PortGate::Check(c) => {
                Gate::of(c.as_ref().map(|v| v.iter().map(Option::as_deref).collect()))
            }
        }
    }
}

/// One publication for the gating worker to prepare.
pub(super) struct GateJob {
    /// Each port's gate epoch at the request.
    pub(super) epochs: BTreeMap<String, u64>,
    /// The computation, resolved to ports.
    pub(super) computed: Arc<FeedState>,
    /// Where the computation put this bridge.
    pub(super) trees: Snapshot,
    /// Each port's gate.
    pub(super) gates: BTreeMap<String, PortGate>,
    /// Whether unicast waits for agreement too (`loop-free-both`).
    pub(super) unicast: bool,
    /// The computation's Agreement Digest, set as valid once published.
    pub(super) digest: Option<AgreementDigest>,
}

/// A publication the gating worker prepared.
pub(super) struct Published {
    pub(super) feed: Arc<FeedState>,
    /// The changes from the previous publication.
    pub(super) events: Vec<SpbEvent>,
    /// Entries of the computation held back.
    pub(super) withheld: usize,
    pub(super) digest: Option<AgreementDigest>,
    /// The gate epochs the publication was gated with.
    pub(super) epochs: BTreeMap<String, u64>,
}

/// Where the runner hands the gating worker its next job.
pub(super) type GateJobs = watch::Sender<Option<Arc<GateJob>>>;

/// Gate `job` and diff it against `last`, the previous publication.
pub(super) fn prepare(job: &GateJob, last: &FeedState) -> Published {
    let gates: Gates<'_> = job
        .gates
        .iter()
        .map(|(port, g)| (port.clone(), g.gate()))
        .collect();
    let new = gated(&job.computed, &job.trees, &gates, job.unicast);
    Published {
        events: feed::events_between(last, &new),
        withheld: withheld(&job.computed, &new),
        feed: Arc::new(new),
        digest: job.digest,
        epochs: job.epochs.clone(),
    }
}

/// The longest wait before the gating worker tries again after a failure
/// (seconds).
const MAX_GATING_BACKOFF: u64 = 60;

/// Start the gating worker: it prepares the newest job sent to `jobs`, from
/// `last` (what subscribers have) on, off the runner's task, and sends each
/// publication to the returned receiver in order. It ends when the runner
/// drops the sender.
pub(super) fn start_gating(
    last: Arc<FeedState>,
    jobs: watch::Receiver<Option<Arc<GateJob>>>,
) -> mpsc::Receiver<Published> {
    start_gating_with(last, jobs, prepare)
}

type PrepareFn = fn(&GateJob, &FeedState) -> Published;

/// [`start_gating`] with `run` doing the work. A job that fails (panics) is
/// tried again, newest first, after a backoff of up to a minute; the first
/// failure of a series is logged, and the end of the series.
fn start_gating_with(
    mut last: Arc<FeedState>,
    mut jobs: watch::Receiver<Option<Arc<GateJob>>>,
    run: PrepareFn,
) -> mpsc::Receiver<Published> {
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let mut failures: u32 = 0;
        loop {
            if failures == 0 && jobs.changed().await.is_err() {
                return;
            }
            let Some(job) = jobs.borrow_and_update().clone() else {
                continue;
            };
            let done = tokio::task::spawn_blocking(move || {
                // `last` comes back unless the job succeeded, so that it is
                // freed here, off the runtime's threads.
                match catch_unwind(AssertUnwindSafe(|| run(&job, &last))) {
                    Ok(p) => (Ok(p), None),
                    Err(panic) => (Err(compute::panic_message(&*panic)), Some(last)),
                }
            })
            .await;
            let Ok((out, kept)) = done else {
                return; // the runtime is shutting down
            };
            match out {
                Ok(p) => {
                    if failures > 0 {
                        info!(failures, "SPB gating works again");
                    }
                    failures = 0;
                    last = p.feed.clone();
                    if tx.send(p).await.is_err() {
                        return;
                    }
                }
                Err(why) => {
                    last = kept.expect("kept on failure");
                    failures += 1;
                    let wait = (1u64 << (failures - 1).min(6)).min(MAX_GATING_BACKOFF);
                    if failures == 1 {
                        error!(reason = %why, retry_in_secs = wait,
                            "SPB gating failed; the published forwarding is unchanged \
                             until it works again");
                    }
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                    if jobs.has_changed().is_err() {
                        return;
                    }
                }
            }
        }
    });
    rx
}

/// Drop `v` (a whole forwarding state) off the runner's task when there is a
/// runtime to do it: freeing hundreds of thousands of entries takes a while.
pub(super) fn drop_off_task<T: Send + 'static>(v: T) {
    match tokio::runtime::Handle::try_current() {
        Ok(rt) => {
            rt.spawn_blocking(move || drop(v));
        }
        Err(_) => drop(v),
    }
}

impl Runner {
    /// The Agreement Digest of the last computation (agreementDigest), `None`
    /// before the first.
    pub(super) fn agreement_digest(&self) -> Option<AgreementDigest> {
        self.topology
            .as_ref()
            .map(|t| AgreementDigest::new(self.convention, t))
    }

    /// The gate of every port with a neighbour.
    fn gates(&self) -> BTreeMap<String, PortGate> {
        self.ports
            .iter()
            .filter_map(|p| {
                let a = &p.nbr.as_ref()?.agreement;
                let gate = if self.convention == Convention::Off || !a.peer_sends {
                    PortGate::Open
                } else {
                    PortGate::Check(
                        a.machine
                            .constraints()
                            .map(|c| c.into_iter().map(|s| s.cloned()).collect()),
                    )
                };
                Some((p.name.clone(), gate))
            })
            .collect()
    }

    /// Have the last computation gated as the agreements allow it now. The
    /// gating worker does it (it walks the whole computation) and hands the
    /// result to [`Self::published`]; a request it has not started on yet is
    /// replaced.
    pub(super) fn request_gating(&mut self) {
        self.gate_dirty = false;
        let epochs = self
            .ports
            .iter()
            .filter_map(|p| Some((p.name.clone(), p.nbr.as_ref()?.agreement.epoch)))
            .collect();
        let job = GateJob {
            epochs,
            computed: self.computed_feed.clone(),
            trees: self.trees.clone(),
            gates: self.gates(),
            unicast: self.convention == Convention::LoopFreeBoth,
            digest: self.agreement_digest(),
        };
        self.gate_jobs.send_replace(Some(Arc::new(job)));
    }

    /// The gating worker prepared a publication: stream its changes, then
    /// set V on every port whose agreement carries the digest it was
    /// computed for and whose gate has not narrowed since it was requested
    /// (AGREE_SPT), sending a Hello where that changed what the port sends.
    pub(super) fn published(&mut self, p: Published) {
        if !p.events.is_empty() {
            self.last_change = Some(self.now);
            info!(
                changes = p.events.len(),
                unicast = p.feed.spbm_unicast.len(),
                multicast = p.feed.spbm_multicast.len(),
                spvid = p.feed.spbv_spvid.len(),
                withheld = p.withheld,
                "SPB forwarding changed"
            );
            compute::publish(&mut self.subscribers, p.events);
        }
        drop_off_task(std::mem::replace(&mut self.feed, p.feed));
        self.withheld = p.withheld;
        self.published_digest = p.digest;
        self.published_epochs = p.epochs;
        let Some(digest) = p.digest else {
            return;
        };
        for port in &mut self.ports {
            let Some(nbr) = &mut port.nbr else { continue };
            if self.published_epochs.get(&port.name) != Some(&nbr.agreement.epoch) {
                continue; // gated before the port's gate narrowed
            }
            let before = nbr.agreement.machine.sent_fields();
            nbr.agreement.machine.agree_spt(&digest);
            if nbr.agreement.machine.sent_fields() != before {
                port.hello_due = true;
            }
        }
    }

    /// The gating worker ended (it should not): start a new one from what
    /// subscribers have, and gate again.
    pub(super) fn restart_gating(&mut self) -> mpsc::Receiver<Published> {
        error!("SPB gating worker ended; starting a new one");
        let (tx, rx) = watch::channel(None);
        self.gate_jobs = tx;
        self.gate_dirty = true;
        start_gating(self.feed.clone(), rx)
    }

    /// A computation finished: every port's agreement takes the new digest
    /// (updtDigest), and the forwarding is published as the agreements allow.
    pub(super) fn agreement_computed(&mut self) {
        let Some(digest) = self.agreement_digest() else {
            return;
        };
        let trees = self.trees.clone();
        let current = Arc::as_ptr(&trees) as usize;
        for port in &mut self.ports {
            let Some(nbr) = &mut port.nbr else { continue };
            let inputs = gate_inputs(&nbr.agreement);
            let m = &mut nbr.agreement.machine;
            let before = m.sent_fields();
            if !nbr.agreement.peer_sends {
                m.peer_without_digest();
            }
            m.computed(&digest, &trees);
            if !nbr.agreement.peer_sends {
                // Before (so the digest is taken at once) and after (so
                // nothing stays outstanding) the computation.
                m.peer_without_digest();
            }
            if m.sent_fields() != before {
                port.hello_due = true;
            }
            if narrowed(&inputs, &gate_inputs(&nbr.agreement), current) {
                nbr.agreement.epoch = next_epoch();
            }
        }
        for idx in 0..self.ports.len() {
            self.track_mismatch(idx);
        }
        self.request_gating();
    }

    /// Gate again if Hellos changed what a port may forward since the last
    /// request (run on every pace tick).
    pub(super) fn publish_if_gates_changed(&mut self) {
        if self.gate_dirty {
            self.request_gating();
        }
    }

    /// Start or end the digest mismatch of port `idx`: its neighbour sends a
    /// digest, over an up adjacency, that differs from this bridge's.
    fn track_mismatch(&mut self, idx: usize) {
        let ours = self.agreement_digest();
        let now = self.now;
        let port = &mut self.ports[idx];
        let Some(nbr) = &mut port.nbr else { return };
        let a = &mut nbr.agreement;
        let theirs = a.machine.received_fields().digest;
        let same = matches!((ours, theirs), (Some(o), Some(t)) if o.matches(&t));
        if same || !a.peer_sends || !nbr.adj.is_up() {
            if a.mismatch_logged {
                info!(port = %port.name, neighbor = %nbr.system_id,
                    "SPB Agreement Digests agree again");
            }
            a.mismatch_since = None;
            a.mismatch_logged = false;
        } else if a.mismatch_since.is_none() {
            a.mismatch_since = Some(now);
        }
    }

    /// How long port `idx`'s digests have differed, once that is longer than
    /// [`MISMATCH_HELLOS`] Hello intervals.
    pub(super) fn mismatch_for(&self, idx: usize) -> Option<u64> {
        let since = self.ports[idx].nbr.as_ref()?.agreement.mismatch_since?;
        let secs = self.now.saturating_sub(since);
        (secs > MISMATCH_HELLOS * u64::from(self.cfg.hello_interval)).then_some(secs)
    }

    /// Log every digest mismatch that has lasted too long, once per episode
    /// (run by housekeeping).
    pub(super) fn log_mismatches(&mut self) {
        let ours = self.agreement_digest();
        for idx in 0..self.ports.len() {
            let Some(secs) = self.mismatch_for(idx) else {
                continue;
            };
            let port = &mut self.ports[idx];
            let Some(nbr) = &mut port.nbr else { continue };
            if nbr.agreement.mismatch_logged {
                continue;
            }
            nbr.agreement.mismatch_logged = true;
            let theirs = nbr.agreement.machine.received_fields().digest;
            warn!(port = %port.name, neighbor = %nbr.system_id, seconds = secs,
                ours = %ours.map_or_else(|| "-".into(), |d| d.hex()),
                theirs = %theirs.map_or_else(|| "unusable".into(), |d| d.hex()),
                "SPB Agreement Digests differ: forwarding through the port stays held back \
                 until both bridges compute from the same database");
        }
    }

    /// Port `idx`'s neighbour sent a Hello with `digest` (its SPB-Digest
    /// sub-TLV, if any): run rcvAgreements, and publish again if that changed
    /// what the port may forward.
    pub(super) fn agreement_heard(&mut self, idx: usize, digest: Option<&SpbDigest>) {
        let current = self.agreement_digest();
        let published = self.published_digest;
        let trees = self.trees.clone();
        let port = &mut self.ports[idx];
        let Some(nbr) = &mut port.nbr else { return };
        let a = &mut nbr.agreement;
        let inputs = gate_inputs(a);
        let before = (a.machine.sent_fields(), a.machine.revision(), a.peer_sends);
        match digest {
            Some(d) => {
                if !a.peer_sends {
                    info!(port = %port.name, neighbor = %nbr.system_id,
                        "SPB neighbor sends an Agreement Digest: forwarding waits for agreement");
                }
                a.peer_sends = true;
                a.machine
                    .receive(&received(d), current.as_ref().map(|d| (d, &trees)));
            }
            None => {
                if a.peer_sends {
                    info!(port = %port.name, neighbor = %nbr.system_id,
                        "SPB neighbor sends no Agreement Digest: no agreement on this port \
                         (RFC 6329 §13.2)");
                }
                a.peer_sends = false;
                a.machine.peer_without_digest();
            }
        }
        let after = (a.machine.sent_fields(), a.machine.revision(), a.peer_sends);
        if after.0 != before.0 {
            port.hello_due = true;
        }
        if narrowed(&inputs, &gate_inputs(a), Arc::as_ptr(&trees) as usize) {
            a.epoch = next_epoch();
        }
        self.track_mismatch(idx);
        if after.1 != before.1 || after.2 != before.2 {
            // Gated again on the next pace tick, once for all the Hellos
            // heard until then: gating walks the whole computation.
            self.gate_dirty = true;
        } else if let Some(d) = published.filter(|_| !self.gate_dirty) {
            // AGREE_SPT: a digest taken now may already have its forwarding
            // published, if that publication was gated as the port is now.
            let port = &mut self.ports[idx];
            let m = &mut port.nbr.as_mut().expect("checked above").agreement;
            if self.published_epochs.get(&port.name) != Some(&m.epoch) {
                // Gate again, so that V follows once the port's gate as it
                // is now has been published.
                self.gate_dirty = true;
                return;
            }
            let was = m.machine.sent_fields();
            m.machine.agree_spt(&d);
            if m.machine.sent_fields() != was {
                self.ports[idx].hello_due = true;
            }
        }
    }

    /// The SPB-Digest sub-TLV port `idx` sends now.
    pub(super) fn digest_to_send(&self, idx: usize) -> SpbDigest {
        let fields = match &self.ports[idx].nbr {
            Some(n) => n.agreement.machine.sent_fields(),
            None => PortAgreement::<Snapshot>::new().sent_fields(),
        };
        sub_tlv(&fields, self.convention)
    }
}

#[cfg(test)]
#[path = "agree_tests.rs"]
mod tests;
