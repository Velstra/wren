//! # The SPB runner (IEEE 802.1aq, RFC 6329)
//!
//! Shortest Path Bridging runs **its own IS-IS instance**, separate from the IP
//! IS-IS of [`crate::isis`]: level 1 only, point-to-point adjacencies only with
//! the RFC 5303 three-way handshake (RFC 6329 §7), NLPID `0xC1` only, on the
//! bridge's network-to-network (NNI) ports, with the bridge's nodal B-MAC as its
//! System ID (§9). It shares the IP runner's socket plumbing (one `AF_PACKET`
//! 802.2 LLC socket per port, [`crate::isis::open_isis_socket`]) and the
//! `wren-isis` library (codec, database, adjacency machine, CSNP evaluation,
//! authentication), but none of its state: IP IS-IS behaves exactly as before
//! whether `[spb]` is configured or not, and a port cannot be in both.
//!
//! * **Ports** ([`port`]): every port that exists is opened at start; a missing
//!   one is retried with backoff. One neighbour per port.
//! * **Hellos** ([`hello`]) carry NLPID `0xC1`, the bridge's MCID (IEEE
//!   802.1Q-2022 §13.8) in an MT-Port-Cap TLV of MTID 0, and the ECT-VID
//!   tuples. An IS-IS adjacency forms with any bridge that lists `0xC1` and
//!   shares the area (§27.4.1). The link carries SPB traffic only while it is
//!   "SPB Operationally up" ([`wren_spb::region`]: matching MCIDs, Base VIDs
//!   in use assigned alike); otherwise this bridge advertises it with
//!   SPB-Metric `2^24 - 1` and no bridge's computation uses it (§28.2). They
//!   also carry the SPB-Digest sub-TLV of the agreement protocol.
//! * **LSPs** ([`originate`], [`lsdb`]) carry SPB-Inst, SPBM-SI, SPBV-ADDR and
//!   one SPB-Metric per up adjacency, split over sub-TLVs, TLVs and fragments,
//!   never cut. Sequence numbers never wrap (ISO 10589 §7.3.16.1). The database
//!   holds at most `max-lsps` LSPs of other bridges; ours always fit.
//! * **Allocation** ([`allocate`]): `sp-source-id = "auto"` and
//!   `spvid = "auto"` are allocated once the database is acquired (IEEE
//!   802.1Q-2022 §27.10), advertised as 0 until then, and re-allocated when
//!   another bridge takes them.
//! * **Flooding**: a new LSP goes out of every other port with an up
//!   adjacency at once; LSPs a CSNP or PSNP asks for are queued per port and
//!   sent at a bounded rate. CSNPs every [`CSNP_SECS`] seconds and as soon as
//!   an adjacency comes up.
//! * **Authentication**: with `auth-type` set, every PDU sent carries the
//!   Authentication TLV and every PDU received must verify, as for `[isis]`.
//! * **Computation** ([`compute`]): a change marks the database dirty; at most
//!   once per [`HOUSEKEEPING_SECS`] a snapshot goes to a worker that computes
//!   the forwarding state with `wren-spb` off the runner task, within hard
//!   limits, with the Agreement Digest of the snapshot (IEEE 802.1Q-2022
//!   §28.4). Nothing is programmed into the kernel, which has no 802.1ah: the
//!   data plane is fabric's.
//! * **Agreement** ([`agree`]): what each port may forward after a change
//!   waits until its neighbour has computed the same topology (802.1Q
//!   §13.17, `digest-convention`); the forwarding state as the agreements
//!   allow it is streamed to `monitor spb` subscribers, one batch per change.

mod agree;
mod allocate;
mod compute;
mod feed;
mod hello;
mod lsdb;
mod originate;
mod port;
mod show;
#[cfg(test)]
mod smoke_tests;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::sync::{mpsc, watch};
use tokio::time::MissedTickBehavior;
use tracing::{error, info, warn};

use wren_config::spb::{SpbAuth, SpbSettings};
use wren_isis::auth::IsisAuth;
use wren_isis::lsdb::Lsdb;
use wren_isis::spb::{BvidTuple, Mcid};
use wren_isis::tlv::Tlv;
use wren_isis::{LspId, SystemId};
use wren_spb::digest::{AgreementDigest, Convention, TopologyDigest};
use wren_spb::ForwardingState;

use crate::isis::RxFrame;
use crate::monitor::{Feed, Subscriber};
use compute::{ComputeInput, ComputeOutput};
use feed::{FeedState, LocalInfo};
use hello::UseFlags;
use port::Port;

pub(crate) use feed::{format_spb_event, SpbEvent};
pub(crate) use show::{parse_spb_query, SpbQuery};

/// The lifetime stamped on an originated LSP (seconds); also the MaxAge an LSP
/// can live for anywhere in the domain.
const LSP_LIFETIME: u16 = 1200;
/// Re-originate a fragment once its remaining lifetime drops below this.
const LSP_REFRESH_BELOW: u16 = 300;
/// How often the database and holding timers age, and the computation may run.
const HOUSEKEEPING_SECS: u64 = 1;
/// How often each port sends a CSNP describing the database.
const CSNP_SECS: u64 = 10;
/// How often each port's queue of requested LSPs is served.
const PACE_MILLIS: u64 = 100;
/// LSP entries per CSNP (as in the IP runner: ~1 KB of entries).
const MAX_CSNP_LSP_ENTRIES: usize = 64;
/// How long a purged (zero-lifetime) LSP is kept before it is dropped (ISO
/// 10589 ZeroAgeLifetime).
const ZERO_AGE_LIFETIME: u64 = 60;
/// How many live items (one per computation) may wait for one `monitor spb`
/// subscriber before it is disconnected.
pub(crate) const SPB_SUBSCRIBER_CAP: usize = 1024;
/// How many events (the lines of the queued batches) may wait for one
/// `monitor spb` subscriber before it is disconnected; a single batch always
/// may. Bounds the memory a slow client pins while the topology flaps.
pub(crate) const SPB_MAX_PENDING_EVENTS: usize = 262_144;
/// The control socket's own queue towards one `monitor spb` client: kept
/// short, because what waits there no longer counts against the budget above.
pub(crate) const SPB_CLIENT_CAP: usize = 4;
/// The longest wait before a computation worker that ended is started again
/// (seconds).
const MAX_WORKER_RESTART_BACKOFF: u64 = 60;
/// Consecutive sequence-number holds beyond which the runner says loudly that
/// someone keeps forcing them.
const HOLDS_BEFORE_ALARM: u32 = 3;

/// The Hello Base VID tuples (with their Use-Flags) the running SPB instance
/// last sent, with the generation that wrote them. A configuration reload
/// stops the runner and starts a new one; the new one reads this to warn
/// about a Base VID it moves to another ECT-ALGORITHM or mode while that VID
/// is in use (§28.2 e). A daemon runs at most one SPB instance at a time,
/// but the supervisor only signals the old generation to stop and does not
/// wait for it, so the two may overlap briefly: each start takes a new
/// generation number, and a runner writes only while its number is the
/// latest, so a retiring runner can never overwrite its successor's tuples.
static LAST_HELLO_TUPLES: std::sync::Mutex<(u64, Vec<BvidTuple>)> =
    std::sync::Mutex::new((0, Vec::new()));

fn last_hello_tuples() -> std::sync::MutexGuard<'static, (u64, Vec<BvidTuple>)> {
    LAST_HELLO_TUPLES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Start a generation with `tuples`: warn, without refusing anything, about
/// each Base VID it gives another ECT-ALGORITHM or mode while the Use-Flag
/// the previous generation last sent for it was set. §28.2 e forbids that,
/// and every neighbour that sees it takes its link to this bridge out of SPB
/// use (§28.2 f) until the change is undone or the VID is unused on both
/// ends. Returns the new generation's number.
fn claim_hello_tuples(tuples: &[BvidTuple]) -> u64 {
    let mut last = last_hello_tuples();
    let vids = wren_spb::region::reassigned_in_use(&last.1, tuples);
    if !vids.is_empty() {
        warn!(base_vids = ?vids,
            "SPB: ECT-ALGORITHM or mode of a Base VID changed while its Use-Flag is set \
             (IEEE 802.1Q §28.2 e); neighbours take their links to this bridge out of SPB \
             use until it is changed back or the VID is unused on both ends");
    }
    let generation = last.0 + 1;
    *last = (generation, tuples.to_vec());
    generation
}

/// Record the tuples `generation` sends now, unless a later generation has
/// started meanwhile.
fn remember_hello_tuples(generation: u64, tuples: &[BvidTuple]) {
    let mut last = last_hello_tuples();
    if last.0 == generation && last.1.as_slice() != tuples {
        last.1 = tuples.to_vec();
    }
}

/// A `show spb …` request.
pub(crate) type SpbQueryRequest = crate::query::QueryRequest<SpbQuery>;

/// A `monitor spb` subscription: the snapshot, then the live changes, go to
/// `events`.
pub(crate) struct SpbSubscribe {
    pub events: mpsc::Sender<Feed<SpbEvent>>,
}

/// Where `monitor spb` subscriptions currently go: the running generation's
/// subscribe channel, or `None` while SPB is stopped (see
/// [`crate::query::QueryRoute`], the same idea for queries).
pub(crate) type SubscribeRoute = watch::Sender<Option<mpsc::Sender<SpbSubscribe>>>;

/// A stable subscribe sender for the control socket in front of an SPB engine
/// the reload supervisor may stop, start or replace. A subscription made while
/// SPB is stopped is answered with [`SpbEvent::NotRunning`].
pub(crate) fn subscribe_broker(capacity: usize) -> (mpsc::Sender<SpbSubscribe>, SubscribeRoute) {
    let (sender, mut input) = mpsc::channel::<SpbSubscribe>(capacity);
    let (route, current) = watch::channel::<Option<mpsc::Sender<SpbSubscribe>>>(None);
    tokio::spawn(async move {
        while let Some(sub) = input.recv().await {
            let target = current.borrow().clone();
            let unrouted = match target {
                Some(target) => target.send(sub).await.err().map(|e| e.0),
                None => Some(sub),
            };
            if let Some(sub) = unrouted {
                let _ = sub.events.try_send(Feed::Event(SpbEvent::NotRunning));
            }
        }
    });
    (sender, route)
}

/// Open the subscribe channel of a starting generation and route `route` to it;
/// park the guard with the generation (as [`crate::query::open`]).
pub(crate) fn open_subscribe(
    route: &SubscribeRoute,
    capacity: usize,
) -> (mpsc::Receiver<SpbSubscribe>, crate::reload::Parked) {
    let (tx, rx) = mpsc::channel(capacity);
    (rx, crate::reload::publish(route, tx))
}

/// The `wren-isis` authentication of a configured scheme.
fn isis_auth(auth: &SpbAuth) -> IsisAuth {
    match auth {
        SpbAuth::Text(pw) => IsisAuth::Cleartext(pw.clone()),
        SpbAuth::HmacMd5(key) => IsisAuth::HmacMd5 { key: key.clone() },
        SpbAuth::HmacSha256 { key, key_id } => IsisAuth::HmacSha256 {
            key: key.clone(),
            key_id: *key_id,
        },
    }
}

/// A log line allowed at most once per interval, counting the ones left out.
#[derive(Default)]
struct LogLimit {
    last: Option<u64>,
    suppressed: u64,
}

impl LogLimit {
    /// Whether to log now, at most once per `every` seconds; counts the rest.
    fn allow(&mut self, now: u64, every: u64) -> bool {
        match self.last {
            Some(t) if now.saturating_sub(t) < every => {
                self.suppressed += 1;
                false
            }
            _ => {
                self.last = Some(now);
                true
            }
        }
    }

    /// The count left out since the last allowed line, reset.
    fn take_suppressed(&mut self) -> u64 {
        std::mem::take(&mut self.suppressed)
    }
}

/// The SPB IS-IS instance, owned by one task.
struct Runner {
    /// The configuration, with the auto-allocated SPSourceID and SPVIDs
    /// filled in as they are allocated (0 and `None` until then).
    cfg: SpbSettings,
    alloc: allocate::Allocation,
    me: SystemId,
    /// This bridge's MCID, sent as MCID and as Aux MCID.
    mcid: Mcid,
    /// The (Base VID, ECT-ALGORITHM) pairs in use in the region, from the
    /// database (and our own configuration).
    use_flags: UseFlags,
    /// Our ECT-VID tuples with those Use-Flags, as the Hellos carry them.
    tuples: Vec<BvidTuple>,
    auth: Option<IsisAuth>,
    /// Every Hello TLV but the per-port three-way TLV.
    hello_base: Vec<Tlv>,
    holding: u16,
    ports: Vec<Port>,
    /// Where receivers of ports opened later deliver their frames.
    frames: mpsc::Sender<RxFrame>,
    db: Lsdb,
    /// The content of each fragment we originate now.
    own: BTreeMap<u8, Vec<Tlv>>,
    /// The last sequence number used per fragment, purged ones included.
    seqs: BTreeMap<u8, u32>,
    /// Fragments whose sequence number ran out, and when they may restart at 1.
    seq_hold: BTreeMap<u8, u64>,
    /// Sequence-number holds so far, those in a row (each starting while
    /// another ran or within a hold time after it ended), and when the last
    /// one ended.
    holds: u64,
    consecutive_holds: u32,
    last_hold_end: Option<u64>,
    /// When each zero-lifetime LSP was first seen at zero.
    zero_since: HashMap<LspId, u64>,
    /// The database or the adjacencies changed since the last snapshot went to
    /// the computation.
    dirty: bool,
    compute: watch::Sender<Option<Arc<ComputeInput>>>,
    state: ForwardingState,
    /// The last computation resolved to ports, before the agreement protocol
    /// holds anything back.
    computed_feed: Arc<FeedState>,
    /// Where the last computation put this bridge on every tree, and the
    /// topology digest of its database (`None` before the first).
    trees: agree::Snapshot,
    topology: Option<TopologyDigest>,
    /// The Agreement Digest Convention (`digest-convention`).
    convention: Convention,
    /// What subscribers have been sent: the computation as the agreements on
    /// the ports allow it.
    feed: Arc<FeedState>,
    /// How many entries of the computation `feed` holds back.
    withheld: usize,
    /// The digest of the computation `feed` was gated from.
    published_digest: Option<AgreementDigest>,
    /// The gate epoch of each port `feed` was gated with.
    published_epochs: BTreeMap<String, u64>,
    /// Hellos changed what a port may forward since gating was last asked
    /// for.
    gate_dirty: bool,
    /// Where gating is asked for ([`agree::start_gating`]).
    gate_jobs: agree::GateJobs,
    /// The worker's end of `gate_jobs`, until [`run`] starts the worker.
    gate_worker: Option<watch::Receiver<Option<Arc<agree::GateJob>>>>,
    /// Why the last computation was refused, if it was.
    over_limit: Option<String>,
    /// Computations that failed, the last reason, and worker restarts.
    compute_failures: u64,
    last_compute_failure: Option<String>,
    worker_restarts: u32,
    computations: u64,
    last_change: Option<u64>,
    subscribers: Vec<Subscriber<SpbEvent>>,
    issue_log: LogLimit,
    full_log: LogLimit,
    now: u64,
}

/// This bridge as `cfg` (with what was allocated so far) has it.
fn local_info(cfg: &SpbSettings) -> LocalInfo {
    LocalInfo {
        system_id: SystemId(cfg.system_id),
        sp_source_id: cfg.sp_source_id,
        mt_id: cfg.mt_id,
    }
}

impl Runner {
    /// A runner with no port open yet. `frames` is where receivers deliver;
    /// `compute` where snapshots for the computation go.
    fn new(
        cfg: SpbSettings,
        frames: mpsc::Sender<RxFrame>,
        compute: watch::Sender<Option<Arc<ComputeInput>>>,
    ) -> Self {
        let use_flags = hello::own_use_flags(&cfg);
        let tuples: Vec<BvidTuple> = hello::local_bvid_tuples(&cfg, &use_flags);
        let mcid = hello::local_mcid(&cfg);
        let (gate_jobs, gate_worker) = watch::channel(None);
        // Subscribers learn this bridge before the first computation.
        let feed = Arc::new(FeedState {
            local: Some(local_info(&cfg)),
            ..FeedState::default()
        });
        Runner {
            me: SystemId(cfg.system_id),
            hello_base: hello::hello_tlvs(&cfg, &mcid, &tuples),
            mcid,
            use_flags,
            tuples,
            convention: agree::convention(cfg.region.digest_convention),
            auth: cfg.auth.as_ref().map(isis_auth),
            holding: cfg.hello_interval.saturating_mul(cfg.hello_multiplier),
            ports: cfg
                .interfaces
                .iter()
                .enumerate()
                .map(|(i, p)| Port::new(p, i as u8 + 1))
                .collect(),
            cfg,
            alloc: allocate::Allocation::default(),
            frames,
            db: Lsdb::new(),
            own: BTreeMap::new(),
            seqs: BTreeMap::new(),
            seq_hold: BTreeMap::new(),
            holds: 0,
            consecutive_holds: 0,
            last_hold_end: None,
            zero_since: HashMap::new(),
            dirty: true,
            compute,
            state: ForwardingState::default(),
            computed_feed: feed.clone(),
            trees: agree::Snapshot::default(),
            topology: None,
            feed,
            withheld: 0,
            published_digest: None,
            published_epochs: BTreeMap::new(),
            gate_dirty: false,
            gate_jobs,
            gate_worker: Some(gate_worker),
            over_limit: None,
            compute_failures: 0,
            last_compute_failure: None,
            worker_restarts: 0,
            computations: 0,
            last_change: None,
            subscribers: Vec::new(),
            issue_log: LogLimit::default(),
            full_log: LogLimit::default(),
            now: 0,
        }
    }

    fn local(&self) -> LocalInfo {
        local_info(&self.cfg)
    }

    fn own_id(&self, fragment: u8) -> LspId {
        LspId::new(self.me, 0, fragment)
    }

    /// Hand a snapshot to the computation if anything changed since the last.
    /// A snapshot the worker has not picked up yet is replaced, so a burst of
    /// changes costs one computation.
    fn request_compute(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let input = ComputeInput {
            db: self.db.clone(),
            ports: self.up_ports(),
            mt_id: self.cfg.mt_id,
            me: self.me,
            sp_source_id: self.cfg.sp_source_id,
        };
        self.compute.send_replace(Some(Arc::new(input)));
    }

    /// Take in a finished computation: keep it, hand its digest to the
    /// agreement protocol, and stream the changes it allows.
    fn computed(&mut self, out: ComputeOutput) {
        if let Some(why) = out.failed {
            // Logged by the worker; try again with the next snapshot.
            self.compute_failures += 1;
            self.last_compute_failure = Some(why);
            self.dirty = true;
            return;
        }
        self.computations += 1;
        self.log_compute(&out);
        self.over_limit = out.over_limit;
        let Some(done) = out.result else {
            return;
        };
        self.state = done.state;
        agree::drop_off_task(std::mem::replace(
            &mut self.computed_feed,
            Arc::new(done.feed),
        ));
        self.trees = done.trees;
        self.topology = Some(done.topology);
        self.agreement_computed();
    }

    /// The computation worker ended (it should not): start a new one, seeded
    /// with the state subscribers have, after a backoff, and recompute.
    fn restart_worker(&mut self, limits: compute::Limits) -> mpsc::Receiver<ComputeOutput> {
        self.worker_restarts += 1;
        let wait = (1u64 << (self.worker_restarts - 1).min(6)).min(MAX_WORKER_RESTART_BACKOFF);
        error!(
            restarts = self.worker_restarts,
            retry_in_secs = wait,
            "SPB computation worker ended; starting a new one"
        );
        let seed = compute::Previous::of(
            &self.state,
            &self.computed_feed,
            &self.trees,
            self.topology.unwrap_or_default(),
        );
        let (tx, rx) = compute::start(limits, seed, Duration::from_secs(wait));
        self.compute = tx;
        self.dirty = true;
        rx
    }
}

/// Run the SPB instance until `shutdown` fires.
pub(crate) async fn run(
    cfg: SpbSettings,
    mut queries: mpsc::Receiver<SpbQueryRequest>,
    mut subscribes: mpsc::Receiver<SpbSubscribe>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    // Refuse a configuration whose LSPs cannot be built at all, before touching
    // a socket (more than 256 fragments of services).
    originate::lsp_fragments(&cfg, &[]).map_err(anyhow::Error::msg)?;
    let (frames, mut rx) = mpsc::channel::<RxFrame>(256);
    let limits = compute::Limits::default();
    let (compute_tx, mut results) = compute::start(limits, Default::default(), Duration::ZERO);
    let mut r = Runner::new(cfg, frames, compute_tx);
    let mut gated = agree::start_gating(
        r.feed.clone(),
        r.gate_worker
            .take()
            .expect("a new runner has the gating worker's end"),
    );
    info!(system_id = %r.me, mt = r.cfg.mt_id,
        mcid_name = %r.cfg.region.mcid_name, mcid_revision = r.cfg.region.mcid_revision,
        mcid_digest = %wren_spb::mcid::hex(&r.mcid.digest), "SPB instance starting");
    let outside = r.cfg.spvids_outside_pool();
    if !outside.is_empty() {
        warn!(spvids = ?outside, pool = ?r.cfg.region.spvid_pool,
            "SPB: SPVIDs outside the SPVID pool (IEEE 802.1Q §12.25.4.1.2); set spvid-pool \
             to the same range on every bridge of the region");
    }
    let generation = claim_hello_tuples(&r.tuples);
    r.open_ports();
    r.reoriginate().await;
    r.send_hellos().await;
    r.request_compute();

    let start = Instant::now();
    let tick = |every: Duration| {
        let mut t = tokio::time::interval(every);
        t.set_missed_tick_behavior(MissedTickBehavior::Delay);
        t
    };
    let mut hello = tick(Duration::from_secs(u64::from(r.cfg.hello_interval)));
    let mut csnp = tick(Duration::from_secs(CSNP_SECS));
    let mut house = tick(Duration::from_secs(HOUSEKEEPING_SECS));
    let mut pace = tick(Duration::from_millis(PACE_MILLIS));
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                info!("SPB shutting down");
                return Ok(());
            }
            Some(frame) = rx.recv() => {
                r.now = start.elapsed().as_secs();
                r.handle_frame(frame).await;
            }
            _ = hello.tick() => r.send_hellos().await,
            _ = csnp.tick() => r.send_csnps(None).await,
            _ = pace.tick() => {
                r.publish_if_gates_changed();
                r.send_due_hellos().await;
                r.serve_requests().await;
            }
            _ = house.tick() => {
                r.now = start.elapsed().as_secs();
                r.housekeeping().await;
                remember_hello_tuples(generation, &r.tuples);
                r.request_compute();
            }
            out = gated.recv() => match out {
                Some(p) => r.published(p),
                None => gated = r.restart_gating(),
            },
            out = results.recv() => {
                r.now = start.elapsed().as_secs();
                match out {
                    Some(out) => r.computed(out),
                    None => results = r.restart_worker(limits),
                }
            }
            Some(req) = queries.recv() => {
                r.now = start.elapsed().as_secs();
                let _ = req.respond.send(r.answer(req.query));
            }
            Some(sub) = subscribes.recv() => {
                let snap = feed::snapshot(&r.feed);
                r.subscribers.push(compute::subscribe(snap, sub.events));
            }
        }
    }
}

#[cfg(test)]
#[path = "runner_tests.rs"]
mod runner_tests;
