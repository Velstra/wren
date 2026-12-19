//! # The SPB runner (IEEE 802.1aq, RFC 6329)
//!
//! Shortest Path Bridging runs **its own IS-IS instance**, separate from the IP
//! IS-IS of [`crate::isis`]: level 1 only, point-to-point adjacencies only with
//! the RFC 5303 three-way handshake (RFC 6329 §7), NLPID `0xC1` only, on the
//! bridge's network-to-network (NNI) ports, with the bridge's nodal B-MAC as its
//! System ID (§9). It shares the IP runner's socket plumbing (one `AF_PACKET`
//! 802.2 LLC socket per port, [`crate::isis::open_isis_socket`]) and the
//! `wren-isis` library (codec, database, adjacency machine, CSNP evaluation),
//! but none of its state: IP IS-IS behaves exactly as before whether `[spb]`
//! is configured or not, and a port cannot be in both (`wren-config` refuses).
//!
//! * **Hellos** ([`hello`]) carry NLPID `0xC1` and an MT-Port-Cap TLV with the
//!   ECT-VID tuples. An adjacency forms only with a bridge that lists `0xC1`,
//!   shares the area and advertises the same (ECT-ALGORITHM, Base VID, mode)
//!   set; MCID and Agreement Digest are placeholders until the agreement
//!   protocol exists (see [`hello`]).
//! * **LSPs** ([`originate`]) carry SPB-Inst, SPBM-SI, SPBV-ADDR and one
//!   SPB-Metric per up adjacency, split over sub-TLVs, TLVs and fragments,
//!   never cut. A fragment is re-originated only when its content changed or
//!   its lifetime runs low.
//! * **Flooding**: a new LSP goes out of every other port with an up
//!   adjacency; both ends send CSNPs every [`CSNP_SECS`] seconds and as soon as
//!   an adjacency comes up, and PSNPs request what is missing. LSPs and SNPs
//!   are accepted only on a port with an up adjacency.
//! * **Computation**: a change to the database marks it dirty; at most once per
//!   [`HOUSEKEEPING_SECS`] (the cadence of the IP runner's SPF) the forwarding
//!   state is recomputed with `wren-spb`, resolved to ports ([`feed`]) and the
//!   difference to the previous state is streamed to `monitor spb`
//!   subscribers. Nothing is programmed into the kernel, which has no 802.1ah:
//!   the data plane is fabric's, fed by that stream.

mod feed;
mod hello;
mod lsdb;
mod originate;
mod show;
#[cfg(test)]
mod smoke_tests;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::sync::{mpsc, watch};
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use wren_config::spb::SpbSettings;
use wren_isis::adjacency::{AdjEvent, Adjacency};
use wren_isis::lsdb::Lsdb;
use wren_isis::pdu::{Csnp, P2pHello, Pdu, PduBody};
use wren_isis::spb::BvidTuple;
use wren_isis::tlv::Tlv;
use wren_isis::{IsLevel, LspId, SystemId, ALL_L1_ISS};
use wren_spb::{ForwardingState, SpbTopology};

use crate::isis::{
    csnp_fragments, mac_str, open_isis_socket, spawn_receiver, strip_llc, IsisLspInfo, PacketSock,
    RxFrame,
};
use crate::monitor::{fanout, Feed, Subscriber};
use feed::{FeedState, LocalInfo};
use hello::BvidKey;
use show::{AdjInfo, Summary};

pub(crate) use feed::{format_spb_event, SpbEvent};
pub(crate) use show::{parse_spb_query, SpbQuery};

/// The lifetime stamped on an originated LSP (seconds).
const LSP_LIFETIME: u16 = 1200;
/// Re-originate a fragment once its remaining lifetime drops below this.
const LSP_REFRESH_BELOW: u16 = 300;
/// How often the database and holding timers age, and the computation may run.
const HOUSEKEEPING_SECS: u64 = 1;
/// How often each port sends a CSNP describing the database.
const CSNP_SECS: u64 = 10;
/// LSP entries per CSNP (as in the IP runner: ~1 KB of entries).
const MAX_CSNP_LSP_ENTRIES: usize = 64;
/// How long a purged (zero-lifetime) LSP is kept before it is dropped (ISO
/// 10589 ZeroAgeLifetime).
const ZERO_AGE_LIFETIME: u64 = 60;
/// How many live events may wait for one `monitor spb` subscriber.
pub(crate) const SPB_SUBSCRIBER_CAP: usize = 1024;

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

/// The neighbour heard on one port.
struct Nbr {
    system_id: SystemId,
    snpa: [u8; 6],
    adj: Adjacency,
    last_seen: u64,
    holding: u16,
    /// The neighbour's Extended Local Circuit ID, echoed in our three-way TLV.
    ext_id: Option<u32>,
}

/// One NNI port.
struct Port {
    name: String,
    ifindex: u32,
    snpa: [u8; 6],
    sock: Arc<PacketSock>,
    metric: u32,
    port_id: u16,
    /// The port's local circuit ID (and Extended Local Circuit ID).
    circuit_id: u8,
    nbr: Option<Nbr>,
    /// Why the last Hello on the port was refused.
    refused: Option<String>,
    /// The last send failed (logged once, not per Hello).
    send_failing: bool,
}

impl Port {
    fn up(&self) -> bool {
        self.nbr.as_ref().is_some_and(|n| n.adj.is_up())
    }
}

/// The SPB IS-IS instance, owned by one task.
struct Runner {
    cfg: SpbSettings,
    me: SystemId,
    keys: BTreeSet<BvidKey>,
    /// Every Hello TLV but the per-port three-way TLV.
    hello_base: Vec<Tlv>,
    holding: u16,
    ports: Vec<Port>,
    db: Lsdb,
    /// The content of each fragment we originate now.
    own: BTreeMap<u8, Vec<Tlv>>,
    /// The last sequence number used per fragment, purged ones included.
    seqs: BTreeMap<u8, u32>,
    /// When each zero-lifetime LSP was first seen at zero.
    zero_since: HashMap<LspId, u64>,
    /// The database or the adjacencies changed since the last computation.
    dirty: bool,
    state: ForwardingState,
    feed: FeedState,
    computations: u64,
    last_change: Option<u64>,
    subscribers: Vec<Subscriber<SpbEvent>>,
    now: u64,
}

/// Run the SPB instance until `shutdown` fires or a port cannot be opened.
pub(crate) async fn run(
    cfg: SpbSettings,
    mut queries: mpsc::Receiver<SpbQueryRequest>,
    mut subscribes: mpsc::Receiver<SpbSubscribe>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    // Refuse a configuration whose LSPs cannot be built at all, before touching
    // a socket (more than 256 fragments of services).
    originate::lsp_fragments(&cfg, &[]).map_err(anyhow::Error::msg)?;
    let mut ports = Vec::with_capacity(cfg.interfaces.len());
    for (i, p) in cfg.interfaces.iter().enumerate() {
        let (ifindex, snpa, sock) = open_isis_socket(&p.name)
            .with_context(|| format!("opening SPB IS-IS socket on {:?}", p.name))?;
        info!(interface = %p.name, ifindex, snpa = %mac_str(&snpa), "SPB listening (802.2 LLC)");
        ports.push(Port {
            name: p.name.clone(),
            ifindex,
            snpa,
            sock: Arc::new(sock),
            metric: p.metric,
            port_id: p.port_id,
            circuit_id: i as u8 + 1,
            nbr: None,
            refused: None,
            send_failing: false,
        });
    }
    let (tx, mut rx) = mpsc::channel::<RxFrame>(256);
    for (idx, port) in ports.iter().enumerate() {
        spawn_receiver(idx, port.sock.clone(), tx.clone());
    }
    drop(tx);

    let tuples: Vec<BvidTuple> = hello::local_bvid_tuples(&cfg);
    let mut r = Runner {
        me: SystemId(cfg.system_id),
        keys: hello::bvid_keys(&tuples),
        hello_base: hello::hello_tlvs(&cfg, &tuples),
        holding: cfg.hello_interval.saturating_mul(cfg.hello_multiplier),
        cfg,
        ports,
        db: Lsdb::new(),
        own: BTreeMap::new(),
        seqs: BTreeMap::new(),
        zero_since: HashMap::new(),
        dirty: true,
        state: ForwardingState::default(),
        feed: FeedState::default(),
        computations: 0,
        last_change: None,
        subscribers: Vec::new(),
        now: 0,
    };
    info!(system_id = %r.me, mt = r.cfg.mt_id, "SPB instance starting");
    r.reoriginate().await;
    r.send_hellos().await;
    r.recompute();

    let start = Instant::now();
    let tick = |secs: u64| {
        let mut t = tokio::time::interval(Duration::from_secs(secs));
        t.set_missed_tick_behavior(MissedTickBehavior::Delay);
        t
    };
    let mut hello = tick(u64::from(r.cfg.hello_interval));
    let mut csnp = tick(CSNP_SECS);
    let mut house = tick(HOUSEKEEPING_SECS);
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                info!("SPB shutting down");
                return Ok(());
            }
            frame = rx.recv() => {
                let Some(frame) = frame else { return Ok(()) };
                r.now = start.elapsed().as_secs();
                r.handle_frame(frame).await;
            }
            _ = hello.tick() => r.send_hellos().await,
            _ = csnp.tick() => r.send_csnps(None).await,
            _ = house.tick() => {
                r.now = start.elapsed().as_secs();
                r.housekeeping().await;
                r.recompute();
            }
            Some(req) = queries.recv() => {
                r.now = start.elapsed().as_secs();
                let _ = req.respond.send(r.answer(req.query));
            }
            Some(sub) = subscribes.recv() => {
                let snap = feed::snapshot(&r.local(), &r.feed);
                r.subscribers.push(Subscriber::spawn(snap, sub.events, SPB_SUBSCRIBER_CAP));
            }
        }
    }
}

/// The three-way TLV of a Hello: the sender's Extended Local Circuit ID and the
/// neighbour it reports (System ID, Extended Local Circuit ID).
type ThreeWay = (u32, Option<([u8; 6], u32)>);

fn three_way(tlvs: &[Tlv]) -> Option<ThreeWay> {
    tlvs.iter().find_map(|t| match t {
        Tlv::P2pThreeWay {
            ext_local_circuit_id,
            neighbor,
            ..
        } => Some((*ext_local_circuit_id, *neighbor)),
        _ => None,
    })
}

impl Runner {
    fn local(&self) -> LocalInfo {
        LocalInfo {
            system_id: self.me,
            sp_source_id: self.cfg.sp_source_id,
            mt_id: self.cfg.mt_id,
        }
    }

    fn own_id(&self, fragment: u8) -> LspId {
        LspId::new(self.me, 0, fragment)
    }

    // --- receive -----------------------------------------------------------

    async fn handle_frame(&mut self, frame: RxFrame) {
        if frame.src == self.ports[frame.idx].snpa {
            return; // our own transmission, looped back by AF_PACKET
        }
        let Some(bytes) = strip_llc(&frame.data) else {
            return;
        };
        let pdu = match Pdu::decode(bytes) {
            Ok(p) => p,
            Err(e) => {
                debug!(error = %e, port = %self.ports[frame.idx].name, "dropping malformed SPB IS-IS PDU");
                return;
            }
        };
        let idx = frame.idx;
        match pdu.body {
            PduBody::P2pHello(h) => self.process_hello(idx, h, frame.src).await,
            PduBody::LanHello(_) => {
                self.refuse(idx, "LAN Hello: SPB runs point-to-point only (RFC 6329 §7)")
                    .await
            }
            PduBody::Lsp(lsp) => self.process_lsp(idx, lsp, bytes).await,
            PduBody::Csnp(c) => self.process_csnp(idx, c).await,
            PduBody::Psnp(p) => self.process_psnp(idx, p).await,
        }
    }

    /// Refuse the neighbour on port `idx` for `reason`, tearing an adjacency
    /// down if one was up.
    async fn refuse(&mut self, idx: usize, reason: &str) {
        let port = &mut self.ports[idx];
        if port.refused.as_deref() != Some(reason) {
            info!(port = %port.name, reason, "SPB Hello refused");
            port.refused = Some(reason.to_string());
        }
        if let Some(nbr) = port.nbr.take() {
            if nbr.adj.is_up() {
                self.adjacency_changed(idx, nbr.system_id, false).await;
            }
        }
    }

    async fn process_hello(&mut self, idx: usize, h: P2pHello, src: [u8; 6]) {
        if !h.circuit_type.has_l1() {
            return self.refuse(idx, "circuit type without level 1").await;
        }
        if let Err(reason) = hello::check_hello(&self.cfg, &self.keys, &h.tlvs) {
            return self.refuse(idx, &reason).await;
        }
        let Some((their_ext, echoed)) = three_way(&h.tlvs) else {
            return self
                .refuse(idx, "no three-way TLV (RFC 6329 §7 requires RFC 5303)")
                .await;
        };
        let me = self.me;
        let now = self.now;
        let port = &mut self.ports[idx];
        if port.refused.take().is_some() {
            info!(port = %port.name, neighbor = %h.source_id, "SPB Hello accepted again");
        }
        if let Some(old) = &port.nbr {
            if old.system_id != h.source_id {
                if old.adj.is_up() {
                    debug!(port = %port.name, heard = %h.source_id, have = %old.system_id,
                        "second bridge on a point-to-point SPB port ignored");
                    return;
                }
                port.nbr = None;
            }
        }
        let our_ext = u32::from(port.circuit_id);
        let event = match echoed {
            Some((sys, ext)) if sys == me.0 && ext == our_ext => AdjEvent::HelloTwoWay,
            _ => AdjEvent::HelloOneWay,
        };
        let nbr = port.nbr.get_or_insert_with(|| Nbr {
            system_id: h.source_id,
            snpa: src,
            adj: Adjacency::new(h.source_id, IsLevel::L1),
            last_seen: now,
            holding: h.holding_time,
            ext_id: None,
        });
        nbr.snpa = src;
        nbr.last_seen = now;
        nbr.holding = h.holding_time;
        nbr.ext_id = Some(their_ext);
        let was_up = nbr.adj.is_up();
        nbr.adj.handle(event);
        let up_now = nbr.adj.is_up();
        let sys = nbr.system_id;
        if was_up != up_now {
            self.adjacency_changed(idx, sys, up_now).await;
        }
    }

    /// An adjacency came up or went down: re-originate (the SPB-Metric set
    /// changed), recompute, and on the way up describe the database to the new
    /// neighbour at once rather than at the next CSNP tick.
    async fn adjacency_changed(&mut self, idx: usize, nbr: SystemId, up: bool) {
        info!(port = %self.ports[idx].name, neighbor = %nbr,
            state = if up { "Up" } else { "Down" }, "SPB adjacency changed");
        self.dirty = true;
        self.reoriginate().await;
        if up {
            self.send_csnps(Some(idx)).await;
        }
    }

    // --- transmit ------------------------------------------------------------

    async fn send_on(&mut self, idx: usize, bytes: &[u8]) {
        let port = &self.ports[idx];
        let (sock, ifindex) = (port.sock.clone(), port.ifindex);
        let result = sock.send(bytes, ALL_L1_ISS, ifindex).await;
        let port = &mut self.ports[idx];
        match result {
            Ok(()) => port.send_failing = false,
            Err(e) if !port.send_failing => {
                warn!(port = %port.name, error = %e, "SPB send failed");
                port.send_failing = true;
            }
            Err(_) => {}
        }
    }

    /// Send our copy of `id`, if we hold one, out of port `idx`.
    async fn send_lsp(&mut self, idx: usize, id: &LspId) {
        let Some(lsp) = self.db.get(id) else { return };
        let bytes = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp.clone()),
        }
        .encode();
        self.send_on(idx, &bytes).await;
    }

    /// Send an encoded LSP out of every port with an up adjacency but `except`.
    async fn flood(&mut self, bytes: &[u8], except: Option<usize>) {
        for idx in 0..self.ports.len() {
            if Some(idx) != except && self.ports[idx].up() {
                self.send_on(idx, bytes).await;
            }
        }
    }

    async fn send_hellos(&mut self) {
        for idx in 0..self.ports.len() {
            let port = &self.ports[idx];
            let adj_state = match &port.nbr {
                Some(n) if n.adj.is_up() => 0,
                Some(_) => 1,
                None => 2,
            };
            let mut tlvs = self.hello_base.clone();
            tlvs.push(Tlv::P2pThreeWay {
                adj_state,
                ext_local_circuit_id: u32::from(port.circuit_id),
                neighbor: port
                    .nbr
                    .as_ref()
                    .and_then(|n| n.ext_id.map(|e| (n.system_id.0, e))),
            });
            let bytes = Pdu {
                max_area_addresses: 0,
                body: PduBody::P2pHello(P2pHello {
                    circuit_type: IsLevel::L1,
                    source_id: self.me,
                    holding_time: self.holding,
                    local_circuit_id: port.circuit_id,
                    tlvs,
                }),
            }
            .encode();
            self.send_on(idx, &bytes).await;
        }
    }

    /// Describe the database in CSNPs on `only`, or on every port with an up
    /// adjacency.
    async fn send_csnps(&mut self, only: Option<usize>) {
        let frags = csnp_fragments(self.db.summary(), MAX_CSNP_LSP_ENTRIES);
        for idx in 0..self.ports.len() {
            if only.is_some_and(|o| o != idx) || !self.ports[idx].up() {
                continue;
            }
            for (start, end, chunk) in &frags {
                let bytes = Pdu {
                    max_area_addresses: 0,
                    body: PduBody::Csnp(Csnp {
                        level: IsLevel::L1,
                        source_id: (self.me, 0),
                        start_lsp_id: *start,
                        end_lsp_id: *end,
                        tlvs: vec![Tlv::LspEntries(chunk.clone())],
                    }),
                }
                .encode();
                self.send_on(idx, &bytes).await;
            }
        }
    }

    // --- timers ----------------------------------------------------------------

    async fn housekeeping(&mut self) {
        let now = self.now;
        for idx in 0..self.ports.len() {
            let expired = self.ports[idx]
                .nbr
                .as_ref()
                .is_some_and(|n| now.saturating_sub(n.last_seen) >= u64::from(n.holding));
            if !expired {
                continue;
            }
            let nbr = self.ports[idx].nbr.take().expect("checked above");
            info!(port = %self.ports[idx].name, neighbor = %nbr.system_id,
                "SPB neighbor lost (holding time expired)");
            if nbr.adj.is_up() {
                self.adjacency_changed(idx, nbr.system_id, false).await;
            }
        }

        if !self.db.age(HOUSEKEEPING_SECS as u16).is_empty() {
            self.dirty = true;
        }
        let zero: Vec<LspId> = self
            .db
            .iter()
            .filter(|l| l.remaining_lifetime == 0)
            .map(|l| l.lsp_id)
            .collect();
        self.zero_since.retain(|id, _| zero.contains(id));
        for id in zero {
            let since = *self.zero_since.entry(id).or_insert(now);
            if now.saturating_sub(since) >= ZERO_AGE_LIFETIME {
                self.db.remove(&id);
                self.zero_since.remove(&id);
            }
        }

        let low: Vec<u8> = self
            .own
            .keys()
            .copied()
            .filter(|&f| {
                self.db
                    .get(&self.own_id(f))
                    .is_none_or(|l| l.remaining_lifetime < LSP_REFRESH_BELOW)
            })
            .collect();
        for f in low {
            let tlvs = self.own[&f].clone();
            self.originate_fragment(f, tlvs).await;
        }
    }

    // --- computation -----------------------------------------------------------

    /// The port → neighbour map of the up adjacencies.
    fn up_ports(&self) -> BTreeMap<String, SystemId> {
        self.ports
            .iter()
            .filter_map(|p| {
                let n = p.nbr.as_ref().filter(|n| n.adj.is_up())?;
                Some((p.name.clone(), n.system_id))
            })
            .collect()
    }

    /// Recompute the forwarding state if anything changed, and stream the
    /// difference to the subscribers.
    fn recompute(&mut self) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        self.computations += 1;
        let state = wren_spb::compute_from_lsdb(&self.db, self.cfg.mt_id, self.me);
        for issue in state
            .issues
            .iter()
            .filter(|i| !self.state.issues.contains(i))
        {
            warn!(?issue, "SPB computation issue");
        }
        let feed = feed::resolve(&state, &self.up_ports());
        let events = feed::events_between(&self.feed, &feed);
        if !events.is_empty() {
            self.last_change = Some(self.now);
            info!(
                changes = events.len(),
                unicast = feed.spbm_unicast.len(),
                multicast = feed.spbm_multicast.len(),
                spvid = feed.spbv_spvid.len(),
                "SPB forwarding changed"
            );
            for e in events {
                fanout(&mut self.subscribers, e);
            }
        }
        self.state = state;
        self.feed = feed;
    }

    // --- show ----------------------------------------------------------------------

    fn answer(&self, q: SpbQuery) -> String {
        match q {
            SpbQuery::Summary => show::render_summary(&Summary {
                local: self.local(),
                bridge_priority: self.cfg.bridge_priority,
                bvids: &self.cfg.bvids,
                services: self.cfg.services.len(),
                spbv_macs: self.cfg.spbv_macs.len(),
                ports: self.ports.len(),
                adjacencies_up: self.ports.iter().filter(|p| p.up()).count(),
                lsps: self.db.len(),
                bridges: SpbTopology::from_lsdb(&self.db, self.cfg.mt_id).len(),
                computations: self.computations,
                last_change_secs: self.last_change.map(|t| self.now.saturating_sub(t)),
                feed: &self.feed,
                issues: &self.state.issues,
            }),
            SpbQuery::Adjacency => show::render_adjacencies(&self.adj_infos()),
            SpbQuery::Fdb(table) => show::render_fdb(&self.local(), &self.feed, table),
            SpbQuery::Path { to, ect } => show::render_path(
                &SpbTopology::from_lsdb(&self.db, self.cfg.mt_id),
                self.me,
                to,
                ect,
                &self.cfg.bvids,
            ),
            SpbQuery::Database => {
                let infos: Vec<IsisLspInfo> = self
                    .db
                    .iter()
                    .map(|l| IsisLspInfo {
                        level: 1,
                        lsp_id: l.lsp_id,
                        seq: l.sequence_number,
                        checksum: l.checksum,
                        lifetime: l.remaining_lifetime,
                        attached: l.attached,
                        partition: l.partition,
                        overload: l.overload,
                    })
                    .collect();
                crate::isis::render_isis_database(&infos)
            }
        }
    }

    fn adj_infos(&self) -> Vec<AdjInfo> {
        self.ports
            .iter()
            .map(|p| AdjInfo {
                port: p.name.clone(),
                port_id: p.port_id,
                metric: p.metric,
                neighbor: p.nbr.as_ref().map(|n| {
                    let left =
                        u64::from(n.holding).saturating_sub(self.now.saturating_sub(n.last_seen));
                    (n.system_id, n.snpa, n.adj.state, left)
                }),
                refused: p.refused.clone(),
            })
            .collect()
    }
}
