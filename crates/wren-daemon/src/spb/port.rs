//! The SPB instance's ports: opening them (and retrying the missing ones),
//! receiving and authenticating PDUs, Hellos and adjacencies, and sending.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use wren_config::spb::{SpbMcidCheck, SpbPortSettings};
use wren_isis::adjacency::{AdjEvent, Adjacency};
use wren_isis::pdu::{P2pHello, Pdu, PduBody};
use wren_isis::tlv::Tlv;
use wren_isis::{IsLevel, LspId, SystemId, ALL_L1_ISS};
use wren_spb::region::{self, HelloSpb, OperDown};

use super::agree::NbrAgreement;
use super::show::{AdjInfo, AgreeInfo};
use super::{hello, LogLimit, Runner};
use crate::isis::{
    auth_tlv, mac_str, open_isis_socket, spawn_receiver, strip_llc, verify_pdu_auth, PacketSock,
    RxFrame,
};

/// The longest wait between two attempts to open a missing port (seconds).
const MAX_OPEN_BACKOFF: u64 = 16;
/// How often a port may log a refused Hello at info (seconds).
const REFUSE_LOG_SECS: u64 = 60;

/// The neighbour heard on one port.
pub(super) struct Nbr {
    pub(super) system_id: SystemId,
    pub(super) snpa: [u8; 6],
    pub(super) adj: Adjacency,
    pub(super) last_seen: u64,
    pub(super) holding: u16,
    /// The neighbour's Extended Local Circuit ID, echoed in our three-way TLV.
    pub(super) ext_id: Option<u32>,
    /// What the neighbour's last Hello said about its region.
    pub(super) spb: HelloSpb,
    /// A Base VID the neighbour altered while in use (802.1Q §28.2 f), until
    /// the neighbour undoes it, the VID is unused on both ends, or the
    /// adjacency goes down ([`region::latch_released`]).
    pub(super) latched: Option<u16>,
    /// Whether the link is "SPB Operationally up" (802.1Q §28.2); starts down
    /// (§28.2 b) and is decided on every Hello and every change of ours.
    pub(super) oper: Result<(), OperDown>,
    /// The agreement protocol with this neighbour (802.1Q §13.17).
    pub(super) agreement: NbrAgreement,
}

impl Nbr {
    /// A neighbour first heard now, its link SPB operationally down.
    pub(super) fn new(system_id: SystemId, snpa: [u8; 6], now: u64, holding: u16) -> Self {
        Nbr {
            system_id,
            snpa,
            adj: Adjacency::new(system_id, IsLevel::L1),
            last_seen: now,
            holding,
            ext_id: None,
            spb: HelloSpb::default(),
            latched: None,
            oper: Err(OperDown::NoMcid),
            agreement: NbrAgreement::default(),
        }
    }

    /// The adjacency is up and the link SPB operationally up.
    pub(super) fn spb_up(&self) -> bool {
        self.adj.is_up() && self.oper.is_ok()
    }
}

/// An open port's socket and the task receiving on it.
pub(super) struct Link {
    pub(super) ifindex: u32,
    pub(super) snpa: [u8; 6],
    pub(super) sock: Arc<PacketSock>,
    receiver: JoinHandle<()>,
}

impl Drop for Link {
    fn drop(&mut self) {
        // The receiver holds the socket too: release it with the link.
        self.receiver.abort();
    }
}

/// Why an open port must be opened again, if it must: its receiver ended (it
/// gave up on the socket), or the interface is gone or is another one now
/// (deleted, perhaps created again under the same name). `current` is the
/// interface index the name has now, 0 if none.
pub(super) fn link_stale(receiver_ended: bool, ifindex: u32, current: u32) -> Option<&'static str> {
    if receiver_ended {
        Some("its receiver ended")
    } else if current == 0 {
        Some("the interface is gone")
    } else if current != ifindex {
        Some("the interface was replaced")
    } else {
        None
    }
}

/// One NNI port.
pub(super) struct Port {
    pub(super) name: String,
    pub(super) metric: u32,
    pub(super) port_id: u16,
    /// The port's local circuit ID (and Extended Local Circuit ID).
    pub(super) circuit_id: u8,
    /// The socket, once the interface could be opened.
    pub(super) link: Option<Link>,
    /// When to try opening a missing interface next, and the current backoff.
    next_open: u64,
    open_backoff: u64,
    pub(super) nbr: Option<Nbr>,
    /// Why the last Hello on the port was refused.
    pub(super) refused: Option<String>,
    refuse_log: LogLimit,
    /// The last send failed (logged once, not per Hello).
    send_failing: bool,
    /// LSPs the neighbour asked for (by CSNP or PSNP), sent at a bounded rate.
    pub(super) requested: BTreeSet<LspId>,
    /// What the port's Hello says about the agreement changed: send one at
    /// the next pace tick.
    pub(super) hello_due: bool,
}

impl Port {
    pub(super) fn new(cfg: &SpbPortSettings, circuit_id: u8) -> Self {
        Port {
            name: cfg.name.clone(),
            metric: cfg.metric,
            port_id: cfg.port_id,
            circuit_id,
            link: None,
            next_open: 0,
            open_backoff: 0,
            nbr: None,
            refused: None,
            refuse_log: LogLimit::default(),
            send_failing: false,
            requested: BTreeSet::new(),
            hello_due: false,
        }
    }

    pub(super) fn up(&self) -> bool {
        self.nbr.as_ref().is_some_and(|n| n.adj.is_up())
    }

    /// The adjacency is up and the link may carry SPB traffic.
    pub(super) fn spb_up(&self) -> bool {
        self.nbr.as_ref().is_some_and(Nbr::spb_up)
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
    /// Open every port not open yet whose retry time has come. A missing
    /// interface does not stop the others: it is tried again with a backoff
    /// doubling up to [`MAX_OPEN_BACKOFF`] seconds.
    pub(super) fn open_ports(&mut self) {
        let now = self.now;
        for idx in 0..self.ports.len() {
            let port = &mut self.ports[idx];
            if port.link.is_some() || port.next_open > now {
                continue;
            }
            match open_isis_socket(&port.name) {
                Ok((ifindex, snpa, sock)) => {
                    info!(interface = %port.name, ifindex, snpa = %mac_str(&snpa),
                        "SPB listening (802.2 LLC)");
                    let sock = Arc::new(sock);
                    let receiver = spawn_receiver(idx, sock.clone(), self.frames.clone());
                    port.link = Some(Link {
                        ifindex,
                        snpa,
                        sock,
                        receiver,
                    });
                    port.open_backoff = 0;
                }
                Err(e) => {
                    if port.open_backoff == 0 {
                        warn!(interface = %port.name, error = format_args!("{e:#}"),
                            "SPB port not available; retrying");
                    } else {
                        debug!(interface = %port.name, error = format_args!("{e:#}"),
                            "SPB port still not available");
                    }
                    port.open_backoff = (port.open_backoff * 2).clamp(1, MAX_OPEN_BACKOFF);
                    port.next_open = now + port.open_backoff;
                }
            }
        }
    }

    /// Close the ports whose socket no longer serves (see [`link_stale`]), so
    /// that [`Self::open_ports`] opens them again, at once.
    pub(super) fn check_links(&mut self) {
        let now = self.now;
        for port in &mut self.ports {
            let Some(link) = &port.link else { continue };
            let current = crate::bfd_echo::name_to_index(&port.name);
            let Some(why) = link_stale(link.receiver.is_finished(), link.ifindex, current) else {
                continue;
            };
            info!(interface = %port.name, reason = why, "SPB port closed; reopening it");
            // What was heard there was heard on the old socket: start afresh.
            // A neighbour that was up is dropped by the next housekeeping.
            if let Some(n) = &mut port.nbr {
                n.holding = 0;
            }
            port.refused = None;
            port.link = None;
            port.next_open = now;
            port.open_backoff = 0;
        }
    }

    /// Encode a PDU we send, with the Authentication TLV first and sealed when
    /// authentication is configured.
    pub(super) fn encode(&self, mut pdu: Pdu) -> Vec<u8> {
        if let Some(auth) = &self.auth {
            let tlvs = match &mut pdu.body {
                PduBody::LanHello(h) => &mut h.tlvs,
                PduBody::P2pHello(h) => &mut h.tlvs,
                PduBody::Lsp(l) => &mut l.tlvs,
                PduBody::Csnp(c) => &mut c.tlvs,
                PduBody::Psnp(p) => &mut p.tlvs,
            };
            tlvs.insert(0, auth_tlv(auth));
        }
        let mut bytes = pdu.encode();
        if let Some(auth) = &self.auth {
            auth.seal(&mut bytes);
        }
        bytes
    }

    // --- receive -----------------------------------------------------------

    pub(super) async fn handle_frame(&mut self, frame: RxFrame) {
        let idx = frame.idx;
        let link = self.ports[idx].link.as_ref();
        if link.is_some_and(|l| l.snpa == frame.src) {
            return; // our own transmission, looped back by AF_PACKET
        }
        let Some(bytes) = strip_llc(&frame.data) else {
            return;
        };
        // Checked on the raw bytes before decoding, as in the IP runner: the
        // digest covers the encoded PDU, and an unauthenticated frame is never
        // parsed.
        if !verify_pdu_auth(self.auth.as_ref(), bytes) {
            let port = &mut self.ports[idx];
            debug!(port = %port.name, "dropping SPB PDU with missing or invalid authentication");
            if !port.up() {
                port.refused = Some("authentication failed".into());
            }
            return;
        }
        let pdu = match Pdu::decode(bytes) {
            Ok(p) => p,
            Err(e) => {
                debug!(error = %e, port = %self.ports[idx].name, "dropping malformed SPB IS-IS PDU");
                return;
            }
        };
        match pdu.body {
            PduBody::P2pHello(h) => self.process_hello(idx, h, frame.src).await,
            PduBody::LanHello(_) => {
                let reason = "LAN Hello: SPB runs point-to-point only (RFC 6329 §7)";
                self.refuse(idx, frame.src, reason.into()).await
            }
            PduBody::Lsp(lsp) => self.process_lsp(idx, lsp, bytes).await,
            PduBody::Csnp(c) => self.process_csnp(idx, c).await,
            PduBody::Psnp(p) => self.process_psnp(idx, p).await,
        }
    }

    /// Refuse a Hello heard on port `idx` from `src` for `reason`. An up
    /// adjacency is torn down only if the Hello came from that neighbour's own
    /// SNPA: a refused Hello from anyone else on the link leaves it alone.
    async fn refuse(&mut self, idx: usize, src: [u8; 6], reason: String) {
        let now = self.now;
        let port = &mut self.ports[idx];
        if port.refused.as_deref() != Some(reason.as_str()) {
            // The part before any ':' is ours; what follows may be the
            // neighbour's (its B-VID set) and goes to debug and `show` only.
            let kind = reason.split(':').next().unwrap_or_default();
            if port.refuse_log.allow(now, REFUSE_LOG_SECS) {
                let left_out = port.refuse_log.take_suppressed();
                info!(port = %port.name, reason = kind, left_out, "SPB Hello refused");
            }
            debug!(port = %port.name, %reason, "SPB Hello refused");
            port.refused = Some(reason);
        }
        if port.nbr.as_ref().is_some_and(|n| n.snpa == src) {
            let nbr = port.nbr.take().expect("checked above");
            if nbr.adj.is_up() {
                self.adjacency_changed(idx, nbr.system_id, false).await;
            }
        }
    }

    pub(super) async fn process_hello(&mut self, idx: usize, h: P2pHello, src: [u8; 6]) {
        if h.source_id == self.me {
            let reason = "our own System ID: the port is looped back to this bridge";
            return self.refuse(idx, src, reason.into()).await;
        }
        if !h.circuit_type.has_l1() {
            return self
                .refuse(idx, src, "circuit type without level 1".into())
                .await;
        }
        let spb = match hello::check_hello(&self.cfg, &h.tlvs) {
            Ok(spb) => spb,
            Err(reason) => return self.refuse(idx, src, reason).await,
        };
        let Some((their_ext, echoed)) = three_way(&h.tlvs) else {
            let reason = "no three-way TLV (RFC 6329 §7 requires RFC 5303)";
            return self.refuse(idx, src, reason.into()).await;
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
        let nbr = port
            .nbr
            .get_or_insert_with(|| Nbr::new(h.source_id, src, now, h.holding_time));
        nbr.snpa = src;
        nbr.last_seen = now;
        nbr.holding = h.holding_time;
        nbr.ext_id = Some(their_ext);
        // 802.1Q §28.2 e, f: on a link in SPB use, the neighbour must not
        // change a Base VID's ECT-ALGORITHM or mode while it is in use; "in
        // use" by our Use-Flags and those of its previous Hello.
        if nbr.spb_up() && nbr.latched.is_none() {
            nbr.latched = region::altered_in_use(&self.tuples, &nbr.spb.tuples, &spb.tuples);
        }
        nbr.spb = spb;
        let was_up = nbr.adj.is_up();
        nbr.adj.handle(event);
        let up_now = nbr.adj.is_up();
        if !up_now {
            // A latch lasts no longer than the adjacency it was found on.
            nbr.latched = None;
        }
        if was_up && !up_now {
            // Nor does an agreement: start again as at BEGIN.
            nbr.agreement = NbrAgreement::default();
        }
        let sys = nbr.system_id;
        self.agreement_heard(idx, hello::hello_digest(&h.tlvs));
        let oper_changed = self.update_oper(idx);
        if was_up != up_now {
            self.adjacency_changed(idx, sys, up_now).await;
        } else if up_now && oper_changed {
            self.oper_changed(idx).await;
        }
    }

    /// Decide again whether port `idx`'s link is SPB operationally up, from
    /// the neighbour's last Hello and our current MCID and tuples. Releases a
    /// §28.2 f latch the neighbour has undone, or whose Use-Flags are both
    /// clear now. Whether it changed.
    pub(super) fn update_oper(&mut self, idx: usize) -> bool {
        let local = region::Local {
            mcid: &self.mcid,
            aux_mcid: &self.mcid,
            tuples: &self.tuples,
            check_mcid: self.cfg.region.mcid_check == SpbMcidCheck::Strict,
        };
        let Some(nbr) = self.ports[idx].nbr.as_mut() else {
            return false;
        };
        if let Some(vid) = nbr.latched {
            if region::latch_released(vid, local.tuples, &nbr.spb.tuples) {
                nbr.latched = None;
            }
        }
        let oper = region::oper_state(&local, &nbr.spb, nbr.latched);
        if oper == nbr.oper {
            return false;
        }
        nbr.oper = oper;
        true
    }

    /// The SPB operational state of an up adjacency changed: log it, and
    /// re-originate (the SPB-Metric changed) and recompute.
    pub(super) async fn oper_changed(&mut self, idx: usize) {
        self.log_oper(idx);
        self.dirty = true;
        self.reoriginate().await;
    }

    /// The database changed: recompute the region's Use-Flags (802.1Q
    /// §28.12.4 e). If that changes our ECT-VID tuples, rebuild the Hello,
    /// decide every link's SPB state again, and send the new Hello at once so
    /// the neighbours decide again too.
    pub(super) async fn refresh_region(&mut self) {
        let mut flags = region::region_use_flags(&self.db, self.cfg.mt_id);
        flags.extend(hello::own_use_flags(&self.cfg));
        if flags == self.use_flags {
            return;
        }
        self.use_flags = flags;
        let tuples = hello::local_bvid_tuples(&self.cfg, &self.use_flags);
        if tuples == self.tuples {
            return;
        }
        self.tuples = tuples;
        self.hello_base = hello::hello_tlvs(&self.cfg, &self.mcid, &self.tuples);
        let mut changed = false;
        for idx in 0..self.ports.len() {
            if self.update_oper(idx) && self.ports[idx].up() {
                self.log_oper(idx);
                changed = true;
            }
        }
        if changed {
            self.dirty = true;
            self.reoriginate().await;
        }
        self.send_hellos().await;
    }

    fn log_oper(&self, idx: usize) {
        let port = &self.ports[idx];
        let Some(nbr) = &port.nbr else { return };
        match &nbr.oper {
            Ok(()) => info!(port = %port.name, neighbor = %nbr.system_id,
                "SPB link operationally up"),
            Err(why) => {
                // The part before any ':' is ours; what follows may be the
                // neighbour's and goes to debug and `show` only.
                let text = why.to_string();
                let kind = text.split(':').next().unwrap_or_default().to_string();
                info!(port = %port.name, neighbor = %nbr.system_id, reason = %kind,
                    "SPB link operationally down (SPB-Metric 2^24-1)");
                debug!(port = %port.name, reason = %text, "SPB link operationally down");
            }
        }
    }

    /// An adjacency came up or went down: re-originate (the SPB-Metric set
    /// changed), recompute, and on the way up describe the database to the new
    /// neighbour at once rather than at the next CSNP tick.
    pub(super) async fn adjacency_changed(&mut self, idx: usize, nbr: SystemId, up: bool) {
        info!(port = %self.ports[idx].name, neighbor = %nbr,
            state = if up { "Up" } else { "Down" }, "SPB adjacency changed");
        self.ports[idx].requested.clear();
        if up && !self.ports[idx].spb_up() {
            self.log_oper(idx);
        }
        self.forget_sync(idx);
        self.dirty = true;
        self.reoriginate().await;
        if up {
            self.send_csnps(Some(idx)).await;
        }
    }

    /// Drop neighbours whose holding time ran out.
    pub(super) async fn expire_neighbours(&mut self) {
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
    }

    // --- transmit ------------------------------------------------------------

    pub(super) async fn send_on(&mut self, idx: usize, bytes: &[u8]) {
        let Some(link) = &self.ports[idx].link else {
            return;
        };
        let (sock, ifindex) = (link.sock.clone(), link.ifindex);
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

    /// Send every open port its Hello.
    pub(super) async fn send_hellos(&mut self) {
        for idx in 0..self.ports.len() {
            self.send_hello(idx).await;
        }
    }

    /// Send a Hello on every port whose agreement fields changed since its
    /// last one (802.1Q §13.29.32: a change requests a Hello). Called every
    /// [`super::PACE_MILLIS`], which coalesces the changes in between.
    pub(super) async fn send_due_hellos(&mut self) {
        for idx in 0..self.ports.len() {
            if self.ports[idx].hello_due {
                self.send_hello(idx).await;
            }
        }
    }

    /// Send port `idx` its Hello: the common TLVs, the port's SPB-Digest and
    /// its three-way TLV.
    async fn send_hello(&mut self, idx: usize) {
        self.ports[idx].hello_due = false;
        let port = &self.ports[idx];
        if port.link.is_none() {
            return;
        }
        let adj_state = match &port.nbr {
            Some(n) if n.adj.is_up() => 0,
            Some(_) => 1,
            None => 2,
        };
        let mut tlvs = self.hello_base.clone();
        hello::set_digest(&mut tlvs, self.digest_to_send(idx));
        tlvs.push(Tlv::P2pThreeWay {
            adj_state,
            ext_local_circuit_id: u32::from(port.circuit_id),
            neighbor: port
                .nbr
                .as_ref()
                .and_then(|n| n.ext_id.map(|e| (n.system_id.0, e))),
        });
        let bytes = self.encode(Pdu {
            max_area_addresses: 0,
            body: PduBody::P2pHello(P2pHello {
                circuit_type: IsLevel::L1,
                source_id: self.me,
                holding_time: self.holding,
                local_circuit_id: port.circuit_id,
                tlvs,
            }),
        });
        self.send_on(idx, &bytes).await;
    }

    /// The port → neighbour map of the up adjacencies whose link is SPB
    /// operationally up: the ports SPB traffic may use.
    pub(super) fn up_ports(&self) -> BTreeMap<String, SystemId> {
        self.ports
            .iter()
            .filter_map(|p| {
                let n = p.nbr.as_ref().filter(|n| n.spb_up())?;
                Some((p.name.clone(), n.system_id))
            })
            .collect()
    }

    pub(super) fn adj_infos(&self) -> Vec<AdjInfo> {
        self.ports
            .iter()
            .enumerate()
            .map(|(i, p)| AdjInfo {
                port: p.name.clone(),
                port_id: p.port_id,
                metric: p.metric,
                open: p.link.is_some(),
                neighbor: p.nbr.as_ref().map(|n| {
                    let left =
                        u64::from(n.holding).saturating_sub(self.now.saturating_sub(n.last_seen));
                    (n.system_id, n.snpa, n.adj.state, left)
                }),
                spb_oper: p
                    .nbr
                    .as_ref()
                    .filter(|n| n.adj.is_up())
                    .map(|n| n.oper.as_ref().map_err(ToString::to_string).copied()),
                agreement: p.nbr.as_ref().map(|n| AgreeInfo {
                    mismatch_secs: self.mismatch_for(i),
                    peer_sends: n.agreement.peer_sends,
                    sent: n.agreement.machine.sent_fields(),
                    received: n.agreement.machine.received_fields(),
                    matched: n.agreement.machine.topology_matched(),
                    outstanding: n.agreement.machine.outstanding().len(),
                }),
                refused: p.refused.clone(),
            })
            .collect()
    }
}
