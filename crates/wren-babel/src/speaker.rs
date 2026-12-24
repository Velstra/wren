//! The Babel protocol itself (RFC 8966 §3): what a node does with a packet, with a
//! change of its own routes and with the passing of time.
//!
//! A [`Speaker`] has no sockets and no clock. The caller passes in datagrams and the
//! time in milliseconds, calls [`Speaker::tick`] when [`Speaker::next_wakeup`] is
//! due, and carries out the [`Output`]s it takes with [`Speaker::take_outputs`].
//!
//! Outgoing TLVs are not sent at once but collected for up to [`BATCH_MS`], so that
//! one packet carries the consequences of a whole burst of updates. That is within
//! the 200 ms an urgent TLV may wait (§3.1, Appendix B).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wren_core::Prefix;

use crate::budget::Budget;
use crate::hold::Holds;
use crate::limits::{Limit, Limits};
use crate::neighbor::{cs_to_ms, Admission, CostChange, NeighbourId, NeighbourTable};
use crate::table::{seqno_newer, Learned, Offer, RouteTable, RouterId, Selected, RETRACTED_MS};
use crate::tlv::{router_id_from_prefix, Tlv, HELLO_FLAG_UNICAST, UPDATE_FLAG_ROUTER_ID};
use crate::writer::{Context, PacketWriter};
use crate::{DecodeError, Packet, DEFAULT_HELLO_INTERVAL, METRIC_INFINITY};

/// The advertised Hello interval, in centiseconds.
const HELLO_INTERVAL_CS: u16 = DEFAULT_HELLO_INTERVAL;
/// The advertised IHU interval, in centiseconds: three Hellos (Appendix B). An IHU
/// goes out with every Hello, so two may be lost.
const IHU_INTERVAL_CS: u16 = 3 * HELLO_INTERVAL_CS;
/// The advertised Update interval, in centiseconds: four Hellos (Appendix B).
const UPDATE_INTERVAL_CS: u16 = 4 * HELLO_INTERVAL_CS;

/// How long outgoing TLVs are collected before they are sent (milliseconds).
pub const BATCH_MS: u64 = 100;
/// How often timers other than those for sending are looked at (milliseconds).
const HOUSEKEEPING_MS: u64 = 1000;
/// How often everything is retracted when an interface starts, [`BATCH_MS`] apart, before
/// the first route is announced there.
const START_RETRACTIONS: u8 = 3;
/// When to try again after such a retraction could not be sent (milliseconds).
const START_RETRY_MS: u64 = 1000;
/// A second copy of an update that matters follows after this long (milliseconds).
const REPEAT_MS: u64 = 1000;
/// The shortest time between two full dumps on an interface (milliseconds), for those
/// that neighbours ask for (§3.8.1.1).
const DUMP_SPACING_MS: u64 = 1000;
/// How many such dumps there may be in a row. After that there is one in each
/// [`DUMP_REFILL_MS`], half our update interval.
const DUMP_BURST: u64 = 4;
const DUMP_REFILL_MS: u64 = 8000;
/// How often others can make us raise our sequence number (milliseconds). It must not
/// come near half its range within the lifetime of a source.
const SEQNO_SPACING_MS: u64 = 100;
/// Whether a changed metric is worth a triggered update (§3.7.2).
const SIGNIFICANT_METRIC_CHANGE: u16 = 64;

/// The hop count of a seqno request we originate (§3.8.2.1).
const REQUEST_HOP_COUNT: u8 = 64;
/// How often such a request is repeated, and the first delay, which then doubles
/// (Appendix B, "Request timeout").
const REQUEST_REPEATS: u8 = 3;
const REQUEST_TIMEOUT_MS: u64 = 2000;
/// How long a seqno request that is not repeated suppresses others for the same
/// thing. Shorter than [`REQUEST_TIMEOUT_MS`], so that a repeated one is forwarded.
const REQUEST_MEMORY_MS: u64 = 1500;

/// The shortest time between two [`Output::LimitReached`] for the same limit
/// (milliseconds).
const LIMIT_REPORT_MS: u64 = 600_000;
/// How often there may be an [`Output::Link`]: this many times at once, and once more in
/// each [`LINK_REPORT_REFILL_MS`].
const LINK_REPORT_BURST: u64 = 20;
const LINK_REPORT_REFILL_MS: u64 = 5000;
/// How soon a neighbour is to acknowledge a retraction, in centiseconds.
const ACK_INTERVAL_CS: u16 = 50;
/// The longest a route is kept without another update, however long the interval the
/// neighbour announces (milliseconds).
const MAX_HOLD_MS: u64 = 1_800_000;

/// Something for the caller to do.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Output {
    /// Send a packet from the Babel port.
    Send {
        /// The interface to send it on.
        iface: u32,
        /// The link-local address to send it to, or `None` for the multicast group.
        to: Option<Ipv6Addr>,
        /// The packet.
        data: Vec<u8>,
    },
    /// The route to a prefix appeared or changed: install it.
    Install {
        /// The destination.
        prefix: Prefix,
        /// The next hop to forward via.
        next_hop: IpAddr,
        /// The interface the next hop is on.
        iface: u32,
        /// The route's metric.
        metric: u16,
    },
    /// There is no route to the prefix any more, and a neighbour may still use us for
    /// it: discard its packets rather than let them follow a route to a shorter prefix
    /// (§3.5.4). An [`Output::Install`] or [`Output::Withdraw`] ends this.
    Unreachable(Prefix),
    /// There is no route to the prefix any more: remove it.
    Withdraw(Prefix),
    /// The link to a neighbour became usable (`up`), or ceased to be. Left out if there
    /// were very many.
    Link {
        /// The neighbour.
        neighbour: NeighbourId,
        /// Whether the link is usable now.
        up: bool,
        /// How many of these were left out since the last one.
        withheld: usize,
    },
    /// There is no room for a new neighbour or route, so it is ignored. Not repeated
    /// for a while.
    LimitReached(Limit),
}

/// Why a network is ours to originate. A network can be both.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Origin {
    /// Connected or configured. Takes precedence.
    Local,
    /// Redistributed from another protocol.
    Redistributed,
}

/// One of our interfaces (§3.2.3).
struct Iface {
    link_local: Option<Ipv6Addr>,
    /// The next hop we announce for IPv4 routes.
    ipv4: Option<Ipv4Addr>,
    /// When to send a full dump that was asked for.
    dump_due: Option<u64>,
    last_dump: Option<u64>,
    dumps: Budget,
    /// Whether this interface has only just started: no route is announced before
    /// everything was retracted.
    is_starting: bool,
    /// How many of those retractions are left to send, and when to go on.
    retractions: u8,
    retraction_due: u64,
    /// Prefixes a neighbour asked for.
    replies: BTreeSet<Prefix>,
}

impl Default for Iface {
    fn default() -> Self {
        Iface {
            link_local: None,
            ipv4: None,
            dump_due: None,
            last_dump: None,
            dumps: Budget::new(DUMP_BURST, DUMP_REFILL_MS),
            is_starting: false,
            retractions: 0,
            retraction_due: 0,
            replies: BTreeSet::new(),
        }
    }
}

/// What we tell our neighbours about a prefix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Advertised {
    router_id: RouterId,
    seqno: u16,
    metric: u16,
}

/// A prefix we have advertised and no longer have a route to (§3.5.4).
#[derive(Clone, Copy)]
struct Retracted {
    /// The router-id we advertised it with. A retraction needs none, but earlier
    /// versions of this implementation only find the route with it.
    router_id: RouterId,
    /// Until when periodic updates repeat the retraction: by then every neighbour
    /// that missed it has let the route expire.
    until: u64,
}

/// A triggered update that is still to be sent.
#[derive(Clone, Copy)]
struct Triggered {
    due: u64,
    /// How many more times to send it.
    copies: u8,
}

/// An entry of the table of pending seqno requests (§3.2.7).
#[derive(Clone, Copy)]
struct PendingRequest {
    seqno: u16,
    /// How many more times to send it.
    repeats: u8,
    /// When to repeat or forget it.
    due: u64,
    delay: u64,
    /// Whether we are only forwarding it.
    forwarded: bool,
}

impl PendingRequest {
    /// Whether we repeat it, rather than only remembering that it was sent.
    fn is_repeated(&self) -> bool {
        self.delay >= REQUEST_TIMEOUT_MS
    }
}

/// A Babel node (§3).
pub struct Speaker {
    router_id: RouterId,
    /// The sequence number of the routes we originate (§3.2.2).
    seqno: u16,
    seqno_raises: Budget,
    ifaces: BTreeMap<u32, Iface>,
    neighbours: NeighbourTable,
    table: RouteTable,
    /// The networks we originate, and at what metric.
    originated: BTreeMap<Prefix, BTreeMap<Origin, u16>>,
    /// What our neighbours were last told, by an update on all interfaces.
    advertised: BTreeMap<Prefix, Advertised>,
    retracted: BTreeMap<Prefix, Retracted>,
    /// The prefixes that are unreachable now (§3.5.4).
    holds: Holds,
    triggered: BTreeMap<Prefix, Triggered>,
    requests: BTreeMap<(Prefix, RouterId), PendingRequest>,
    /// TLVs waiting to be sent, per interface and destination.
    queue: BTreeMap<(u32, Option<Ipv6Addr>), Vec<Tlv>>,
    hello_seqno: u16,
    hello_due: u64,
    update_due: u64,
    housekeeping_due: u64,
    /// When something in `queue`, `triggered` or an interface is due.
    flush_due: Option<u64>,
    /// When the next [`Output::LimitReached`] may follow.
    limit_reports: BTreeMap<Limit, u64>,
    link_reports: Budget,
    /// How many [`Output::Link`] were left out since the last one.
    links_withheld: usize,
    outputs: Vec<Output>,
    /// How often a route was selected.
    #[cfg(test)]
    reselections: usize,
}

/// Whether a router-id is allowed (§4.1.3).
fn valid_router_id(id: &RouterId) -> bool {
    *id != [0; 8] && *id != [0xff; 8]
}

/// The hold time of a route (Appendix B, "Route Expiry time"): 3.5 times the
/// announced interval. 0 is not allowed (§4.6.9), and 0xFFFF means that the route will
/// not be repeated: we ask for it before it expires.
fn hold_time(interval: u16) -> u64 {
    match interval {
        0 => cs_to_ms(UPDATE_INTERVAL_CS) * 7 / 2,
        u16::MAX => MAX_HOLD_MS,
        cs => (cs_to_ms(cs) * 7 / 2).min(MAX_HOLD_MS),
    }
}

impl Speaker {
    /// A node with the given router-id, originating its routes with sequence number
    /// `seqno`. A node that had to raise its number (see [`Speaker::seqno`]) should
    /// go on from there if it is started again: its neighbours consider an older one
    /// unfeasible until they have asked for a newer one.
    pub fn new(router_id: RouterId, seqno: u16, limits: Limits, now: u64) -> Self {
        Speaker {
            router_id,
            seqno,
            seqno_raises: Budget::new(1, SEQNO_SPACING_MS),
            ifaces: BTreeMap::new(),
            neighbours: NeighbourTable::new(limits.neighbours),
            table: RouteTable::new(limits),
            originated: BTreeMap::new(),
            advertised: BTreeMap::new(),
            retracted: BTreeMap::new(),
            holds: Holds::default(),
            triggered: BTreeMap::new(),
            requests: BTreeMap::new(),
            queue: BTreeMap::new(),
            hello_seqno: 0,
            hello_due: now,
            update_due: now,
            housekeeping_due: now + HOUSEKEEPING_MS,
            flush_due: None,
            limit_reports: BTreeMap::new(),
            link_reports: Budget::new(LINK_REPORT_BURST, LINK_REPORT_REFILL_MS),
            links_withheld: 0,
            outputs: Vec::new(),
            #[cfg(test)]
            reselections: 0,
        }
    }

    /// The sequence number we originate routes with.
    pub fn seqno(&self) -> u16 {
        self.seqno
    }

    /// Add an interface, or tell the addresses of a known one. A new one solicits its
    /// neighbours' routes, and first of all retracts everything: if we were there before
    /// a crash, they still have our routes from then, and nobody else would take them
    /// back. They may even offer them to us, as routes that lead through ourselves.
    /// `ipv4` is the next hop announced for IPv4 routes; without
    /// one they are announced as v4-via-v6 (RFC 9229).
    pub fn set_interface(
        &mut self,
        iface: u32,
        link_local: Option<Ipv6Addr>,
        ipv4: Option<Ipv4Addr>,
        now: u64,
    ) {
        let is_new = !self.ifaces.contains_key(&iface);
        let entry = self.ifaces.entry(iface).or_default();
        // Nothing can be sent without an address.
        let is_ready = entry.link_local.is_none() && link_local.is_some();
        entry.link_local = link_local;
        let next_hop_changed = entry.ipv4 != ipv4;
        entry.ipv4 = ipv4;
        if is_new || is_ready {
            entry.is_starting = true;
            entry.retractions = START_RETRACTIONS;
            entry.retraction_due = now;
            self.flush_by(now);
        }
        if is_ready {
            // The neighbours use the link after two Hellos, so do not wait for the next round.
            // But a link comes up at both ends at once: give the others time to listen.
            let soon = now + BATCH_MS;
            if !(now + 1..soon).contains(&self.hello_due) {
                self.hello_due = soon;
            }
        }
        if is_new {
            self.enqueue(iface, None, Tlv::RouteRequest { prefix: None }, now);
        } else if next_hop_changed {
            self.request_dump(iface, now);
        }
    }

    /// A multicast packet could not be sent on `iface`: its address may still be tentative,
    /// for example. While the interface is starting, that retraction does not count.
    pub fn send_failed(&mut self, iface: u32, now: u64) {
        let Some(i) = self.ifaces.get_mut(&iface).filter(|i| i.is_starting) else {
            return;
        };
        i.retractions = START_RETRACTIONS.min(i.retractions + 1);
        i.retraction_due = now + START_RETRY_MS;
        self.flush_by(now + START_RETRY_MS);
    }

    /// Set the cost of receiving on `iface`, 256 otherwise. Its neighbours use it for
    /// the way to us.
    pub fn set_rxcost(&mut self, iface: u32, rxcost: u16) {
        self.neighbours.set_rxcost(iface, rxcost);
    }

    /// Originate `prefix` at `metric`. It takes precedence over any route we learn.
    pub fn originate(&mut self, prefix: Prefix, origin: Origin, metric: u16, now: u64) {
        let origins = self.originated.entry(prefix).or_default();
        origins.insert(origin, metric);
        self.reselect(prefix, now);
    }

    /// Stop originating `prefix`. It is retracted, or replaced by a learned route.
    pub fn stop_originating(&mut self, prefix: Prefix, origin: Origin, now: u64) {
        let Some(origins) = self.originated.get_mut(&prefix) else {
            return;
        };
        origins.remove(&origin);
        if origins.is_empty() {
            self.originated.remove(&prefix);
        }
        self.reselect(prefix, now);
    }

    /// Whether we originate `prefix`.
    pub fn originates(&self, prefix: Prefix) -> bool {
        self.originated.contains_key(&prefix)
    }

    /// The neighbour table.
    pub fn neighbours(&self) -> &NeighbourTable {
        &self.neighbours
    }

    /// The selected routes.
    pub fn selected_routes(&self) -> impl Iterator<Item = (Prefix, &Selected)> {
        self.table.selected_routes()
    }

    /// Take the pending outputs, in the order to carry them out in.
    pub fn take_outputs(&mut self) -> Vec<Output> {
        std::mem::take(&mut self.outputs)
    }

    // --- Receiving ----------------------------------------------------------

    /// Process a datagram that arrived on `iface` from the Babel port of `src`.
    pub fn receive(
        &mut self,
        iface: u32,
        src: Ipv6Addr,
        data: &[u8],
        now: u64,
    ) -> Result<(), DecodeError> {
        let packet = Packet::decode(data)?;
        if !self.ifaces.contains_key(&iface) {
            return Ok(());
        }
        let from = NeighbourId { iface, addr: src };
        let rxcost_before = self.neighbours.rxcost(&from);
        match self.neighbours.on_packet(from, now) {
            Admission::Admitted => {}
            Admission::InPlaceOf(other) => {
                self.report_limit(Limit::Neighbours, now);
                // None of them can have been selected.
                self.table.drop_neighbour(other);
            }
            Admission::Refused => {
                self.report_limit(Limit::Neighbours, now);
                return Ok(());
            }
        }

        // The parser state (§4.5). An IPv4 next hop has no default, as the packet
        // comes from an IPv6 address.
        let mut router_id: Option<RouterId> = None;
        let mut next_hop_v4: Option<Ipv4Addr> = None;
        let mut next_hop_v6 = src;

        let wants_ack = |tlv: &Tlv| matches!(tlv, Tlv::AckReq { .. });
        let wants_ack = packet.body.iter().any(wants_ack);
        for tlv in packet.body {
            match tlv {
                Tlv::RouterId(id) => router_id = Some(id).filter(valid_router_id),
                Tlv::NextHop(IpAddr::V4(ip)) => next_hop_v4 = Some(ip),
                Tlv::NextHop(IpAddr::V6(ip)) => next_hop_v6 = ip,
                Tlv::Update {
                    flags,
                    interval,
                    seqno,
                    metric,
                    prefix,
                    v4_via_v6,
                } => {
                    if flags & UPDATE_FLAG_ROUTER_ID != 0 {
                        router_id = Some(router_id_from_prefix(&prefix)).filter(valid_router_id);
                    }
                    if metric == METRIC_INFINITY {
                        // Neither a router-id nor a next hop is needed (§4.6.9).
                        self.on_retraction(prefix, from, now);
                        continue;
                    }
                    // Without a Hello it is not a neighbour yet (§3.4.1). We ask for
                    // its routes once the link is usable.
                    let Some(router_id) = router_id.filter(|_| self.neighbours.is_heard(&from))
                    else {
                        continue;
                    };
                    // §4.6.9 has us ignore an IPv4 update without an IPv4 next hop. We
                    // take it on purpose: earlier versions of this implementation never
                    // send one and mean their IPv6 address, as v4-via-v6 does.
                    let next_hop = match next_hop_v4 {
                        Some(ip) if prefix.is_ipv4() && !v4_via_v6 => IpAddr::V4(ip),
                        _ => IpAddr::V6(next_hop_v6),
                    };
                    let offer = Offer {
                        router_id,
                        seqno,
                        metric,
                        next_hop,
                        hold: hold_time(interval),
                    };
                    self.on_update(prefix, from, offer, now);
                }
                Tlv::RetractAll { .. } => {
                    for prefix in self.table.prefixes_of(from) {
                        self.on_retraction(prefix, from, now);
                    }
                }
                other => self.on_control(other, from, now),
            }
        }
        if rxcost_before == METRIC_INFINITY && self.neighbours.rxcost(&from) != METRIC_INFINITY {
            // The neighbour cannot use the link before it knows (§3.4.2).
            self.enqueue(iface, Some(src), self.ihu(&from), now);
        }
        self.settle_links(vec![from], now);
        if wants_ack {
            // The interval it leaves us may be shorter than our batches.
            self.flush_queue(iface, Some(src));
        }
        Ok(())
    }

    /// Process a TLV that neither carries a route nor changes the parser state.
    fn on_control(&mut self, tlv: Tlv, from: NeighbourId, now: u64) {
        match tlv {
            Tlv::Hello {
                flags,
                seqno,
                interval,
            } => {
                let unicast = flags & HELLO_FLAG_UNICAST != 0;
                self.neighbours
                    .on_hello(from, unicast, seqno, interval, now);
            }
            Tlv::Ihu {
                rxcost,
                interval,
                address,
            } => {
                if self.is_our_address(from.iface, address) {
                    self.neighbours.on_ihu(from, rxcost, interval, now);
                }
            }
            Tlv::AckReq { nonce, .. } => {
                self.enqueue(from.iface, Some(from.addr), Tlv::Ack { nonce }, now);
            }
            Tlv::Ack { nonce } => {
                let ended = self.holds.acknowledged(from, nonce);
                self.withdraw(ended);
            }
            Tlv::RouteRequest { prefix: None } => self.request_dump(from.iface, now),
            Tlv::RouteRequest { prefix: Some(p) } => self.reply(from.iface, p, now),
            Tlv::SeqnoRequest {
                seqno,
                hop_count,
                router_id,
                prefix,
            } => self.on_seqno_request(prefix, router_id, seqno, hop_count, from, now),
            _ => {}
        }
    }

    /// Whether an IHU is for us: addressed to us, or to nobody in particular. While
    /// we do not know our own address we take every one.
    fn is_our_address(&self, iface: u32, address: Option<IpAddr>) -> bool {
        let Some(iface) = self.ifaces.get(&iface) else {
            return false;
        };
        match address {
            None => true,
            Some(IpAddr::V6(a)) => iface.link_local.is_none_or(|ll| ll == a),
            Some(IpAddr::V4(a)) => iface.ipv4 == Some(a),
        }
    }

    /// Process an Update with a finite metric (§3.5.3).
    fn on_update(&mut self, prefix: Prefix, from: NeighbourId, offer: Offer, now: u64) {
        if offer.router_id == self.router_id {
            // Our own route, on its way back. It never leads anywhere else, and the
            // neighbour's earlier route to somewhere else is gone.
            if self.table.disregard(prefix, from, now) {
                self.reselect(prefix, now);
            }
            return;
        }
        let before = self.table.offer(prefix, from).copied();
        match self.table.learn(prefix, from, offer, now) {
            Learned::Feasible => {}
            Learned::Unfeasible => self.on_unfeasible(prefix, from, offer, before, now),
            Learned::NoRoom(limit) => {
                self.report_limit(limit, now);
                return;
            }
        }
        self.reselect(prefix, now);
    }

    fn report_limit(&mut self, limit: Limit, now: u64) {
        let due = self.limit_reports.entry(limit).or_insert(now);
        if *due <= now {
            *due = now + LIMIT_REPORT_MS;
            self.outputs.push(Output::LimitReached(limit));
        }
    }

    fn on_retraction(&mut self, prefix: Prefix, from: NeighbourId, now: u64) {
        if self.table.retract(prefix, from, now) {
            self.reselect(prefix, now);
        }
    }

    /// Ask for a new sequence number if an unfeasible update is for the selected
    /// route or would be better than it (§3.8.2.2).
    ///
    /// If nothing is selected [`Speaker::reselect`] sees to it. But its request makes
    /// the originator raise its number by one only, which is not enough for one that
    /// was restarted and is several numbers behind. So if the number has grown since
    /// the neighbour's offer `before`, go on asking without waiting.
    fn on_unfeasible(
        &mut self,
        prefix: Prefix,
        from: NeighbourId,
        offer: Offer,
        before: Option<Offer>,
        now: u64,
    ) {
        let Some(selected) = self.table.selected(prefix) else {
            let is_behind = before.is_some_and(|b| {
                b.router_id == offer.router_id && seqno_newer(offer.seqno, b.seqno)
            });
            let wanted = self.table.sources.seqno(prefix, offer.router_id);
            if let Some(seqno) = wanted.filter(|_| is_behind) {
                let seqno = seqno.wrapping_add(1);
                self.send_request(prefix, offer.router_id, seqno, Some(from), now);
            }
            return;
        };
        let metric = offer.metric.saturating_add(self.neighbours.cost(&from));
        if selected.neighbour == from || metric < selected.metric {
            self.request_seqno(prefix, offer.router_id, Some(from), now);
        }
    }

    /// Bring the costs of the links to `neighbours` up to date (§3.4.1, §3.4.2), and
    /// select again for every prefix they have a route to.
    fn settle_links(&mut self, neighbours: Vec<NeighbourId>, now: u64) {
        let settle = |n| self.neighbours.settle(n, now);
        let changes: Vec<CostChange> = neighbours.into_iter().filter_map(settle).collect();
        let prefixes = |c: &CostChange| self.table.prefixes_of(c.neighbour);
        self.reselect_all(changes.iter().flat_map(prefixes).collect(), now);

        let is_lost = |c: &&CostChange| c.after == METRIC_INFINITY;
        let lost: BTreeSet<_> = changes
            .iter()
            .filter(is_lost)
            .map(|c| c.neighbour)
            .collect();
        self.release(&lost);
        for neighbour in lost {
            self.report_link(neighbour, false, now);
        }
        for change in changes {
            if change.before == METRIC_INFINITY {
                self.on_link_up(change.neighbour, now);
            }
        }
    }

    fn on_link_up(&mut self, neighbour: NeighbourId, now: u64) {
        self.report_link(neighbour, true, now);
        // Do not wait for the next periodic update, in either direction.
        let request = Tlv::RouteRequest { prefix: None };
        self.enqueue(neighbour.iface, Some(neighbour.addr), request, now);
        self.request_dump(neighbour.iface, now);
    }

    fn report_link(&mut self, neighbour: NeighbourId, up: bool, now: u64) {
        if !self.link_reports.spend(1, now) {
            self.links_withheld += 1;
            return;
        }
        let withheld = std::mem::take(&mut self.links_withheld);
        self.outputs.push(Output::Link {
            neighbour,
            up,
            withheld,
        });
    }

    /// The path to a neighbour failed: forget it and its routes at once. It is a
    /// neighbour again when it is heard again.
    pub fn forget(&mut self, neighbour: NeighbourId, now: u64) {
        self.forget_all(|n| *n == neighbour, now);
    }

    /// `iface` is gone, went down or lost its carrier: forget it with its cost, all its
    /// neighbours and their routes at once. Nobody there is waited for any more.
    ///
    /// [`Speaker::set_rxcost`] and [`Speaker::set_interface`] bring it back. It then starts
    /// with a retraction of everything, as the neighbours may have missed some.
    pub fn remove_interface(&mut self, iface: u32, now: u64) {
        self.ifaces.remove(&iface);
        self.queue.retain(|(i, _), _| *i != iface);
        self.neighbours.reset_rxcost(iface);
        self.forget_all(|n| n.iface == iface, now);
    }

    fn forget_all(&mut self, is_gone: impl Fn(&NeighbourId) -> bool, now: u64) {
        let usable: Vec<_> = self.neighbours.reachable().filter(&is_gone).collect();
        let gone: BTreeSet<_> = self.neighbours.ids().filter(&is_gone).collect();
        for id in &gone {
            self.neighbours.forget(id);
        }
        self.drop_routes_of(&gone, now);
        for id in usable {
            self.report_link(id, false, now);
        }
    }

    fn withdraw(&mut self, prefixes: Vec<Prefix>) {
        self.outputs
            .extend(prefixes.into_iter().map(Output::Withdraw));
    }

    /// Do not wait for acknowledgments of these neighbours any more.
    fn release(&mut self, gone: &BTreeSet<NeighbourId>) {
        if !gone.is_empty() {
            let ended = self.holds.release(gone);
            self.withdraw(ended);
        }
    }

    fn drop_routes_of(&mut self, gone: &BTreeSet<NeighbourId>, now: u64) {
        self.release(gone);
        let drop = |n: &NeighbourId| self.table.drop_neighbour(*n);
        let affected = gone.iter().flat_map(drop).collect();
        self.reselect_all(affected, now);
    }

    // --- Requests -----------------------------------------------------------

    /// Answer or forward a seqno request (§3.8.1.2).
    fn on_seqno_request(
        &mut self,
        prefix: Prefix,
        router_id: RouterId,
        seqno: u16,
        hop_count: u8,
        from: NeighbourId,
        now: u64,
    ) {
        let Some(current) = self.current(prefix) else {
            return;
        };
        if current.router_id != router_id || !seqno_newer(seqno, current.seqno) {
            self.reply(from.iface, prefix, now);
        } else if router_id == self.router_id {
            // By one, however much newer the requested one is. If it was raised just
            // now, whoever still needs a newer one asks again.
            if self.seqno_raises.spend(1, now) {
                self.seqno = self.seqno.wrapping_add(1);
            }
            self.reply(from.iface, prefix, now);
        } else if hop_count >= 2
            && self
                .pending_request(prefix, router_id, seqno, now)
                .is_none()
        {
            let cost = |n: &NeighbourId| self.neighbours.cost(n);
            let Some(next) = self.table.forward_to(prefix, from, cost) else {
                return;
            };
            let pending = PendingRequest {
                seqno,
                repeats: 0,
                due: now + REQUEST_MEMORY_MS,
                delay: REQUEST_MEMORY_MS,
                forwarded: true,
            };
            self.requests.insert((prefix, router_id), pending);
            let request = Tlv::SeqnoRequest {
                seqno,
                hop_count: hop_count - 1,
                router_id,
                prefix,
            };
            self.enqueue(next.iface, Some(next.addr), request, now);
        }
    }

    /// The pending request for this sequence number or a newer one, if there is one.
    fn pending_request(
        &self,
        prefix: Prefix,
        router_id: RouterId,
        seqno: u16,
        now: u64,
    ) -> Option<&PendingRequest> {
        self.requests
            .get(&(prefix, router_id))
            .filter(|r| r.is_repeated() || now < r.due)
            .filter(|r| !seqno_newer(seqno, r.seqno))
    }

    /// Request a sequence number that makes a route to this source feasible again
    /// (§3.8.2): once from the neighbour `to`, or from all neighbours and with
    /// repetitions.
    fn request_seqno(
        &mut self,
        prefix: Prefix,
        router_id: RouterId,
        to: Option<NeighbourId>,
        now: u64,
    ) {
        let Some(known) = self.table.sources.seqno(prefix, router_id) else {
            return;
        };
        let seqno = known.wrapping_add(1);
        let repeated = to.is_none();
        if self
            .pending_request(prefix, router_id, seqno, now)
            .is_some_and(|r| r.is_repeated() || !repeated)
        {
            return;
        }
        let delay = if repeated {
            REQUEST_TIMEOUT_MS
        } else {
            REQUEST_MEMORY_MS
        };
        let pending = PendingRequest {
            seqno,
            repeats: if repeated { REQUEST_REPEATS } else { 0 },
            due: now + delay,
            delay,
            forwarded: false,
        };
        self.requests.insert((prefix, router_id), pending);
        self.send_request(prefix, router_id, seqno, to, now);
    }

    fn send_request(
        &mut self,
        prefix: Prefix,
        router_id: RouterId,
        seqno: u16,
        to: Option<NeighbourId>,
        now: u64,
    ) {
        let request = Tlv::SeqnoRequest {
            seqno,
            hop_count: REQUEST_HOP_COUNT,
            router_id,
            prefix,
        };
        match to {
            Some(n) => self.enqueue(n.iface, Some(n.addr), request, now),
            None => {
                let ifaces: Vec<u32> = self.ifaces.keys().copied().collect();
                for iface in ifaces {
                    self.enqueue(iface, None, request.clone(), now);
                }
            }
        }
    }

    /// Repeat the seqno requests that are due, or forget them.
    fn run_requests(&mut self, now: u64) {
        let mut repeat = Vec::new();
        self.requests.retain(|(prefix, router_id), r| {
            if now < r.due {
                return true;
            }
            if r.repeats == 0 {
                return false;
            }
            r.repeats -= 1;
            r.delay *= 2;
            r.due = now + r.delay;
            repeat.push((*prefix, *router_id, r.seqno));
            true
        });
        for (prefix, router_id, seqno) in repeat {
            self.send_request(prefix, router_id, seqno, None, now);
        }
    }

    // --- Selection ----------------------------------------------------------

    /// The metric we originate `prefix` at, if we do.
    fn originated_metric(&self, prefix: Prefix) -> Option<u16> {
        let (_, metric) = self.originated.get(&prefix)?.first_key_value()?;
        Some(*metric)
    }

    /// What there is to advertise for `prefix` now.
    fn current(&self, prefix: Prefix) -> Option<Advertised> {
        if let Some(metric) = self.originated_metric(prefix) {
            return Some(Advertised {
                router_id: self.router_id,
                seqno: self.seqno,
                metric,
            });
        }
        self.table.selected(prefix).map(|s| Advertised {
            router_id: s.router_id,
            seqno: s.seqno,
            metric: s.metric,
        })
    }

    /// [`Speaker::reselect`] for each of `prefixes`, once.
    fn reselect_all(&mut self, prefixes: BTreeSet<Prefix>, now: u64) {
        for prefix in prefixes {
            self.reselect(prefix, now);
        }
    }

    /// Select a route for `prefix` (§3.6), and do what follows from a change: install
    /// it, send a triggered update (§3.7.2), request a new sequence number if only
    /// unfeasible routes are left (§3.8.2.1).
    fn reselect(&mut self, prefix: Prefix, now: u64) {
        #[cfg(test)]
        {
            self.reselections += 1;
        }
        let originated = self.originated_metric(prefix).is_some();
        let cost = |n: &NeighbourId| self.neighbours.cost(n);
        let new = if originated {
            None
        } else {
            self.table.best(prefix, cost)
        };
        let starved = if originated || new.is_some() {
            Vec::new()
        } else {
            self.table.unfeasible(prefix, cost)
        };
        let old = self.table.select(prefix, new);

        let forwarding = |s: Selected| (s.next_hop, s.neighbour.iface, s.metric);
        let is_lost = new.is_none() && !originated;
        let was_held = !is_lost && self.holds.end(prefix);
        match new {
            Some(s) if was_held || old.map(forwarding) != Some(forwarding(s)) => {
                self.outputs.push(Output::Install {
                    prefix,
                    next_hop: s.next_hop,
                    iface: s.neighbour.iface,
                    metric: s.metric,
                });
            }
            None if is_lost && self.hold(prefix, old.map(|s| s.neighbour), now) => {}
            None if was_held || old.is_some() => self.outputs.push(Output::Withdraw(prefix)),
            _ => {}
        }

        if !starved.is_empty() {
            let lost = old.map(|s| s.router_id);
            let ids: BTreeSet<RouterId> = starved.into_iter().chain(lost).collect();
            for router_id in ids {
                self.request_seqno(prefix, router_id, None, now);
            }
        }
        self.trigger_if_changed(prefix, now);
    }

    /// Make a prefix that we have lost unreachable, if a neighbour may still use us for
    /// it (§3.5.4). `cause` is the neighbour whose route it was. `false` if none does.
    fn hold(&mut self, prefix: Prefix, cause: Option<NeighbourId>, now: u64) -> bool {
        if self.holds.contains(prefix) {
            return true;
        }
        if !self.advertised.contains_key(&prefix) {
            return false;
        }
        let reachable = self.neighbours.reachable();
        let may_use_us = reachable.filter(|n| !self.table.has_retracted(prefix, *n));
        let mut waiting = may_use_us.peekable();
        if waiting.peek().is_none() {
            return false;
        }
        let due = now + BATCH_MS;
        let until = now + RETRACTED_MS;
        if self.holds.start(prefix, cause, waiting, due, until, now) {
            self.flush_by(due);
        }
        self.outputs.push(Output::Unreachable(prefix));
        true
    }

    /// Compare what there is to advertise with what our neighbours know, and send an
    /// update if they should hear of the difference before the next periodic one.
    fn trigger_if_changed(&mut self, prefix: Prefix, now: u64) {
        let current = self.current(prefix);
        let known = self.advertised.get(&prefix).copied();
        let answers = current.is_some_and(|c| self.settle_requests(prefix, c));
        // A retraction or a new originator is worth a second copy (§3.7.2).
        let copies = match (known, current) {
            (None, None) => 0,
            (Some(_), None) => 2,
            (Some(k), Some(c)) if k.router_id != c.router_id => 2,
            (Some(k), Some(c)) => {
                let metric_changed = k.metric.abs_diff(c.metric) >= SIGNIFICANT_METRIC_CHANGE;
                u8::from(metric_changed || answers)
            }
            (None, Some(_)) => 1,
        };
        match (known, current) {
            (Some(k), None) => {
                let until = now + RETRACTED_MS;
                self.retracted.entry(prefix).or_insert(Retracted {
                    router_id: k.router_id,
                    until,
                });
            }
            (_, Some(_)) => {
                self.retracted.remove(&prefix);
            }
            (None, None) => {}
        }
        if copies > 0 {
            // One that is waiting is not put off, however often the route changes.
            let due = now + BATCH_MS;
            let t = self
                .triggered
                .entry(prefix)
                .or_insert(Triggered { due, copies });
            t.due = t.due.min(due);
            t.copies = t.copies.max(copies);
            self.flush_by(due);
        }
    }

    /// Drop the seqno requests that `current` satisfies or makes needless. Whether one
    /// of them was forwarded for somebody who is waiting for the answer.
    fn settle_requests(&mut self, prefix: Prefix, current: Advertised) -> bool {
        let mut answers = false;
        let first = (prefix, [0; 8]);
        let last = (prefix, [0xff; 8]);
        let settled: Vec<_> = self
            .requests
            .range(first..=last)
            .filter(|((_, id), r)| {
                if *id == current.router_id {
                    !seqno_newer(r.seqno, current.seqno)
                } else {
                    r.is_repeated() || r.forwarded
                }
            })
            .map(|(key, r)| (*key, r.forwarded))
            .collect();
        for (key, forwarded) in settled {
            self.requests.remove(&key);
            answers |= forwarded;
        }
        answers
    }

    // --- Sending ------------------------------------------------------------

    /// When [`Speaker::tick`] has something to do next.
    pub fn next_wakeup(&self) -> u64 {
        let timers = [self.hello_due, self.update_due, self.housekeeping_due];
        timers
            .into_iter()
            .chain(self.flush_due)
            .min()
            .unwrap_or(self.housekeeping_due)
    }

    /// Do what is due at `now`.
    pub fn tick(&mut self, now: u64) {
        if self.housekeeping_due <= now {
            self.housekeeping_due = now + HOUSEKEEPING_MS;
            self.housekeeping(now);
        }
        if self.hello_due <= now {
            self.hello_due = now + cs_to_ms(HELLO_INTERVAL_CS);
            self.send_hellos();
        }
        if self.update_due <= now {
            self.update_due = now + cs_to_ms(UPDATE_INTERVAL_CS);
            self.send_periodic_updates(now);
        }
        if self.flush_due.is_some_and(|due| due <= now) {
            self.flush(now);
        }
    }

    fn housekeeping(&mut self, now: u64) {
        let mut usable: BTreeSet<_> = self.neighbours.reachable().collect();
        let dead = self.neighbours.expire(now).into_iter().collect();
        self.drop_routes_of(&dead, now);
        usable.retain(|n| dead.contains(n));
        for neighbour in usable {
            self.report_link(neighbour, false, now);
        }
        let all = self.neighbours.ids().collect();
        self.settle_links(all, now);

        let expired = self.table.expire(now);
        self.reselect_all(expired.changed.into_iter().collect(), now);
        for (prefix, n) in expired.refresh {
            let request = Tlv::RouteRequest {
                prefix: Some(prefix),
            };
            self.enqueue(n.iface, Some(n.addr), request, now);
        }
        self.run_requests(now);
        let ended = self.holds.expire(now);
        self.withdraw(ended);
        self.retracted.retain(|_, r| now < r.until);
    }

    /// Put a TLV in the queue for `to`, or the multicast group.
    fn enqueue(&mut self, iface: u32, to: Option<Ipv6Addr>, tlv: Tlv, now: u64) {
        self.queue.entry((iface, to)).or_default().push(tlv);
        self.flush_by(now + BATCH_MS);
    }

    fn flush_by(&mut self, due: u64) {
        self.flush_due = Some(self.flush_due.map_or(due, |d| d.min(due)));
    }

    /// Send an update, or a retraction, for `prefix` on `iface` soon.
    fn reply(&mut self, iface: u32, prefix: Prefix, now: u64) {
        if let Some(i) = self.ifaces.get_mut(&iface) {
            i.replies.insert(prefix);
            self.flush_by(now + BATCH_MS);
        }
    }

    /// Send a full dump on `iface` soon, but not too soon after the last ones.
    fn request_dump(&mut self, iface: u32, now: u64) {
        let Some(i) = self.ifaces.get_mut(&iface) else {
            return;
        };
        if i.dump_due.is_none() {
            let earliest = i.last_dump.map_or(0, |t| t + DUMP_SPACING_MS);
            let due = i.dumps.next(earliest.max(now + BATCH_MS));
            i.dump_due = Some(due);
            self.flush_by(due);
        }
    }

    /// Send a Hello on every interface, with an IHU for each neighbour there (§3.4).
    fn send_hellos(&mut self) {
        let hello = Tlv::Hello {
            flags: 0,
            seqno: self.hello_seqno,
            interval: HELLO_INTERVAL_CS,
        };
        self.hello_seqno = self.hello_seqno.wrapping_add(1);
        for iface in self.ifaces.keys().copied() {
            let mut writer = PacketWriter::default();
            writer.push(&hello);
            for n in self.neighbours.heard().filter(|n| n.iface == iface) {
                writer.push(&self.ihu(&n));
            }
            send(&mut self.outputs, iface, None, writer);
        }
    }

    /// What we tell a neighbour about how well we hear it.
    fn ihu(&self, neighbour: &NeighbourId) -> Tlv {
        Tlv::Ihu {
            rxcost: self.neighbours.rxcost(neighbour),
            interval: IHU_INTERVAL_CS,
            address: Some(neighbour.addr.into()),
        }
    }

    /// Every prefix our neighbours should know about: those we have a route to, and
    /// those we had one to until recently.
    fn full_dump(&self) -> BTreeSet<Prefix> {
        self.originated
            .keys()
            .copied()
            .chain(self.table.selected_routes().map(|(p, _)| p))
            .chain(self.retracted.keys().copied())
            .collect()
    }

    /// The periodic full dump on every interface (§3.7.1).
    fn send_periodic_updates(&mut self, now: u64) {
        let all = self.full_dump();
        let ifaces: Vec<u32> = self.ifaces.keys().copied().collect();
        for iface in ifaces {
            if !self.ifaces[&iface].is_starting {
                self.send_updates(iface, &all, now);
                self.on_dump_sent(iface, now);
            }
        }
        self.note_advertised(&all);
        self.triggered.retain(|_, t| t.copies > 1);
    }

    fn on_dump_sent(&mut self, iface: u32, now: u64) {
        if let Some(i) = self.ifaces.get_mut(&iface) {
            i.is_starting = false;
            i.dump_due = None;
            i.last_dump = Some(now);
            i.replies.clear();
        }
    }

    /// Record that all our neighbours have been sent what there is to say about
    /// `prefixes`.
    fn note_advertised(&mut self, prefixes: &BTreeSet<Prefix>) {
        for prefix in prefixes {
            match self.current(*prefix) {
                Some(c) => self.advertised.insert(*prefix, c),
                None => self.advertised.remove(prefix),
            };
        }
    }

    /// Retract everything on `iface`, which has just started. All the routes follow after
    /// the last time, but not before the caller could report that it was not sent.
    fn retract_all(&mut self, iface: u32, now: u64) {
        let Some(i) = self.ifaces.get_mut(&iface) else {
            return;
        };
        i.retractions = i.retractions.saturating_sub(1);
        i.retraction_due = match i.retractions {
            0 => now,
            _ => now + BATCH_MS,
        };
        let mut writer = PacketWriter::default();
        writer.push(&Tlv::RetractAll {
            interval: UPDATE_INTERVAL_CS,
            seqno: self.seqno,
        });
        send(&mut self.outputs, iface, None, writer);
    }

    /// Send what is waiting in the queue for `to`.
    fn flush_queue(&mut self, iface: u32, to: Option<Ipv6Addr>) {
        let mut writer = PacketWriter::default();
        for tlv in self.queue.remove(&(iface, to)).unwrap_or_default() {
            writer.push(&tlv);
        }
        send(&mut self.outputs, iface, to, writer);
    }

    /// Send what is due of the queue, the triggered updates and the replies.
    fn flush(&mut self, now: u64) {
        self.flush_due = None;
        let waiting: Vec<_> = self.queue.keys().copied().collect();
        for (iface, to) in waiting {
            self.flush_queue(iface, to);
        }

        let mut triggered = BTreeSet::new();
        self.triggered.retain(|prefix, t| {
            if t.due <= now {
                triggered.insert(*prefix);
                t.copies -= 1;
                t.due = now + REPEAT_MS;
            }
            t.copies > 0
        });
        let ifaces: Vec<u32> = self.ifaces.keys().copied().collect();
        for iface in ifaces {
            let Some(i) = self.ifaces.get_mut(&iface) else {
                continue;
            };
            if i.is_starting && now < i.retraction_due {
                continue;
            }
            if i.is_starting && i.retractions > 0 {
                self.retract_all(iface, now);
                continue;
            }
            let is_asked_for = i.dump_due.is_some_and(|due| due <= now);
            if i.is_starting || is_asked_for {
                if is_asked_for {
                    i.dumps.spend(1, now);
                }
                let mut all = self.full_dump();
                all.extend(&triggered);
                self.send_updates(iface, &all, now);
                self.on_dump_sent(iface, now);
            } else {
                let mut some = std::mem::take(&mut i.replies);
                some.extend(&triggered);
                self.send_updates(iface, &some, now);
            }
        }
        self.note_advertised(&triggered);

        for (neighbour, nonce, prefixes) in self.holds.take_due(now) {
            self.send_retractions(neighbour, nonce, &prefixes);
        }

        let repeats = self.triggered.values().map(|t| t.due);
        // An interface that is starting sends a full dump when it is done.
        let next = |i: &Iface| match i.is_starting {
            false => i.dump_due,
            true => Some(i.retraction_due),
        };
        let ifaces = self.ifaces.values().filter_map(next);
        let holds = self.holds.next_due();
        self.flush_due = repeats.chain(ifaces).chain(holds).min();
    }

    /// Retract `prefixes` once more to one neighbour, and ask for an acknowledgment.
    fn send_retractions(&mut self, to: NeighbourId, nonce: u16, prefixes: &[Prefix]) {
        let mut writer = PacketWriter::default();
        for prefix in prefixes {
            let a = self.retraction(prefix);
            let context = Context {
                router_id: a.router_id,
                next_hop: None,
            };
            let update = Tlv::Update {
                flags: 0,
                interval: UPDATE_INTERVAL_CS,
                seqno: a.seqno,
                metric: a.metric,
                prefix: *prefix,
                v4_via_v6: false,
            };
            writer.push_update(context, &update);
        }
        writer.push(&Tlv::AckReq {
            nonce,
            interval: ACK_INTERVAL_CS,
        });
        send(&mut self.outputs, to.iface, Some(to.addr), writer);
    }

    /// Send updates for `prefixes` on `iface`, retractions for those we have no route
    /// to, and keep the feasibility distances (§3.7.3).
    fn send_updates(&mut self, iface: u32, prefixes: &BTreeSet<Prefix>, now: u64) {
        let ipv4 = self.ifaces.get(&iface).and_then(|i| i.ipv4);
        let mut updates: Vec<(Prefix, Advertised)> = prefixes
            .iter()
            .map(|p| (*p, self.current(*p).unwrap_or_else(|| self.retraction(p))))
            .collect();
        // IPv6 first: earlier versions of this implementation apply any Next Hop TLV
        // to the updates of both families after it.
        updates.sort_by_key(|(p, a)| (p.is_ipv4(), a.router_id));

        let mut writer = PacketWriter::default();
        for (prefix, a) in updates {
            let learned = self.table.selected(prefix).map(|s| s.neighbour);
            self.table
                .sources
                .on_advertise(prefix, a.router_id, a.seqno, a.metric, learned, now);
            let context = Context {
                router_id: a.router_id,
                next_hop: ipv4.filter(|_| prefix.is_ipv4()),
            };
            let update = Tlv::Update {
                flags: 0,
                interval: UPDATE_INTERVAL_CS,
                seqno: a.seqno,
                metric: a.metric,
                prefix,
                v4_via_v6: prefix.is_ipv4() && ipv4.is_none(),
            };
            writer.push_update(context, &update);
        }
        send(&mut self.outputs, iface, None, writer);
    }

    fn retraction(&self, prefix: &Prefix) -> Advertised {
        Advertised {
            router_id: self
                .retracted
                .get(prefix)
                .map_or(self.router_id, |r| r.router_id),
            seqno: self.seqno,
            metric: METRIC_INFINITY,
        }
    }

    /// Retract everything we have advertised (§3.5.4) and withdraw every route we have
    /// installed, before we stop.
    pub fn goodbye(&mut self, now: u64) {
        let installed: Vec<Prefix> = self.table.selected_routes().map(|(p, _)| p).collect();
        for prefix in &installed {
            self.table.select(*prefix, None);
        }
        self.withdraw(installed);
        let held = self.holds.clear();
        self.withdraw(held);
        let known = std::mem::take(&mut self.advertised);
        self.originated.clear();
        for (prefix, a) in &known {
            let retracted = Retracted {
                router_id: a.router_id,
                until: now,
            };
            self.retracted.insert(*prefix, retracted);
        }
        let prefixes = known.into_keys().collect();
        let ifaces: Vec<u32> = self.ifaces.keys().copied().collect();
        for iface in ifaces {
            self.send_updates(iface, &prefixes, now);
        }
    }
}

/// Queue the packets of `writer` for sending.
fn send(outputs: &mut Vec<Output>, iface: u32, to: Option<Ipv6Addr>, writer: PacketWriter) {
    let packets = writer.finish();
    outputs.extend(
        packets
            .into_iter()
            .map(|data| Output::Send { iface, to, data }),
    );
}

#[cfg(test)]
mod tests;
