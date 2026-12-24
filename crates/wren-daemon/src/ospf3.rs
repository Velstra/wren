//! # The OSPFv3 socket runner (RFC 5340)
//!
//! The async transport that turns the pure `wren-ospfv3` library (packet codec,
//! the §9/§10 state machines, the §9.4 DR election, the §13 flooding decision,
//! the §4.8 SPF) into a live OSPF-for-IPv6 speaker. Every protocol *decision*
//! lives in the library; this module does the I/O and sequencing the library
//! cannot, mirroring the OSPFv2 runner with the OSPFv3 differences (RFC 5340 §2–3):
//!
//! * one raw `IPPROTO_OSPFIGP` (89) **IPv6** socket per interface, joined to
//!   `ff02::5`/`ff02::6` and pinned to the interface (`SO_BINDTODEVICE`, hop
//!   limit 1, no loopback). Packets are sourced from the interface's *link-local*
//!   address, and the checksum is the IPv6 upper-layer checksum over a
//!   pseudo-header — so encode/decode carry the source and destination addresses;
//! * periodic Hellos (carrying an Interface ID, the DR/BDR by **Router ID**) to
//!   2-Way + DR election; the Database Exchange to Full;
//! * originating this router's **address-free** Router-LSA, its Network-LSA as DR,
//!   the **Intra-Area-Prefix-LSAs** carrying the actual IPv6 prefixes, and a
//!   per-link **Link-LSA** advertising our link-local next-hop address and the
//!   on-link prefixes — flooding each within its scope (link-local / area / AS);
//! * **multi-area**: one database per area, an SPF per area, and — as an ABR —
//!   Inter-Area-Prefix-LSA origination plus the inter-area route calculation;
//! * announcing the resulting routes (link-local next hops) to the router (RIB).
//!
//! Raw sockets need `CAP_NET_RAW`; the `unshare -Urn` netns used to smoke-test the
//! other runners grants it.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::raw::c_void;
use std::os::unix::io::FromRawFd;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, info, warn};

use wren_core::Prefix;
use wren_ospfv3::flood::{decide_flood, FloodDecision, FloodInput};
use wren_ospfv3::interface::{
    hello_event, Candidate, Interface, InterfaceEvent, InterfaceState, InterfaceType,
};
use wren_ospfv3::lsa::{
    AsExternalLsa, InterAreaPrefixLsa, InterAreaRouterLsa, IntraAreaPrefixLsa, IntraPrefix,
    LinkLsa, LsType, Lsa, LsaBody, LsaHeader, NetworkLsa, Prefix as V3Prefix, RouterLink,
    RouterLinkType, RouterLsa, PREFIX_LA, RTR_FLAG_B, RTR_FLAG_E,
};
use wren_ospfv3::lsdb::{LsaKey, Lsdb};
use wren_ospfv3::neighbor::{
    Neighbor, NeighborAction, NeighborContext, NeighborEvent, NeighborState,
};
use wren_ospfv3::packet::{
    max_body_len, Auth, Body, DatabaseDescription, Header, Hello, LinkStateAck, LinkStateRequest,
    LinkStateUpdate, LsRequest, Packet, DD_FLAG_INIT, DD_FLAG_MASTER, DD_FLAG_MORE, OPTION_AT_BIT,
};
use wren_ospfv3::spf::{self, AsbrPath, ForwardingPaths, P2pNeighbor, SpfResult, SpfRoute};
use wren_ospfv3::{
    ALL_D_ROUTERS, ALL_SPF_ROUTERS, INITIAL_SEQUENCE_NUMBER, IP_PROTOCOL, LS_INFINITY,
    LS_REFRESH_TIME, MAX_AGE, MAX_SEQUENCE_NUMBER, OPT_E, OPT_R, OPT_V6,
};

use crate::auth_seq::{clock_secs, SeqStore};
use crate::connected::{self, IfaceAddrs};
use crate::links::Housekeeping;
use crate::local_addrs::LocalAddrs;

use crate::ospf_exchange::{dd_seqnum_mismatch, LastSent};
use crate::ospf_mtu::{Family, LinkMtu, MtuCheck, RECV_BUF};
use crate::router::{Redistribution, RouteUpdate};
use crate::sockopt::{setsockopt_int, setsockopt_struct};
use crate::waiting::{with_link_local, Receiver, Waiting};

/// How often (seconds) the housekeeping timer advances dead/wait timers.
const HOUSEKEEPING_SECS: u64 = 1;

/// How much older (seconds) than ours a neighbour's copy of an LSA of ours can be if it is
/// the same one: what flooding adds and rounding.
const COPY_AGE_SLACK: u16 = 5;

/// How long (seconds) an inter-area LSA of ours from before a restart may wait for us to
/// originate it again.
const LEFTOVER_SECS: u64 = 10;

/// The retransmission interval RxmtInterval (RFC 2328 §C.5, applied by RFC 5340):
/// an LSA on a neighbour's link-state retransmission list, or an unanswered Link
/// State Request, is resent every this-many seconds until it is acknowledged.
const RXMT_INTERVAL_SECS: u64 = 5;
/// The first Database Description is repeated with every housekeeping, unless it went out
/// less than this before.
const INIT_DD_SPACING: Duration = Duration::from_millis(500);
/// The least time between two SPF runs for changes that neighbours flood.
const SPF_SPACING: Duration = Duration::from_millis(50);
/// The OSPF backbone area (0.0.0.0), to which inter-area summaries condense.
const BACKBONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// A pseudo-scope key for AS-wide (AS-external) LSA sequence numbers.
const AS_SCOPE: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);
/// A pseudo-scope key for link-local (Link-LSA) sequence numbers — Link-LSA keys
/// are already unique per interface (by Interface ID), so one namespace suffices.
const LINK_SCOPE: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 254);
/// The options every LSA/packet we originate advertises: IPv6 unicast, an active
/// router, AS-external capable (not a stub).
const SELF_OPTIONS: u32 = OPT_V6 | OPT_E | OPT_R;

/// The resolved OSPFv3 configuration for a run.
pub struct Ospf3Config {
    /// This router's Router ID (a 32-bit id, even over IPv6).
    pub router_id: Ipv4Addr,
    /// The network type of the interfaces.
    pub iface_type: InterfaceType,
    /// This router's DR-election priority.
    pub priority: u8,
    /// Interface output cost (the metric advertised for each link).
    pub cost: u16,
    /// HelloInterval in seconds.
    pub hello_interval: u16,
    /// RouterDeadInterval in seconds.
    pub dead_interval: u16,
    /// The Instance ID carried in every packet (§2.11).
    pub instance_id: u8,
    /// Interfaces OSPFv3 runs on, each with the area it belongs to.
    pub interfaces: Vec<Ospf3IfaceCfg>,
    /// External destinations to redistribute as AS-external LSAs. A non-empty list
    /// makes this router an AS boundary router (ASBR). The configured static routes
    /// at start; kept current by the central router's redistribution feed
    /// ([`apply_redistribution`](Ospf::apply_redistribution)) as a reload adds or
    /// removes them.
    pub redistribute: Vec<RedistRoute>,
    /// The type-2 metric a route the redistribution feed announces is advertised
    /// at (`[ospf3] redistribute_metric`, default 20).
    pub redistribute_metric: u32,
    /// Run BFD (RFC 5880) to each Full neighbour and tear the adjacency down at once
    /// when BFD reports the path failed (RFC 5882), instead of waiting for the dead
    /// interval. `[ospf3] bfd = true`.
    pub bfd: bool,
    /// RFC 7166 packet authentication. [`Auth::None`] sends and expects plain
    /// checksummed packets; [`Auth::Hmac`] appends and verifies an HMAC-SHA-256
    /// Authentication Trailer on every packet.
    pub auth: Auth,
    /// Enforce RFC 7166 anti-replay: drop a received authenticated packet whose
    /// cryptographic sequence number does not advance past the last accepted from
    /// that neighbour. Ignored when `auth` is [`Auth::None`].
    pub auth_replay_protection: bool,
    /// Accept a Database Description whatever MTU it names, instead of rejecting one
    /// that names a larger MTU than the interface has (RFC 2328 §10.6).
    pub mtu_ignore: bool,
}

/// One configured OSPFv3 interface and the area it is in.
pub struct Ospf3IfaceCfg {
    /// The interface name.
    pub name: String,
    /// The area the interface belongs to.
    pub area: Ipv4Addr,
}

/// An external destination this ASBR redistributes (type-2 metric).
pub struct RedistRoute {
    /// The external IPv6 network.
    pub prefix: Prefix,
    /// The advertised (type-2) external metric.
    pub metric: u32,
}

/// A neighbour on one interface: its FSM plus the runtime exchange state.
struct Ospf3Neighbor {
    fsm: Neighbor,
    /// The neighbour's link-local source address, for unicast replies and floods.
    addr: Ipv6Addr,
    last_seen: u64,
    /// The current DD sequence number for this adjacency.
    dd_seq: u32,
    /// Whether we are the master of the DD exchange.
    master: bool,
    /// The LSA headers we still have to describe to this neighbour (RFC 2328 §10
    /// "Database summary list"), filled when the negotiation is done.
    summary_list: VecDeque<LsaHeader>,
    /// The last Database Description sent in Exchange, for retransmission.
    last_dd: Option<DatabaseDescription>,
    /// When a Database Description was last sent, the first one included.
    dd_sent: LastSent,
    /// The last Database Description accepted from the neighbour, to tell a repeated
    /// one from the next (§10.6).
    last_received_dd: Option<DdIdentity>,
    /// The MTU check on this neighbour's Database Descriptions.
    mtu_check: MtuCheck,
    /// The LSAs we still need from this neighbour (§10.9 request list), with the
    /// header of the instance it has.
    request_list: BTreeMap<LsaKey, LsaHeader>,
    /// Whether it has described an LSA of ours from before a restart.
    has_old_copies: bool,
    /// The LSAs our last Link State Request asked for.
    requested: Vec<LsaKey>,
    /// When it was sent.
    request_sent: LastSent,
    /// The link-state retransmission list (RFC 2328 §13.5 as applied by RFC 5340):
    /// every LSA flooded to this neighbour that it has not yet acknowledged, and when
    /// it was last sent. Each is resent every [`RXMT_INTERVAL_SECS`] until a matching
    /// Link State Acknowledgment removes it — the self-healing path for a lost LSU.
    retransmit_list: HashMap<LsaKey, (Lsa, LastSent)>,
    /// The highest cryptographic sequence number accepted from this neighbour, by packet
    /// type (RFC 7166 §4.1): one that is not above it is a replay. They go with the
    /// neighbour, so one that lost its numbers is accepted again after the dead interval.
    crypto_seqs: HashMap<u8, u64>,
}

impl Ospf3Neighbor {
    /// What it brings into the election (§9.4).
    fn candidate(&self) -> Candidate {
        Candidate {
            router_id: self.fsm.router_id,
            priority: self.fsm.priority,
            declared_dr: self.fsm.declared_dr,
            declared_bdr: self.fsm.declared_bdr,
        }
    }

    fn new(router_id: Ipv4Addr, addr: Ipv6Addr, now: u64) -> Self {
        Ospf3Neighbor {
            fsm: Neighbor::new(router_id),
            addr,
            last_seen: now,
            dd_seq: 0,
            master: false,
            summary_list: VecDeque::new(),
            last_dd: None,
            dd_sent: LastSent::default(),
            last_received_dd: None,
            mtu_check: MtuCheck::default(),
            request_list: BTreeMap::new(),
            has_old_copies: false,
            requested: Vec::new(),
            request_sent: LastSent::default(),
            retransmit_list: HashMap::new(),
            crypto_seqs: HashMap::new(),
        }
    }

    /// Build the next Database Description of the Exchange state into `last_dd` (RFC
    /// 2328 §10.8): as much of the summary list as fits, with the M-bit set while
    /// there is more.
    fn prepare_next_dd(&mut self, interface_mtu: u16, options: u32, max_headers: usize) {
        let count = max_headers.min(self.summary_list.len());
        let lsa_headers = self.summary_list.drain(..count).collect();
        let mut flags = 0;
        if self.master {
            flags |= DD_FLAG_MASTER;
        }
        if !self.summary_list.is_empty() {
            flags |= DD_FLAG_MORE;
        }
        self.last_dd = Some(DatabaseDescription {
            interface_mtu,
            options,
            flags,
            dd_sequence: self.dd_seq,
            lsa_headers,
        });
    }

    /// The neighbour itself sent `lsa`: that answers a request for it, unless it is an
    /// instance from before the one it described. Only the sequence number counts
    /// here. Wren up to 0.6 described a flushed LSA with the checksum of the instance
    /// before, which the LSA it then sends never matches.
    fn answered(&mut self, lsa: &LsaHeader) {
        let key = lsa.key();
        if let Some(wanted) = self.request_list.get(&key) {
            if lsa.ls_seq >= wanted.ls_seq {
                self.request_list.remove(&key);
            }
        }
    }

    /// Whether to ask for the next part of the request list: only once the last Link
    /// State Request is answered, there is never more than one outstanding (§10.9).
    fn wants_request(&self) -> bool {
        matches!(
            self.fsm.state,
            NeighborState::Exchange | NeighborState::Loading
        ) && !self.request_list.is_empty()
            && !self
                .requested
                .iter()
                .any(|key| self.request_list.contains_key(key))
    }

    /// Whether the new LSA `lsa` has to be flooded to this neighbour (RFC 2328 §13.3
    /// step 1a and 1b). During the database exchange that depends on the instance
    /// the neighbour has described: one we still wait for may be the newer one, and
    /// is not needed any more if it is not.
    fn takes_flooded(&mut self, lsa: &LsaHeader) -> bool {
        if self.fsm.state < NeighborState::Exchange {
            return false;
        }
        let key = lsa.key();
        let Some(theirs) = self.request_list.get(&key) else {
            return true;
        };
        let recency = lsa.compare_recency(theirs);
        if recency != std::cmp::Ordering::Less {
            self.request_list.remove(&key);
        }
        recency == std::cmp::Ordering::Greater
    }

    /// Whether the last Database Description we sent was our final one (M-bit clear).
    fn described_all(&self) -> bool {
        self.last_dd
            .as_ref()
            .is_some_and(|dd| dd.flags & DD_FLAG_MORE == 0)
    }
}

/// One OSPFv3-speaking interface.
struct Iface {
    name: String,
    ifindex: u32,
    /// This interface's Interface ID (locally unique 32-bit; we use the ifindex).
    interface_id: u32,
    /// Our link-local address on this link — the next hop neighbours route through.
    link_local: Ipv6Addr,
    /// The global IPv6 prefixes configured on this interface (network + length).
    prefixes: Vec<(Ipv6Addr, u8)>,
    /// The area this interface belongs to.
    area: Ipv4Addr,
    sock: Arc<UdpSocket>,
    receiver: Receiver,
    /// The interface's IP MTU: named in our Database Descriptions, the limit for the
    /// neighbours' ones and for the size of every packet we send.
    mtu: LinkMtu,
    fsm: Interface,
    neighbors: HashMap<Ipv4Addr, Ospf3Neighbor>,
    wait_deadline: Option<u64>,
    /// The link-local-scoped database: this link's Link-LSAs (ours + neighbours').
    link_lsdb: Lsdb,
}

impl Iface {
    /// Whether the interface still has the link-local address we use on it, with `addrs` as
    /// those it has now. Logs if not. Also takes over its other networks, and sets `changed`
    /// if they differ from before.
    fn follow_addresses(&mut self, addrs: &[connected::IfaceAddr], changed: &mut bool) -> bool {
        if !link_locals(addrs).any(|addr| addr == self.link_local) {
            info!(interface = %self.name, link_local = %self.link_local, "OSPFv3 lets go of the interface: its link-local address was removed");
            return false;
        }
        let prefixes = global_networks(addrs);
        if prefixes != self.prefixes {
            info!(interface = %self.name, ?prefixes, "OSPFv3 interface has other prefixes now");
            self.prefixes = prefixes;
            *changed = true;
        }
        true
    }
}

/// A loopback interface OSPFv3 covers. It has no socket, no neighbours and needs no
/// link-local address; each of its global addresses is a host prefix of the router
/// (RFC 5340 §4.4.3.9).
struct Loopback {
    name: String,
    addrs: Vec<Ipv6Addr>,
    /// The area it belongs to.
    area: Ipv4Addr,
}

/// What OSPFv3 needs to start on an interface that was waited for.
enum Opened {
    Link(OpenLink),
    /// Its addresses.
    Loopback(Vec<Ipv6Addr>),
}

struct OpenLink {
    ifindex: u32,
    sock: Arc<UdpSocket>,
    link_local: Ipv6Addr,
    /// Its other networks.
    prefixes: Vec<(Ipv6Addr, u8)>,
}

/// Per-area link-state state. Area-scoped types live here; each area has its own
/// database and a record of the LSAs this router originates into it.
struct Area {
    lsdb: Lsdb,
    /// The Network-LSAs we currently originate into this area (as DR).
    originated_networks: HashSet<LsaKey>,
    /// The Intra-Area-Prefix-LSAs we currently originate (for flush bookkeeping).
    originated_prefixes: HashSet<LsaKey>,
    /// The Inter-Area-Prefix- and Inter-Area-Router-LSAs we currently originate (as an ABR).
    originated_summaries: HashSet<LsaKey>,
}

impl Area {
    fn new() -> Self {
        Area {
            lsdb: Lsdb::new(),
            originated_networks: HashSet::new(),
            originated_prefixes: HashSet::new(),
            originated_summaries: HashSet::new(),
        }
    }

    /// Whether we currently originate this LSA. Does not know our Router-LSA.
    fn originates(&self, key: &LsaKey) -> bool {
        self.originated_networks.contains(key)
            || self.originated_prefixes.contains(key)
            || self.originated_summaries.contains(key)
    }
}

/// A raw OSPFv3 datagram (the IPv6 header is not delivered on a v6 raw socket).
struct RawPacket {
    ifindex: u32,
    src: Ipv6Addr,
    data: Vec<u8>,
}

/// The whole OSPFv3 speaker.
struct Ospf {
    cfg: Ospf3Config,
    ifaces: Vec<Iface>,
    loopbacks: Vec<Loopback>,
    /// The interfaces that cannot be used yet, with their area.
    waiting: Waiting<Ipv4Addr>,
    /// One link-state database per area.
    areas: BTreeMap<Ipv4Addr, Area>,
    /// The AS-wide database of AS-external LSAs (not area-scoped).
    external_lsdb: Lsdb,
    /// The AS-external LSAs we currently originate (for flush bookkeeping).
    originated_externals: HashSet<LsaKey>,
    /// The next sequence number to use for each LSA we originate, keyed by
    /// `(scope, LSA identity)` — the same key recurs across areas.
    /// Beyond `MAX_SEQUENCE_NUMBER` it has to be withdrawn before it starts again.
    lsa_seqs: HashMap<(Ipv4Addr, LsaKey), i64>,
    /// When we last installed each flooded (area / AS-scope) LSA instance, in
    /// monotonic seconds since start. Drives the MinLSArrival rate limit (RFC 2328
    /// §13 step 5a, RFC 5340): a newer instance received within `MIN_LS_ARRIVAL`
    /// of the last install is discarded. Link-local LSAs are single-hop and not
    /// tracked here.
    lsa_installed_at: HashMap<(Ipv4Addr, LsaKey), u64>,
    /// Stable Link State IDs for the Inter-Area-Prefix-LSAs we originate per area.
    summary_ids: HashMap<(Ipv4Addr, Prefix), Ipv4Addr>,
    /// Stable Link State IDs for the AS-external LSAs we originate.
    external_ids: HashMap<Prefix, Ipv4Addr>,
    /// A counter handing out the above Link State IDs.
    next_lsid: u32,
    /// A counter handing out fresh DD sequence numbers per adjacency.
    next_dd_seq: u32,
    /// When the scheduled SPF run is due, if there is one, and when the last one
    /// ended.
    spf_due: Option<tokio::time::Instant>,
    last_spf: Option<tokio::time::Instant>,
    /// The prefixes we currently have announced to the RIB (for reconciliation).
    announced: HashSet<Prefix>,
    updates: mpsc::Sender<RouteUpdate>,
    /// BFD (RFC 5880): the channel to the BFD engine to register/deregister
    /// per-neighbour sessions, the notify sender included in each registration (the
    /// engine reports a session going down on it), and the set of `(link-local
    /// address, interface index)` pairs currently registered (the Full neighbours).
    /// Unused when `cfg.bfd` is false. The scope is the interface index — OSPFv3
    /// neighbours are link-local, so the scope is what keeps two links' sessions
    /// distinct.
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    bfd_registered: HashSet<(Ipv6Addr, u32)>,
    /// The cryptographic sequence number of the last packet sent (RFC 7166 §4.1), the
    /// one before the first in `crypto_seq_base` (`seconds << 32` at the start, which no
    /// number of packets catches up with), and the store that keeps them rising when
    /// the clock was set back before a restart.
    crypto_seq: AtomicU64,
    crypto_seq_base: u64,
    seq_store: SeqStore,
    /// The addresses of this machine, which no route may have as its gateway.
    local: LocalAddrs,
    /// Whether the last SPF run looked a forwarding address up. Only then does a change
    /// of `local` concern the routes.
    uses_forwarding: bool,
    /// Since when we know what the neighbours know after our start: see
    /// [`Self::routes_known_since`].
    routes_known_at: Option<u64>,
}

/// Run OSPFv3 on the configured interfaces, announcing SPF routes to `updates`.
/// A `show ospf3 …` query, answered by the OSPFv3 task itself out of the state it
/// owns (its interfaces, their neighbours and the DR election) — no shared access,
/// the IPv6 sibling of `show ospf`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ospf3Query {
    /// The neighbours on every interface, with their adjacency state.
    Neighbors,
    /// The OSPFv3 interfaces, with their area, state and elected DR/BDR.
    Interfaces,
}

/// A control-socket query plus the channel to answer it on.
pub type Ospf3QueryRequest = crate::query::QueryRequest<Ospf3Query>;

/// One neighbour, snapshotted for the (pure) renderer. The neighbour address is an
/// IPv6 link-local (the next hop neighbours route through), unlike OSPFv2.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ospf3NeighborInfo {
    /// The neighbour's Router ID (still a 32-bit dotted quad in OSPFv3).
    pub router_id: Ipv4Addr,
    /// The neighbour's link-local interface address.
    pub addr: Ipv6Addr,
    /// The adjacency state.
    pub state: NeighborState,
    /// The local interface the neighbour is on.
    pub iface: String,
}

/// One OSPFv3 interface, snapshotted for the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ospf3IfaceInfo {
    /// The interface name.
    pub name: String,
    /// The area it belongs to.
    pub area: Ipv4Addr,
    /// Our link-local address on the link, or the global address on a loopback.
    pub addr: Ipv6Addr,
    /// The interface state.
    pub state: InterfaceState,
    /// The elected Designated Router, by Router ID (`0.0.0.0` = none).
    pub dr: Ipv4Addr,
    /// The elected Backup Designated Router, by Router ID (`0.0.0.0` = none).
    pub bdr: Ipv4Addr,
    /// This router's priority on the interface.
    pub priority: u8,
}

/// The short name of a neighbour state, as shown by `show ospf3 neighbors`.
fn neighbor_state_name(s: NeighborState) -> &'static str {
    match s {
        NeighborState::Down => "Down",
        NeighborState::Attempt => "Attempt",
        NeighborState::Init => "Init",
        NeighborState::TwoWay => "2-Way",
        NeighborState::ExStart => "ExStart",
        NeighborState::Exchange => "Exchange",
        NeighborState::Loading => "Loading",
        NeighborState::Full => "Full",
    }
}

/// The short name of an interface state, as shown by `show ospf3 interfaces`.
fn iface_state_name(s: InterfaceState) -> &'static str {
    match s {
        InterfaceState::Down => "Down",
        InterfaceState::Loopback => "Loopback",
        InterfaceState::Waiting => "Waiting",
        InterfaceState::PointToPoint => "PtP",
        InterfaceState::DrOther => "DROther",
        InterfaceState::Backup => "Backup",
        InterfaceState::Dr => "DR",
    }
}

/// Render the OSPFv3 neighbours, one per line (à la `show ipv6 ospf6 neighbor`).
pub fn render_ospf3_neighbors(neighbors: &[Ospf3NeighborInfo]) -> String {
    if neighbors.is_empty() {
        return "no ospf3 neighbors\n".to_string();
    }
    let mut out = String::new();
    for n in neighbors {
        let _ = writeln!(
            out,
            "{} via {} dev {} state {}",
            n.router_id,
            n.addr,
            n.iface,
            neighbor_state_name(n.state),
        );
    }
    out
}

/// Render the OSPFv3 interfaces, one per line (à la `show ipv6 ospf6 interface`).
pub fn render_ospf3_interfaces(ifaces: &[Ospf3IfaceInfo]) -> String {
    if ifaces.is_empty() {
        return "no ospf3 interfaces\n".to_string();
    }
    let mut out = String::new();
    for i in ifaces {
        let _ = write!(
            out,
            "{} area {} {} state {} pri {}",
            i.name,
            i.area,
            i.addr,
            iface_state_name(i.state),
            i.priority,
        );
        if !i.dr.is_unspecified() {
            let _ = write!(out, " dr {}", i.dr);
        }
        if !i.bdr.is_unspecified() {
            let _ = write!(out, " bdr {}", i.bdr);
        }
        out.push('\n');
    }
    out
}

#[allow(clippy::too_many_arguments)] // one channel per cross-cutting input, as OSPFv2
pub async fn run(
    cfg: Ospf3Config,
    updates: mpsc::Sender<RouteUpdate>,
    mut redist: mpsc::Receiver<Redistribution>,
    mut queries: mpsc::Receiver<Ospf3QueryRequest>,
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    mut bfd_down: mpsc::Receiver<crate::bfd_path::Target>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    if cfg.interfaces.is_empty() {
        warn!("OSPFv3 is enabled but no interfaces are configured — nothing to do");
        return Ok(());
    }
    let mut waiting = Waiting::new("OSPFv3");
    for ic in &cfg.interfaces {
        waiting.add(&ic.name, ic.area);
    }
    let (pkt_tx, mut pkt_rx) = mpsc::channel::<RawPacket>(256);

    let seq_store = match cfg.auth {
        Auth::Hmac { .. } => SeqStore::open(&format!("ospf3-auth-seq-{}", cfg.router_id), u64::MAX),
        Auth::None => SeqStore::default(),
    };
    let local = LocalAddrs::read(cfg.interfaces.iter().map(|i| i.name.clone()));
    let mut ospf = Ospf {
        cfg,
        ifaces: Vec::new(),
        loopbacks: Vec::new(),
        waiting,
        areas: BTreeMap::new(),
        external_lsdb: Lsdb::new(),
        originated_externals: HashSet::new(),
        lsa_seqs: HashMap::new(),
        lsa_installed_at: HashMap::new(),
        summary_ids: HashMap::new(),
        external_ids: HashMap::new(),
        next_lsid: 1,
        next_dd_seq: 0x0100_0000,
        spf_due: None,
        last_spf: None,
        announced: HashSet::new(),
        updates,
        bfd_register,
        bfd_notify,
        bfd_registered: HashSet::new(),
        crypto_seq: AtomicU64::new(0),
        crypto_seq_base: clock_secs() << 32,
        seq_store,
        local,
        uses_forwarding: false,
        routes_known_at: None,
    };
    ospf.originate_externals().await;
    ospf.follow_interfaces(&pkt_tx, 0).await;

    let start = Instant::now();
    // An interface sends its first Hello when it is opened.
    let mut hello = tokio::time::interval(Duration::from_secs(ospf.cfg.hello_interval as u64));
    hello.tick().await;
    hello.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut housekeeping = tokio::time::interval(Duration::from_secs(HOUSEKEEPING_SECS));
    housekeeping.tick().await;
    let names = ospf.cfg.interfaces.iter().map(|i| &i.name);
    let mut housekeeping = Housekeeping::new(housekeeping, names);
    // Periodic self-LSA refresh (RFC 2328 §12.4 / §14.1, applied to OSPFv3 by
    // RFC 5340). Without it our LSAs keep their original age and every neighbour
    // ages them out at MaxAge (3600 s) even on a stable, Full adjacency —
    // withdrawing all our prefixes AS-wide. Re-originate every LSRefreshTime
    // (1800 s) with a fresh age 0 and a higher sequence number. The immediate
    // first tick is consumed since startup already originated above.
    let mut refresh = tokio::time::interval(Duration::from_secs(LS_REFRESH_TIME as u64));
    refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
    refresh.tick().await;
    // The wall-clock second at which the LSDBs were last aged, so a delayed or
    // coalesced housekeeping tick advances age by the true elapsed time.
    let mut last_aged: u64 = 0;

    loop {
        let spf_due = ospf.spf_due;
        tokio::select! {
            _ = shutdown.changed() => {
                ospf.withdraw_self_originated().await;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
                let mut retry = tokio::time::interval(Duration::from_millis(200));
                retry.tick().await;
                while ospf.ifaces.iter().any(|i| i.neighbors.values().any(|n| !n.retransmit_list.is_empty())) {
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => {
                            warn!("OSPFv3 shutdown withdrawal acknowledgments timed out");
                            break;
                        }
                        _ = retry.tick() => ospf.retransmit_pending(Duration::ZERO).await,
                        Some(pkt) = pkt_rx.recv() => ospf.handle_packet(&pkt, start.elapsed().as_secs(), true).await,
                    }
                }
                info!("OSPFv3 shutting down");
                return Ok(());
            }
            Some(pkt) = pkt_rx.recv() => {
                let now = start.elapsed().as_secs();
                ospf.handle_packet(&pkt, now, false).await;
            }
            _ = hello.tick() => {
                ospf.send_hellos().await;
            }
            _ = housekeeping.tick() => {
                let now = start.elapsed().as_secs();
                ospf.follow_interfaces(&pkt_tx, now).await;
                ospf.refresh_mtus();
                ospf.follow_local_addresses();
                ospf.age_neighbors(now).await;
                ospf.fire_wait_timers(now).await;
                ospf.retransmit_init_dds().await;
                ospf.retransmit_pending(Duration::from_secs(RXMT_INTERVAL_SECS)).await;
                ospf.flush_leftovers(now).await;
                // Advance LSDB age by the true elapsed seconds and reap any LSA
                // that has reached MaxAge (a dead neighbour's LSAs, or ones we
                // flushed) so the database stays bounded and SPF drops them.
                let elapsed = now.saturating_sub(last_aged);
                if elapsed > 0 {
                    last_aged = now;
                    ospf.age_lsdbs(elapsed.min(MAX_AGE as u64) as u16).await;
                }
            }
            _ = tokio::time::sleep_until(spf_due.unwrap_or_else(tokio::time::Instant::now)), if spf_due.is_some() => {
                ospf.scheduled_spf().await;
            }
            _ = refresh.tick() => ospf.refresh_own_lsas().await,
            Some(r) = redist.recv() => {
                ospf.apply_redistribution(r).await;
            }
            Some(req) = queries.recv() => {
                let resp = match req.query {
                    Ospf3Query::Neighbors => render_ospf3_neighbors(&ospf.neighbor_infos()),
                    Ospf3Query::Interfaces => render_ospf3_interfaces(&ospf.iface_infos()),
                };
                let _ = req.respond.send(resp);
            }
            // BFD (RFC 5880) reported a neighbour's forwarding path down: tear that
            // adjacency down at once (RFC 5882 §4.4), exactly as an inactivity
            // timeout would, instead of waiting for the dead interval.
            Some(down) = bfd_down.recv() => {
                ospf.force_neighbor_down(down).await;
            }
        }
        ospf.advance_loading().await;
        // Keep the set of registered BFD sessions in step with the Full neighbours
        // (a no-op when `[ospf3] bfd` is off).
        ospf.reconcile_bfd().await;
    }
}

impl Ospf {
    /// Let go of the interfaces that are gone, or lost their link-local address, follow the
    /// prefixes of the others, and start on those waited for that can be used now.
    async fn follow_interfaces(&mut self, pkt_tx: &mpsc::Sender<RawPacket>, now: u64) {
        // Failing to read the addresses does not mean that there are none.
        let addrs = IfaceAddrs::read().context("reading the interface addresses");
        let let_go = self.let_go_of_interfaces(addrs.as_ref().ok());
        let opened = self.open_interfaces(&addrs, pkt_tx, now).await;
        if let_go || opened {
            self.reoriginate_and_flood().await;
            self.run_spf_and_announce().await;
        }
    }

    /// Wait again for the interfaces that are gone, or lost their link-local address in
    /// `addrs`. Returns whether that or anything else about the interfaces changed.
    fn let_go_of_interfaces(&mut self, addrs: Option<&IfaceAddrs>) -> bool {
        let mut changed = false;
        for mut iface in mem::take(&mut self.ifaces) {
            if !iface.receiver.is_lost("OSPFv3", &iface.name, iface.ifindex)
                && addrs.is_none_or(|all| iface.follow_addresses(all.of(&iface.name), &mut changed))
            {
                self.ifaces.push(iface);
                continue;
            }
            changed = true;
            for id in iface.neighbors.keys() {
                info!(interface = %iface.name, neighbor = %id, "OSPFv3 neighbour down (interface)");
            }
            self.waiting.add(iface.name, iface.area);
        }
        for lo in mem::take(&mut self.loopbacks) {
            if addrs.is_none_or(|all| loopback_addrs(all.of(&lo.name)) == lo.addrs) {
                self.loopbacks.push(lo);
            } else {
                // Taken up again at once if it has other addresses now.
                changed = true;
                self.waiting.add(lo.name, lo.area);
            }
        }
        changed
    }

    /// Start on the interfaces waited for that can be used now. Returns whether there were
    /// any.
    async fn open_interfaces(
        &mut self,
        addrs: &Result<IfaceAddrs>,
        pkt_tx: &mpsc::Sender<RawPacket>,
        now: u64,
    ) -> bool {
        let mut usable = None;
        let opened = self.waiting.poll(|name, _| {
            let all = addrs.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            let addrs = all.of(name);
            if connected::is_loopback(name) {
                let addrs = loopback_addrs(addrs);
                anyhow::ensure!(!addrs.is_empty(), "the loopback has no global IPv6 address");
                return Ok(Opened::Loopback(addrs));
            }
            let link_local = link_locals(addrs)
                .next()
                .filter(|_| usable.get_or_insert_with(with_link_local).contains(name))
                .context("the interface has no usable link-local IPv6 address")?;
            let (ifindex, sock) = open_ospf3_socket(name)?;
            Ok(Opened::Link(OpenLink {
                ifindex,
                sock: Arc::new(UdpSocket::from_std(sock)?),
                link_local,
                prefixes: global_networks(addrs),
            }))
        });
        let any = !opened.is_empty();
        for (name, area, opened) in opened {
            self.areas.entry(area).or_insert_with(Area::new);
            match opened {
                Opened::Link(link) => {
                    let iface = self.start_interface(name, area, link, pkt_tx, now);
                    self.send_hello(&iface).await;
                    self.ifaces.push(iface);
                }
                Opened::Loopback(addrs) => {
                    info!(interface = %name, ?addrs, %area, "OSPFv3 advertising loopback addresses");
                    self.loopbacks.push(Loopback { name, addrs, area });
                }
            }
        }
        any
    }

    /// Set up an interface that was just opened.
    fn start_interface(
        &self,
        name: String,
        area: Ipv4Addr,
        link: OpenLink,
        pkt_tx: &mpsc::Sender<RawPacket>,
        now: u64,
    ) -> Iface {
        let OpenLink {
            ifindex,
            sock,
            link_local,
            prefixes,
        } = link;
        let mtu = LinkMtu::read(&*sock, &name, Family::V6);
        let mut fsm = Interface::new(self.cfg.router_id, self.cfg.priority, self.cfg.iface_type);
        for act in fsm.handle(InterfaceEvent::InterfaceUp, &[]) {
            debug!(interface = %name, ?act, "interface up");
        }
        info!(interface = %name, ifindex, %link_local, mtu = mtu.get(), %area, kind = ?self.cfg.iface_type, "OSPFv3 up (proto 89)");
        Iface {
            name,
            ifindex,
            interface_id: ifindex,
            link_local,
            prefixes,
            area,
            receiver: Receiver::new(spawn_receiver(sock.clone(), ifindex, pkt_tx.clone())),
            sock,
            mtu,
            fsm,
            neighbors: HashMap::new(),
            wait_deadline: Some(now + self.cfg.dead_interval as u64),
            link_lsdb: Lsdb::new(),
        }
    }

    /// Snapshot every interface's neighbours for `show ospf3 neighbors`.
    fn neighbor_infos(&self) -> Vec<Ospf3NeighborInfo> {
        let mut out = Vec::new();
        for iface in &self.ifaces {
            for nbr in iface.neighbors.values() {
                out.push(Ospf3NeighborInfo {
                    router_id: nbr.fsm.router_id,
                    addr: nbr.addr,
                    state: nbr.fsm.state,
                    iface: iface.name.clone(),
                });
            }
        }
        out
    }

    /// Snapshot every interface for `show ospf3 interfaces`: the speaking ones, then
    /// one entry per loopback address.
    fn iface_infos(&self) -> Vec<Ospf3IfaceInfo> {
        let speaking = self.ifaces.iter().map(|iface| Ospf3IfaceInfo {
            name: iface.name.clone(),
            area: iface.area,
            addr: iface.link_local,
            state: iface.fsm.state,
            dr: iface.fsm.dr,
            bdr: iface.fsm.bdr,
            priority: iface.fsm.priority,
        });
        let loopbacks = self.loopbacks.iter().flat_map(|lo| {
            lo.addrs.iter().map(|addr| Ospf3IfaceInfo {
                name: lo.name.clone(),
                area: lo.area,
                addr: *addr,
                state: InterfaceState::Loopback,
                dr: Ipv4Addr::UNSPECIFIED,
                bdr: Ipv4Addr::UNSPECIFIED,
                priority: 0,
            })
        });
        speaking.chain(loopbacks).collect()
    }
}

impl Ospf {
    /// Decode the packet (resolving the destination for the pseudo-header) and
    /// dispatch it.
    async fn handle_packet(&mut self, pkt: &RawPacket, now: u64, acks_only: bool) {
        let Some(idx) = self.iface_index(pkt.ifindex) else {
            return;
        };
        // The IPv6 destination feeds the upper-layer (pseudo-header) checksum the
        // library verifies. The kernel does not check it for a raw protocol, so we
        // try the three addresses a packet could have been sent to — our own
        // link-local (unicast) or either multicast group — and accept the one whose
        // checksum verifies. A genuinely corrupt packet matches none and is dropped.
        let dsts = [self.ifaces[idx].link_local, ALL_SPF_ROUTERS, ALL_D_ROUTERS];
        let packet = dsts
            .iter()
            .find_map(|dst| Packet::decode_auth(&pkt.data, pkt.src, *dst, &self.cfg.auth).ok());
        let Some(packet) = packet else {
            debug!(src = %pkt.src, "ignoring malformed/unauthenticated OSPFv3 packet");
            return;
        };
        // Drop our own reflections, the wrong area, or a foreign Instance ID.
        if packet.header.router_id == self.cfg.router_id
            || packet.header.area_id != self.ifaces[idx].area
            || packet.header.instance_id != self.cfg.instance_id
        {
            return;
        }
        let nbr_id = packet.header.router_id;
        if acks_only && !matches!(&packet.body, Body::LinkStateAck(_)) {
            return;
        }
        // RFC 7166 §4.1: a captured packet has a valid digest, but its number is not
        // above the last one of the neighbour for this packet type.
        let kind = pkt.data[1];
        let seq = Packet::crypto_seq(&pkt.data).filter(|_| self.cfg.auth_replay_protection);
        let last = self.ifaces[idx]
            .neighbors
            .get(&nbr_id)
            .and_then(|n| n.crypto_seqs.get(&kind).copied());
        if let (Some(seq), Some(last)) = (seq, last) {
            if seq <= last {
                debug!(src = %pkt.src, seq, last, "dropping replayed OSPFv3 packet");
                return;
            }
        }
        match packet.body {
            Body::Hello(h) => self.handle_hello(idx, nbr_id, pkt.src, &h, now).await,
            Body::DatabaseDescription(dd) => self.handle_dd(idx, nbr_id, &dd).await,
            Body::LinkStateRequest(req) => self.handle_lsr(idx, nbr_id, &req).await,
            Body::LinkStateUpdate(upd) => self.handle_lsu(idx, nbr_id, upd, now).await,
            Body::LinkStateAck(ack) => self.handle_lsack(idx, nbr_id, &ack),
        }
        // Only now: the first Hello is what creates the neighbour.
        let neighbor = self.ifaces[idx].neighbors.get_mut(&nbr_id);
        if let (Some(n), Some(seq)) = (neighbor, seq) {
            n.crypto_seqs.insert(kind, seq);
        }
    }

    /// Process a Link State Acknowledgment (§13.7): clear from the neighbour's
    /// retransmission list every LSA the acknowledged headers confirm as the same
    /// or a newer instance than the one we hold pending.
    fn handle_lsack(&mut self, idx: usize, nbr_id: Ipv4Addr, ack: &LinkStateAck) {
        if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
            clear_acked_lsas(&mut n.retransmit_list, &ack.lsa_headers);
        }
    }

    // --- Hello / neighbour discovery --------------------------------------

    async fn handle_hello(
        &mut self,
        idx: usize,
        nbr_id: Ipv4Addr,
        src: Ipv6Addr,
        hello: &Hello,
        now: u64,
    ) {
        let cfg_hi = self.cfg.hello_interval;
        let cfg_di = self.cfg.dead_interval;
        let self_id = self.cfg.router_id;
        if hello.hello_interval != cfg_hi || hello.dead_interval != cfg_di {
            debug!(neighbor = %nbr_id, "Hello timers mismatch — ignored");
            return;
        }
        // OSPFv3 carries the DR/BDR directly as Router IDs — no address mapping.
        let declared_dr = hello.designated_router;
        let declared_bdr = hello.backup_designated_router;

        let adjacency_ok = self.adjacency_ok(idx, nbr_id);
        let iface = &mut self.ifaces[idx];
        let entry = iface
            .neighbors
            .entry(nbr_id)
            .or_insert_with(|| Ospf3Neighbor::new(nbr_id, src, now));
        let before = entry.fsm.is_bidirectional().then(|| entry.candidate());
        entry.addr = src;
        entry.last_seen = now;
        entry.fsm.priority = hello.router_priority;
        entry.fsm.interface_id = hello.interface_id;
        entry.fsm.declared_dr = declared_dr;
        entry.fsm.declared_bdr = declared_bdr;

        let ctx = NeighborContext {
            adjacency_ok,
            request_list_empty: entry.request_list.is_empty(),
        };
        let prev_state = entry.fsm.state;
        let mut acts = entry.fsm.handle(NeighborEvent::HelloReceived, ctx);
        let two_way = hello.neighbors.contains(&self_id);
        let ev = if two_way {
            NeighborEvent::TwoWayReceived
        } else {
            NeighborEvent::OneWayReceived
        };
        acts.extend(entry.fsm.handle(ev, ctx));
        let new_state = entry.fsm.state;
        let after = entry.fsm.is_bidirectional().then(|| entry.candidate());
        if new_state != prev_state {
            info!(interface = %iface.name, neighbor = %nbr_id, from = ?prev_state, to = ?new_state, "OSPFv3 neighbour state change");
        }

        let names_backup = !hello.backup_designated_router.is_unspecified();
        let event = hello_event(
            iface.fsm.state,
            before.as_ref(),
            after.as_ref(),
            names_backup,
        );
        let election_changed = event.is_some_and(|event| self.run_interface_event(idx, event));

        self.act_on_neighbor(idx, nbr_id, acts).await;
        if election_changed {
            self.after_election(idx).await;
        }
    }

    /// Another DR, with all adjacencies as before: the link in our Router-LSA leads to it
    /// now, and a Network-LSA of ours comes or goes.
    async fn after_election(&mut self, idx: usize) {
        self.reeval_adjacencies(idx).await;
        self.reoriginate_and_flood().await;
        self.schedule_spf();
    }

    /// A neighbour in Init sent a Database Description, so it hears us, although its last
    /// Hello did not say so (RFC 2328 §10.6).
    async fn two_way_by_dd(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        let ctx = NeighborContext {
            adjacency_ok: self.adjacency_ok(idx, nbr_id),
            request_list_empty: true,
        };
        let iface = &mut self.ifaces[idx];
        let n = iface.neighbors.get_mut(&nbr_id).unwrap();
        let acts = n.fsm.handle(NeighborEvent::TwoWayReceived, ctx);
        info!(interface = %iface.name, neighbor = %nbr_id, from = ?NeighborState::Init, to = ?n.fsm.state, "OSPFv3 neighbour state change");
        let election_changed = self.run_interface_event(idx, InterfaceEvent::NeighborChange);
        self.act_on_neighbor(idx, nbr_id, acts).await;
        if election_changed {
            self.after_election(idx).await;
        }
    }

    fn adjacency_ok(&self, idx: usize, nbr_id: Ipv4Addr) -> bool {
        let iface = &self.ifaces[idx];
        if !iface.fsm.iface_type.elects_dr() {
            return true;
        }
        iface.fsm.is_dr_or_bdr() || iface.fsm.dr == nbr_id || iface.fsm.bdr == nbr_id
    }

    /// Drive an interface FSM event and return whether the DR/BDR changed.
    fn run_interface_event(&mut self, idx: usize, ev: InterfaceEvent) -> bool {
        let cands = candidates(&self.ifaces[idx]);
        let iface = &mut self.ifaces[idx];
        let (before_dr, before_bdr) = (iface.fsm.dr, iface.fsm.bdr);
        let _ = iface.fsm.handle(ev, &cands);
        let changed = iface.fsm.dr != before_dr || iface.fsm.bdr != before_bdr;
        if changed {
            info!(interface = %iface.name, state = ?iface.fsm.state, dr = %iface.fsm.dr, bdr = %iface.fsm.bdr, "OSPFv3 DR election");
        }
        changed
    }

    /// After an election, re-evaluate whether each neighbour should be adjacent.
    async fn reeval_adjacencies(&mut self, idx: usize) {
        let nbr_ids: Vec<Ipv4Addr> = self.ifaces[idx]
            .neighbors
            .values()
            .filter(|n| n.fsm.is_bidirectional())
            .map(|n| n.fsm.router_id)
            .collect();
        for nbr_id in nbr_ids {
            let ok = self.adjacency_ok(idx, nbr_id);
            let (acts, prev, new) = {
                let iface = &mut self.ifaces[idx];
                let n = iface.neighbors.get_mut(&nbr_id).unwrap();
                let ctx = NeighborContext {
                    adjacency_ok: ok,
                    request_list_empty: n.request_list.is_empty(),
                };
                let prev = n.fsm.state;
                let acts = n.fsm.handle(NeighborEvent::AdjOk, ctx);
                (acts, prev, n.fsm.state)
            };
            if new != prev {
                info!(interface = %self.ifaces[idx].name, neighbor = %nbr_id, from = ?prev, to = ?new, "OSPFv3 neighbour state change");
            }
            self.act_on_neighbor(idx, nbr_id, acts).await;
        }
    }

    // --- Acting on neighbour FSM actions ----------------------------------

    async fn act_on_neighbor(&mut self, idx: usize, nbr_id: Ipv4Addr, acts: Vec<NeighborAction>) {
        for act in acts {
            match act {
                NeighborAction::StartDdExchange => self.start_dd_exchange(idx, nbr_id).await,
                NeighborAction::AdjacencyUp => self.on_adjacency_full(idx, nbr_id).await,
                NeighborAction::AdjacencyDown => {
                    self.reoriginate_and_flood().await;
                    self.schedule_spf();
                }
                NeighborAction::ClearAdjacency => {
                    if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
                        n.request_list.clear();
                        n.requested.clear();
                        n.retransmit_list.clear();
                        n.summary_list.clear();
                        n.last_dd = None;
                        n.last_received_dd = None;
                    }
                }
                _ => {}
            }
        }
    }

    // --- Database Description exchange (§10.8) -----------------------------

    /// Enter ExStart: pick a DD sequence and send the initial (I/M/MS, empty) DD.
    async fn start_dd_exchange(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        let seq = self.alloc_dd_seq();
        let dst = {
            let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) else {
                return;
            };
            n.dd_seq = seq;
            n.dd_sent = LastSent::now();
            n.master = true; // tentatively, until negotiation
            n.summary_list.clear();
            n.last_dd = None;
            n.last_received_dd = None;
            n.has_old_copies = false;
            n.request_list.clear();
            n.requested.clear();
            n.retransmit_list.clear();
            n.addr
        };
        let dd = DatabaseDescription {
            options: SELF_OPTIONS,
            interface_mtu: self.ifaces[idx].mtu.get(),
            flags: DD_FLAG_INIT | DD_FLAG_MORE | DD_FLAG_MASTER,
            dd_sequence: seq,
            lsa_headers: vec![],
        };
        let iface = &self.ifaces[idx];
        let bytes = self.dd_bytes(iface, dst, dd);
        let (sock, ifindex) = (iface.sock.clone(), iface.ifindex);
        info!(neighbor = %nbr_id, seq, "OSPFv3 starting Database Exchange");
        send(&sock, dst, ifindex, &bytes).await;
    }

    async fn handle_dd(&mut self, idx: usize, nbr_id: Ipv4Addr, dd: &DatabaseDescription) {
        let self_id = self.cfg.router_id;
        let mtu_ignore = self.cfg.mtu_ignore;
        let iface = &mut self.ifaces[idx];
        let Some(n) = iface.neighbors.get_mut(&nbr_id) else {
            return;
        };
        // RFC 2328 §10.6 (applied by RFC 5340): reject a DD that names a larger
        // Interface MTU than ours — the neighbour could send packets that this
        // interface cannot receive.
        if !n.mtu_check.accepts(
            "OSPFv3",
            &iface.name,
            n.fsm.router_id,
            (dd.interface_mtu, iface.mtu.get()),
            mtu_ignore,
        ) {
            return;
        }
        if n.fsm.state == NeighborState::Init {
            self.two_way_by_dd(idx, nbr_id).await;
        }
        let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
        let is_init = dd.flags & DD_FLAG_INIT != 0
            && dd.flags & DD_FLAG_MORE != 0
            && dd.flags & DD_FLAG_MASTER != 0
            && dd.lsa_headers.is_empty();

        match n.fsm.state {
            NeighborState::ExStart => {
                if is_init && u32::from(nbr_id) > u32::from(self_id) {
                    n.last_received_dd = Some(dd_identity(dd));
                    self.negotiation_done(idx, nbr_id, false, dd.dd_sequence)
                        .await;
                } else if dd.flags & DD_FLAG_INIT == 0
                    && dd.flags & DD_FLAG_MASTER == 0
                    && u32::from(nbr_id) < u32::from(self_id)
                {
                    let our_seq = n.dd_seq;
                    if dd.dd_sequence == our_seq {
                        n.last_received_dd = Some(dd_identity(dd));
                        self.process_dd_headers(idx, nbr_id, &dd.lsa_headers);
                        self.negotiation_done(idx, nbr_id, true, our_seq.wrapping_add(1))
                            .await;
                    }
                }
            }
            NeighborState::Exchange | NeighborState::Loading | NeighborState::Full => {
                self.exchange_dd(idx, nbr_id, dd).await;
            }
            // In 2-Way no adjacency is due.
            _ => {}
        }
    }

    /// Finish negotiation: take stock of our database (§10.3 "NegotiationDone") and
    /// send the first Exchange DD with the start of that summary.
    async fn negotiation_done(&mut self, idx: usize, nbr_id: Ipv4Addr, master: bool, seq: u32) {
        let headers = self.db_headers(idx);
        {
            let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
            n.master = master;
            n.dd_seq = seq;
            n.summary_list = headers.into();
            n.fsm
                .handle(NeighborEvent::NegotiationDone, NeighborContext::default());
        }
        self.send_exchange_dd(idx, nbr_id).await;
    }

    /// Handle a Database Description received past ExStart (§10.6): repeat our answer
    /// to a duplicate, take the next one in sequence, and start over on any other.
    async fn exchange_dd(&mut self, idx: usize, nbr_id: Ipv4Addr, dd: &DatabaseDescription) {
        let recv_more = dd.flags & DD_FLAG_MORE != 0;
        let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
        let master = n.master;
        // Before anything else: a repeat of the master's first DD still has the Init
        // bit set, and of its last one still arrives when we are Full.
        if n.last_received_dd == Some(dd_identity(dd)) {
            if !master {
                // Our answer was lost, so repeat that. The master drops duplicates.
                self.resend_dd(idx, nbr_id).await;
            }
            return;
        }
        let our_seq = n.dd_seq;
        let expected = if master {
            our_seq
        } else {
            our_seq.wrapping_add(1)
        };
        let recv_master = dd.flags & DD_FLAG_MASTER != 0;
        let recv_init = dd.flags & DD_FLAG_INIT != 0;
        // Generate SeqNumberMismatch to drop straight back to ExStart and
        // resynchronise now; ignoring the packet would leave the adjacency stuck
        // until the inactivity timer expires, and taking a stale one would skip
        // part of the neighbour's database.
        if n.fsm.state != NeighborState::Exchange
            || dd.dd_sequence != expected
            || dd_seqnum_mismatch(recv_init, recv_master, master)
        {
            let acts = n
                .fsm
                .handle(NeighborEvent::SeqNumberMismatch, NeighborContext::default());
            debug!(neighbor = %nbr_id, sequence = dd.dd_sequence, expected, flags = dd.flags, "OSPFv3 Database Description out of sequence: starting the exchange over");
            self.act_on_neighbor(idx, nbr_id, acts).await;
            return;
        }
        n.last_received_dd = Some(dd_identity(dd));
        let described_all = n.described_all();
        n.dd_seq = dd.dd_sequence;
        self.process_dd_headers(idx, nbr_id, &dd.lsa_headers);
        if master {
            if described_all && !recv_more {
                self.exchange_done(idx, nbr_id).await;
            } else {
                let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
                n.dd_seq = our_seq.wrapping_add(1);
                self.send_exchange_dd(idx, nbr_id).await;
            }
        } else {
            self.send_exchange_dd(idx, nbr_id).await;
            // Done once a DD without the M-bit has gone each way (§10.8).
            if !recv_more && self.ifaces[idx].neighbors[&nbr_id].described_all() {
                self.exchange_done(idx, nbr_id).await;
            }
        }
    }

    /// Send the next Exchange DD: the part of our database summary that fits the
    /// interface MTU, empty once all of it is described.
    async fn send_exchange_dd(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        let max_headers = DatabaseDescription::max_headers(self.max_body(&self.ifaces[idx]));
        let iface = &mut self.ifaces[idx];
        let mtu = iface.mtu.get();
        let n = iface.neighbors.get_mut(&nbr_id).unwrap();
        n.prepare_next_dd(mtu, SELF_OPTIONS, max_headers);
        self.resend_dd(idx, nbr_id).await;
    }

    /// Send the last Exchange DD again (§10.8): as the master when the slave does not
    /// answer, as the slave when the master repeats its own.
    ///
    /// It names the MTU of now, not of when it was built: if both ends were lowered
    /// in between, the neighbour would reject every repeat. Its size stays (the
    /// neighbour may have the first copy, and a duplicate has to be one), so in that
    /// one case IP fragments it.
    async fn resend_dd(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) else {
            return;
        };
        let Some(dd) = n.last_dd.clone() else {
            return;
        };
        n.dd_sent = LastSent::now();
        let addr = n.addr;
        let iface = &self.ifaces[idx];
        let dd = DatabaseDescription {
            interface_mtu: iface.mtu.get(),
            ..dd
        };
        let bytes = self.dd_bytes(iface, addr, dd);
        send(&iface.sock, addr, iface.ifindex, &bytes).await;
    }

    /// Note which of the neighbour's advertised LSAs we need (§10.6 / §10.9).
    fn process_dd_headers(&mut self, idx: usize, nbr_id: Ipv4Addr, headers: &[LsaHeader]) {
        let has_old_copies = headers.iter().any(|h| {
            h.advertising_router == self.cfg.router_id
                && (self.need_lsa(idx, h) || self.is_old_copy(idx, h))
        });
        let needed: Vec<LsaHeader> = headers
            .iter()
            .filter(|h| self.need_lsa(idx, h))
            .copied()
            .collect();
        let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
        n.has_old_copies |= has_old_copies;
        n.request_list
            .extend(needed.into_iter().map(|h| (h.key(), h)));
    }

    /// Exchange finished: go to Full, or to Loading if we still wait for LSAs.
    async fn exchange_done(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        let acts = {
            let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
            let ctx = NeighborContext {
                adjacency_ok: true,
                request_list_empty: n.request_list.is_empty(),
            };
            n.fsm.handle(NeighborEvent::ExchangeDone, ctx)
        };
        self.act_on_neighbor(idx, nbr_id, acts).await;
    }

    // --- Link State Request / Update (§10.9, §13) -------------------------

    /// Ask for the beginning of the neighbour's request list: as much as fits one
    /// packet (§10.9). The rest follows when that is answered, so a large database
    /// arrives at the pace we take it in.
    async fn send_lsr(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        let count = LinkStateRequest::max_entries(self.max_body(&self.ifaces[idx]));
        let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) else {
            return;
        };
        n.requested = n.request_list.keys().take(count).copied().collect();
        n.request_sent = LastSent::now();
        let entries = n
            .requested
            .iter()
            .map(|(ls_type, lsid, advr)| LsRequest {
                ls_type: *ls_type,
                link_state_id: *lsid,
                advertising_router: *advr,
            })
            .collect();
        let addr = n.addr;
        let iface = &self.ifaces[idx];
        let body = Body::LinkStateRequest(LinkStateRequest { entries });
        let bytes = self.encode(iface, body, addr);
        send(&iface.sock, addr, iface.ifindex, &bytes).await;
    }

    /// Answer a neighbour's Link State Request with the requested LSAs (§10.7).
    async fn handle_lsr(&mut self, idx: usize, nbr_id: Ipv4Addr, req: &LinkStateRequest) {
        match self.ifaces[idx].neighbors.get(&nbr_id) {
            Some(n) if n.fsm.state >= NeighborState::Exchange => {}
            _ => return,
        }
        let lsas: Option<Vec<Lsa>> = req
            .entries
            .iter()
            .map(|e| {
                self.lsdb_for(idx, e.ls_type)
                    .get(&(e.ls_type, e.link_state_id, e.advertising_router))
                    .cloned()
            })
            .collect();
        let Some(lsas) = lsas else {
            // It asks for an LSA that we described and have dropped since, and would
            // ask for ever. A new exchange describes what there is now.
            debug!(neighbor = %nbr_id, "Link State Request for an unknown LSA: starting the exchange over");
            let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
            let acts = n
                .fsm
                .handle(NeighborEvent::BadLsReq, NeighborContext::default());
            self.act_on_neighbor(idx, nbr_id, acts).await;
            return;
        };
        let iface = &self.ifaces[idx];
        let addr = iface.neighbors[&nbr_id].addr;
        let packets = self.update_packets(iface, lsas, addr);
        send_all(&iface.sock, addr, iface.ifindex, &packets).await;
    }

    /// Process a Link State Update (§13): install newer LSAs into the scoped
    /// database, acknowledge, pull the request list down, re-flood and re-run SPF.
    async fn handle_lsu(&mut self, idx: usize, nbr_id: Ipv4Addr, upd: LinkStateUpdate, now: u64) {
        let self_id = self.cfg.router_id;
        let area = self.ifaces[idx].area;
        // §13: a neighbour in a lesser state than Exchange takes no part in flooding.
        let src_addr = match self.ifaces[idx].neighbors.get(&nbr_id) {
            Some(n) if n.fsm.state >= NeighborState::Exchange => n.addr,
            _ => return,
        };
        let mut installed = false;
        let mut reclaim_self = false;
        let mut ack_headers = Vec::new();
        let mut implied_acks = Vec::new();
        let mut send_back = Vec::new();
        let mut bad_ls_req = false;
        let mut reflood_area = Vec::new();
        let mut reflood_ext = Vec::new();
        for lsa in upd.lsas {
            let scope = lsa.header.ls_type.scope();
            // MinLSArrival (RFC 2328 §13 step 5a, RFC 5340): when we installed what we
            // hold, by scope. For a Link-LSA that is the link, by our Interface ID, since we
            // can have two interfaces on the same one.
            let arrival_scope = match scope {
                wren_ospfv3::lsa::Scope::As => AS_SCOPE,
                wren_ospfv3::lsa::Scope::LinkLocal => Ipv4Addr::from(self.ifaces[idx].interface_id),
                _ => area,
            };
            let on_request_list = self.ifaces[idx]
                .neighbors
                .get(&nbr_id)
                .map(|n| n.request_list.contains_key(&lsa.key()))
                .unwrap_or(false);
            let db_copy_age_since_install = self
                .lsa_installed_at
                .get(&(arrival_scope, lsa.key()))
                .map(|&at| now.saturating_sub(at).min(u16::MAX as u64) as u16);
            // A duplicate the neighbour floods back while we are retransmitting it
            // is an implied acknowledgment (§13 step 7a, RFC 5340).
            let on_retransmit_list = self.ifaces[idx]
                .neighbors
                .get(&nbr_id)
                .map(|n| n.retransmit_list.contains_key(&lsa.key()))
                .unwrap_or(false);
            let decision = {
                let input = FloodInput {
                    lsdb: self.lsdb_for(idx, lsa.header.ls_type),
                    received: &lsa,
                    self_router_id: self_id,
                    db_copy_age_since_install,
                    on_request_list,
                    on_retransmit_list,
                    any_neighbor_exchanging: self.any_neighbor_exchanging(),
                };
                decide_flood(&input)
            };
            match decision {
                FloodDecision::Install { .. } => {
                    ack_headers.push(lsa.header);
                    let key = lsa.key();
                    // (Other neighbours' lists are looked at when it is flooded.)
                    if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
                        n.answered(&lsa.header);
                    }
                    let third_party = lsa.header.advertising_router != self_id;
                    match scope {
                        wren_ospfv3::lsa::Scope::LinkLocal => {
                            if !third_party {
                                // Of another interface of ours, which is on the same link:
                                // it is current, and not ours to renew here.
                                let sender = u32::from(lsa.header.link_state_id);
                                let mut others = self.ifaces.iter().enumerate();
                                if others.any(|(i, o)| i != idx && o.interface_id == sender) {
                                    continue;
                                }
                                // Reclaimed like the others: our Link-LSA from before a
                                // restart must not replace the one we refresh.
                                if let Some(last) = self.supersede(LINK_SCOPE, &lsa) {
                                    self.flood_link_lsa(idx, &last).await;
                                    continue;
                                }
                                reclaim_self = true;
                                continue;
                            }
                            // Never to another link. On this one the routers without an
                            // adjacency with each other have it from us only.
                            self.flood_out(&lsa, src_addr, |i, _| i == idx).await;
                            self.ifaces[idx].link_lsdb.install(lsa);
                            self.lsa_installed_at.insert((arrival_scope, key), now);
                        }
                        wren_ospfv3::lsa::Scope::As => {
                            if !third_party {
                                // RFC 2328 §13.4 (RFC 5340): reclaim our own LSA
                                // rather than install a foreign more-recent copy —
                                // advance our sequence past it and re-originate.
                                if let Some(last) = self.supersede(AS_SCOPE, &lsa) {
                                    self.flood_external_except(&last, Ipv6Addr::UNSPECIFIED)
                                        .await;
                                    continue;
                                }
                                if let Some(retired) = retired_self_external(
                                    self_id,
                                    self.originated_externals.contains(&key),
                                    &lsa,
                                ) {
                                    self.external_lsdb.install(retired.clone());
                                    self.flood_external_except(&retired, Ipv6Addr::UNSPECIFIED)
                                        .await;
                                    installed = true;
                                    continue;
                                }
                                reclaim_self = true;
                                continue;
                            }
                            reflood_ext.push(lsa.clone());
                            self.external_lsdb.install(lsa);
                            self.lsa_installed_at.insert((AS_SCOPE, key), now);
                        }
                        _ => {
                            if !third_party {
                                if let Some(last) = self.supersede(area, &lsa) {
                                    self.flood_lsa(area, &last).await;
                                    continue;
                                }
                                let state = self.areas.get_mut(&area).unwrap();
                                if can_be_leftover(key.0)
                                    && !state.originates(&key)
                                    && lsa.header.ls_age < MAX_AGE
                                {
                                    // We may only not know the route again yet, or not be the
                                    // designated router again: see `flush_leftovers`.
                                    state.lsdb.install(lsa);
                                    self.lsa_installed_at.insert((area, key), now);
                                    continue;
                                }
                                reclaim_self = true;
                                continue;
                            }
                            reflood_area.push(lsa.clone());
                            self.areas.get_mut(&area).unwrap().lsdb.install(lsa);
                            self.lsa_installed_at.insert((area, key), now);
                        }
                    }
                    installed = true;
                }
                FloodDecision::DirectAck => ack_headers.push(lsa.header),
                // §13 step 7a: an implied acknowledgment — stop retransmitting to
                // this neighbour (below), send no explicit ack.
                FloodDecision::ImpliedAck => implied_acks.push(lsa.header),
                // §13 step 8: our database copy is more recent — send it straight
                // back to the neighbour (no ack) so it converges immediately.
                FloodDecision::SendBack => send_back.push(lsa.key()),
                // §13 step 6: an LSA on the request list that is not newer than our
                // copy is a Database Exchange error — restart the adjacency (below)
                // and leave the rest of this update alone.
                FloodDecision::BadLsReq => {
                    bad_ls_req = true;
                    break;
                }
                _ => {}
            }
        }

        if !implied_acks.is_empty() {
            if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
                clear_acked_lsas(&mut n.retransmit_list, &implied_acks);
            }
        }
        if !send_back.is_empty() {
            let lsas: Vec<Lsa> = send_back
                .iter()
                .filter_map(|key| self.lsdb_for(idx, key.0).get(key).cloned())
                .collect();
            let iface = &self.ifaces[idx];
            let packets = self.update_packets(iface, lsas, src_addr);
            send_all(&iface.sock, src_addr, iface.ifindex, &packets).await;
        }
        if !ack_headers.is_empty() {
            let iface = &self.ifaces[idx];
            let packets = self.ack_packets(iface, ack_headers, src_addr);
            send_all(&iface.sock, src_addr, iface.ifindex, &packets).await;
        }
        for lsa in &reflood_area {
            self.flood_lsa_except(area, lsa, src_addr).await;
        }
        for lsa in &reflood_ext {
            self.flood_external_except(lsa, src_addr).await;
        }
        // Supersede the foreign copies of our own LSAs that this batch carried, with the
        // numbers raised above. If the exchange with this neighbour is still going on, it is
        // our old LSA from before a restart, and that is done on reaching Full: one without
        // the link to the neighbour now, and the right one within MinLSArrival, would leave
        // it without a route through us until the retransmission.
        let full = |n: &Ospf3Neighbor| n.fsm.state == NeighborState::Full;
        if reclaim_self && self.ifaces[idx].neighbors.get(&nbr_id).is_some_and(full) {
            self.originate_externals().await;
            self.reoriginate_and_flood().await;
        }

        if installed {
            self.schedule_spf();
        }

        // Last, so that what was installed before the bad LSA has been acknowledged and
        // flooded: from now on it counts as known, and nothing would do it later.
        if bad_ls_req {
            if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
                let acts = n
                    .fsm
                    .handle(NeighborEvent::BadLsReq, NeighborContext::default());
                self.act_on_neighbor(idx, nbr_id, acts).await;
            }
        }
    }

    /// Take every neighbour whose request list has become empty from Loading to Full
    /// (§10.9). Run after each event: the last LSA a neighbour was asked for can also
    /// arrive from another one, or be superseded by an instance of our own. Then send
    /// the Link State Requests that are due.
    async fn advance_loading(&mut self) {
        loop {
            let done = self.ifaces.iter().enumerate().find_map(|(idx, iface)| {
                iface
                    .neighbors
                    .iter()
                    .find(|(_, n)| {
                        n.fsm.state == NeighborState::Loading && n.request_list.is_empty()
                    })
                    .map(|(nbr_id, _)| (idx, *nbr_id))
            });
            let Some((idx, nbr_id)) = done else {
                break;
            };
            let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
            let acts = n
                .fsm
                .handle(NeighborEvent::LoadingDone, NeighborContext::default());
            self.act_on_neighbor(idx, nbr_id, acts).await;
        }
        for idx in 0..self.ifaces.len() {
            let due: Vec<Ipv4Addr> = self.ifaces[idx]
                .neighbors
                .iter()
                .filter(|(_, n)| n.wants_request())
                .map(|(nbr_id, _)| *nbr_id)
                .collect();
            for nbr_id in due {
                self.send_lsr(idx, nbr_id).await;
            }
        }
    }

    // --- LSA origination + flooding ---------------------------------------

    /// Build this router's address-free Router-LSA for `area` (§A.4.3): one link
    /// per Full adjacency, by interface and router ID. The B/E bits flag an ABR/ASBR.
    fn build_router_lsa(&self, area: Ipv4Addr) -> Lsa {
        let cost = self.cfg.cost;
        let mut links = Vec::new();
        for iface in self.ifaces.iter().filter(|i| i.area == area) {
            if self.cfg.iface_type == InterfaceType::PointToPoint {
                for n in iface
                    .neighbors
                    .values()
                    .filter(|n| n.fsm.state == NeighborState::Full)
                {
                    links.push(RouterLink {
                        link_type: RouterLinkType::PointToPoint,
                        metric: cost,
                        interface_id: iface.interface_id,
                        neighbor_interface_id: n.fsm.interface_id,
                        neighbor_router_id: n.fsm.router_id,
                    });
                }
            } else if self.cfg.iface_type.elects_dr() {
                if let Some((dr_rid, dr_if)) = self.transit_dr(iface) {
                    links.push(RouterLink {
                        link_type: RouterLinkType::Transit,
                        metric: cost,
                        interface_id: iface.interface_id,
                        neighbor_interface_id: dr_if,
                        neighbor_router_id: dr_rid,
                    });
                }
            }
        }
        let mut flags = 0u8;
        if self.is_abr() {
            flags |= RTR_FLAG_B;
        }
        if self.is_asbr() {
            flags |= RTR_FLAG_E;
        }
        Lsa {
            header: self.self_header(LsType::Router, Ipv4Addr::UNSPECIFIED),
            body: LsaBody::Router(RouterLsa {
                flags,
                options: SELF_OPTIONS,
                links,
            }),
        }
    }

    /// The transit network's `(DR router id, DR interface id)` on `iface`, if we
    /// are fully adjacent to its DR. `None` for a stub-like or unconverged link.
    fn transit_dr(&self, iface: &Iface) -> Option<(Ipv4Addr, u32)> {
        let dr = iface.fsm.dr;
        if dr.is_unspecified() {
            return None;
        }
        if dr == self.cfg.router_id {
            iface
                .neighbors
                .values()
                .any(|n| n.fsm.state == NeighborState::Full)
                .then_some((dr, iface.interface_id))
        } else {
            iface
                .neighbors
                .get(&dr)
                .filter(|n| n.fsm.state == NeighborState::Full)
                .map(|n| (dr, n.fsm.interface_id))
        }
    }

    /// The Network-LSA we should originate for `idx` as its DR, or `None`.
    fn build_network_lsa(&self, idx: usize) -> Option<Lsa> {
        let iface = &self.ifaces[idx];
        if !iface.fsm.iface_type.elects_dr() || iface.fsm.dr != self.cfg.router_id {
            return None;
        }
        let mut attached = vec![self.cfg.router_id];
        for n in iface
            .neighbors
            .values()
            .filter(|n| n.fsm.state == NeighborState::Full)
        {
            attached.push(n.fsm.router_id);
        }
        if attached.len() < 2 {
            return None;
        }
        Some(Lsa {
            header: self.self_header(LsType::Network, Ipv4Addr::from(iface.interface_id)),
            body: LsaBody::Network(NetworkLsa {
                options: SELF_OPTIONS,
                attached_routers: attached,
            }),
        })
    }

    /// The Intra-Area-Prefix-LSA referencing our own Router-LSA (§A.4.9): the
    /// prefixes of interfaces in `area` that are *not* attached to a transit
    /// network (point-to-point links and stub-like broadcast links), and the
    /// addresses of its loopbacks as host prefixes with the LA-bit. The transit
    /// prefixes are carried by the DR's Network-referencing LSA instead.
    fn build_router_prefix_lsa(&self, area: Ipv4Addr) -> Lsa {
        let cost = self.cfg.cost;
        let mut prefixes = Vec::new();
        for iface in self.ifaces.iter().filter(|i| i.area == area) {
            if self.transit_dr(iface).is_some() {
                continue; // the DR advertises this link's prefix
            }
            for (net, len) in &iface.prefixes {
                prefixes.push(IntraPrefix {
                    metric: cost,
                    prefix: V3Prefix::from_ipv6(*net, *len, 0),
                });
            }
        }
        for lo in self.loopbacks.iter().filter(|lo| lo.area == area) {
            prefixes.extend(lo.addrs.iter().map(|addr| IntraPrefix {
                metric: 0,
                prefix: V3Prefix::from_ipv6(*addr, 128, PREFIX_LA),
            }));
        }
        Lsa {
            header: self.self_header(LsType::IntraAreaPrefix, Ipv4Addr::UNSPECIFIED),
            body: LsaBody::IntraAreaPrefix(IntraAreaPrefixLsa {
                referenced_ls_type: LsType::Router.as_u16(),
                referenced_link_state_id: Ipv4Addr::UNSPECIFIED,
                referenced_advertising_router: self.cfg.router_id,
                prefixes,
            }),
        }
    }

    /// The Intra-Area-Prefix-LSA referencing the Network-LSA we originate as DR for
    /// `idx` — the transit link's prefix(es), at metric 0. `None` if not the DR.
    fn build_network_prefix_lsa(&self, idx: usize) -> Option<Lsa> {
        let iface = &self.ifaces[idx];
        self.build_network_lsa(idx)?;
        let prefixes = iface
            .prefixes
            .iter()
            .map(|(net, len)| IntraPrefix {
                metric: 0,
                prefix: V3Prefix::from_ipv6(*net, *len, 0),
            })
            .collect();
        Some(Lsa {
            header: self.self_header(LsType::IntraAreaPrefix, Ipv4Addr::from(iface.interface_id)),
            body: LsaBody::IntraAreaPrefix(IntraAreaPrefixLsa {
                referenced_ls_type: LsType::Network.as_u16(),
                referenced_link_state_id: Ipv4Addr::from(iface.interface_id),
                referenced_advertising_router: self.cfg.router_id,
                prefixes,
            }),
        })
    }

    /// Our Link-LSA for `idx` (§A.4.8, link-local scope): our link-local next-hop
    /// address and the IPv6 prefixes on the link, keyed by our Interface ID.
    fn build_link_lsa(&self, idx: usize) -> Lsa {
        let iface = &self.ifaces[idx];
        let prefixes = iface
            .prefixes
            .iter()
            .map(|(net, len)| V3Prefix::from_ipv6(*net, *len, 0))
            .collect();
        Lsa {
            header: self.self_header(LsType::Link, Ipv4Addr::from(iface.interface_id)),
            body: LsaBody::Link(LinkLsa {
                router_priority: iface.fsm.priority,
                options: SELF_OPTIONS,
                link_local_address: iface.link_local,
                prefixes,
            }),
        }
    }

    /// An Inter-Area-Prefix-LSA describing `prefix` at `cost`, with a stable LSID.
    fn build_summary_lsa(&mut self, area: Ipv4Addr, prefix: Prefix, cost: u32) -> Option<Lsa> {
        let v3 = to_v3_prefix(prefix)?;
        let lsid = self.alloc_summary_id(area, prefix);
        Some(Lsa {
            header: self.self_header(LsType::InterAreaPrefix, lsid),
            body: LsaBody::InterAreaPrefix(InterAreaPrefixLsa {
                metric: cost,
                prefix: v3,
            }),
        })
    }

    /// The Inter-Area-Router-LSAs for the area `dest`: the AS boundary routers of the other
    /// areas (`intra`) and, outside the backbone, those `beyond` other border routers
    /// (§4.4.3.5). The Link State ID has no meaning, so it is the Router ID.
    fn build_asbr_lsas(
        &self,
        dest: Ipv4Addr,
        intra: &BTreeMap<Ipv4Addr, spf::SpfResult>,
        beyond: &BTreeMap<Ipv4Addr, AsbrPath>,
    ) -> Vec<Lsa> {
        let mut best: BTreeMap<Ipv4Addr, AsbrPath> = BTreeMap::new();
        for (area, res) in intra.iter().filter(|(area, _)| **area != dest) {
            for (id, path) in spf::asbrs(&self.areas[area].lsdb, res, self.cfg.router_id) {
                if best.get(&id).is_none_or(|b| path.cost < b.cost) {
                    best.insert(id, path);
                }
            }
        }
        if dest != BACKBONE {
            best.extend(beyond.clone());
        }
        best.into_iter()
            // The area needs no help with a router inside it.
            .filter(|(id, _)| !intra[&dest].routers.contains_key(id))
            .filter(|(_, path)| path.cost < LS_INFINITY)
            .map(|(id, path)| Lsa {
                header: self.self_header(LsType::InterAreaRouter, id),
                body: LsaBody::InterAreaRouter(InterAreaRouterLsa {
                    options: path.options,
                    metric: path.cost,
                    destination_router_id: id,
                }),
            })
            .collect()
    }

    /// Whether this router redistributes external routes (an AS boundary router).
    fn is_asbr(&self) -> bool {
        !self.cfg.redistribute.is_empty()
    }

    /// Originate this ASBR's AS-external LSAs that are new or changed, age out the ones
    /// it no longer redistributes, and flood them.
    async fn originate_externals(&mut self) {
        let mut want = HashSet::new();
        let mut changed = Vec::new();
        for r in 0..self.cfg.redistribute.len() {
            let prefix = self.cfg.redistribute[r].prefix;
            let metric = self.cfg.redistribute[r].metric;
            let Some(v3) = to_v3_prefix(prefix) else {
                continue; // OSPFv3 carries IPv6 prefixes only
            };
            let lsid = self.alloc_external_id(prefix);
            let lsa = Lsa {
                header: self.self_header(LsType::AsExternal, lsid),
                body: LsaBody::AsExternal(AsExternalLsa {
                    external_type2: true,
                    metric,
                    prefix: v3,
                    forwarding_address: None,
                    route_tag: None,
                    referenced_ls_type: 0,
                    referenced_link_state_id: None,
                }),
            };
            want.insert(lsa.key());
            if let Some(lsa) = self.install_originated(AS_SCOPE, lsa) {
                info!(prefix = %prefix, metric, "OSPFv3 redistributing external route");
                changed.push(lsa);
            }
        }
        // Age out what we no longer originate, AS-wide, so neighbours drop it now
        // rather than at MaxAge.
        for key in retired_externals(&self.originated_externals, &want) {
            if let Some(mut lsa) = self.external_lsdb.get(&key).cloned() {
                lsa.header.ls_age = MAX_AGE;
                info!(lsid = %lsa.header.link_state_id, "OSPFv3 withdrawing redistributed external route");
                changed.extend(self.install_originated(AS_SCOPE, lsa));
            }
        }
        self.originated_externals = want;
        for lsa in &changed {
            self.flood_external_except(lsa, Ipv6Addr::UNSPECIFIED).await;
        }
    }

    /// Fold a redistribution change from the central router into the external
    /// set, then re-originate and flood. Until this existed OSPFv3 redistributed
    /// only the static routes configured when the engine started: a reload that
    /// removed one left its AS-external LSA in every neighbour's database, and one
    /// that added a static was not advertised. When the ASBR status flips (first
    /// external added / last removed) the Router-LSA's E-bit changes, so it is
    /// re-originated too.
    async fn apply_redistribution(&mut self, r: Redistribution) {
        let was_asbr = self.is_asbr();
        let metric = self.cfg.redistribute_metric;
        if !fold_redistribution(&mut self.cfg.redistribute, r, metric) {
            return;
        }
        self.originate_externals().await;
        if self.is_asbr() != was_asbr {
            self.reoriginate_and_flood().await;
        }
        self.run_spf_and_announce().await;
    }

    /// A header for an LSA we originate (sequence/checksum/length filled later).
    fn self_header(&self, ls_type: LsType, link_state_id: Ipv4Addr) -> LsaHeader {
        LsaHeader {
            ls_age: 0,
            ls_type,
            link_state_id,
            advertising_router: self.cfg.router_id,
            ls_seq: 0,
            ls_checksum: 0,
            length: 0,
        }
    }

    /// Install `lsa` in the database of `scope` with its next sequence number and return
    /// it to be flooded. `None` if our last instance is still in the database and says
    /// the same: a new one would make every router compute its routes again, and two
    /// border routers would answer each other's for ever. Only the refresh renews such an
    /// LSA, see [`Self::refresh_own_lsas`].
    fn install_originated(&mut self, scope: Ipv4Addr, mut lsa: Lsa) -> Option<Lsa> {
        let key = lsa.key();
        let next_seq = self.lsa_seqs.get(&(scope, key)).copied();
        let mut next_seq = next_seq.unwrap_or(INITIAL_SEQUENCE_NUMBER.into());
        let db = self.lsdb_mut(scope, &key)?;
        let held = db.get(&key);
        let is_current = held.is_some_and(|held| {
            i64::from(held.header.ls_seq) + 1 == next_seq
                && held.header.ls_age.max(lsa.header.ls_age) < MAX_AGE
                && held.body == lsa.body
        });
        if is_current {
            return None;
        }
        if next_seq > MAX_SEQUENCE_NUMBER.into() {
            if let Some(held) = held.cloned() {
                // Withdraw the last instance first (RFC 2328 §12.1.6). `age_lsdbs` has the
                // LSA originated again when that has left the database.
                return (held.header.ls_age < MAX_AGE).then(|| withdraw(db, held));
            }
            next_seq = INITIAL_SEQUENCE_NUMBER.into();
        }
        lsa.header.ls_seq = next_seq as i32;
        let lsa = db.originate(lsa);
        self.lsa_seqs.insert((scope, key), next_seq + 1);
        Some(lsa)
    }

    /// Age out the inter-area LSAs of ours and those of a designated router that a neighbour
    /// returned and that we have not originated again within `LEFTOVER_SECS` (RFC 2328
    /// §13.4). They are from before a restart, or could not be withdrawn because the link was
    /// down. The neighbours would keep them for up to an hour. Our Link State IDs are numbers that a restart gives out
    /// anew, so the same network can have another one now. Right after the restart is too
    /// early: the routes from other neighbours are not there yet, and an LSA that is aged
    /// out and comes back within a second is ignored at first (MinLSArrival).
    async fn flush_leftovers(&mut self, now: u64) {
        let Some(known_at) = self.routes_known_since(now) else {
            return;
        };
        let mut due = Vec::new();
        for (area, state) in &self.areas {
            for lsa in state.lsdb.iter() {
                let key = lsa.key();
                let is_leftover = can_be_leftover(key.0)
                    && lsa.header.advertising_router == self.cfg.router_id
                    && lsa.header.ls_age < MAX_AGE
                    && !state.originates(&key);
                let since = self.lsa_installed_at.get(&(*area, key));
                if is_leftover
                    && now >= since.map_or(known_at, |at| known_at.max(*at)) + LEFTOVER_SECS
                {
                    due.push((*area, lsa.clone()));
                }
            }
        }
        for (area, mut lsa) in due {
            info!(id = %lsa.header.link_state_id, ls_type = ?lsa.header.ls_type, "OSPFv3 withdrawing an old LSA of ours that a neighbour returned");
            lsa.header.ls_age = MAX_AGE;
            if let Some(lsa) = self.install_originated(area, lsa) {
                self.flood_lsa(area, &lsa).await;
            }
        }
    }

    /// Since when, after our start, the neighbours have told us what they know: every link
    /// has a Full one, also those we still wait for, and none is still in the exchange, or the
    /// time for it is over.
    fn routes_known_since(&mut self, now: u64) -> Option<u64> {
        let latest = u64::from(self.cfg.dead_interval);
        let is_full = |n: &Ospf3Neighbor| n.fsm.state == NeighborState::Full;
        let in_exchange = |n: &Ospf3Neighbor| {
            use NeighborState::{ExStart, Exchange, Loading};
            matches!(n.fsm.state, ExStart | Exchange | Loading)
        };
        let all_full = self.waiting.is_empty()
            && self.ifaces.iter().all(|i| {
                let mut neighbors = i.neighbors.values();
                neighbors.clone().any(is_full) && !neighbors.any(in_exchange)
            });
        if self.routes_known_at.is_none() && (all_full || now >= latest) {
            self.routes_known_at = Some(now.min(latest));
        }
        self.routes_known_at
    }

    /// Originate all our LSAs anew, before the neighbours age them out (RFC 2328 §12.4).
    /// No LSA in the database counts as current once its sequence number is not the last
    /// one any more, so that also those without a change are renewed.
    async fn refresh_own_lsas(&mut self) {
        for next_seq in self.lsa_seqs.values_mut() {
            *next_seq += 1;
        }
        self.originate_externals().await;
        self.reoriginate_and_flood().await;
    }

    /// Re-originate all of this router's LSAs into every area and onto every link
    /// (Router-LSA, the Network-LSAs and their prefixes, the router prefixes, and
    /// the per-link Link-LSAs), flushing those it should no longer originate, and
    /// flood each within its scope.
    async fn reoriginate_and_flood(&mut self) {
        // Per-link: the Link-LSA (link-local scope).
        for idx in 0..self.ifaces.len() {
            let lsa = self.build_link_lsa(idx);
            if let Some(lsa) = self.install_originated(LINK_SCOPE, lsa) {
                self.flood_link_lsa(idx, &lsa).await;
            }
        }

        let areas: Vec<Ipv4Addr> = self.areas.keys().copied().collect();
        for area in areas {
            let mut to_flood = Vec::new();
            let rl = self.build_router_lsa(area);
            to_flood.extend(self.install_originated(area, rl));
            let rp = self.build_router_prefix_lsa(area);
            to_flood.extend(self.install_originated(area, rp));

            let mut want_net = HashSet::new();
            let mut want_pfx = HashSet::new();
            // The router-prefix LSA is always originated; track it so it is never
            // flushed while the area exists.
            want_pfx.insert((
                LsType::IntraAreaPrefix,
                Ipv4Addr::UNSPECIFIED,
                self.cfg.router_id,
            ));
            for idx in 0..self.ifaces.len() {
                if self.ifaces[idx].area != area {
                    continue;
                }
                if let Some(lsa) = self.build_network_lsa(idx) {
                    want_net.insert(lsa.key());
                    to_flood.extend(self.install_originated(area, lsa));
                }
                if let Some(lsa) = self.build_network_prefix_lsa(idx) {
                    want_pfx.insert(lsa.key());
                    to_flood.extend(self.install_originated(area, lsa));
                }
            }
            self.flush_stale(area, &mut to_flood, want_net, |a| {
                &mut a.originated_networks
            });
            self.flush_stale(area, &mut to_flood, want_pfx, |a| {
                &mut a.originated_prefixes
            });

            for lsa in &to_flood {
                self.flood_lsa(area, lsa).await;
            }
        }
        self.originate_summaries().await;
    }

    /// MaxAge-flush the LSAs in `slot` no longer in `want`, recording `want` as the
    /// new set; queue each flushed LSA for flooding.
    fn flush_stale(
        &mut self,
        area: Ipv4Addr,
        to_flood: &mut Vec<Lsa>,
        want: HashSet<LsaKey>,
        slot: impl Fn(&mut Area) -> &mut HashSet<LsaKey>,
    ) {
        let prev = slot(self.areas.get_mut(&area).unwrap()).clone();
        for key in prev.difference(&want) {
            if let Some(mut lsa) = self.areas[&area].lsdb.get(key).cloned() {
                lsa.header.ls_age = MAX_AGE;
                to_flood.extend(self.install_originated(area, lsa));
            }
        }
        *slot(self.areas.get_mut(&area).unwrap()) = want;
    }

    /// Originate the inter-area Inter-Area-Prefix-LSAs (§A.4.5) an ABR injects:
    /// into the backbone, every non-backbone area's intra-area routes; into each
    /// non-backbone area, the routes of all other areas, also those known only from
    /// the Inter-Area-Prefix-LSAs in the backbone (RFC 2328 §12.4.3).
    async fn originate_summaries(&mut self) {
        let areas: Vec<Ipv4Addr> = self.areas.keys().copied().collect();
        if !self.is_abr() {
            // Our interfaces may just have become ones in a single area: we do not reach the
            // others any more.
            for area in areas {
                let mut to_flood = Vec::new();
                self.flush_stale(area, &mut to_flood, HashSet::new(), |a| {
                    &mut a.originated_summaries
                });
                for lsa in &to_flood {
                    self.flood_lsa(area, lsa).await;
                }
            }
            return;
        }
        let links = self.link_union();
        let intra: BTreeMap<Ipv4Addr, spf::SpfResult> = areas
            .iter()
            .map(|a| (*a, self.intra_area(*a, &links)))
            .collect();
        // What other border routers announce into the backbone, and is not inside an area of
        // ours.
        let backbone = &self.areas[&BACKBONE].lsdb;
        let mut beyond = spf::inter_area_routes(backbone, &intra[&BACKBONE], self.cfg.router_id);
        let inside: HashSet<Prefix> = intra
            .values()
            .flat_map(|res| res.routes.iter().map(|r| r.prefix))
            .collect();
        beyond.retain(|r| !inside.contains(&r.prefix));
        let mut asbrs_beyond =
            spf::inter_area_asbrs(backbone, &intra[&BACKBONE], self.cfg.router_id);
        asbrs_beyond.retain(|id, _| intra.values().all(|res| !res.routers.contains_key(id)));

        for &dest in &areas {
            // The backbone gets only what is inside our areas, or the summaries would go round.
            let sources = areas.iter().filter(|a| **a != dest);
            let routes = sources
                .flat_map(|a| &intra[a].routes)
                .chain(beyond.iter().filter(|_| dest != BACKBONE))
                .filter(|r| r.cost < LS_INFINITY);
            let mut want_routes: BTreeMap<Prefix, u32> = BTreeMap::new();
            for r in routes {
                let slot = want_routes.entry(r.prefix).or_insert(r.cost);
                *slot = (*slot).min(r.cost);
            }
            // The area needs no summary for what is inside it.
            for r in &intra[&dest].routes {
                want_routes.remove(&r.prefix);
            }

            let mut to_flood = Vec::new();
            let mut want_keys = HashSet::new();
            for (prefix, cost) in &want_routes {
                if let Some(lsa) = self.build_summary_lsa(dest, *prefix, *cost) {
                    want_keys.insert(lsa.key());
                    to_flood.extend(self.install_originated(dest, lsa));
                }
            }
            for lsa in self.build_asbr_lsas(dest, &intra, &asbrs_beyond) {
                want_keys.insert(lsa.key());
                to_flood.extend(self.install_originated(dest, lsa));
            }
            self.flush_stale(dest, &mut to_flood, want_keys, |a| {
                &mut a.originated_summaries
            });

            for lsa in &to_flood {
                self.flood_lsa(dest, lsa).await;
            }
        }
    }

    /// Have our LSA in `scope` originated again so that it supersedes `foreign`, a newer
    /// copy of it (RFC 2328 §13.4). This leaves a number out: the instance we hold can have
    /// the number of the foreign one, which is newer by its checksum or because it is at
    /// MaxAge, and must not count as our last one.
    ///
    /// If there is no such number any more, the foreign copy is withdrawn instead, and
    /// returned to be flooded: see [`Self::install_originated`].
    fn supersede(&mut self, scope: Ipv4Addr, foreign: &Lsa) -> Option<Lsa> {
        let next_seq = i64::from(foreign.header.ls_seq) + 2;
        self.lsa_seqs.insert((scope, foreign.key()), next_seq);
        if next_seq <= MAX_SEQUENCE_NUMBER.into() {
            return None;
        }
        let db = self.lsdb_mut(scope, &foreign.key())?;
        Some(withdraw(db, foreign.clone()))
    }

    /// Have all our LSAs that a neighbour in `area` can hold originated again.
    ///
    /// An old copy of ours can have the same number and checksum as the LSA we originate
    /// now, although the content differs: the checksum is a sum modulo 255 and the same for
    /// 2001:db8::/64 and 2001:db8:ff::/64. All routers take the two for one instance then (RFC
    /// 2328 §13.1). We cannot tell which LSAs this concerns, since some neighbours do not
    /// describe what we have described with the same number and checksum (RFC 5243).
    fn supersede_old_copies(&mut self, area: Ipv4Addr) {
        for ((scope, _), next_seq) in &mut self.lsa_seqs {
            if [area, AS_SCOPE, LINK_SCOPE].contains(scope) {
                *next_seq += 1;
            }
        }
    }

    /// On reaching Full: re-originate our LSAs, flood them and re-run SPF.
    async fn on_adjacency_full(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        info!(interface = %self.ifaces[idx].name, neighbor = %nbr_id, "OSPFv3 adjacency Full");
        let n = self.ifaces[idx].neighbors.get_mut(&nbr_id);
        if n.is_some_and(|n| mem::take(&mut n.has_old_copies)) {
            self.supersede_old_copies(self.ifaces[idx].area);
        }
        self.originate_externals().await;
        self.reoriginate_and_flood().await;
        self.send_own_lsas(idx, nbr_id).await;
        self.run_spf_and_announce().await;
    }

    /// Send a new neighbour our own LSAs, also those it did not ask for. After a quick
    /// restart it may still hold the ones we withdrew. These count as newer, so it wants
    /// none of ours, and it does not tell, because a Database Description leaves out what
    /// has reached MaxAge (RFC 2328 §10.3). Now it takes ours or answers with its own copy
    /// (§13 step 8), which we then supersede (§13.4).
    async fn send_own_lsas(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        let iface = &self.ifaces[idx];
        let lsas: Vec<Lsa> = [
            &iface.link_lsdb,
            &self.areas[&iface.area].lsdb,
            &self.external_lsdb,
        ]
        .into_iter()
        .flat_map(|db| db.iter())
        .filter(|lsa| lsa.header.advertising_router == self.cfg.router_id)
        .cloned()
        .collect();
        let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) else {
            return;
        };
        let addr = n.addr;
        // What was just flooded to it is on the list already.
        let lsas: Vec<Lsa> = lsas
            .into_iter()
            .filter(|lsa| match n.retransmit_list.entry(lsa.key()) {
                Entry::Occupied(mut listed) => {
                    listed.get_mut().0 = lsa.clone();
                    false
                }
                Entry::Vacant(place) => {
                    place.insert((lsa.clone(), LastSent::now()));
                    true
                }
            })
            .collect();
        let iface = &self.ifaces[idx];
        let packets = self.update_packets(iface, lsas, addr);
        send_all(&iface.sock, addr, iface.ifindex, &packets).await;
    }

    /// Withdraw our link-, area- and AS-scoped LSAs before a configuration
    /// restart; a neighbour must not retain removed IPv6 routes until MaxAge.
    async fn withdraw_self_originated(&mut self) {
        for iface in &mut self.ifaces {
            for neighbor in iface.neighbors.values_mut() {
                neighbor.retransmit_list.clear();
            }
        }
        let areas: Vec<_> = self
            .areas
            .iter()
            .map(|(id, area)| (*id, shutdown_lsas(self.cfg.router_id, area.lsdb.iter())))
            .collect();
        for (area, lsas) in areas {
            for lsa in lsas {
                self.flood_lsa(area, &lsa).await;
            }
        }
        for lsa in shutdown_lsas(self.cfg.router_id, self.external_lsdb.iter()) {
            self.flood_external_except(&lsa, Ipv6Addr::UNSPECIFIED)
                .await;
        }
        let links: Vec<_> = self
            .ifaces
            .iter()
            .enumerate()
            .map(|(idx, iface)| {
                (
                    idx,
                    shutdown_lsas(self.cfg.router_id, iface.link_lsdb.iter()),
                )
            })
            .collect();
        for (idx, lsas) in links {
            for lsa in lsas {
                self.flood_link_lsa(idx, &lsa).await;
            }
        }
    }

    /// Flood one area LSA to every neighbour on an interface in `area` that needs it.
    async fn flood_lsa(&mut self, area: Ipv4Addr, lsa: &Lsa) {
        self.flood_lsa_except(area, lsa, Ipv6Addr::UNSPECIFIED)
            .await;
    }

    /// Flood one area LSA to every neighbour in `area` except the one at `except`.
    async fn flood_lsa_except(&mut self, area: Ipv4Addr, lsa: &Lsa, except: Ipv6Addr) {
        self.flood_out(lsa, except, |_, iface| iface.area == area)
            .await;
    }

    /// Flood a Link-LSA on its own interface only (link-local scope).
    async fn flood_link_lsa(&mut self, idx: usize, lsa: &Lsa) {
        self.flood_out(lsa, Ipv6Addr::UNSPECIFIED, |i, _| i == idx)
            .await;
    }

    /// Flood an AS-external LSA AS-wide: in every area, except to the neighbour at
    /// `except`.
    async fn flood_external_except(&mut self, lsa: &Lsa, except: Ipv6Addr) {
        self.flood_out(lsa, except, |_, _| true).await;
    }

    /// Send one LSA as an LSU out the `eligible` interfaces (by index) to every
    /// neighbour that needs it (RFC 2328 §13.3: from Exchange on, see
    /// [`Ospf3Neighbor::takes_flooded`]) except the one at `except`, and record it on
    /// their retransmission lists (§13.5) so it is resent until acknowledged. The
    /// targets are gathered before sending so the per-destination `encode` can hold
    /// an immutable borrow while the list update takes a mutable one.
    async fn flood_out(
        &mut self,
        lsa: &Lsa,
        except: Ipv6Addr,
        eligible: impl Fn(usize, &Iface) -> bool,
    ) {
        let mut targets: Vec<(usize, Ipv4Addr, Ipv6Addr)> = Vec::new();
        for (idx, iface) in self.ifaces.iter_mut().enumerate() {
            if !eligible(idx, iface) {
                continue;
            }
            for (rid, n) in &mut iface.neighbors {
                if n.takes_flooded(&lsa.header) && n.addr != except {
                    targets.push((idx, *rid, n.addr));
                }
            }
        }
        let key = lsa.key();
        for (idx, rid, addr) in targets {
            let iface = &self.ifaces[idx];
            let bytes = self.encode(
                iface,
                Body::LinkStateUpdate(LinkStateUpdate {
                    lsas: vec![lsa.clone()],
                }),
                addr,
            );
            send(&iface.sock, addr, iface.ifindex, &bytes).await;
            if let Some(n) = self.ifaces[idx].neighbors.get_mut(&rid) {
                n.retransmit_list
                    .insert(key, (lsa.clone(), LastSent::now()));
            }
        }
    }

    // --- SPF → RIB --------------------------------------------------------

    /// Have the routes computed again after a change that came from a neighbour: at
    /// once, but not sooner than [`SPF_SPACING`] after the last time. A database that
    /// arrives in hundreds of packets then costs a few runs, not one per packet.
    fn schedule_spf(&mut self) {
        let earliest = self
            .last_spf
            .map_or_else(tokio::time::Instant::now, |t| t + SPF_SPACING);
        self.spf_due.get_or_insert(earliest);
    }

    /// The run asked for by [`Self::schedule_spf`]. A changed area database can change
    /// the inter-area summaries an ABR injects into the other areas, so recompute them
    /// too.
    async fn scheduled_spf(&mut self) {
        self.spf_due = None;
        self.originate_summaries().await;
        self.run_spf_and_announce().await;
        self.last_spf = Some(tokio::time::Instant::now());
    }

    /// Advance every LSDB's age by `secs` (RFC 2328 §14, RFC 5340) and remove any
    /// LSA that has thereby reached MaxAge — a foreign LSA whose originator
    /// stopped refreshing it, or one we deliberately flushed. Re-runs SPF when a
    /// removal changed the topology. Our own LSAs are refreshed by the
    /// LSRefreshTime timer before they can age out, so this only reaps
    /// genuinely-dead LSAs and keeps the database bounded across neighbour churn.
    async fn age_lsdbs(&mut self, secs: u16) {
        let mut changed = false;
        let areas: Vec<Ipv4Addr> = self.areas.keys().copied().collect();
        for area in areas {
            let maxaged = self.areas.get_mut(&area).unwrap().lsdb.age(secs);
            for key in maxaged {
                self.areas.get_mut(&area).unwrap().lsdb.remove(&key);
                changed = true;
            }
        }
        for iface in &mut self.ifaces {
            for key in iface.link_lsdb.age(secs) {
                iface.link_lsdb.remove(&key);
                changed = true;
            }
        }
        for key in self.external_lsdb.age(secs) {
            self.external_lsdb.remove(&key);
            changed = true;
        }
        self.remove_withdrawn();
        if self.forget_last_numbers() {
            self.originate_externals().await;
            self.reoriginate_and_flood().await;
            changed = true;
        }
        if changed {
            self.originate_summaries().await;
            self.run_spf_and_announce().await;
        }
    }

    /// Let the LSAs start with the first sequence number again whose last instance has left
    /// the database. Returns whether there are any.
    fn forget_last_numbers(&mut self) -> bool {
        let last = i64::from(MAX_SEQUENCE_NUMBER);
        let mut gone: Vec<(Ipv4Addr, LsaKey)> = self
            .lsa_seqs
            .iter()
            .filter(|(_, next_seq)| **next_seq > last)
            .map(|(key, _)| *key)
            .collect();
        gone.retain(|(scope, key)| {
            let db = self.lsdb_mut(*scope, key);
            db.is_none_or(|db| db.get(key).is_none())
        });
        for key in &gone {
            self.lsa_seqs.remove(key);
        }
        !gone.is_empty()
    }

    /// The database of `scope`: an area, `AS_SCOPE`, or `LINK_SCOPE` with the link of `key`.
    fn lsdb_mut(&mut self, scope: Ipv4Addr, key: &LsaKey) -> Option<&mut Lsdb> {
        match scope {
            AS_SCOPE => Some(&mut self.external_lsdb),
            LINK_SCOPE => {
                // The Link State ID is the Interface ID.
                let id = u32::from(key.1);
                let iface = self.ifaces.iter_mut().find(|i| i.interface_id == id)?;
                Some(&mut iface.link_lsdb)
            }
            area => Some(&mut self.areas.get_mut(&area)?.lsdb),
        }
    }

    /// Remove the withdrawn LSAs that no neighbour has to acknowledge any more, except
    /// while a database exchange is under way (RFC 2328 §14).
    fn remove_withdrawn(&mut self) {
        if self.any_neighbor_exchanging() {
            return;
        }
        let neighbors = self.ifaces.iter().flat_map(|i| i.neighbors.values());
        let pending: HashSet<LsaKey> = neighbors
            .flat_map(|n| n.retransmit_list.keys().copied())
            .collect();
        for area in self.areas.values_mut() {
            area.lsdb.remove_max_aged(&pending);
        }
        for iface in &mut self.ifaces {
            iface.link_lsdb.remove_max_aged(&pending);
        }
        self.external_lsdb.remove_max_aged(&pending);
    }

    /// Name the externals that yield no route because of their forwarding address.
    fn log_unusable_externals(&self, paths: ForwardingPaths<'_>) {
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        for lsa in self.external_lsdb.iter_type(LsType::AsExternal) {
            let router = lsa.header.advertising_router;
            let LsaBody::AsExternal(body) = &lsa.body else {
                continue;
            };
            let Some(address) = body.forwarding_address else {
                continue;
            };
            if router != self.cfg.router_id
                && lsa.header.ls_age < MAX_AGE
                && paths.resolve(address).is_none()
            {
                debug!(id = %lsa.header.link_state_id, %router, %address, "OSPFv3 external not used: no internal path to its forwarding address, or it is our own");
            }
        }
    }

    /// The SPF of one area, with the Link-LSAs `links`.
    fn intra_area(&self, area: Ipv4Addr, links: &Lsdb) -> SpfResult {
        let ifaces = self.ifaces.iter().filter(|i| i.area == area);
        let neighbors: Vec<P2pNeighbor> = ifaces
            .flat_map(|i| {
                let all = i.neighbors.values();
                let full = all.filter(|n| n.fsm.state == NeighborState::Full);
                full.map(|n| P2pNeighbor {
                    router_id: n.fsm.router_id,
                    iface_id: i.interface_id,
                })
            })
            .collect();
        spf::compute(
            &self.areas[&area].lsdb,
            links,
            self.cfg.router_id,
            &neighbors,
        )
    }

    /// Run an SPF per area, fold in the inter-area and AS-external routes, and
    /// reconcile the announced routes with the router. Intra-area beats inter-area
    /// beats external (§4.8 preference).
    async fn run_spf_and_announce(&mut self) {
        self.local.refresh();
        self.uses_forwarding = self
            .external_lsdb
            .iter_type(LsType::AsExternal)
            .any(|lsa| matches!(&lsa.body, LsaBody::AsExternal(body) if body.forwarding_address.is_some()));
        let areas: Vec<Ipv4Addr> = self.areas.keys().copied().collect();
        let links = self.link_union();
        let mut chosen: BTreeMap<Prefix, SpfRoute> = BTreeMap::new();
        let mut merged = spf::SpfResult::default();

        // Intra-area routes (best by cost across areas).
        for area in &areas {
            let res = self.intra_area(*area, &links);
            for (rid, cost) in &res.routers {
                match merged.routers.get(rid) {
                    Some(c) if *c <= *cost => {}
                    _ => {
                        merged.routers.insert(*rid, *cost);
                        merged.router_nexthops.insert(
                            *rid,
                            res.router_nexthops.get(rid).cloned().unwrap_or_default(),
                        );
                    }
                }
            }
            for r in res.routes {
                match chosen.get(&r.prefix) {
                    Some(e) if e.cost <= r.cost => {}
                    _ => {
                        chosen.insert(r.prefix, r);
                    }
                }
            }
        }
        let intra_prefixes: HashSet<Prefix> = chosen.keys().copied().collect();

        // Inter-area routes: an ABR examines only the backbone; a non-ABR all its areas (RFC
        // 3509 §2.2).
        let inside: HashSet<Ipv4Addr> = merged.routers.keys().copied().collect();
        let sources = if self.is_abr() {
            vec![BACKBONE]
        } else {
            areas.clone()
        };
        for area in sources {
            let res = self.intra_area(area, &links);
            for (id, path) in
                spf::inter_area_asbrs(&self.areas[&area].lsdb, &res, self.cfg.router_id)
            {
                if inside.contains(&id) {
                    continue; // intra-area wins
                }
                if merged.routers.get(&id).is_none_or(|cost| path.cost < *cost) {
                    merged.routers.insert(id, path.cost);
                    merged.router_nexthops.insert(id, path.gateways);
                }
            }
            for r in spf::inter_area_routes(&self.areas[&area].lsdb, &res, self.cfg.router_id) {
                if intra_prefixes.contains(&r.prefix) {
                    continue; // intra-area wins
                }
                match chosen.get(&r.prefix) {
                    Some(e) if e.cost <= r.cost => {}
                    _ => {
                        chosen.insert(r.prefix, r);
                    }
                }
            }
        }

        // AS-external routes — least preferred.
        let own: Vec<(Ipv6Addr, u8, u32)> = self
            .ifaces
            .iter()
            .flat_map(|i| {
                i.prefixes
                    .iter()
                    .map(|(net, len)| (*net, *len, i.interface_id))
            })
            .collect();
        let internal = chosen.clone();
        let paths = ForwardingPaths {
            routes: &internal,
            own: &own,
            local: self.local.addrs(),
        };
        self.log_unusable_externals(paths);
        for r in spf::external_routes(&self.external_lsdb, &merged, paths, self.cfg.router_id) {
            chosen.entry(r.prefix).or_insert(r);
        }

        // Map each SPF-computed Interface ID (the ifindex) to its interface name,
        // so `to_route` can pin every link-local next hop to an outgoing device —
        // a v6 route with a fe80:: gateway and no RTA_OIF is rejected by netlink.
        let iface_name: std::collections::HashMap<u32, String> = self
            .ifaces
            .iter()
            .map(|i| (i.interface_id, i.name.clone()))
            .collect();
        // A directly attached prefix (a link this router sits on, or its own)
        // has no next hop and yields no route: the kernel's connected route
        // covers it, and the FIB refuses a route with neither a gateway nor an
        // interface — which used to keep every routing reload pending. It is
        // also left out of the announced set, so one that was reachable through
        // a neighbour before is withdrawn.
        let routes: Vec<_> = chosen
            .values()
            .filter_map(|r| {
                let route = r.to_route(|id| iface_name.get(&id).cloned());
                if route.is_none() {
                    debug!(prefix = %r.prefix, cost = r.cost, "OSPFv3 route has no installable next hop (directly attached or unresolved); not installed");
                }
                route
            })
            .collect();
        let new_prefixes: HashSet<Prefix> = routes.iter().map(|r| r.prefix).collect();
        for route in routes {
            let _ = self.updates.send(RouteUpdate::Announce(route)).await;
        }
        let gone: Vec<Prefix> = self.announced.difference(&new_prefixes).copied().collect();
        for prefix in gone {
            let _ = self
                .updates
                .send(RouteUpdate::Withdraw {
                    table: wren_core::RT_TABLE_MAIN,
                    prefix,
                    protocol: wren_core::Protocol::Ospf,
                    source: 0,
                })
                .await;
        }
        self.announced = new_prefixes;
    }

    /// A single database unioning every link's Link-LSAs, for the SPF next-hop
    /// resolution (each Link-LSA key is unique by Interface ID + Router ID).
    fn link_union(&self) -> Lsdb {
        let mut db = Lsdb::new();
        for iface in &self.ifaces {
            for lsa in iface.link_lsdb.iter() {
                db.install(lsa.clone());
            }
        }
        db
    }

    // --- Timers -----------------------------------------------------------

    async fn age_neighbors(&mut self, now: u64) {
        let dead_interval = self.cfg.dead_interval as u64;
        let mut changed = false;
        for idx in 0..self.ifaces.len() {
            let dead: Vec<Ipv4Addr> = self.ifaces[idx]
                .neighbors
                .iter()
                .filter(|(_, n)| now.saturating_sub(n.last_seen) >= dead_interval)
                .map(|(id, _)| *id)
                .collect();
            for id in dead {
                if let Some(mut n) = self.ifaces[idx].neighbors.remove(&id) {
                    n.fsm
                        .handle(NeighborEvent::InactivityTimer, NeighborContext::default());
                    info!(interface = %self.ifaces[idx].name, neighbor = %id, "OSPFv3 neighbour dead (inactivity)");
                    changed = true;
                }
                if self.run_interface_event(idx, InterfaceEvent::NeighborChange) {
                    self.reeval_adjacencies(idx).await;
                }
            }
        }
        if changed {
            self.reoriginate_and_flood().await;
            self.run_spf_and_announce().await;
        }
    }

    /// Keep the BFD (RFC 5880) registrations in step with the set of **Full**
    /// neighbours: register a session as a neighbour reaches Full, deregister it as
    /// the neighbour leaves Full or disappears. A no-op unless `[ospf3] bfd` is set.
    /// OSPFv3 neighbours are IPv6 link-local, so each session is keyed by the
    /// neighbour's address *and* the interface index (its BFD scope). The BFD engine
    /// reports a session going down on [`Self::bfd_notify`], which the run loop turns
    /// into [`Self::force_neighbor_down`].
    async fn reconcile_bfd(&mut self) {
        if !self.cfg.bfd {
            return;
        }
        let mut full: HashSet<(Ipv6Addr, u32)> = HashSet::new();
        for iface in &self.ifaces {
            for n in iface.neighbors.values() {
                if n.fsm.state == NeighborState::Full {
                    full.insert((n.addr, iface.ifindex));
                }
            }
        }
        let added: Vec<(Ipv6Addr, u32)> = full.difference(&self.bfd_registered).copied().collect();
        for (addr, scope) in added {
            let _ = self
                .bfd_register
                .send(crate::bfd::BfdCommand::Register {
                    peer: IpAddr::V6(addr),
                    scope_id: scope,
                    table: wren_core::RT_TABLE_MAIN,
                    path: crate::bfd_path::PathOptions::SINGLE_HOP,
                    consumer: crate::bfd::BfdConsumer::Ospf3,
                    notify: self.bfd_notify.clone(),
                    auth: None, // OSPFv3 uses the global [bfd] key
                })
                .await;
        }
        let removed: Vec<(Ipv6Addr, u32)> =
            self.bfd_registered.difference(&full).copied().collect();
        for (addr, scope) in removed {
            let _ = self
                .bfd_register
                .send(crate::bfd::BfdCommand::Deregister {
                    peer: IpAddr::V6(addr),
                    scope_id: scope,
                    table: wren_core::RT_TABLE_MAIN,
                    local: None,
                    consumer: crate::bfd::BfdConsumer::Ospf3,
                })
                .await;
        }
        self.bfd_registered = full;
    }

    /// Tear down the adjacency to the neighbour `down` (a BFD-reported path
    /// failure), mirroring [`Self::age_neighbors`]: remove the neighbour, drive its
    /// FSM down, re-run the interface's DR election and adjacency evaluation, and
    /// re-originate / re-run SPF. The BFD reconcile then drops the stale session.
    async fn force_neighbor_down(&mut self, down: crate::bfd_path::Target) {
        let mut changed = false;
        for idx in 0..self.ifaces.len() {
            let ifindex = self.ifaces[idx].ifindex;
            let id = self.ifaces[idx]
                .neighbors
                .iter()
                .find(|(_, n)| down.is_neighbour(n.addr.into(), ifindex))
                .map(|(id, _)| *id);
            let Some(id) = id else { continue };
            if let Some(mut n) = self.ifaces[idx].neighbors.remove(&id) {
                n.fsm
                    .handle(NeighborEvent::InactivityTimer, NeighborContext::default());
                info!(interface = %self.ifaces[idx].name, neighbor = %id, peer = %down.peer, "OSPFv3 neighbour down (BFD)");
                changed = true;
            }
            if self.run_interface_event(idx, InterfaceEvent::NeighborChange) {
                self.reeval_adjacencies(idx).await;
            }
        }
        if changed {
            self.reoriginate_and_flood().await;
            self.run_spf_and_announce().await;
        }
    }

    /// Resend the initial (I/M/MS) DD to any neighbour still in ExStart, so a lost
    /// or crossed init does not deadlock the negotiation.
    async fn retransmit_init_dds(&mut self) {
        for idx in 0..self.ifaces.len() {
            let mut due = Vec::new();
            for n in self.ifaces[idx].neighbors.values_mut() {
                if n.fsm.state == NeighborState::ExStart && n.dd_sent.is_due(INIT_DD_SPACING) {
                    n.dd_sent = LastSent::now();
                    due.push((n.addr, n.dd_seq));
                }
            }
            let iface = &self.ifaces[idx];
            for (addr, dd_sequence) in due {
                let dd = DatabaseDescription {
                    interface_mtu: iface.mtu.get(),
                    options: SELF_OPTIONS,
                    flags: DD_FLAG_INIT | DD_FLAG_MORE | DD_FLAG_MASTER,
                    dd_sequence,
                    lsa_headers: vec![],
                };
                let bytes = self.dd_bytes(iface, addr, dd);
                send(&iface.sock, addr, iface.ifindex, &bytes).await;
            }
        }
    }

    /// Retransmit everything a neighbour has not acknowledged (RFC 2328 §13.5,
    /// §10.8, §10.9): every LSA still on its link-state retransmission list, and —
    /// while it is still synchronising — its outstanding Link State Request list and,
    /// if we are the master of the exchange, our last Database Description. Each of them
    /// only if at least `interval` has passed since it was last sent: the answer to one
    /// that has just gone out is still to come. A matching LSAck empties the
    /// retransmission list and a received LSU empties the request list, so a converged,
    /// lossless adjacency retransmits nothing.
    async fn retransmit_pending(&mut self, interval: Duration) {
        for idx in 0..self.ifaces.len() {
            let nbr_ids: Vec<Ipv4Addr> = self.ifaces[idx].neighbors.keys().copied().collect();
            for nbr_id in nbr_ids {
                let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
                let state = n.fsm.state;
                if state < NeighborState::Exchange {
                    continue;
                }
                let resend_dd =
                    state == NeighborState::Exchange && n.master && n.dd_sent.is_due(interval);
                let resend_request = !n.request_list.is_empty() && n.request_sent.is_due(interval);
                let mut lsas = Vec::new();
                for (lsa, last_sent) in n.retransmit_list.values_mut() {
                    if last_sent.is_due(interval) {
                        *last_sent = LastSent::now();
                        lsas.push(lsa.clone());
                    }
                }
                let addr = n.addr;
                let iface = &self.ifaces[idx];
                let packets = self.update_packets(iface, lsas, addr);
                send_all(&iface.sock, addr, iface.ifindex, &packets).await;
                if resend_request {
                    self.send_lsr(idx, nbr_id).await;
                }
                if resend_dd {
                    self.resend_dd(idx, nbr_id).await;
                }
            }
        }
    }

    /// Notice a local address that came or went while we run, like the virtual address of
    /// a VRRP router. It decides whether an external with this forwarding address is used.
    fn follow_local_addresses(&mut self) {
        if !self.uses_forwarding {
            return;
        }
        self.local.refresh();
        if self.local.take_change() {
            self.schedule_spf();
        }
    }

    /// Notice an interface MTU that was changed while we run.
    fn refresh_mtus(&mut self) {
        for iface in &mut self.ifaces {
            iface.mtu.refresh(&*iface.sock, &iface.name, Family::V6);
        }
    }

    async fn fire_wait_timers(&mut self, now: u64) {
        for idx in 0..self.ifaces.len() {
            if let Some(deadline) = self.ifaces[idx].wait_deadline {
                if now >= deadline && self.ifaces[idx].fsm.state == InterfaceState::Waiting {
                    self.ifaces[idx].wait_deadline = None;
                    if self.run_interface_event(idx, InterfaceEvent::WaitTimer) {
                        self.reeval_adjacencies(idx).await;
                    }
                }
            }
        }
    }

    async fn send_hellos(&self) {
        for iface in &self.ifaces {
            self.send_hello(iface).await;
        }
    }

    async fn send_hello(&self, iface: &Iface) {
        let hello = Hello {
            interface_id: iface.interface_id,
            router_priority: iface.fsm.priority,
            options: SELF_OPTIONS,
            hello_interval: self.cfg.hello_interval,
            dead_interval: self.cfg.dead_interval,
            designated_router: iface.fsm.dr,
            backup_designated_router: iface.fsm.bdr,
            neighbors: iface
                .neighbors
                .values()
                .filter(|n| n.fsm.state >= NeighborState::Init)
                .map(|n| n.fsm.router_id)
                .collect(),
        };
        let bytes = self.encode(iface, Body::Hello(hello), ALL_SPF_ROUTERS);
        send(&iface.sock, ALL_SPF_ROUTERS, iface.ifindex, &bytes).await;
    }

    // --- Helpers ----------------------------------------------------------

    fn iface_index(&self, ifindex: u32) -> Option<usize> {
        self.ifaces.iter().position(|i| i.ifindex == ifindex)
    }

    /// Whether this router is an area border router: it has interfaces in several areas, and
    /// one of them is the backbone (RFC 3509 §2.1). Without the backbone it leads no traffic
    /// from one area to the other.
    fn is_abr(&self) -> bool {
        let loopbacks = self.loopbacks.iter().map(|lo| lo.area);
        let ifaces = self.ifaces.iter().map(|i| i.area);
        let areas: HashSet<Ipv4Addr> = ifaces.chain(loopbacks).collect();
        areas.len() > 1 && areas.contains(&BACKBONE)
    }

    fn alloc_dd_seq(&mut self) -> u32 {
        self.next_dd_seq = self.next_dd_seq.wrapping_add(1);
        self.next_dd_seq
    }

    /// A fresh 32-bit Link State ID for an originated summary/external LSA.
    fn alloc_lsid(&mut self) -> Ipv4Addr {
        let id = self.next_lsid;
        self.next_lsid = self.next_lsid.wrapping_add(1);
        Ipv4Addr::from(id)
    }

    fn alloc_summary_id(&mut self, area: Ipv4Addr, prefix: Prefix) -> Ipv4Addr {
        if let Some(id) = self.summary_ids.get(&(area, prefix)) {
            return *id;
        }
        let id = self.alloc_lsid();
        self.summary_ids.insert((area, prefix), id);
        id
    }

    fn alloc_external_id(&mut self, prefix: Prefix) -> Ipv4Addr {
        if let Some(id) = self.external_ids.get(&prefix) {
            return *id;
        }
        let id = self.alloc_lsid();
        self.external_ids.insert(prefix, id);
        id
    }

    /// The database that holds `ls_type` arriving on interface `idx`: the
    /// interface's link-local database for a Link-LSA, the AS-wide database for an
    /// AS-external LSA, otherwise the interface's area database.
    fn lsdb_for(&self, idx: usize, ls_type: LsType) -> &Lsdb {
        match ls_type.scope() {
            wren_ospfv3::lsa::Scope::LinkLocal => &self.ifaces[idx].link_lsdb,
            wren_ospfv3::lsa::Scope::As => &self.external_lsdb,
            _ => &self.areas[&self.ifaces[idx].area].lsdb,
        }
    }

    /// Whether the relevant database lacks an instance of `h` at least as recent.
    fn need_lsa(&self, idx: usize, h: &LsaHeader) -> bool {
        match self.lsdb_for(idx, h.ls_type).header(&h.key()) {
            None => true,
            Some(cur) => h.compare_recency(cur) == std::cmp::Ordering::Greater,
        }
    }

    /// Whether the neighbour's `h`, an LSA of ours, is much older than the one we hold with
    /// the same number and checksum, and so from before a restart.
    fn is_old_copy(&self, idx: usize, h: &LsaHeader) -> bool {
        let Some(held) = self.lsdb_for(idx, h.ls_type).header(&h.key()) else {
            return false;
        };
        (h.ls_seq, h.ls_checksum) == (held.ls_seq, held.ls_checksum)
            && h.ls_age < MAX_AGE
            && h.ls_age > held.ls_age.saturating_add(COPY_AGE_SLACK)
    }

    fn any_neighbor_exchanging(&self) -> bool {
        self.ifaces.iter().any(|i| {
            i.neighbors.values().any(|n| {
                matches!(
                    n.fsm.state,
                    NeighborState::Exchange | NeighborState::Loading
                )
            })
        })
    }

    /// Every LSA header to describe on an adjacency on interface `idx`: that link's
    /// Link-LSAs, the area's database, and the AS-wide external LSAs.
    fn db_headers(&self, idx: usize) -> Vec<LsaHeader> {
        let iface = &self.ifaces[idx];
        iface
            .link_lsdb
            .iter()
            .chain(self.areas[&iface.area].lsdb.iter())
            .chain(self.external_lsdb.iter())
            .map(|l| l.header)
            .collect()
    }

    /// The largest packet body that leaves `iface` without IP fragmentation.
    fn max_body(&self, iface: &Iface) -> usize {
        max_body_len(iface.mtu.get(), &self.cfg.auth)
    }

    /// `lsas` as Link State Updates that fit the MTU of `iface`.
    fn update_packets(&self, iface: &Iface, lsas: Vec<Lsa>, dst: Ipv6Addr) -> Vec<Vec<u8>> {
        LinkStateUpdate::split(lsas, self.max_body(iface))
            .into_iter()
            .map(|u| self.encode(iface, Body::LinkStateUpdate(u), dst))
            .collect()
    }

    /// Acknowledgments for `headers` that fit the MTU of `iface`.
    fn ack_packets(&self, iface: &Iface, headers: Vec<LsaHeader>, dst: Ipv6Addr) -> Vec<Vec<u8>> {
        LinkStateAck::split(headers, self.max_body(iface))
            .into_iter()
            .map(|a| self.encode(iface, Body::LinkStateAck(a), dst))
            .collect()
    }

    fn dd_bytes(&self, iface: &Iface, dst: Ipv6Addr, dd: DatabaseDescription) -> Vec<u8> {
        self.encode(iface, Body::DatabaseDescription(dd), dst)
    }

    /// Encode a packet from `iface` with its link-local source and the given IPv6
    /// destination (multicast for Hellos/floods to the group, the neighbour's
    /// link-local for unicast) — the destination feeds the pseudo-header checksum.
    /// With authentication configured, the AT-bit is set on Hello / Database
    /// Description packets (RFC 7166 §2.1) and an Authentication Trailer is
    /// appended to every packet.
    fn encode(&self, iface: &Iface, mut body: Body, dst: Ipv6Addr) -> Vec<u8> {
        if !matches!(self.cfg.auth, Auth::None) {
            match &mut body {
                Body::Hello(h) => h.options |= OPTION_AT_BIT,
                Body::DatabaseDescription(d) => d.options |= OPTION_AT_BIT,
                _ => {}
            }
        }
        let header = Header {
            router_id: self.cfg.router_id,
            area_id: iface.area,
            instance_id: self.cfg.instance_id,
        };
        Packet { header, body }.encode_auth(iface.link_local, dst, &self.send_auth())
    }

    /// The authentication to stamp on an outgoing packet: the configured one with the
    /// next cryptographic sequence number.
    fn send_auth(&self) -> Auth {
        match &self.cfg.auth {
            Auth::Hmac { sa_id, key, .. } => Auth::Hmac {
                sa_id: *sa_id,
                key: key.clone(),
                seq: self
                    .seq_store
                    .next(&self.crypto_seq, self.crypto_seq_base, u64::MAX),
            },
            Auth::None => Auth::None,
        }
    }
}

/// The 2-Way-or-better neighbours as election candidates (§9.4).
fn candidates(iface: &Iface) -> Vec<Candidate> {
    iface
        .neighbors
        .values()
        .filter(|n| n.fsm.is_bidirectional())
        .map(Ospf3Neighbor::candidate)
        .collect()
}

/// An OSPFv3 wire prefix from a [`wren_core::Prefix`], or `None` for an IPv4 one.
fn to_v3_prefix(prefix: Prefix) -> Option<V3Prefix> {
    match prefix.addr() {
        IpAddr::V6(a) => Some(V3Prefix::from_ipv6(a, prefix.len(), 0)),
        IpAddr::V4(_) => None,
    }
}

/// Send `bytes` to `dst` out `ifindex` (link-local needs the scope), warning on
/// error.
#[cfg(not(test))]
async fn send(sock: &UdpSocket, dst: Ipv6Addr, ifindex: u32, bytes: &[u8]) {
    let target = std::net::SocketAddrV6::new(dst, 0, 0, ifindex);
    if let Err(e) = sock.send_to(bytes, SocketAddr::V6(target)).await {
        warn!(%dst, error = %e, "sending OSPFv3 packet");
    }
}

/// In the tests the packets are kept for them to deliver.
#[cfg(test)]
async fn send(_: &UdpSocket, _: Ipv6Addr, _: u32, bytes: &[u8]) {
    exchange_tests::SENT.with_borrow_mut(|sent| sent.push(bytes.to_vec()));
}

/// [`send`] each of `packets` to `dst`.
async fn send_all(sock: &UdpSocket, dst: Ipv6Addr, ifindex: u32, packets: &[Vec<u8>]) {
    for bytes in packets {
        send(sock, dst, ifindex, bytes).await;
    }
}

/// Spawn a task reading raw OSPFv3 datagrams from one interface into `pkt_tx`.
fn spawn_receiver(
    sock: Arc<UdpSocket>,
    ifindex: u32,
    pkt_tx: mpsc::Sender<RawPacket>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; RECV_BUF];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, SocketAddr::V6(src))) => {
                    let pkt = RawPacket {
                        ifindex,
                        src: *src.ip(),
                        data: buf[..n].to_vec(),
                    };
                    if pkt_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
                Ok((_, SocketAddr::V4(_))) => {} // an AF_INET6 socket; shouldn't happen
                Err(e) => {
                    warn!(ifindex, error = %e, "OSPFv3 receive failed");
                    break;
                }
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Socket + interface-address setup (libc, like the RIPng runner).
// ---------------------------------------------------------------------------

fn open_ospf3_socket(ifname: &str) -> Result<(u32, std::net::UdpSocket)> {
    let cname = std::ffi::CString::new(ifname).context("interface name has an interior NUL")?;
    // SAFETY: `cname` is a valid NUL-terminated string for the call's duration.
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        anyhow::bail!("interface {ifname:?} not found");
    }

    // SAFETY: a raw socket; the fd is taken into ownership immediately below.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            IP_PROTOCOL as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .context("socket(AF_INET6, SOCK_RAW, 89) — needs CAP_NET_RAW");
    }
    // SAFETY: `fd` was just returned by socket() and is owned by nobody else.
    let sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };

    // SAFETY: `ifname` bytes + length describe a valid optval buffer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            ifname.as_ptr() as *const c_void,
            ifname.len() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SO_BINDTODEVICE {ifname:?}"));
    }

    join_group(fd, ALL_SPF_ROUTERS, ifindex).context("IPV6_ADD_MEMBERSHIP ff02::5")?;
    join_group(fd, ALL_D_ROUTERS, ifindex).context("IPV6_ADD_MEMBERSHIP ff02::6")?;
    setsockopt_int(
        fd,
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_IF,
        ifindex as i32,
    )?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)?;
    // OSPF packets are single-hop: hop limit 1 on multicast and unicast alike.
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 1)?;
    setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 1)?;

    Ok((ifindex, sock))
}

fn join_group(fd: i32, group: Ipv6Addr, ifindex: u32) -> Result<()> {
    // SAFETY: ipv6_mreq is plain POD; we set the group and interface index.
    let mut mreq: libc::ipv6_mreq = unsafe { mem::zeroed() };
    mreq.ipv6mr_multiaddr.s6_addr = group.octets();
    mreq.ipv6mr_interface = ifindex;
    setsockopt_struct(fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &mreq)
}

fn v6(addr: IpAddr) -> Option<Ipv6Addr> {
    match addr {
        IpAddr::V6(addr) => Some(addr),
        IpAddr::V4(_) => None,
    }
}

/// The link-local ones among the addresses of an interface.
fn link_locals(addrs: &[connected::IfaceAddr]) -> impl Iterator<Item = Ipv6Addr> + '_ {
    let link_local = addrs.iter().filter(|a| a.is_link_local());
    link_local.filter_map(|a| v6(a.addr))
}

/// The other IPv6 networks of an interface with these addresses, each once. On a loopback
/// these are its addresses, with length 128.
fn global_networks(addrs: &[connected::IfaceAddr]) -> Vec<(Ipv6Addr, u8)> {
    let networks = connected::networks(addrs).into_iter();
    networks
        .filter_map(|net| Some((v6(net.addr())?, net.len())))
        .collect()
}

/// The addresses of a loopback that OSPFv3 advertises.
fn loopback_addrs(addrs: &[connected::IfaceAddr]) -> Vec<Ipv6Addr> {
    let networks = global_networks(addrs).into_iter();
    networks.map(|(addr, _)| addr).collect()
}

/// What makes two Database Descriptions in a row duplicates (RFC 2328 §10.6): the
/// same I, M and MS bits, Options and DD sequence number.
type DdIdentity = (u8, u32, u32);

fn dd_identity(dd: &DatabaseDescription) -> DdIdentity {
    let flags = dd.flags & (DD_FLAG_INIT | DD_FLAG_MORE | DD_FLAG_MASTER);
    (flags, dd.options, dd.dd_sequence)
}

/// Remove from a neighbour's retransmission list every LSA the acknowledged
/// headers confirm (RFC 2328 §13.7, applied by RFC 5340). An entry is cleared only
/// when the ack is for the same or a newer instance than the one we hold pending,
/// so an ack for a stale instance leaves the newer copy on the list.
/// The withdrawal of an LSA is newer than the live one with the same number (§13.1).
fn clear_acked_lsas(retransmit_list: &mut HashMap<LsaKey, (Lsa, LastSent)>, acked: &[LsaHeader]) {
    for hdr in acked {
        let key = (hdr.ls_type, hdr.link_state_id, hdr.advertising_router);
        if let Some((pending, _)) = retransmit_list.get(&key) {
            if hdr.compare_recency(&pending.header).is_ge() {
                retransmit_list.remove(&key);
            }
        }
    }
}

/// Whether we can have LSAs of this type in an area at one time and not at another, so that a
/// neighbour can hold one that we no longer originate.
fn can_be_leftover(ls_type: LsType) -> bool {
    matches!(
        ls_type,
        LsType::Network
            | LsType::IntraAreaPrefix
            | LsType::InterAreaPrefix
            | LsType::InterAreaRouter
    )
}

/// Install `lsa`, an instance of an LSA of ours, at MaxAge and return it to be flooded.
fn withdraw(db: &mut Lsdb, mut lsa: Lsa) -> Lsa {
    lsa.header.ls_age = MAX_AGE;
    db.install(lsa.clone());
    lsa
}

fn shutdown_lsas<'a>(router_id: Ipv4Addr, lsas: impl Iterator<Item = &'a Lsa>) -> Vec<Lsa> {
    lsas.filter(|lsa| lsa.header.advertising_router == router_id && lsa.header.ls_age < MAX_AGE)
        .map(|lsa| {
            let mut withdrawn = lsa.clone();
            withdrawn.header.ls_age = MAX_AGE;
            withdrawn
        })
        .collect()
}

/// Apply one redistribution message to the external set; whether it changed.
/// OSPFv3 carries IPv6 only, so an IPv4 announcement is ignored, and a withdraw
/// for a prefix this router does not redistribute is a no-op (the router sends
/// one for every best-path change a target does not redistribute).
fn fold_redistribution(set: &mut Vec<RedistRoute>, r: Redistribution, metric: u32) -> bool {
    match r {
        Redistribution::Announce(route) => {
            if route.prefix.is_ipv4() {
                return false;
            }
            match set.iter_mut().find(|e| e.prefix == route.prefix) {
                Some(e) if e.metric == metric => false,
                Some(e) => {
                    e.metric = metric;
                    true
                }
                None => {
                    set.push(RedistRoute {
                        prefix: route.prefix,
                        metric,
                    });
                    true
                }
            }
        }
        Redistribution::Withdraw(prefix) => {
            let before = set.len();
            set.retain(|e| e.prefix != prefix);
            set.len() != before
        }
    }
}

/// The external LSAs originated before that are no longer wanted.
fn retired_externals(before: &HashSet<LsaKey>, want: &HashSet<LsaKey>) -> Vec<LsaKey> {
    before.difference(want).copied().collect()
}

fn retired_self_external(router_id: Ipv4Addr, originated: bool, lsa: &Lsa) -> Option<Lsa> {
    if originated
        || lsa.header.advertising_router != router_id
        || lsa.header.ls_type != LsType::AsExternal
    {
        return None;
    }
    let mut retired = lsa.clone();
    retired.header.ls_age = MAX_AGE;
    Some(retired)
}

// Shared with the OSPFv2 runner on purpose: the same tests against its own types.
#[cfg(test)]
#[allow(clippy::duplicate_mod)]
#[path = "ospf_exchange_tests.rs"]
mod exchange_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn v6_static(prefix: &str) -> wren_core::Route {
        wren_core::Route::new(
            prefix.parse().unwrap(),
            wren_core::Protocol::Static,
            vec![wren_core::NextHop::via("2001:db8::9".parse().unwrap())],
            0,
        )
    }

    /// The external set follows the router's feed: a static removed by a reload
    /// leaves it, one added joins it at the configured metric, and what OSPFv3
    /// cannot carry or never redistributed changes nothing.
    #[test]
    fn redistribution_feed_adds_and_withdraws_externals() {
        let mut set = vec![RedistRoute {
            prefix: "2001:db8:11::/64".parse().unwrap(),
            metric: 20,
        }];
        let withdraw = |p: &str| Redistribution::Withdraw(p.parse().unwrap());
        assert!(fold_redistribution(
            &mut set,
            withdraw("2001:db8:11::/64"),
            20
        ));
        assert!(set.is_empty());
        assert!(!fold_redistribution(
            &mut set,
            withdraw("2001:db8:11::/64"),
            20
        ));
        let announce = Redistribution::Announce(v6_static("2001:db8:11::/64"));
        assert!(fold_redistribution(&mut set, announce.clone(), 20));
        assert!(!fold_redistribution(&mut set, announce.clone(), 20));
        assert!(fold_redistribution(&mut set, announce, 30));
        assert_eq!(set.len(), 1);
        assert_eq!(set[0].metric, 30);
        let v4 = Redistribution::Announce(wren_core::Route::new(
            "198.51.100.0/24".parse().unwrap(),
            wren_core::Protocol::Static,
            vec![wren_core::NextHop::via("192.0.2.1".parse().unwrap())],
            0,
        ));
        assert!(!fold_redistribution(&mut set, v4, 20));
        assert_eq!(set.len(), 1);
    }

    /// As in OSPFv2: the forwarding address of an external is a virtual address that moves
    /// to us and away, on the shared network or on an interface without OSPF.
    /// "test0" does not exist, so it counts as deleted.
    #[tokio::test]
    async fn a_deleted_interface_leaves_the_router_lsa_and_is_waited_for() {
        let mut speaker = speaker(HIGH, LOW, 1500, 0).await;
        let iface = &mut speaker.ifaces[0];
        iface.neighbors.get_mut(&LOW).unwrap().fsm.state = NeighborState::Full;
        iface.fsm.handle(InterfaceEvent::InterfaceUp, &[]);
        speaker.reoriginate_and_flood().await;
        let links = |speaker: &Ospf| {
            let lsdb = &speaker.areas[&BACKBONE].lsdb;
            let lsa = lsdb.iter().find(|l| l.header.ls_type == LsType::Router);
            match &lsa.unwrap().body {
                LsaBody::Router(r) => r.links.len(),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(links(&speaker), 1);

        let (pkt_tx, _pkt_rx) = mpsc::channel(1);
        speaker.follow_interfaces(&pkt_tx, 5).await;
        assert!(speaker.ifaces.is_empty() && !speaker.waiting.is_empty());
        assert_eq!(links(&speaker), 0);
        // Its neighbours may still tell us something once it is there.
        let dead = u64::from(speaker.cfg.dead_interval);
        assert_eq!(speaker.routes_known_since(5), None);
        assert_eq!(speaker.routes_known_since(dead + 3), Some(dead));
    }

    #[tokio::test]
    async fn the_summaries_go_with_the_last_interface_of_the_other_area() {
        const OTHER: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);
        let mut speaker = speaker(HIGH, LOW, 1500, 0).await;
        attach(&mut speaker, OTHER, 2);
        speaker.reoriginate_and_flood().await;
        let ages = |speaker: &Ospf| -> Vec<u16> {
            let lsas = speaker.areas[&BACKBONE].lsdb.iter();
            let summaries = lsas.filter(|l| l.header.ls_type == LsType::InterAreaPrefix);
            summaries.map(|l| l.header.ls_age).collect()
        };
        assert_eq!(ages(&speaker), [0]);

        speaker.ifaces.pop();
        assert!(!speaker.is_abr());
        speaker.reoriginate_and_flood().await;
        assert_eq!(ages(&speaker), [MAX_AGE]);
    }

    #[tokio::test]
    async fn an_interface_follows_its_prefixes_and_goes_with_its_link_local_address() {
        let on = |addr: &str| connected::IfaceAddr {
            addr: addr.parse().unwrap(),
            len: 64,
            other_end: None,
            loopback: false,
        };
        let mut speaker = speaker(HIGH, LOW, 1500, 0).await;
        let iface = &mut speaker.ifaces[0];
        iface.link_local = "fe80::1".parse().unwrap();
        iface.prefixes = vec![("2001:db8:1::".parse().unwrap(), 64)];
        // Another link-local address in front changes nothing.
        let same = [on("fe80::2"), on("fe80::1"), on("2001:db8:1::1")];
        let mut changed = false;
        assert!(iface.follow_addresses(&same, &mut changed) && !changed);
        let other = [on("fe80::1"), on("2001:db8:2::1")];
        assert!(iface.follow_addresses(&other, &mut changed) && changed);
        assert_eq!(iface.prefixes, [("2001:db8:2::".parse().unwrap(), 64)]);
        assert!(!iface.follow_addresses(&other[1..], &mut changed));
    }

    #[tokio::test]
    async fn a_forwarding_address_that_moves_to_us_and_away_is_followed() {
        const LOW: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
        const HIGH: Ipv4Addr = Ipv4Addr::new(2, 2, 2, 2);
        let ip = |a: &str| a.parse::<Ipv6Addr>().unwrap();
        let neighbour = ip("fe80::2");
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        speaker.ifaces[0].prefixes = vec![(ip("2001:db8:1::"), 64)];
        let high = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        high.fsm.state = NeighborState::Full;
        let lsa = |ls_type, router, body| {
            let mut lsa = router_lsa([0, 0, 0, 1], router, 1);
            lsa.header.ls_type = ls_type;
            lsa.body = body;
            lsa
        };
        let mut area = Area::new();
        for (router, peer, network) in [
            (LOW, HIGH, "2001:db8:1::/64"),
            (HIGH, LOW, "2001:db8:2::/64"),
        ] {
            let mut own = router_lsa([0; 4], router.octets(), 1);
            let LsaBody::Router(body) = &mut own.body else {
                unreachable!()
            };
            body.flags = RTR_FLAG_E;
            body.links = vec![RouterLink {
                link_type: RouterLinkType::PointToPoint,
                metric: 10,
                interface_id: 1,
                neighbor_interface_id: 1,
                neighbor_router_id: peer,
            }];
            area.lsdb.install(own);
            let prefixes = IntraAreaPrefixLsa {
                referenced_ls_type: LsType::Router.as_u16(),
                referenced_link_state_id: Ipv4Addr::UNSPECIFIED,
                referenced_advertising_router: router,
                prefixes: vec![IntraPrefix {
                    metric: 10,
                    prefix: to_v3_prefix(network.parse().unwrap()).unwrap(),
                }],
            };
            area.lsdb.install(lsa(
                LsType::IntraAreaPrefix,
                router.octets(),
                LsaBody::IntraAreaPrefix(prefixes),
            ));
        }
        speaker.areas = BTreeMap::from([(BACKBONE, area)]);
        let link = LinkLsa {
            router_priority: 1,
            options: OPT_V6 | OPT_R,
            link_local_address: neighbour,
            prefixes: Vec::new(),
        };
        speaker.ifaces[0]
            .link_lsdb
            .install(lsa(LsType::Link, HIGH.octets(), LsaBody::Link(link)));

        for (address, elsewhere) in [
            ("2001:db8:1::9", ip("2001:db8:1::9")),
            ("2001:db8:2::9", neighbour),
        ] {
            let external = AsExternalLsa {
                external_type2: true,
                metric: 20,
                prefix: to_v3_prefix("2001:db8:aa::/64".parse().unwrap()).unwrap(),
                forwarding_address: Some(ip(address)),
                route_tag: None,
                referenced_ls_type: 0,
                referenced_link_state_id: None,
            };
            speaker.external_lsdb = Lsdb::new();
            speaker.external_lsdb.install(lsa(
                LsType::AsExternal,
                HIGH.octets(),
                LsaBody::AsExternal(external),
            ));
            for (local, expected) in [
                (vec!["2001:db8:1::1"], Some(IpAddr::V6(elsewhere))),
                (vec!["2001:db8:1::1", address], None),
                (vec!["2001:db8:1::1"], Some(IpAddr::V6(elsewhere))),
            ] {
                speaker.local = LocalAddrs::fixed(&local, &["test0"]);
                let (tx, mut rx) = mpsc::channel(100);
                speaker.updates = tx;
                speaker.run_spf_and_announce().await;
                let mut gateway = None;
                while let Ok(update) = rx.try_recv() {
                    if let RouteUpdate::Announce(route) = update {
                        if route.prefix.to_string() == "2001:db8:aa::/64" {
                            gateway = route.nexthops[0].gateway;
                        }
                    }
                }
                assert_eq!(gateway, expected, "{address} with {local:?}");
            }
        }
    }

    #[test]
    fn externals_no_longer_wanted_are_retired() {
        let key = |id: [u8; 4]| router_lsa(id, [1; 4], 1).key();
        let before = HashSet::from([key([1; 4]), key([2; 4])]);
        let want = HashSet::from([key([2; 4])]);
        assert_eq!(retired_externals(&before, &want), vec![key([1; 4])]);
        assert!(retired_externals(&want, &want).is_empty());
    }

    #[test]
    fn only_retired_self_externals_are_purged_after_restart() {
        let mut lsa = router_lsa([0; 4], [1; 4], 9);
        lsa.header.ls_type = LsType::AsExternal;
        lsa.body = LsaBody::AsExternal(AsExternalLsa {
            external_type2: true,
            metric: 20,
            prefix: to_v3_prefix("2001:db8:9::/64".parse().unwrap()).unwrap(),
            forwarding_address: None,
            route_tag: None,
            referenced_ls_type: 0,
            referenced_link_state_id: None,
        });
        let lsa = Lsa::decode(&lsa.encode()).unwrap().0;
        let own_id = lsa.header.advertising_router;
        let retired = retired_self_external(own_id, false, &lsa).unwrap();
        assert_eq!(retired.header.ls_age, MAX_AGE);
        assert_eq!(retired.header.ls_seq, lsa.header.ls_seq);
        assert_eq!(retired.body, lsa.body);
        assert!(retired_self_external(own_id, true, &lsa).is_none());
        assert!(retired_self_external(Ipv4Addr::new(2, 2, 2, 2), false, &lsa).is_none());
        assert!(retired_self_external(own_id, false, &router_lsa([0; 4], [1; 4], 9)).is_none());
    }

    #[test]
    fn shutdown_premature_aging_preserves_instance_and_foreign_lsas() {
        let own = router_lsa([1, 1, 1, 1], [1, 1, 1, 1], 9);
        let foreign = router_lsa([2, 2, 2, 2], [2, 2, 2, 2], 12);
        let mut expired = own.clone();
        expired.header.ls_age = MAX_AGE;
        let lsas = [own.clone(), foreign.clone(), expired];
        let withdrawn = shutdown_lsas(own.header.advertising_router, lsas.iter());
        assert_eq!(withdrawn.len(), 1);
        assert_eq!(withdrawn[0].header.ls_age, MAX_AGE);
        assert_eq!(withdrawn[0].header.ls_seq, own.header.ls_seq);
        assert_eq!(withdrawn[0].key(), own.key());
        assert_eq!(withdrawn[0].body, own.body);
        assert_eq!(lsas[0].header.ls_age, 0);
        assert_eq!(lsas[1], foreign);
    }

    pub(super) fn router_lsa(id: [u8; 4], adv: [u8; 4], seq: i32) -> Lsa {
        Lsa {
            header: LsaHeader {
                ls_age: 0,
                ls_type: LsType::Router,
                link_state_id: Ipv4Addr::from(id),
                advertising_router: Ipv4Addr::from(adv),
                ls_seq: seq,
                ls_checksum: 0,
                length: 0,
            },
            body: LsaBody::Router(RouterLsa {
                flags: 0,
                options: 0,
                links: vec![],
            }),
        }
    }

    #[test]
    fn lsack_clears_matching_instance_but_keeps_stale_ack() {
        let a = router_lsa([1, 1, 1, 1], [1, 1, 1, 1], 5);
        let b = router_lsa([2, 2, 2, 2], [2, 2, 2, 2], 9);
        let mut rxmt = HashMap::new();
        rxmt.insert(a.key(), (a.clone(), LastSent::now()));
        rxmt.insert(b.key(), (b.clone(), LastSent::now()));

        let ack_a = a.header;
        let mut stale_b = b.header;
        stale_b.ls_seq = 3; // older than the pending seq 9
        clear_acked_lsas(&mut rxmt, &[ack_a, stale_b]);
        assert!(!rxmt.contains_key(&a.key()));
        assert!(rxmt.contains_key(&b.key()));

        clear_acked_lsas(&mut rxmt, &[b.header]);
        assert!(rxmt.is_empty());
    }

    /// A router may let a Hello overtake its other packets, so RFC 7166 §4.1 keeps
    /// one number per neighbour and packet type.
    #[tokio::test]
    async fn a_hello_that_overtakes_another_packet_does_not_make_it_a_replay() {
        let mut low = speaker(LOW, HIGH, 1500, 0).await;
        authenticate(&mut low);
        let packet = |body, seq| {
            let header = Header {
                router_id: HIGH,
                area_id: BACKBONE,
                instance_id: 0,
            };
            let auth = Auth::Hmac {
                sa_id: 1,
                key: b"secret".to_vec(),
                seq,
            };
            let src = Ipv6Addr::LOCALHOST;
            raw(&Packet { header, body }.encode_auth(src, ALL_SPF_ROUTERS, &auth))
        };
        let hello = Hello {
            interface_id: 1,
            router_priority: 1,
            options: SELF_OPTIONS | OPTION_AT_BIT,
            hello_interval: 10,
            dead_interval: 40,
            designated_router: Ipv4Addr::UNSPECIFIED,
            backup_designated_router: Ipv4Addr::UNSPECIFIED,
            neighbors: vec![LOW],
        };
        let mut dd = init_dd(1500, 7);
        dd.options |= OPTION_AT_BIT;
        low.handle_packet(&packet(Body::Hello(hello), 9), 10, false)
            .await;
        low.handle_packet(&packet(Body::DatabaseDescription(dd), 8), 10, false)
            .await;
        assert_eq!(neighbor(&low).fsm.state, NeighborState::Exchange);
    }

    #[test]
    fn to_v3_prefix_rejects_ipv4() {
        let v6: Prefix = "2001:db8::/32".parse().unwrap();
        assert!(to_v3_prefix(v6).is_some());
        let v4: Prefix = "10.0.0.0/8".parse().unwrap();
        assert!(to_v3_prefix(v4).is_none());
    }

    /// The slave (lower Router ID) and the master of the database exchanges below.
    pub(super) const LOW: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    pub(super) const HIGH: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// A speaker with `lsas` LSAs and one neighbour, `peer`, in ExStart, on an
    /// interface with MTU `mtu`. What it sends goes nowhere; the tests carry the
    /// Database Descriptions over themselves.
    pub(super) async fn speaker(router_id: Ipv4Addr, peer: Ipv4Addr, mtu: u16, lsas: u32) -> Ospf {
        let cfg = Ospf3Config {
            router_id,
            iface_type: InterfaceType::PointToPoint,
            priority: 1,
            cost: 10,
            hello_interval: 10,
            dead_interval: 40,
            instance_id: 0,
            interfaces: Vec::new(),
            redistribute: Vec::new(),
            redistribute_metric: 20,
            bfd: false,
            auth: Auth::None,
            auth_replay_protection: true,
            mtu_ignore: false,
        };
        let sock = UdpSocket::bind("[::1]:0").await.unwrap();
        let mut neighbor = Ospf3Neighbor::new(peer, Ipv6Addr::LOCALHOST, 0);
        neighbor.fsm.state = NeighborState::ExStart;
        let iface = Iface {
            name: "test0".into(),
            ifindex: 1,
            interface_id: 1,
            link_local: Ipv6Addr::LOCALHOST,
            prefixes: Vec::new(),
            area: BACKBONE,
            sock: Arc::new(sock),
            receiver: Receiver::none(),
            mtu: LinkMtu::fixed(mtu),
            fsm: Interface::new(router_id, 1, InterfaceType::PointToPoint),
            neighbors: HashMap::from([(peer, neighbor)]),
            wait_deadline: None,
            link_lsdb: Lsdb::new(),
        };
        let mut area = Area::new();
        for i in 0..lsas {
            let id = (u32::from(router_id) << 16 | i).to_be_bytes();
            area.lsdb.install(router_lsa(id, id, 1));
        }
        Ospf {
            cfg,
            ifaces: vec![iface],
            loopbacks: Vec::new(),
            waiting: Waiting::new("OSPFv3"),
            areas: BTreeMap::from([(BACKBONE, area)]),
            external_lsdb: Lsdb::new(),
            originated_externals: HashSet::new(),
            lsa_seqs: HashMap::new(),
            lsa_installed_at: HashMap::new(),
            summary_ids: HashMap::new(),
            external_ids: HashMap::new(),
            next_lsid: 1,
            next_dd_seq: 0,
            spf_due: None,
            last_spf: None,
            announced: HashSet::new(),
            updates: mpsc::channel(1).0,
            bfd_register: mpsc::channel(1).0,
            bfd_notify: mpsc::channel(1).0,
            bfd_registered: HashSet::new(),
            crypto_seq: AtomicU64::new(0),
            crypto_seq_base: 0,
            seq_store: SeqStore::default(),
            local: LocalAddrs::fixed(&[], &["test0", "test1"]),
            uses_forwarding: false,
            routes_known_at: None,
        }
    }

    /// Have `speaker` authenticate with a sequence number.
    pub(super) fn authenticate(speaker: &mut Ospf) {
        speaker.cfg.auth = Auth::Hmac {
            sa_id: 1,
            key: b"secret".to_vec(),
            seq: 0,
        };
    }

    /// The cryptographic sequence number of an encoded packet.
    pub(super) fn number(packet: &[u8]) -> Option<u64> {
        Packet::crypto_seq(packet)
    }

    /// A route to redistribute.
    pub(super) fn external_route() -> wren_core::Route {
        v6_static("2001:db8:11::/64")
    }

    /// A packet as the receiver task hands it over.
    pub(super) fn raw(packet: &[u8]) -> RawPacket {
        RawPacket {
            ifindex: 1,
            src: Ipv6Addr::LOCALHOST,
            data: packet.to_vec(),
        }
    }

    /// The databases of a speaker with one interface.
    /// Give `speaker` another interface, on the network `net` in `area`.
    pub(super) fn attach(speaker: &mut Ospf, area: Ipv4Addr, net: u8) {
        let id = speaker.ifaces.len() as u32 + 1;
        let network = Ipv6Addr::new(0x2001, 0xdb8, net.into(), 0, 0, 0, 0, 0);
        speaker.ifaces.push(Iface {
            name: "test1".into(),
            ifindex: id,
            interface_id: id,
            link_local: Ipv6Addr::LOCALHOST,
            prefixes: vec![(network, 64)],
            area,
            sock: speaker.ifaces[0].sock.clone(),
            receiver: Receiver::none(),
            mtu: LinkMtu::fixed(1500),
            fsm: Interface::new(speaker.cfg.router_id, 1, InterfaceType::PointToPoint),
            neighbors: HashMap::new(),
            wait_deadline: None,
            link_lsdb: Lsdb::new(),
        });
        speaker.areas.entry(area).or_insert_with(Area::new);
    }

    /// Two interfaces of ours on the same link, and a neighbour that tells each what the
    /// other one sent: the Link-LSA of the other one is no old copy to be superseded.
    #[tokio::test]
    async fn the_link_lsa_of_our_other_interface_is_left_alone() {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        speaker.ifaces[0]
            .neighbors
            .get_mut(&HIGH)
            .unwrap()
            .fsm
            .state = NeighborState::Full;
        attach(&mut speaker, BACKBONE, 1);
        speaker.reoriginate_and_flood().await;
        let own = |s: &Ospf, i: usize| s.ifaces[i].link_lsdb.iter().next().unwrap().clone();
        let (first, second) = (own(&speaker, 0), own(&speaker, 1));
        assert_ne!(first.key(), second.key());
        for now in [10, 20] {
            let lsas = vec![own(&speaker, 1)];
            speaker
                .handle_lsu(0, HIGH, LinkStateUpdate { lsas }, now)
                .await;
            assert_eq!(own(&speaker, 1), second);
            assert_eq!(speaker.ifaces[0].link_lsdb.iter().count(), 1);
        }

        // One from before a restart, with the number of an interface that is gone or of this
        // one, still is.
        let mut old = first.clone();
        old.header.ls_seq += 5;
        old.stamp();
        let update = LinkStateUpdate {
            lsas: vec![old.clone()],
        };
        speaker.handle_lsu(0, HIGH, update, 30).await;
        assert_eq!(own(&speaker, 0).header.ls_seq, old.header.ls_seq + 2);
    }

    /// The network that `attach` gives an interface.
    pub(super) fn attached(net: u8) -> Prefix {
        let network = Ipv6Addr::new(0x2001, 0xdb8, net.into(), 0, 0, 0, 0, 0);
        Prefix::new(network.into(), 64).unwrap()
    }

    /// The network that a summary is for, and its cost.
    pub(super) fn summary_network(lsa: &Lsa) -> Option<(Prefix, u32)> {
        let LsaBody::InterAreaPrefix(body) = &lsa.body else {
            return None;
        };
        let network = Prefix::new(body.prefix.ipv6().into(), body.prefix.length).unwrap();
        Some((network, body.metric))
    }

    pub(super) fn set_metric(lsa: &mut Lsa, metric: u32) {
        let LsaBody::InterAreaPrefix(body) = &mut lsa.body else {
            unreachable!()
        };
        body.metric = metric;
    }

    /// The AS boundary router that an LSA describes, and its cost.
    pub(super) fn summary_asbr(lsa: &Lsa) -> Option<(Ipv4Addr, u32)> {
        match &lsa.body {
            LsaBody::InterAreaRouter(body) => Some((body.destination_router_id, body.metric)),
            _ => None,
        }
    }

    pub(super) fn asbr_summary_of(abr: Ipv4Addr, asbr: Ipv4Addr, metric: u32) -> Lsa {
        let mut lsa = router_lsa(asbr.octets(), abr.octets(), 1);
        lsa.header.ls_type = LsType::InterAreaRouter;
        lsa.body = LsaBody::InterAreaRouter(InterAreaRouterLsa {
            options: SELF_OPTIONS,
            metric,
            destination_router_id: asbr,
        });
        lsa
    }

    pub(super) fn external_route_of(asbr: Ipv4Addr) -> (Prefix, Lsa) {
        let network: Prefix = "2001:db8:203::/64".parse().unwrap();
        let mut lsa = router_lsa([0, 0, 0, 1], asbr.octets(), 1);
        lsa.header.ls_type = LsType::AsExternal;
        lsa.body = LsaBody::AsExternal(AsExternalLsa {
            external_type2: true,
            metric: 20,
            prefix: to_v3_prefix(network).unwrap(),
            forwarding_address: None,
            route_tag: None,
            referenced_ls_type: 0,
            referenced_link_state_id: None,
        });
        lsa.stamp();
        (network, lsa)
    }

    /// The Link-LSA of `peer`, which the next hop comes from. The interface ID of a peer
    /// that sent no Hello is 0.
    pub(super) fn learn_link_lsa(speaker: &mut Ospf, peer: Ipv4Addr) {
        let mut lsa = router_lsa([0, 0, 0, 0], peer.octets(), 1);
        lsa.header.ls_type = LsType::Link;
        lsa.body = LsaBody::Link(LinkLsa {
            router_priority: 1,
            options: SELF_OPTIONS,
            link_local_address: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
            prefixes: Vec::new(),
        });
        speaker.ifaces[0].link_lsdb.install(lsa);
    }

    /// The neighbour's end of the link `n` below.
    pub(super) fn far_end(n: u8) -> IpAddr {
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, n.into()).into()
    }

    /// A speaker with the interfaces 8 and 9 to the same router, `HIGH`.
    pub(super) async fn two_links() -> Ospf {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let mut lsa = router_lsa([0; 4], HIGH.octets(), 1);
        let LsaBody::Router(body) = &mut lsa.body else {
            unreachable!()
        };
        for n in [8, 9] {
            attach(&mut speaker, BACKBONE, n);
            let interface_id = u32::from(n);
            let iface = speaker.ifaces.last_mut().unwrap();
            let IpAddr::V6(link_local_address) = far_end(n) else {
                unreachable!()
            };
            let mut link_lsa = router_lsa([0, 0, 0, n], HIGH.octets(), 1);
            link_lsa.header.ls_type = LsType::Link;
            link_lsa.body = LsaBody::Link(LinkLsa {
                router_priority: 1,
                options: SELF_OPTIONS,
                link_local_address,
                prefixes: Vec::new(),
            });
            iface.link_lsdb.install(link_lsa);
            let mut neighbor = Ospf3Neighbor::new(HIGH, link_local_address, 0);
            neighbor.fsm.interface_id = interface_id;
            iface.neighbors.insert(HIGH, neighbor);
            // In the opposite order.
            body.links.insert(
                0,
                RouterLink {
                    link_type: RouterLinkType::PointToPoint,
                    metric: 10,
                    interface_id,
                    neighbor_interface_id: iface.interface_id,
                    neighbor_router_id: LOW,
                },
            );
        }
        speaker.ifaces.remove(0);
        speaker.areas.get_mut(&BACKBONE).unwrap().lsdb.install(lsa);
        speaker
    }

    /// `LOW` on a LAN, in Waiting state.
    pub(super) async fn lan_speaker() -> Ospf {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        speaker.cfg.iface_type = InterfaceType::Broadcast;
        let iface = &mut speaker.ifaces[0];
        iface.fsm = Interface::new(LOW, 1, InterfaceType::Broadcast);
        iface.fsm.handle(InterfaceEvent::InterfaceUp, &[]);
        iface.neighbors.clear();
        speaker
    }

    pub(super) async fn lan_hello(speaker: &mut Ospf, said: exchange_tests::LanHello) {
        let hello = Hello {
            interface_id: 7,
            router_priority: said.priority,
            options: SELF_OPTIONS,
            hello_interval: 10,
            dead_interval: 40,
            designated_router: said.dr,
            backup_designated_router: said.bdr,
            neighbors: said.hears.to_vec(),
        };
        let src = "fe80::7".parse().unwrap();
        speaker.handle_hello(0, said.from, src, &hello, 0).await;
    }

    /// The first Database Description of the router `from` on the LAN.
    pub(super) async fn lan_dd(speaker: &mut Ospf, from: Ipv4Addr) {
        speaker.handle_dd(0, from, &init_dd(1500, 7)).await;
    }

    pub(super) fn lan_neighbor(speaker: &mut Ospf, id: Ipv4Addr) -> &mut Ospf3Neighbor {
        speaker.ifaces[0].neighbors.get_mut(&id).unwrap()
    }

    /// The designated router that the link in our Router-LSA in the database leads to.
    pub(super) fn transit_dr(speaker: &Ospf) -> Option<Ipv4Addr> {
        let lsdb = &speaker.areas[&BACKBONE].lsdb;
        let ours = lsdb.iter().filter(|l| l.header.advertising_router == LOW);
        let mut links = ours.flat_map(|l| match &l.body {
            LsaBody::Router(body) => body.links.clone(),
            _ => Vec::new(),
        });
        let link = links.find(|l| l.link_type == RouterLinkType::Transit)?;
        Some(link.neighbor_router_id)
    }

    /// `HIGH` sends a Hello on the interface `idx` that does not list us.
    pub(super) async fn one_way_hello(speaker: &mut Ospf, idx: usize, now: u64) {
        let neighbor = &speaker.ifaces[idx].neighbors[&HIGH];
        let (addr, interface_id) = (neighbor.addr, neighbor.fsm.interface_id);
        let hello = Hello {
            interface_id,
            router_priority: 1,
            options: SELF_OPTIONS,
            hello_interval: speaker.cfg.hello_interval,
            dead_interval: speaker.cfg.dead_interval,
            designated_router: Ipv4Addr::UNSPECIFIED,
            backup_designated_router: Ipv4Addr::UNSPECIFIED,
            neighbors: Vec::new(),
        };
        speaker.handle_hello(idx, HIGH, addr, &hello, now).await;
    }

    /// `id` is a Full neighbour in `area` as well, over an interface with the ID that the
    /// links in the Router-LSAs have.
    pub(super) fn meet_in(speaker: &mut Ospf, area: Ipv4Addr, id: Ipv4Addr) {
        let interface_id = speaker.ifaces[0].interface_id;
        let mut others = speaker.ifaces.iter_mut().skip(1);
        let iface = others.find(|i| i.area == area).unwrap();
        iface.interface_id = interface_id;
        let mut neighbor = Ospf3Neighbor::new(id, "fe80::9".parse().unwrap(), 0);
        neighbor.fsm.state = NeighborState::Full;
        iface.neighbors.insert(id, neighbor);
    }

    pub(super) fn add_neighbor(speaker: &mut Ospf, id: Ipv4Addr, state: NeighborState) {
        let mut neighbor = Ospf3Neighbor::new(id, Ipv6Addr::UNSPECIFIED, 0);
        neighbor.fsm.state = state;
        speaker.ifaces[0].neighbors.insert(id, neighbor);
    }

    pub(super) fn become_asbr(speaker: &mut Ospf) {
        speaker.cfg.redistribute.push(RedistRoute {
            prefix: "2001:db8:198::/64".parse().unwrap(),
            metric: 20,
        });
    }

    pub(super) const SUMMARY: LsType = LsType::InterAreaPrefix;

    /// The place of the backbone in `lsdbs`.
    pub(super) const AREA_DB: usize = 1;

    pub(super) fn lsdbs(speaker: &Ospf) -> [&Lsdb; 3] {
        [
            &speaker.ifaces[0].link_lsdb,
            &speaker.areas[&BACKBONE].lsdb,
            &speaker.external_lsdb,
        ]
    }

    pub(super) fn neighbor(speaker: &Ospf) -> &Ospf3Neighbor {
        speaker.ifaces[0].neighbors.values().next().unwrap()
    }

    /// Give a speaker a second neighbour, in Loading and still asking for `wanted`.
    pub(super) fn second_neighbor(speaker: &mut Ospf, id: Ipv4Addr, wanted: &[LsaHeader]) {
        let mut n = Ospf3Neighbor::new(id, "::2".parse().unwrap(), 0);
        n.fsm.state = NeighborState::Loading;
        n.request_list = wanted.iter().map(|h| (h.key(), *h)).collect();
        speaker.ifaces[0].neighbors.insert(id, n);
    }

    pub(super) fn last_dd(speaker: &Ospf) -> DatabaseDescription {
        neighbor(speaker).last_dd.clone().unwrap()
    }

    pub(super) fn init_dd(interface_mtu: u16, dd_sequence: u32) -> DatabaseDescription {
        DatabaseDescription {
            interface_mtu,
            options: SELF_OPTIONS,
            flags: DD_FLAG_INIT | DD_FLAG_MORE | DD_FLAG_MASTER,
            dd_sequence,
            lsa_headers: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_large_database_is_described_in_packets_that_fit_the_mtu() {
        // Either side may have more to say than the other, or nothing at all.
        for (low_lsas, high_lsas) in [(900, 200), (200, 900), (0, 500), (500, 0), (0, 0)] {
            let mut low = speaker(LOW, HIGH, 1500, low_lsas).await;
            let mut high = speaker(HIGH, LOW, 1500, high_lsas).await;
            let fits = DatabaseDescription::max_headers(low.max_body(&low.ifaces[0]));
            assert!(fits < 100);

            low.handle_dd(0, HIGH, &init_dd(1500, neighbor(&high).dd_seq))
                .await;
            for _ in 0..100 {
                let answer = last_dd(&low);
                assert!(answer.lsa_headers.len() <= fits);
                assert_eq!(answer.interface_mtu, 1500);
                high.handle_dd(0, LOW, &answer).await;
                if neighbor(&high).fsm.state != NeighborState::Exchange {
                    break;
                }
                let next = last_dd(&high);
                assert!(next.lsa_headers.len() <= fits);
                low.handle_dd(0, HIGH, &next).await;
                // A repeated DD gets the same answer again, not the next one.
                let answer = last_dd(&low);
                low.handle_dd(0, HIGH, &next).await;
                assert_eq!(last_dd(&low), answer);
            }
            for (side, wants) in [(&low, high_lsas), (&high, low_lsas)] {
                let n = neighbor(side);
                assert_eq!(n.request_list.len(), wants as usize);
                let state = if wants == 0 {
                    NeighborState::Full
                } else {
                    NeighborState::Loading
                };
                assert_eq!(n.fsm.state, state, "{low_lsas} and {high_lsas} LSAs");
            }
        }
    }

    #[tokio::test]
    async fn a_larger_neighbour_mtu_holds_the_adjacency_in_exstart() {
        let mut low = speaker(LOW, HIGH, 1500, 1).await;
        low.handle_dd(0, HIGH, &init_dd(9100, 7)).await;
        assert_eq!(neighbor(&low).fsm.state, NeighborState::ExStart);

        // The interface's MTU is what counts, whatever its size.
        low.ifaces[0].mtu = LinkMtu::fixed(9100);
        low.handle_dd(0, HIGH, &init_dd(9100, 7)).await;
        assert_eq!(neighbor(&low).fsm.state, NeighborState::Exchange);
        assert_eq!(last_dd(&low).interface_mtu, 9100);

        let mut low = speaker(LOW, HIGH, 1500, 1).await;
        low.cfg.mtu_ignore = true;
        low.handle_dd(0, HIGH, &init_dd(9100, 7)).await;
        assert_eq!(neighbor(&low).fsm.state, NeighborState::Exchange);
        assert_eq!(last_dd(&low).interface_mtu, 1500);
    }

    fn link_lsa(router: Ipv4Addr, seq: i32, age: u16) -> Lsa {
        let mut lsa = router_lsa([0, 0, 0, 7], router.octets(), 1);
        lsa.header.ls_type = LsType::Link;
        lsa.header.ls_seq = seq;
        lsa.header.ls_age = age;
        lsa.body = LsaBody::Link(LinkLsa {
            router_priority: 0,
            options: SELF_OPTIONS,
            link_local_address: "fe80::3".parse().unwrap(),
            prefixes: Vec::new(),
        });
        lsa.stamp();
        lsa
    }

    /// Two routers that are neither the designated router nor the backup have no adjacency
    /// with each other, and get the Link-LSA with the next hop from those (RFC 5340 §4.5.2).
    #[tokio::test]
    async fn a_link_lsa_is_flooded_to_the_others_on_its_link_only() {
        const THIRD: Ipv4Addr = Ipv4Addr::new(3, 3, 3, 3);
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let full = |iface: &mut Iface, id| {
            let mut n = Ospf3Neighbor::new(id, "::2".parse().unwrap(), 0);
            n.fsm.state = NeighborState::Full;
            iface.neighbors.insert(id, n);
        };
        attach(&mut speaker, BACKBONE, 2);
        full(&mut speaker.ifaces[0], THIRD);
        full(&mut speaker.ifaces[1], THIRD);
        let from = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        from.fsm.state = NeighborState::Full;
        from.addr = "::1".parse().unwrap();
        // What is sent again until it is acknowledged.
        let pending = |speaker: &Ospf, idx: usize, id| {
            let list = &speaker.ifaces[idx].neighbors[&id].retransmit_list;
            let lsas = list.values().map(|(l, _)| l);
            let lsas = lsas.filter(|l| l.header.ls_type == LsType::Link);
            lsas.map(|l| (l.header.ls_seq, l.header.ls_age))
                .collect::<Vec<_>>()
        };

        // The second one comes sooner than MinLSArrival (RFC 2328 §13 step 5a), and the last
        // one withdraws the LSA.
        for (at, seq, age, sent) in [
            (100, 5, 1, (5, 1)),
            (100, 6, 1, (5, 1)),
            (105, 6, 1, (6, 1)),
            (110, 6, MAX_AGE, (6, MAX_AGE)),
        ] {
            let lsa = link_lsa(HIGH, seq, age);
            let key = lsa.key();
            let update = LinkStateUpdate { lsas: vec![lsa] };
            speaker.handle_lsu(0, HIGH, update, at).await;
            assert_eq!(pending(&speaker, 0, THIRD), [sent]);
            assert_eq!(pending(&speaker, 0, HIGH), [], "back to the sender");
            assert_eq!(pending(&speaker, 1, THIRD), [], "to another link");
            assert!(speaker.ifaces[1].link_lsdb.get(&key).is_none());
        }

        let key = link_lsa(HIGH, 6, MAX_AGE).key();
        speaker.remove_withdrawn();
        assert!(speaker.ifaces[0].link_lsdb.get(&key).is_some());
        let ack = LinkStateAck {
            lsa_headers: vec![link_lsa(HIGH, 6, MAX_AGE).header],
        };
        speaker.handle_lsack(0, THIRD, &ack);
        speaker.remove_withdrawn();
        assert!(speaker.ifaces[0].link_lsdb.get(&key).is_none());
    }

    #[tokio::test]
    async fn the_link_lsa_of_a_router_that_is_gone_ages_out() {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let lsa = link_lsa(HIGH, 5, 10);
        speaker.ifaces[0].link_lsdb.install(lsa.clone());
        let age = |speaker: &Ospf| {
            let lsa = speaker.ifaces[0].link_lsdb.get(&lsa.key());
            lsa.map(|l| l.header.ls_age)
        };
        speaker.age_lsdbs(100).await;
        assert_eq!(age(&speaker), Some(110));
        speaker.age_lsdbs(MAX_AGE - 110).await;
        assert_eq!(age(&speaker), None);
    }

    /// Every neighbour on the link describes a Link-LSA, and the first copy answers all of
    /// them (§13.3 step 1b). A request left over would make the next copy a BadLSReq and
    /// start that exchange over.
    #[tokio::test]
    async fn a_link_lsa_answers_the_requests_to_all_neighbours_on_the_link() {
        const LOW: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
        const HIGH: Ipv4Addr = Ipv4Addr::new(2, 2, 2, 2);
        const THIRD: Ipv4Addr = Ipv4Addr::new(3, 3, 3, 3);
        let mut lsa = router_lsa([0, 0, 0, 7], [3, 3, 3, 3], 5);
        lsa.header.ls_type = LsType::Link;
        lsa.body = LsaBody::Link(wren_ospfv3::lsa::LinkLsa {
            router_priority: 1,
            options: SELF_OPTIONS,
            link_local_address: "fe80::3".parse().unwrap(),
            prefixes: Vec::new(),
        });
        lsa.stamp();
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        second_neighbor(&mut speaker, THIRD, &[lsa.header]);
        let n = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        n.fsm.state = NeighborState::Loading;
        n.request_list.insert(lsa.key(), lsa.header);

        for from in [HIGH, THIRD] {
            let update = LinkStateUpdate {
                lsas: vec![lsa.clone()],
            };
            speaker.handle_lsu(0, from, update, 100).await;
            speaker.advance_loading().await;
            for (id, n) in &speaker.ifaces[0].neighbors {
                assert_eq!(n.fsm.state, NeighborState::Full, "{id} after {from}");
                assert!(
                    !n.retransmit_list.contains_key(&lsa.key()),
                    "sent on to {id}"
                );
            }
        }
        assert!(speaker.ifaces[0].link_lsdb.get(&lsa.key()).is_some());
    }

    #[tokio::test]
    async fn a_loopback_address_is_a_host_prefix_with_the_la_bit() {
        let other = Ipv4Addr::new(0, 0, 0, 1);
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        speaker.ifaces[0].prefixes = vec![("2001:db8:1::".parse().unwrap(), 64)];
        let addr: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
        speaker.loopbacks = vec![Loopback {
            name: "lo".into(),
            addrs: vec![addr],
            area: BACKBONE,
        }];
        let advertised = |speaker: &Ospf, area| {
            let LsaBody::IntraAreaPrefix(lsa) = speaker.build_router_prefix_lsa(area).body else {
                panic!("not an intra-area-prefix LSA");
            };
            lsa.prefixes
        };
        let host = IntraPrefix {
            metric: 0,
            prefix: V3Prefix::from_ipv6(addr, 128, PREFIX_LA),
        };
        let subnet = IntraPrefix {
            metric: 10,
            prefix: V3Prefix::from_ipv6("2001:db8:1::".parse().unwrap(), 64, 0),
        };
        assert_eq!(advertised(&speaker, BACKBONE), [subnet, host.clone()]);
        assert!(!speaker.is_abr());
        let shown = render_ospf3_interfaces(&speaker.iface_infos());
        assert!(
            shown.contains("lo area 0.0.0.0 2001:db8:ffff::1 state Loopback pri 0"),
            "{shown}"
        );

        // In an area of its own it makes this router an area border router.
        speaker.loopbacks[0].area = other;
        assert_eq!(advertised(&speaker, other), [host]);
        assert!(speaker.is_abr());
    }

    /// Two links can have a neighbour with the same link-local address.
    #[tokio::test]
    async fn bfd_takes_down_the_neighbour_on_its_own_interface_only() {
        let peer: Ipv6Addr = "fe80::2".parse().unwrap();
        for failed in [1, 2] {
            let mut ospf = speaker(LOW, HIGH, 1500, 1).await;
            let second = speaker(LOW, HIGH, 1500, 1).await.ifaces.remove(0);
            ospf.ifaces.push(second);
            for (iface, ifindex) in ospf.ifaces.iter_mut().zip(1..) {
                iface.ifindex = ifindex;
                iface.neighbors.get_mut(&HIGH).unwrap().addr = peer;
            }
            ospf.force_neighbor_down(crate::bfd_path::Target {
                peer: peer.into(),
                scope: failed,
                table: wren_core::RT_TABLE_MAIN,
            })
            .await;
            for iface in &ospf.ifaces {
                let lost = iface.neighbors.is_empty();
                assert_eq!(lost, iface.ifindex == failed, "{}", iface.ifindex);
            }
        }
    }
}
