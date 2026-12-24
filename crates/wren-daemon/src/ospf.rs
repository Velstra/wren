//! # The OSPFv2 socket runner (RFC 2328)
//!
//! The async transport that turns the pure `wren-ospf` library (packet codec,
//! the §9/§10 state machines, the §9.4 DR election, the §13 flooding decision,
//! the §16 SPF) into a live OSPF speaker. Every protocol *decision* lives in the
//! library; this module does the I/O and sequencing the library cannot:
//!
//! * one raw `IPPROTO_OSPF` (89) socket **per interface**, joined to
//!   `AllSPFRouters`/`AllDRouters` and pinned to the interface (`SO_BINDTODEVICE`,
//!   TTL 1, no loopback);
//! * periodic Hellos and Hello-driven neighbour discovery to 2-Way + DR election;
//! * the Database Exchange (§10.6–§10.8) through Link State Request / Update to
//!   reaching Full;
//! * originating this router's Router-LSA and (as DR) Network-LSA, flooding them;
//! * **multi-area**: one link-state database per area, an SPF per area, and — for
//!   an area border router — Summary-LSA (type 3) origination plus the §16.2
//!   inter-area route calculation;
//! * announcing the resulting routes to the central router (RIB).
//!
//! Raw sockets need `CAP_NET_RAW`; the `unshare -Urn` netns used to smoke-test
//! the other runners grants it.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
use wren_ospf::flood::{decide_flood, FloodDecision, FloodInput};
use wren_ospf::interface::{
    hello_event, Candidate, Interface, InterfaceEvent, InterfaceState, InterfaceType,
};
use wren_ospf::lsa::{
    AsExternalLsa, LsType, Lsa, LsaBody, LsaHeader, NetworkLsa, OpaqueLsa, RouterLink,
    RouterLinkType, RouterLsa, SummaryLsa, RTR_FLAG_B, RTR_FLAG_E, RTR_FLAG_V,
};
use wren_ospf::lsdb::{LsaKey, Lsdb};
use wren_ospf::neighbor::{
    Neighbor, NeighborAction, NeighborContext, NeighborEvent, NeighborState,
};
use wren_ospf::network_ids::NetworkIds;
use wren_ospf::packet::{
    max_body_len, Auth, Body, DatabaseDescription, Header, Hello, LinkStateAck, LinkStateRequest,
    LinkStateUpdate, LsRequest, Packet, DD_FLAG_INIT, DD_FLAG_MASTER, DD_FLAG_MORE,
};
use wren_ospf::spf::{self, AsbrPath, ForwardingPaths, P2pNeighbor, SpfResult, SpfRoute};
use wren_ospf::{
    ALL_D_ROUTERS, ALL_SPF_ROUTERS, INITIAL_SEQUENCE_NUMBER, IP_PROTOCOL, LS_INFINITY,
    LS_REFRESH_TIME, MAX_AGE, MAX_SEQUENCE_NUMBER, OPT_E, OPT_NP, OPT_O,
};

use crate::auth_seq::{clock_secs, SeqStore};
use crate::connected::{self, IfaceAddrs};
use crate::links::Housekeeping;
use crate::local_addrs::LocalAddrs;

use crate::ospf_exchange::{dd_seqnum_mismatch, LastSent};
use crate::ospf_mtu::{Family, LinkMtu, MtuCheck, RECV_BUF};
use crate::router::{Redistribution, RouteUpdate};
use crate::sockopt::{setsockopt_int, setsockopt_struct};
use crate::waiting::{Receiver, Waiting};

/// How often (seconds) the housekeeping timer advances dead/wait timers.
const HOUSEKEEPING_SECS: u64 = 1;

/// How much older (seconds) than ours a neighbour's copy of an LSA of ours can be if it is
/// the same one: what flooding adds and rounding.
const COPY_AGE_SLACK: u16 = 5;

/// How long (seconds) an area's LSA of ours from before a restart may wait for us to
/// originate it again.
const LEFTOVER_SECS: u64 = 10;

/// The retransmission interval RxmtInterval (RFC 2328 §C.5): an LSA on a
/// neighbour's link-state retransmission list, or an unanswered Link State
/// Request, is resent every this-many seconds until it is acknowledged. 5 s is
/// the standard default; kept well above the sub-millisecond ack latency of a
/// healthy adjacency so only genuinely lost packets are retransmitted.
const RXMT_INTERVAL_SECS: u64 = 5;
/// The first Database Description is repeated with every housekeeping, unless it went out
/// less than this before.
const INIT_DD_SPACING: Duration = Duration::from_millis(500);
/// The longest graceful-restart grace period we will honour as a helper (RFC 3623
/// §3 lets the helper cap the requested value). A neighbour asking for more —
/// up to the 32-bit maximum of ~136 years — would otherwise pin our adjacency
/// against both inactivity and BFD-down teardown for that long.
const MAX_GRACE_PERIOD: u64 = 1800;
/// The least time between two SPF runs for changes that neighbours flood.
const SPF_SPACING: Duration = Duration::from_millis(50);
/// The OSPF backbone area (0.0.0.0), to which inter-area summaries condense.
const BACKBONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// A pseudo-area key for AS-wide (type-5) LSA sequence numbers — these are not
/// area-scoped, so they need a sequence namespace distinct from any real area.
const AS_SCOPE: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 255);

/// The resolved OSPF configuration for a run.
pub struct OspfConfig {
    /// This router's Router ID.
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
    pub dead_interval: u32,
    /// Interfaces OSPF runs on, each with the area it belongs to.
    pub interfaces: Vec<OspfIfaceCfg>,
    /// Interfaces OSPF runs on **passively**: their subnet is still advertised as a
    /// stub link in this router's Router-LSA, but no Hellos are sent or processed on
    /// them, so no adjacency forms (a subset of the names in [`Self::interfaces`]).
    pub passive_interfaces: HashSet<String>,
    /// External destinations to redistribute into OSPF as AS-external (type-5)
    /// LSAs at startup (from `redistribute-static`). RIB-based redistribution
    /// (`[ospf] redistribute`) adds to this set dynamically over the run.
    pub redistribute: Vec<RedistRoute>,
    /// The external (type-2) metric advertised for RIB-redistributed routes.
    pub redistribute_metric: u32,
    /// Areas configured as stubs (RFC 2328 §3.6): they receive no AS-external
    /// (type-5) LSAs, and an area border router injects a default route into them.
    pub stub_areas: HashSet<Ipv4Addr>,
    /// The metric an ABR advertises for the default route (`0.0.0.0/0`) it injects
    /// into each stub area.
    pub stub_default_cost: u32,
    /// Areas configured as not-so-stubby (NSSA, RFC 3101): like a stub they carry
    /// no AS-external (type-5) LSAs, but an ASBR inside may originate type-7 LSAs,
    /// which the area border router translates to type-5 for the rest of the AS.
    pub nssa_areas: HashSet<Ipv4Addr>,
    /// Totally-stubby areas (RFC 2328 §3.6 "no-summary" stubs): a stub area into
    /// which the ABR also suppresses inter-area (type-3) summaries, leaving only the
    /// injected default. Every area here is also in [`Self::stub_areas`].
    pub totally_stubby_areas: HashSet<Ipv4Addr>,
    /// Totally-NSSA areas (NSSA "no-summary"): an NSSA into which the ABR suppresses
    /// inter-area (type-3) summaries and instead injects a type-7 default route.
    /// Every area here is also in [`Self::nssa_areas`].
    pub totally_nssa_areas: HashSet<Ipv4Addr>,
    /// Plain NSSAs into which the ABR additionally injects a type-7 default route
    /// (RFC 3101 §2.3) while still carrying the inter-area (type-3) summaries — unlike
    /// a totally-NSSA, which suppresses those summaries. Every area here is also in
    /// [`Self::nssa_areas`]; a totally-NSSA already injects the default, so it need not
    /// be listed here as well.
    pub nssa_default_areas: HashSet<Ipv4Addr>,
    /// The packet authentication scheme (RFC 2328 §D) applied to every interface. For
    /// MD5 the carried sequence number is a template (0); the runner stamps an
    /// increasing value on each sent packet via [`Ospf::send_auth`].
    pub auth: Auth,
    /// Enforce RFC 2328 §D.3 anti-replay on cryptographically-authenticated packets:
    /// a received MD5 packet whose cryptographic sequence number is lower than the last
    /// one accepted from that neighbour is dropped, so a captured packet cannot be
    /// replayed even though its keyed digest still verifies. Has no effect unless
    /// [`Self::auth`] is [`Auth::Md5`]. Defaults to on.
    pub auth_replay_protection: bool,
    /// Accept a Database Description whatever MTU it names, instead of rejecting one
    /// that names a larger MTU than the interface has (RFC 2328 §10.6).
    pub mtu_ignore: bool,
    /// Advertise every subnet of an interface, not only that of its first address.
    pub secondary_subnets: bool,
    /// Act as a graceful-restart (RFC 3623) restarting router: flood a Grace-LSA on a
    /// planned shutdown so neighbours keep forwarding through the restart. Helper
    /// behaviour (honouring a neighbour's Grace-LSA) is always on, independent of this.
    pub graceful_restart: bool,
    /// The grace period (seconds) this router advertises in its Grace-LSA.
    pub grace_period: u32,
    /// Run a BFD (RFC 5880) session to each neighbour for fast failure detection:
    /// when a neighbour reaches Full a session is registered, and a BFD-down tears
    /// the adjacency down at once instead of waiting for the dead interval.
    pub bfd: bool,
    /// The VRF (kernel routing table) this OSPF instance installs into. Every route
    /// it computes is stamped with this table, so an OSPF instance bound to a VRF
    /// (`[ospf] vrf = "…"`) keeps its routes in the VRF's table instead of the main
    /// table. Defaults to [`wren_core::RT_TABLE_MAIN`] for the default VRF.
    pub vrf_table: u32,
}

/// One configured OSPF interface and the area it is in.
pub struct OspfIfaceCfg {
    /// The interface name.
    pub name: String,
    /// The area the interface belongs to.
    pub area: Ipv4Addr,
}

/// An external destination this ASBR redistributes into OSPF (type-2 metric).
pub struct RedistRoute {
    /// The external network.
    pub prefix: Prefix,
    /// The advertised (type-2) external metric.
    pub metric: u32,
    /// The gateway of the route, see [`next_hop`].
    pub next_hop: Option<Ipv4Addr>,
}

/// The gateway of a route to redistribute, if there is exactly one: an external LSA can
/// name it as the forwarding address. Traffic for several has to come to us.
pub fn next_hop(route: &wren_core::Route) -> Option<Ipv4Addr> {
    match route.nexthops[..] {
        [wren_core::NextHop {
            gateway: Some(IpAddr::V4(gateway)),
            ..
        }] => Some(gateway),
        _ => None,
    }
}

/// How an external destination is advertised.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct External {
    metric: u32,
    next_hop: Option<Ipv4Addr>,
}

/// A neighbour on one interface: its FSM plus the runtime exchange state.
struct OspfNeighbor {
    fsm: Neighbor,
    addr: Ipv4Addr,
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
    /// The link-state retransmission list (RFC 2328 §13.5 / §10): every LSA we
    /// have flooded to this neighbour that it has not yet acknowledged, keyed by
    /// LSA identity and holding the exact instance we sent, and when we last did. Each is
    /// resent every [`RXMT_INTERVAL_SECS`]; a matching Link State Acknowledgment
    /// removes an entry. Without it a single lost flooded LSU is never re-sent, so
    /// the neighbour's database diverges permanently (there is no other repair path
    /// on a stable adjacency).
    retransmit_list: HashMap<LsaKey, (Lsa, LastSent)>,
    /// The cryptographic sequence number of the last packet accepted from this
    /// neighbour (RFC 2328 §D.3): one with a lower number is a replay. It goes with the
    /// neighbour, so one that lost its numbers is accepted again after the dead interval.
    crypto_seq: Option<u32>,
    /// Set while it restarts gracefully and we help it.
    helper: Option<GrHelper>,
    /// When we stopped helping it. A Grace-LSA from before that is about the restart that is
    /// over.
    helped_until: Option<u64>,
}

/// The help for a neighbour that restarts gracefully (RFC 3623 §3). It goes with the
/// neighbour on one link: over another link the same router is another neighbour.
#[derive(Clone, Copy, Debug)]
struct GrHelper {
    /// The elapsed-seconds deadline by which the grace period ends; help stops then.
    deadline: u64,
    /// Whether the adjacency from before the restart has ended. A router that announces a
    /// restart goes on sending Hellos until it stops, so being Full is not enough for the
    /// restart to be over.
    was_down: bool,
}

impl OspfNeighbor {
    /// What it brings into the election (§9.4).
    fn candidate(&self) -> Candidate {
        Candidate {
            router_id: self.fsm.router_id,
            priority: self.fsm.priority,
            declared_dr: self.fsm.declared_dr,
            declared_bdr: self.fsm.declared_bdr,
        }
    }

    /// Whether our LSAs and next hops include it: it is Full, or it restarts and we help it,
    /// in whatever state it is then (RFC 3623 §3).
    fn is_adjacent(&self) -> bool {
        self.fsm.state == NeighborState::Full || self.helper.is_some()
    }

    fn new(router_id: Ipv4Addr, addr: Ipv4Addr, now: u64) -> Self {
        OspfNeighbor {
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
            crypto_seq: None,
            helper: None,
            helped_until: None,
        }
    }

    /// Build the next Database Description of the Exchange state into `last_dd` (RFC
    /// 2328 §10.8): as much of the summary list as fits, with the M-bit set while
    /// there is more.
    fn prepare_next_dd(&mut self, interface_mtu: u16, options: u8, max_headers: usize) {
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

/// One OSPF-speaking interface.
struct Iface {
    name: String,
    ifindex: u32,
    addr: Ipv4Addr,
    mask_len: u8,
    /// The other subnets on this interface, as (network, prefix length). We form no
    /// adjacency on them; each is a stub link in the Router-LSA.
    more_subnets: Vec<(Ipv4Addr, u8)>,
    /// The area this interface belongs to.
    area: Ipv4Addr,
    sock: Arc<UdpSocket>,
    receiver: Receiver,
    /// The interface's IP MTU: named in our Database Descriptions, the limit for the
    /// neighbours' ones and for the size of every packet we send.
    mtu: LinkMtu,
    fsm: Interface,
    neighbors: HashMap<Ipv4Addr, OspfNeighbor>,
    wait_deadline: Option<u64>,
    /// A passive interface: its subnet is advertised (stub link) but no Hellos are
    /// sent or processed, so no adjacency forms.
    passive: bool,
    /// The cryptographic sequence number of the last packet sent here. Neighbours on
    /// different interfaces do not compare them, and one counter for all would outrun
    /// the clock on a router with many interfaces.
    crypto_seq: AtomicU64,
}

impl Iface {
    /// This interface's network number (address with host bits cleared).
    fn network(&self) -> Ipv4Addr {
        let mask = u32::from(len_to_mask(self.mask_len));
        Ipv4Addr::from(u32::from(self.addr) & mask)
    }

    /// Whether the interface still has the address we use on it, with `addrs` as those it
    /// has now. Logs if not. Also takes over its other subnets, and sets `changed` if they
    /// differ from before.
    fn follow_addresses(
        &mut self,
        mut addrs: Vec<(Ipv4Addr, connected::IfaceAddr)>,
        secondary_subnets: bool,
        changed: &mut bool,
    ) -> bool {
        let ours = |(addr, a): &(Ipv4Addr, connected::IfaceAddr)| {
            *addr == self.addr && a.len == self.mask_len
        };
        let Some(at) = addrs.iter().position(ours) else {
            info!(interface = %self.name, addr = %self.addr, "OSPF lets go of the interface: its address was removed");
            return false;
        };
        // The one in use counts as the primary, whatever the kernel lists first now.
        addrs[..=at].rotate_right(1);
        let more_subnets = more_subnets(&addrs, secondary_subnets);
        if more_subnets != self.more_subnets {
            info!(interface = %self.name, ?more_subnets, "OSPF interface has other subnets now");
            self.more_subnets = more_subnets;
            *changed = true;
        }
        true
    }

    /// Whether `addr` lies on this interface's own subnet (RFC 2328 §8.2).
    fn on_link(&self, addr: Ipv4Addr) -> bool {
        on_same_subnet(addr, self.addr, self.mask_len)
    }

    /// Every subnet on this interface, as an address in it and the prefix length.
    fn subnets(&self) -> impl Iterator<Item = (Ipv4Addr, u8)> + '_ {
        std::iter::once((self.addr, self.mask_len)).chain(self.more_subnets.iter().copied())
    }
}

/// A loopback interface OSPF covers. It has no socket and no neighbours; each of its
/// addresses is a host route in the Router-LSA (RFC 2328 §12.4.1).
struct Loopback {
    name: String,
    addrs: Vec<Ipv4Addr>,
    /// The area it belongs to.
    area: Ipv4Addr,
}

/// What OSPF needs to start on an interface that was waited for.
enum Opened {
    Link(OpenLink),
    /// Its addresses.
    Loopback(Vec<Ipv4Addr>),
}

struct OpenLink {
    ifindex: u32,
    sock: Arc<UdpSocket>,
    /// Its addresses, the primary first.
    addrs: Vec<(Ipv4Addr, connected::IfaceAddr)>,
}

/// RFC 2328 §8.2: on a multi-access link a packet's source must be on the
/// receiving interface's network — both addresses masked with the interface
/// mask compare equal. A /0 makes everything on-link, a /32 only the address
/// itself.
fn on_same_subnet(a: Ipv4Addr, b: Ipv4Addr, mask_len: u8) -> bool {
    let mask = u32::from(len_to_mask(mask_len));
    u32::from(a) & mask == u32::from(b) & mask
}

/// Per-area link-state state. Types 1–4 are area-scoped, so each area has its own
/// database and bookkeeping of the LSAs this router originates into it.
struct Area {
    lsdb: Lsdb,
    /// The Network-LSAs we currently originate into this area (as DR).
    originated_networks: HashSet<LsaKey>,
}

impl Area {
    fn new() -> Self {
        Area {
            lsdb: Lsdb::new(),
            originated_networks: HashSet::new(),
        }
    }
}

/// A raw OSPF datagram (still carrying its IP header).
struct RawPacket {
    ifindex: u32,
    src: Ipv4Addr,
    data: Vec<u8>,
}

/// The whole OSPF speaker: interfaces, the per-area databases, our LSA sequence
/// numbers and the channel to the router.
struct Ospf {
    cfg: OspfConfig,
    ifaces: Vec<Iface>,
    loopbacks: Vec<Loopback>,
    /// The interfaces that cannot be used yet, with their area.
    waiting: Waiting<Ipv4Addr>,
    /// One link-state database per area.
    areas: BTreeMap<Ipv4Addr, Area>,
    /// The AS-wide database of AS-external (type-5) LSAs (not area-scoped).
    external_lsdb: Lsdb,
    /// The external destinations this ASBR currently originates, prefix → type-2
    /// metric. Seeded from `redistribute-static` and updated by RIB-based
    /// redistribution (`[ospf] redistribute`).
    externals: BTreeMap<Prefix, External>,
    /// The external destinations of NSSAs that this router translates to type 5 as a
    /// border router (RFC 3101 §3.2).
    translated: BTreeMap<Prefix, AsExternalLsa>,
    /// The networks we currently originate an LSA for, with its Link State ID, by scope
    /// (the area, or `AS_SCOPE`) and type (3, 5 or 7).
    network_ids: HashMap<(Ipv4Addr, LsType), NetworkIds>,
    /// The next sequence number to use for each LSA we originate, keyed by
    /// `(area, LSA identity)` — the same LSA key recurs across areas.
    /// Beyond `MAX_SEQUENCE_NUMBER` it has to be withdrawn before it starts again.
    lsa_seqs: HashMap<(Ipv4Addr, LsaKey), i64>,
    /// When we last installed each LSA instance, in monotonic seconds since start
    /// and keyed by `(scope, LSA identity)` (`scope` is the area, or `AS_SCOPE` for
    /// type-5). Drives the MinLSArrival rate limit (RFC 2328 §13 step 5a): a newer
    /// instance received less than `MIN_LS_ARRIVAL` after the last install is
    /// discarded so a flapping neighbour cannot force a flooding storm.
    lsa_installed_at: HashMap<(Ipv4Addr, LsaKey), u64>,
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
    /// engine reports a session going down on it), and the set of neighbour
    /// addresses currently registered (the Full neighbours). Unused when
    /// `cfg.bfd` is false.
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    bfd_registered: HashSet<Ipv4Addr>,
    /// Keeps the cryptographic sequence numbers we send rising across restarts.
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

/// A `show ospf …` query, answered by the OSPF task itself out of the state it
/// owns (its interfaces, their neighbours and the DR election) — no shared access.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OspfQuery {
    /// The neighbours on every interface, with their adjacency state.
    Neighbors,
    /// The OSPF-speaking interfaces, with their area, state and elected DR/BDR.
    Interfaces,
    /// The link-state database: every LSA in every area, plus the AS-external LSAs.
    Database,
}

/// A control-socket query plus the channel to answer it on.
pub type OspfQueryRequest = crate::query::QueryRequest<OspfQuery>;

/// One neighbour, snapshotted for the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OspfNeighborInfo {
    /// The neighbour's Router ID.
    pub router_id: Ipv4Addr,
    /// The neighbour's interface address.
    pub addr: Ipv4Addr,
    /// The adjacency state.
    pub state: NeighborState,
    /// The local interface the neighbour is on.
    pub iface: String,
}

/// One OSPF interface, snapshotted for the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OspfIfaceInfo {
    /// The interface name.
    pub name: String,
    /// The area it belongs to.
    pub area: Ipv4Addr,
    /// Its IPv4 address.
    pub addr: Ipv4Addr,
    /// The interface state.
    pub state: InterfaceState,
    /// The elected Designated Router (`0.0.0.0` = none).
    pub dr: Ipv4Addr,
    /// The elected Backup Designated Router (`0.0.0.0` = none).
    pub bdr: Ipv4Addr,
    /// This router's priority on the interface.
    pub priority: u8,
}

/// The short name of a neighbour state, as shown by `show ospf neighbors`.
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

/// The short name of an interface state, as shown by `show ospf interfaces`.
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

/// Render the OSPF neighbours, one per line (à la `show ip ospf neighbor`).
pub fn render_ospf_neighbors(neighbors: &[OspfNeighborInfo]) -> String {
    if neighbors.is_empty() {
        return "no ospf neighbors\n".to_string();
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

/// Render the OSPF interfaces, one per line (à la `show ip ospf interface`).
pub fn render_ospf_interfaces(ifaces: &[OspfIfaceInfo]) -> String {
    if ifaces.is_empty() {
        return "no ospf interfaces\n".to_string();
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

/// One LSA, snapshotted for `show ospf database`. `area` is `None` for the
/// AS-scoped AS-external (type-5) LSAs, which do not belong to any single area.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OspfLsaInfo {
    /// The area the LSA belongs to, or `None` for AS-external LSAs.
    pub area: Option<Ipv4Addr>,
    /// The LSA type.
    pub ls_type: LsType,
    /// The Link State ID (meaning depends on the type).
    pub link_state_id: Ipv4Addr,
    /// The originating router's id.
    pub advertising_router: Ipv4Addr,
    /// The instance's sequence number (signed, increasing).
    pub seq: i32,
    /// The LSA's age in seconds.
    pub age: u16,
    /// For a Router-LSA, the B/E/V flags it carries (RFC 2328 §A.4.2); `None`
    /// for every other type.
    ///
    /// Shown because they are not decoration: the E bit is what tells the rest
    /// of the area that this router is an ASBR, and §16.4 makes every one of its
    /// AS-external LSAs unusable without it. An operator whose externals are
    /// being ignored by a neighbour cannot see why unless this is printed.
    pub router_flags: Option<u8>,
}

/// The short name of an LSA type, as shown by `show ospf database`.
fn ls_type_name(t: LsType) -> &'static str {
    match t {
        LsType::Router => "router",
        LsType::Network => "network",
        LsType::SummaryNetwork => "summary",
        LsType::SummaryAsbr => "asbr-summary",
        LsType::AsExternal => "external",
        LsType::Nssa => "nssa-external",
        LsType::OpaqueLink => "opaque-link",
        LsType::OpaqueArea => "opaque-area",
        LsType::OpaqueAs => "opaque-as",
    }
}

/// Render the OSPF link-state database, one LSA per line, grouped area by area with
/// the AS-external LSAs last (à la `show ip ospf database`).
pub fn render_ospf_database(lsas: &[OspfLsaInfo]) -> String {
    if lsas.is_empty() {
        return "no ospf lsas\n".to_string();
    }
    let mut out = String::new();
    for l in lsas {
        match l.area {
            Some(area) => {
                let _ = write!(out, "area {area} {}", ls_type_name(l.ls_type));
            }
            None => {
                let _ = write!(out, "as-external {}", ls_type_name(l.ls_type));
            }
        }
        let _ = write!(
            out,
            " id {} adv-router {} seq {:#010x} age {}",
            l.link_state_id, l.advertising_router, l.seq as u32, l.age,
        );
        // Spelled out rather than printed as a hex byte: "flags 0x02" asks the
        // reader to remember RFC 2328 §A.4.2, and the whole point of showing
        // this is that somebody debugging ignored externals should not have to.
        if let Some(flags) = l.router_flags {
            let mut names = Vec::new();
            if flags & RTR_FLAG_B != 0 {
                names.push("abr");
            }
            if flags & RTR_FLAG_E != 0 {
                names.push("asbr");
            }
            if flags & RTR_FLAG_V != 0 {
                names.push("virtual-link");
            }
            let _ = write!(
                out,
                " flags {}",
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(",")
                }
            );
        }
        let _ = writeln!(out);
    }
    out
}

/// Run OSPF on the configured interfaces, announcing SPF routes to `updates`.
///
/// `redist` carries RIB best-path routes the central router pushes for
/// redistribution; OSPF originates each as an AS-external (type-5) LSA and
/// withdraws it again when its best path goes away. `queries` carries the
/// operator's `show ospf …` requests, answered out of the live state.
#[allow(clippy::too_many_arguments)] // engine entry point: config + every I/O channel, incl. the shutdown signal
pub async fn run(
    cfg: OspfConfig,
    updates: mpsc::Sender<RouteUpdate>,
    mut redist: mpsc::Receiver<Redistribution>,
    mut queries: mpsc::Receiver<OspfQueryRequest>,
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    mut bfd_down: mpsc::Receiver<crate::bfd_path::Target>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    if cfg.interfaces.is_empty() {
        warn!("OSPF is enabled but no interfaces are configured — nothing to do");
        return Ok(());
    }
    let mut waiting = Waiting::new("OSPF");
    for ic in &cfg.interfaces {
        waiting.add(&ic.name, ic.area);
    }
    let (pkt_tx, mut pkt_rx) = mpsc::channel::<RawPacket>(256);

    // Seed the external set from the from-config statics (`redistribute-static`);
    // RIB-based redistribution then adds to it over the run.
    let externals = static_externals(&cfg.redistribute);
    let seq_store = match cfg.auth {
        Auth::Md5 { .. } => {
            SeqStore::open(&format!("ospf-auth-seq-{}", cfg.router_id), u32::MAX.into())
        }
        _ => SeqStore::default(),
    };
    let local = LocalAddrs::read(cfg.interfaces.iter().map(|i| i.name.clone()));
    let mut ospf = Ospf {
        cfg,
        ifaces: Vec::new(),
        loopbacks: Vec::new(),
        waiting,
        areas: BTreeMap::new(),
        external_lsdb: Lsdb::new(),
        externals,
        translated: BTreeMap::new(),
        network_ids: HashMap::new(),
        lsa_seqs: HashMap::new(),
        lsa_installed_at: HashMap::new(),
        next_dd_seq: 0x0100_0000,
        spf_due: None,
        last_spf: None,
        announced: HashSet::new(),
        updates,
        bfd_register,
        bfd_notify,
        bfd_registered: HashSet::new(),
        seq_store,
        local,
        uses_forwarding: false,
        routes_known_at: None,
    };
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
    // Periodic self-LSA refresh (RFC 2328 §12.4 / §14.1). Without it our LSAs
    // carry their original age forever and every neighbour ages them out at
    // MaxAge (3600 s) even on a stable, Full adjacency — withdrawing all our
    // prefixes AS-wide. Re-originate every LSRefreshTime (1800 s) with a fresh
    // age 0 and a higher sequence number. The immediate first tick is consumed
    // since startup already originated above.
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
                // Graceful restart (RFC 3623) restarting side: flood a Grace-LSA so
                // neighbours hold our adjacency and keep forwarding through the restart.
                // The kernel keeps our routes while we are down, but the next instance
                // removes them when it starts (`router::reconcile_startup`), and its first
                // Router-LSA does not have all links yet. So forwarding through us stops for
                // some seconds then.
                if ospf.cfg.graceful_restart {
                    ospf.originate_grace_lsas().await;
                } else {
                    ospf.withdraw_self_originated().await;
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
                    let mut retry = tokio::time::interval(Duration::from_millis(200));
                    retry.tick().await;
                    while ospf.ifaces.iter().any(|i| i.neighbors.values().any(|n| !n.retransmit_list.is_empty())) {
                        tokio::select! {
                            _ = tokio::time::sleep_until(deadline) => {
                                warn!("OSPF shutdown withdrawal acknowledgments timed out");
                                break;
                            }
                            _ = retry.tick() => ospf.retransmit_pending(Duration::ZERO).await,
                            Some(pkt) = pkt_rx.recv() => ospf.handle_packet(&pkt, start.elapsed().as_secs(), true).await,
                        }
                    }
                }
                info!("OSPF shutting down");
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
                ospf.follow_local_addresses().await;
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
                let answer = match req.query {
                    OspfQuery::Neighbors => render_ospf_neighbors(&ospf.neighbor_infos()),
                    OspfQuery::Interfaces => render_ospf_interfaces(&ospf.iface_infos()),
                    OspfQuery::Database => render_ospf_database(&ospf.lsa_infos()),
                };
                let _ = req.respond.send(answer);
            }
            // BFD (RFC 5880) reported a neighbour's forwarding path down: tear that
            // adjacency down at once (RFC 5882 §4.4), exactly as an inactivity
            // timeout would, instead of waiting for the dead interval.
            Some(crate::bfd_path::Target { peer, .. }) = bfd_down.recv() => {
                if let std::net::IpAddr::V4(v4) = peer {
                    ospf.force_neighbor_down(v4).await;
                }
            }
        }
        ospf.advance_loading().await;
        // Keep the set of registered BFD sessions in step with the Full neighbours
        // (a no-op when `[ospf] bfd` is off). Cheap: a few neighbours per interface.
        ospf.reconcile_bfd().await;
    }
}

impl Ospf {
    /// Let go of the interfaces that are gone, or lost their address, and start on those
    /// waited for that can be used now.
    async fn follow_interfaces(&mut self, pkt_tx: &mpsc::Sender<RawPacket>, now: u64) {
        // Failing to read the addresses does not mean that there are none.
        let addrs = IfaceAddrs::read().context("reading the interface addresses");
        let let_go = self.let_go_of_interfaces(addrs.as_ref().ok());
        let opened = self.open_interfaces(&addrs, pkt_tx, now).await;
        if let_go || opened {
            // An LSA for an NSSA can have the address of an interface in it.
            self.originate_externals().await;
            self.reoriginate_and_flood().await;
            self.run_spf_and_announce().await;
        }
    }

    /// Wait again for the interfaces that are gone, or lost their address in `addrs`.
    /// Returns whether that or anything else about the interfaces changed.
    fn let_go_of_interfaces(&mut self, addrs: Option<&IfaceAddrs>) -> bool {
        let mut changed = false;
        for mut iface in mem::take(&mut self.ifaces) {
            let secondary = self.cfg.secondary_subnets;
            let addrs = addrs.map(|all| ipv4_addrs(all, &iface.name));
            if !iface.receiver.is_lost("OSPF", &iface.name, iface.ifindex)
                && addrs.is_none_or(|a| iface.follow_addresses(a, secondary, &mut changed))
            {
                self.ifaces.push(iface);
                continue;
            }
            changed = true;
            // That also ends the help for one that restarts.
            for id in iface.neighbors.keys() {
                info!(interface = %iface.name, neighbor = %id, "OSPF neighbour down (interface)");
            }
            self.waiting.add(iface.name, iface.area);
        }
        for lo in mem::take(&mut self.loopbacks) {
            if addrs.is_none_or(|all| loopback_addrs(all, &lo.name) == lo.addrs) {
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
        let opened = self.waiting.poll(|name, _| {
            let all = addrs.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            if connected::is_loopback(name) {
                let addrs = loopback_addrs(all, name);
                anyhow::ensure!(
                    !addrs.is_empty(),
                    "the loopback has no IPv4 address outside 127.0.0.0/8"
                );
                return Ok(Opened::Loopback(addrs));
            }
            let addrs = ipv4_addrs(all, name);
            anyhow::ensure!(!addrs.is_empty(), "the interface has no IPv4 address");
            let (ifindex, sock) = open_ospf_socket(name)?;
            let sock = Arc::new(UdpSocket::from_std(sock)?);
            Ok(Opened::Link(OpenLink {
                ifindex,
                sock,
                addrs,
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
                    info!(interface = %name, ?addrs, %area, "OSPF advertising loopback addresses");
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
            addrs,
        } = link;
        let (addr, mask_len) = (addrs[0].0, addrs[0].1.len);
        let more_subnets = more_subnets(&addrs, self.cfg.secondary_subnets);
        let passive = self.cfg.passive_interfaces.contains(&name);
        let mtu = LinkMtu::read(&*sock, &name, Family::V4);
        let mut fsm = Interface::new(self.cfg.router_id, self.cfg.priority, self.cfg.iface_type);
        // A passive interface forms no adjacency, so it never leaves Down and neither sends
        // nor processes OSPF packets; only an active one runs the InterfaceUp transition
        // (Hellos + DR election).
        let receiver = if passive {
            Receiver::none()
        } else {
            for act in fsm.handle(InterfaceEvent::InterfaceUp, &[]) {
                debug!(interface = %name, ?act, "interface up");
            }
            Receiver::new(spawn_receiver(sock.clone(), ifindex, pkt_tx.clone()))
        };
        info!(interface = %name, ifindex, %addr, ?more_subnets, mtu = mtu.get(), %area, kind = ?self.cfg.iface_type, passive, "OSPF up (proto 89)");
        Iface {
            name,
            ifindex,
            addr,
            mask_len,
            more_subnets,
            area,
            sock,
            receiver,
            mtu,
            fsm,
            neighbors: HashMap::new(),
            wait_deadline: Some(now + self.cfg.dead_interval as u64),
            passive,
            // The neighbours may still know it from before, with a higher number than the
            // clock says.
            crypto_seq: AtomicU64::new(self.seq_store.used()),
        }
    }

    /// Snapshot every neighbour on every interface, for `show ospf neighbors`.
    /// Sorted by (interface, neighbour Router ID) for a stable listing.
    fn neighbor_infos(&self) -> Vec<OspfNeighborInfo> {
        let mut out = Vec::new();
        for iface in &self.ifaces {
            let mut ids: Vec<&Ipv4Addr> = iface.neighbors.keys().collect();
            ids.sort_by_key(|id| u32::from(**id));
            for id in ids {
                let n = &iface.neighbors[id];
                out.push(OspfNeighborInfo {
                    // From the neighbour, not from the key: on a broadcast link
                    // the key is its address.
                    router_id: n.fsm.router_id,
                    addr: n.addr,
                    state: n.fsm.state,
                    iface: iface.name.clone(),
                });
            }
        }
        out
    }

    /// Snapshot every OSPF interface, for `show ospf interfaces`: the speaking ones,
    /// then one entry per loopback address.
    fn iface_infos(&self) -> Vec<OspfIfaceInfo> {
        let speaking = self.ifaces.iter().map(|iface| OspfIfaceInfo {
            name: iface.name.clone(),
            area: iface.area,
            addr: iface.addr,
            state: iface.fsm.state,
            dr: iface.fsm.dr,
            bdr: iface.fsm.bdr,
            priority: iface.fsm.priority,
        });
        let loopbacks = self.loopbacks.iter().flat_map(|lo| {
            lo.addrs.iter().map(|addr| OspfIfaceInfo {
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

    /// Snapshot the whole link-state database, for `show ospf database`: every LSA in
    /// every area (areas in id order), then the AS-external LSAs. Within each database
    /// LSAs are ordered by (type, link-state-id, advertising-router) for a stable list.
    fn lsa_infos(&self) -> Vec<OspfLsaInfo> {
        fn sort_key(l: &OspfLsaInfo) -> (u8, u32, u32) {
            (
                l.ls_type.as_u8(),
                u32::from(l.link_state_id),
                u32::from(l.advertising_router),
            )
        }
        let mut out = Vec::new();
        for (area_id, area) in &self.areas {
            let mut area_lsas: Vec<OspfLsaInfo> = area
                .lsdb
                .iter()
                .map(|lsa| OspfLsaInfo {
                    area: Some(*area_id),
                    ls_type: lsa.header.ls_type,
                    link_state_id: lsa.header.link_state_id,
                    advertising_router: lsa.header.advertising_router,
                    seq: lsa.header.ls_seq,
                    age: lsa.header.ls_age,
                    router_flags: match &lsa.body {
                        LsaBody::Router(r) => Some(r.flags),
                        _ => None,
                    },
                })
                .collect();
            area_lsas.sort_by_key(sort_key);
            out.extend(area_lsas);
        }
        let mut ext: Vec<OspfLsaInfo> = self
            .external_lsdb
            .iter()
            .map(|lsa| OspfLsaInfo {
                area: None,
                ls_type: lsa.header.ls_type,
                link_state_id: lsa.header.link_state_id,
                advertising_router: lsa.header.advertising_router,
                seq: lsa.header.ls_seq,
                age: lsa.header.ls_age,
                router_flags: None,
            })
            .collect();
        ext.sort_by_key(sort_key);
        out.extend(ext);
        out
    }

    /// Strip the IP header, decode the packet and dispatch it.
    async fn handle_packet(&mut self, pkt: &RawPacket, now: u64, acks_only: bool) {
        let Some(ospf) = strip_ip_header(&pkt.data) else {
            return;
        };
        let packet = match Packet::decode_auth(ospf, &self.cfg.auth) {
            Ok(p) => p,
            Err(e) => {
                debug!(src = %pkt.src, error = %e, "ignoring malformed OSPF packet");
                return;
            }
        };
        let Some(idx) = self.iface_index(pkt.ifindex) else {
            return;
        };
        // Drop our own reflections and packets for the wrong area on this link.
        if packet.header.router_id == self.cfg.router_id
            || packet.header.area_id != self.ifaces[idx].area
        {
            return;
        }
        // RFC 2328 §10: a neighbour is identified by its **source address** on
        // broadcast, NBMA and point-to-multipoint links, and only by its Router
        // ID on point-to-point and virtual links.
        //
        // Keying everything by Router ID looked equivalent until a peer with two
        // addresses on one LAN: it then runs an OSPF interface per address and
        // sends a Hello from each, all carrying the same Router ID, and the one
        // from the second address lists no neighbours. Collapsed onto a single
        // entry that reads as 1-Way and knocks the adjacency back to Init on
        // every hello interval, forever. Two addresses on one LAN is an ordinary
        // thing for a router to have.
        //
        // The Router ID stays what the neighbour is *called* — the DR election,
        // the Router-LSA and the Grace-LSA all speak in Router IDs — so the two
        // travel separately from here on rather than one standing in for the
        // other.
        // RFC 2328 §8.2: on a multi-access link the source must be on this
        // interface's own subnet; the comparison is not made on point-to-point
        // links. A router with two subnets on one LAN runs an OSPF interface
        // per address and sends a Hello from each — the one from the other
        // subnet carries our neighbour's Router ID but a DR address that is
        // no network of ours. Let in, it sat in Init as a second neighbour
        // entry (harmless), took part in the DR election under the same Router
        // ID (not harmless) and, whichever entry the election happened to read
        // first, could hand our Router-LSA a transit link to a DR address on
        // the *other* subnet: no Network-LSA matches it, the SPF tree ends at
        // this router, and not one route is computed — with every database in
        // perfect agreement. `checks.ospfinterop` (FRR peer) failed that way
        // one restart in two.
        if self.ifaces[idx].fsm.iface_type.elects_dr() && !self.ifaces[idx].on_link(pkt.src) {
            debug!(
                interface = %self.ifaces[idx].name,
                src = %pkt.src,
                network = %self.ifaces[idx].network(),
                "ignoring OSPF packet from off-link source (RFC 2328 §8.2)"
            );
            return;
        }
        let router_id = packet.header.router_id;
        let nbr_id = if self.ifaces[idx].fsm.iface_type.elects_dr() {
            pkt.src
        } else {
            router_id
        };
        if acks_only && !matches!(&packet.body, Body::LinkStateAck(_)) {
            return;
        }
        // RFC 2328 §D.3: a captured packet has a valid digest, but its number is below
        // the last one of the neighbour. An equal one is allowed.
        let seq = wren_ospf::packet::crypto_seq(ospf).filter(|_| self.cfg.auth_replay_protection);
        let last = self.ifaces[idx]
            .neighbors
            .get(&nbr_id)
            .and_then(|n| n.crypto_seq);
        if let (Some(seq), Some(last)) = (seq, last) {
            if seq < last {
                debug!(src = %pkt.src, seq, last, "dropping replayed OSPF packet (stale crypto sequence)");
                return;
            }
        }
        match packet.body {
            Body::Hello(h) => {
                self.handle_hello(idx, nbr_id, router_id, pkt.src, &h, now)
                    .await
            }
            Body::DatabaseDescription(dd) => self.handle_dd(idx, nbr_id, &dd).await,
            Body::LinkStateRequest(req) => self.handle_lsr(idx, nbr_id, &req).await,
            Body::LinkStateUpdate(upd) => self.handle_lsu(idx, nbr_id, upd, now).await,
            Body::LinkStateAck(ack) => self.handle_lsack(idx, nbr_id, &ack),
        }
        // Only now: the first Hello is what creates the neighbour.
        if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
            n.crypto_seq = seq.or(n.crypto_seq);
        }
    }

    /// Process a Link State Acknowledgment (§13.7): clear from the neighbour's
    /// retransmission list every LSA the acknowledged headers confirm as the same
    /// instance we sent, so it is no longer retransmitted. An ack for an *older*
    /// instance than the one we hold pending is ignored (we keep retransmitting the
    /// newer one).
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
        router_id: Ipv4Addr,
        src: Ipv4Addr,
        hello: &Hello,
        now: u64,
    ) {
        let cfg_hi = self.cfg.hello_interval;
        let cfg_di = self.cfg.dead_interval;
        let self_id = self.cfg.router_id;
        {
            let iface = &self.ifaces[idx];
            // The neighbour's E-bit (AS-external) and N-bit (NSSA) must match this
            // area's type, or no adjacency forms (RFC 2328 §10.5, RFC 3101): a stub
            // expects both cleared, an NSSA expects the N-bit, a normal area the E-bit.
            let want_opts = self.area_options(iface.area) & (OPT_E | OPT_NP);
            let got_opts = hello.options & (OPT_E | OPT_NP);
            if hello.hello_interval != cfg_hi
                || hello.dead_interval != cfg_di
                || hello.network_mask != len_to_mask(iface.mask_len)
                || got_opts != want_opts
            {
                debug!(neighbor = %nbr_id, options = hello.options, "Hello parameters/options mismatch — ignored");
                return;
            }
        }
        // Its first Hello comes before it is in the table.
        let router_at = |addr| match addr == src {
            true => router_id,
            false => self.addr_to_router_id(idx, addr),
        };
        let declared_dr = router_at(hello.designated_router);
        let declared_bdr = router_at(hello.backup_designated_router);

        let adjacency_ok = self.adjacency_ok(idx, nbr_id);
        let iface = &mut self.ifaces[idx];
        let entry = iface
            .neighbors
            .entry(nbr_id)
            .or_insert_with(|| OspfNeighbor::new(router_id, src, now));
        let before = entry.fsm.is_bidirectional().then(|| entry.candidate());
        // The neighbour is stored under its key; what it is *called* comes off
        // the packet, and is kept current in case it renumbers.
        entry.fsm.router_id = router_id;
        entry.addr = src;
        entry.last_seen = now;
        entry.fsm.priority = hello.router_priority;
        // Right after a graceful restart it does not know its role yet. It keeps the one from
        // before, or the LAN would get another DR (RFC 3623 §3).
        if entry.helper.is_none() || !hello.designated_router.is_unspecified() {
            entry.fsm.declared_dr = declared_dr;
            entry.fsm.declared_bdr = declared_bdr;
        }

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
            info!(interface = %iface.name, neighbor = %nbr_id, from = ?prev_state, to = ?new_state, "OSPF neighbour state change");
        }

        let names_backup = !hello.backup_designated_router.is_unspecified();
        let resumes = self.cfg.graceful_restart
            && after.is_some_and(|said| iface.fsm.resume_role(&said, names_backup));
        let event = if resumes {
            Some(InterfaceEvent::BackupSeen)
        } else {
            let (before, after) = (before.as_ref(), after.as_ref());
            hello_event(iface.fsm.state, before, after, names_backup)
        };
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
        info!(interface = %iface.name, neighbor = %nbr_id, from = ?NeighborState::Init, to = ?n.fsm.state, "OSPF neighbour state change");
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
        // `dr` and `bdr` are Router IDs; `nbr_id` is the map key, which on a
        // DR-electing link is an address — so the comparison goes through the
        // neighbour rather than through the key.
        let rid = iface
            .neighbors
            .get(&nbr_id)
            .map_or(nbr_id, |n| n.fsm.router_id);
        iface.fsm.is_dr_or_bdr() || iface.fsm.dr == rid || iface.fsm.bdr == rid
    }

    /// Drive an interface FSM event and return whether the DR/BDR changed.
    fn run_interface_event(&mut self, idx: usize, ev: InterfaceEvent) -> bool {
        let cands = candidates(&self.ifaces[idx]);
        let iface = &mut self.ifaces[idx];
        let before = iface.fsm;
        let _ = iface.fsm.handle(ev, &cands);
        let changed = iface.fsm != before;
        if changed {
            info!(interface = %iface.name, state = ?iface.fsm.state, dr = %iface.fsm.dr, bdr = %iface.fsm.bdr, "OSPF DR election");
        }
        changed
    }

    /// After an election, re-evaluate whether each neighbour should now be
    /// adjacent (§10.4 "AdjOK?").
    async fn reeval_adjacencies(&mut self, idx: usize) {
        // The map keys, because every lookup below is by key.
        let nbr_ids: Vec<Ipv4Addr> = self.ifaces[idx]
            .neighbors
            .iter()
            .filter(|(_, n)| n.fsm.is_bidirectional())
            .map(|(k, _)| *k)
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
                info!(interface = %self.ifaces[idx].name, neighbor = %nbr_id, from = ?prev, to = ?new, "OSPF neighbour state change");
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
                    let n = self.ifaces[idx].neighbors.get_mut(&nbr_id);
                    if let Some(helper) = n.and_then(|n| n.helper.as_mut()) {
                        helper.was_down = true;
                    } else {
                        self.reoriginate_and_flood().await;
                        self.schedule_spf();
                    }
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
        let area = self.ifaces[idx].area;
        let options = self.dd_options(area);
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
        let dst = n.addr;
        let iface = &self.ifaces[idx];
        let dd = DatabaseDescription {
            interface_mtu: iface.mtu.get(),
            options,
            flags: DD_FLAG_INIT | DD_FLAG_MORE | DD_FLAG_MASTER,
            dd_sequence: seq,
            lsa_headers: vec![],
        };
        let bytes = self.dd_packet(iface, dd);
        info!(neighbor = %nbr_id, seq, "OSPF starting Database Exchange");
        send(&iface.sock, dst, &bytes).await;
    }

    async fn handle_dd(&mut self, idx: usize, nbr_id: Ipv4Addr, dd: &DatabaseDescription) {
        let self_id = self.cfg.router_id;
        let mtu_ignore = self.cfg.mtu_ignore;
        let foreign = self.describes_foreign_lsas(idx, dd);
        let iface = &mut self.ifaces[idx];
        let Some(n) = iface.neighbors.get_mut(&nbr_id) else {
            return;
        };
        // The higher Router ID is the master. Not `nbr_id`: on a broadcast link that is
        // the neighbour's address, and if both ends compare unlike things each can take
        // itself for the slave, over and over.
        let nbr_router_id = n.fsm.router_id;
        // RFC 2328 §10.6: reject a DD that names a larger Interface MTU than ours —
        // the neighbour could send packets that this interface cannot receive.
        if !n.mtu_check.accepts(
            "OSPFv2",
            &iface.name,
            nbr_router_id,
            (dd.interface_mtu, iface.mtu.get()),
            mtu_ignore,
        ) {
            return;
        }
        if n.fsm.state == NeighborState::Init {
            if n.helper.is_some() && iface.fsm.iface_type.elects_dr() {
                // Not what §10.6 says. It restarts gracefully and has yet to name its role on
                // the LAN. The helpers stop when all are Full, and one that does not know the
                // role by then may elect another DR. The routes stay meanwhile, so wait for its
                // next Hello, at most until the help ends.
                return;
            }
            self.two_way_by_dd(idx, nbr_id).await;
        }
        let n = self.ifaces[idx].neighbors.get_mut(&nbr_id).unwrap();
        let is_init = dd.flags & DD_FLAG_INIT != 0
            && dd.flags & DD_FLAG_MORE != 0
            && dd.flags & DD_FLAG_MASTER != 0
            && dd.lsa_headers.is_empty();

        match n.fsm.state {
            NeighborState::ExStart => {
                if is_init && u32::from(nbr_router_id) > u32::from(self_id) {
                    n.last_received_dd = Some(dd_identity(dd));
                    self.negotiation_done(idx, nbr_id, false, dd.dd_sequence)
                        .await;
                } else if dd.flags & DD_FLAG_INIT == 0
                    && dd.flags & DD_FLAG_MASTER == 0
                    && u32::from(nbr_router_id) < u32::from(self_id)
                {
                    let our_seq = n.dd_seq;
                    // One with LSAs that do not belong here is not an answer: our
                    // first DD is repeated until a right one arrives.
                    if dd.dd_sequence == our_seq && !foreign {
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
        let headers = self.db_headers(self.ifaces[idx].area);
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
        let foreign = self.describes_foreign_lsas(idx, dd);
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
        // part of the neighbour's database. An AS-external LSA described in a stub
        // area counts as one too.
        if n.fsm.state != NeighborState::Exchange
            || dd.dd_sequence != expected
            || dd_seqnum_mismatch(recv_init, recv_master, master)
            || foreign
        {
            let acts = n
                .fsm
                .handle(NeighborEvent::SeqNumberMismatch, NeighborContext::default());
            debug!(neighbor = %nbr_id, sequence = dd.dd_sequence, expected, flags = dd.flags, foreign, "OSPF Database Description out of sequence or with LSAs foreign to the area: starting the exchange over");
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
        let options = self.dd_options(self.ifaces[idx].area);
        let max_headers = DatabaseDescription::max_headers(self.max_body(&self.ifaces[idx]));
        let iface = &mut self.ifaces[idx];
        let mtu = iface.mtu.get();
        let n = iface.neighbors.get_mut(&nbr_id).unwrap();
        n.prepare_next_dd(mtu, options, max_headers);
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
        let bytes = self.dd_packet(iface, dd);
        send(&iface.sock, addr, &bytes).await;
    }

    /// Whether a Database Description lists AS-external LSAs in an area that has none
    /// (§10.6). We would ask for them and drop the answers, for ever.
    fn describes_foreign_lsas(&self, idx: usize, dd: &DatabaseDescription) -> bool {
        self.no_externals(self.ifaces[idx].area)
            && dd
                .lsa_headers
                .iter()
                .any(|h| h.ls_type == LsType::AsExternal)
    }

    /// Note which of the neighbour's advertised LSAs we need (§10.6 / §10.9). Opaque ones are
    /// not among them: `handle_lsu` keeps none, so a request for one would stay open.
    fn process_dd_headers(&mut self, idx: usize, nbr_id: Ipv4Addr, headers: &[LsaHeader]) {
        let area = self.ifaces[idx].area;
        let has_old_copies = headers.iter().any(|h| {
            h.advertising_router == self.cfg.router_id
                && (self.need_lsa(area, h) || self.is_old_copy(area, h))
        });
        let needed: Vec<LsaHeader> = headers
            .iter()
            .filter(|h| !h.ls_type.is_opaque() && self.need_lsa(area, h))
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
        let bytes = self.packet(iface, body);
        send(&iface.sock, addr, &bytes).await;
    }

    /// Answer a neighbour's Link State Request with the requested LSAs (§10.7).
    async fn handle_lsr(&mut self, idx: usize, nbr_id: Ipv4Addr, req: &LinkStateRequest) {
        let area = self.ifaces[idx].area;
        match self.ifaces[idx].neighbors.get(&nbr_id) {
            Some(n) if n.fsm.state >= NeighborState::Exchange => {}
            _ => return,
        }
        let lsas: Option<Vec<Lsa>> = req
            .entries
            .iter()
            .map(|e| {
                self.lsdb_for(area, e.ls_type)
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
        let packets = self.update_packets(iface, lsas);
        send_all(&iface.sock, addr, &packets).await;
    }

    /// A Grace-LSA (RFC 3623) that arrived on the interface `idx`: its originator restarts and
    /// asks for our help on this link, or, with an LSA at MaxAge, is done.
    ///
    /// The originator, not the sender: on a LAN the DR floods the LSA of another router.
    fn handle_grace_lsa(&mut self, idx: usize, lsa: &Lsa, now: u64) {
        let LsaBody::Opaque(o) = &lsa.body else {
            return;
        };
        let router_id = lsa.header.advertising_router;
        let Some(grace) = wren_ospf::grace::GraceLsa::decode(&o.data) else {
            debug!(neighbor = %router_id, "ignoring malformed Grace-LSA");
            return;
        };
        let mut neighbors = self.ifaces[idx].neighbors.values_mut();
        let Some(n) = neighbors.find(|n| n.fsm.router_id == router_id) else {
            return;
        };
        if lsa.header.ls_age >= wren_ospf::MAX_AGE {
            if let Some(helper) = &mut n.helper {
                // It is Full; on our side the exchange may still take a moment.
                helper.deadline = helper.deadline.min(now + RXMT_INTERVAL_SECS);
                info!(neighbor = %router_id, "OSPF graceful-restart helper: neighbour signalled completion");
            }
            return;
        }
        // Only a Full neighbour is helped, and only for a bounded period: a requested
        // `grace_period` of up to u32::MAX seconds (~136 years) would keep the adjacency
        // from inactivity and BFD-down teardown for that long.
        if n.fsm.state != NeighborState::Full {
            debug!(neighbor = %router_id, "ignoring Grace-LSA from a non-Full neighbour");
            return;
        }
        // A copy from before the end of the last restart, which the DR of the LAN can send
        // again. The sequence number does not tell: each restart can begin with the same one.
        let originated = now.saturating_sub(lsa.header.ls_age.into());
        if n.helped_until.is_some_and(|end| originated <= end) {
            return;
        }
        // The period began when the LSA was originated.
        let left = grace.grace_period.saturating_sub(lsa.header.ls_age.into());
        let period = u64::from(left).min(MAX_GRACE_PERIOD);
        if period == 0 {
            return;
        }
        if n.helper.is_none() {
            info!(neighbor = %router_id, grace_period = period, reason = ?grace.reason, "OSPF graceful-restart helper: entering helper mode");
        }
        // A repetition, or the next restart: either way it has not been down yet.
        n.helper = Some(GrHelper {
            deadline: now + period,
            was_down: false,
        });
    }

    /// Process a Link State Update (§13): install newer LSAs into the area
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
            // Opaque LSAs (RFC 5250) are not part of the SPF database. A link-local
            // (type-9) Grace-LSA (RFC 3623) puts us into helper mode for the neighbour;
            // any other opaque LSA is acknowledged but not stored or re-flooded (we do
            // not yet interpret area/AS-scope opaque LSAs). Either way, never route an
            // opaque LSA through the SPF flooding/LSDB path below.
            if lsa.header.ls_type.is_opaque() {
                if lsa.header.ls_type == LsType::OpaqueLink
                    && wren_ospf::lsa::opaque_type_of(lsa.header.link_state_id)
                        == wren_ospf::grace::OPAQUE_TYPE_GRACE
                {
                    self.handle_grace_lsa(idx, &lsa, now);
                }
                ack_headers.push(lsa.header);
                continue;
            }
            let is_ext = lsa.header.ls_type == LsType::AsExternal;
            // Stub and NSSA areas carry no AS-external (type-5) LSAs; drop any that
            // arrive on such an interface rather than installing or acking it.
            if is_ext && self.no_externals(area) {
                continue;
            }
            let on_request_list = self.ifaces[idx]
                .neighbors
                .get(&nbr_id)
                .map(|n| n.request_list.contains_key(&lsa.key()))
                .unwrap_or(false);
            // Seconds since we last installed this LSA identity, clamped to u16, so
            // decide_flood can apply the MinLSArrival rate limit (§13 step 5a).
            let scope = if is_ext { AS_SCOPE } else { area };
            let db_copy_age_since_install = self
                .lsa_installed_at
                .get(&(scope, lsa.key()))
                .map(|&at| now.saturating_sub(at).min(u16::MAX as u64) as u16);
            // Whether we are currently retransmitting this LSA to this neighbour: a
            // duplicate it floods back is then an implied acknowledgment (§13 step
            // 7a) — stop retransmitting, send no explicit ack.
            let on_retransmit_list = self.ifaces[idx]
                .neighbors
                .get(&nbr_id)
                .map(|n| n.retransmit_list.contains_key(&lsa.key()))
                .unwrap_or(false);
            let decision = {
                let input = FloodInput {
                    lsdb: self.lsdb_for(area, lsa.header.ls_type),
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
                    // We asked for this and it arrived, so the request is
                    // answered — whatever we go on to do with the contents.
                    // Dropping it only on the branch that installs left a
                    // neighbour holding one of our *own* pre-restart LSAs
                    // (§13.4 below) asking for it every RxmtInterval forever:
                    // the adjacency reached Loading and stayed there, and not
                    // one route crossed it. A fresh pair of routers never sees
                    // this — both databases start empty — but a peer that has
                    // been up while we restarted always does.
                    // (Other neighbours' lists are looked at when it is flooded.)
                    if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
                        n.answered(&lsa.header);
                    }
                    let third_party = lsa.header.advertising_router != self_id;
                    if !third_party {
                        // RFC 2328 §13.4: this is a more-recent instance of one of
                        // OUR OWN LSAs — a stale copy from before a restart, or a
                        // forged/purged one. Never install the foreign copy over
                        // ours; advance our sequence past it so the re-origination
                        // after this batch supersedes it across the domain and we
                        // reclaim ownership. (Without this a spoofed high-sequence
                        // purge of our LSA-ID would erase us until our own sequence
                        // caught up, which it never would.)
                        if let Some(last) = self.supersede(scope, &lsa) {
                            if is_ext {
                                self.flood_external_except(&last, Ipv4Addr::UNSPECIFIED)
                                    .await;
                            } else {
                                self.flood_lsa(area, &last).await;
                            }
                            continue;
                        }
                        let originated = self.originates_network(scope, &key);
                        if let Some(retired) = retired_self_external(self_id, originated, &lsa) {
                            // After an unplanned/graceful restart a neighbour
                            // may retain an external we no longer originate.
                            // Reclaiming its sequence alone cannot withdraw it.
                            self.external_lsdb.install(retired.clone());
                            self.flood_external_except(&retired, Ipv4Addr::UNSPECIFIED)
                                .await;
                            installed = true;
                            continue;
                        }
                        if can_be_leftover(key.0) && !originated && lsa.header.ls_age < MAX_AGE {
                            // The same for a summary, a type-7 or a Network-LSA, but we may
                            // only not know the route again yet, or not be the designated
                            // router again: see `flush_leftovers`.
                            self.areas.get_mut(&area).unwrap().lsdb.install(lsa);
                            self.lsa_installed_at.insert((scope, key), now);
                            continue;
                        }
                        reclaim_self = true;
                        continue;
                    }
                    if is_ext {
                        reflood_ext.push(lsa.clone());
                        self.external_lsdb.install(lsa);
                    } else {
                        reflood_area.push(lsa.clone());
                        self.areas.get_mut(&area).unwrap().lsdb.install(lsa);
                    }
                    // Stamp the install time so a subsequent instance arriving within
                    // MinLSArrival is rate-limited (§13 step 5a).
                    self.lsa_installed_at.insert((scope, key), now);
                    installed = true;
                }
                FloodDecision::DirectAck => ack_headers.push(lsa.header),
                // §13 step 7a: the neighbour flooded back an LSA we were
                // retransmitting to it — an implied acknowledgment. Clear it from
                // the retransmit list (below) and send no explicit ack.
                FloodDecision::ImpliedAck => implied_acks.push(lsa.header),
                // §13 step 8: our database copy is more recent than the one the
                // neighbour sent. Send our copy straight back to it (no ack) so it
                // converges now instead of waiting for our next periodic reflood.
                FloodDecision::SendBack => send_back.push(lsa.key()),
                // §13 step 6: the neighbour sent an LSA that is on its request list
                // yet is not newer than our copy — a Database Exchange error. The
                // adjacency is inconsistent; restart it (below) and leave the rest of
                // this update alone.
                FloodDecision::BadLsReq => {
                    bad_ls_req = true;
                    break;
                }
                _ => {}
            }
        }

        if !send_back.is_empty() {
            let lsas: Vec<Lsa> = send_back
                .iter()
                .filter_map(|key| self.lsdb_for(area, key.0).get(key).cloned())
                .collect();
            let iface = &self.ifaces[idx];
            let packets = self.update_packets(iface, lsas);
            send_all(&iface.sock, src_addr, &packets).await;
        }

        if !implied_acks.is_empty() {
            if let Some(n) = self.ifaces[idx].neighbors.get_mut(&nbr_id) {
                clear_acked_lsas(&mut n.retransmit_list, &implied_acks);
            }
        }
        if !ack_headers.is_empty() {
            let iface = &self.ifaces[idx];
            let packets = self.ack_packets(iface, ack_headers);
            send_all(&iface.sock, src_addr, &packets).await;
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
        let full = |n: &OspfNeighbor| n.fsm.state == NeighborState::Full;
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

    /// Build this router's Router-LSA for `area` from the interfaces in that area
    /// (sequence filled by [`Ospf::install_originated`]). The B-bit is set when we
    /// are an area border router.
    fn build_router_lsa(&self, area: Ipv4Addr) -> Lsa {
        let cost = self.cfg.cost;
        let subnet = |network: Ipv4Addr, len: u8, metric: u16| RouterLink {
            link_id: network,
            link_data: len_to_mask(len),
            link_type: RouterLinkType::Stub,
            metric,
        };
        let stub = |iface: &Iface| subnet(iface.network(), iface.mask_len, cost);
        let mut links = Vec::new();
        for iface in self.ifaces.iter().filter(|i| i.area == area) {
            if iface.passive {
                // A passive interface forms no adjacency; its prefix is advertised
                // as a stub link regardless of the interface's network type.
                links.push(stub(iface));
            } else if self.cfg.iface_type == InterfaceType::PointToPoint {
                for n in iface.neighbors.values().filter(|n| n.is_adjacent()) {
                    links.push(RouterLink {
                        link_id: n.fsm.router_id,
                        link_data: iface.addr,
                        link_type: RouterLinkType::PointToPoint,
                        metric: cost,
                    });
                }
                links.push(stub(iface));
            } else if self.cfg.iface_type.elects_dr() {
                match self.transit_dr_addr(iface) {
                    Some(dr_addr) => links.push(RouterLink {
                        link_id: dr_addr,
                        link_data: iface.addr,
                        link_type: RouterLinkType::Transit,
                        metric: cost,
                    }),
                    None => links.push(stub(iface)),
                }
            } else {
                links.push(stub(iface));
            }
            for (network, len) in &iface.more_subnets {
                links.push(subnet(*network, *len, cost));
            }
        }
        for lo in self.loopbacks.iter().filter(|lo| lo.area == area) {
            links.extend(lo.addrs.iter().map(|addr| subnet(*addr, 32, 0)));
        }
        let mut flags = 0u8;
        if self.is_abr() {
            flags |= RTR_FLAG_B;
        }
        // Outside the NSSA its border router is the ASBR of what it translates
        // (RFC 3101 §3.1).
        if self.is_asbr() || (self.is_nssa_border() && !self.no_externals(area)) {
            flags |= RTR_FLAG_E;
        }
        Lsa {
            header: self.self_header(LsType::Router, self.cfg.router_id, self.area_options(area)),
            body: LsaBody::Router(RouterLsa { flags, links }),
        }
    }

    /// Whether this router redistributes external routes (an AS boundary router).
    fn is_asbr(&self) -> bool {
        !self.externals.is_empty()
    }

    /// Whether this router is an area border router of an NSSA.
    fn is_nssa_border(&self) -> bool {
        self.is_abr() && self.areas.keys().any(|area| self.is_nssa(*area))
    }

    /// (Re)originate this ASBR's AS-external (type-5) LSAs from [`Ospf::externals`]
    /// into the AS-wide database, flush those no longer present (MAX_AGE), and
    /// flood every change. Called at startup (no neighbours yet → the flood is a
    /// no-op and the LSAs propagate via Database Exchange) and on every
    /// redistribution change.
    async fn originate_externals(&mut self) {
        // Whether we were an AS boundary router before this pass, so the change
        // can be noticed below. See the re-origination at the end.
        let was_asbr = self.is_asbr();
        self.originate_type_5().await;
        // The same destinations are also originated as NSSA type-7 LSAs into any
        // NSSA area we are attached to (RFC 3101 §2).
        self.originate_nssa().await;

        // Becoming (or ceasing to be) an ASBR changes this router's own
        // Router-LSA: RFC 2328 §12.4.1 puts the E bit there, and §16.4 says a
        // type-5 LSA is only usable once its advertising router is reachable **as
        // an ASBR**. Originating externals without re-announcing that bit means
        // every conforming neighbour floods our LSAs faithfully, keeps them in its
        // database, and installs none of them.
        //
        // Found against FRR on real hardware, and it is exactly the failure a
        // second implementation exists to find: wren-to-wren worked throughout,
        // because the receiving side did not insist on the flag it was never sent.
        // FRR does insist, correctly, and simply showed `Flags: 0x0` next to an
        // empty border-router table while the externals sat there being ignored.
        if self.is_asbr() != was_asbr {
            self.reoriginate_and_flood().await;
        }
    }

    /// Originate the type-5 LSAs of what we redistribute and of what we translate from
    /// type 7. A network that is both has one LSA, for our own route.
    async fn originate_type_5(&mut self) {
        let own = self.externals.iter().map(|(prefix, external)| {
            let body = AsExternalLsa {
                network_mask: len_to_mask(prefix.len()),
                external_type2: true,
                metric: external.metric,
                forwarding_address: Ipv4Addr::UNSPECIFIED,
                route_tag: 0,
            };
            (*prefix, body)
        });
        let translated = self.translated.iter().map(|(p, body)| (*p, *body));
        let want = translated
            .chain(own)
            .map(|(prefix, body)| (prefix, (OPT_E, LsaBody::AsExternal(body))))
            .collect();
        self.originate_networks(AS_SCOPE, LsType::AsExternal, want)
            .await;
    }

    /// Originate an LSA of `ls_type` in `scope` for each of `want`, a network with the
    /// options and the body, and age out the one of every other network.
    async fn originate_networks(
        &mut self,
        scope: Ipv4Addr,
        ls_type: LsType,
        want: BTreeMap<Prefix, (u8, LsaBody)>,
    ) {
        let router_id = self.cfg.router_id;
        let ids = self.network_ids.entry((scope, ls_type)).or_default();
        let before = ids.iter().map(|id| (ls_type, id, router_id)).collect();
        ids.assign(want.keys().copied());
        let ids: Vec<Option<Ipv4Addr>> = want.keys().map(|network| ids.get(network)).collect();
        let mut lsas = BTreeMap::new();
        for ((network, (options, body)), id) in want.into_iter().zip(ids) {
            let Some(id) = id else {
                debug!(%network, ?ls_type, "no LSA for this network: more specific ones cover it completely and need all its Link State IDs");
                continue;
            };
            let header = self.self_header(ls_type, id, options);
            let lsa = Lsa { header, body };
            lsas.insert(lsa.key(), lsa);
        }
        for lsa in self.replace_originated(scope, &before, lsas) {
            if scope == AS_SCOPE {
                self.flood_external_except(&lsa, Ipv4Addr::UNSPECIFIED)
                    .await;
            } else {
                self.flood_lsa(scope, &lsa).await;
            }
        }
    }

    /// Whether we currently originate this LSA of type 2, 3, 4, 5 or 7.
    fn originates_network(&self, scope: Ipv4Addr, key: &LsaKey) -> bool {
        if key.0 == LsType::Network {
            let area = self.areas.get(&scope);
            return area.is_some_and(|a| a.originated_networks.contains(key));
        }
        self.network_ids
            .get(&(scope, key.0))
            .is_some_and(|ids| ids.contains(key.1))
    }

    /// Originate this ASBR's external destinations as NSSA type-7 LSAs into each
    /// not-so-stubby area it is attached to (RFC 3101 §2). The body is identical to
    /// a type-5; the area border router translates it to type-5 for the rest of the
    /// AS, which takes the P-bit and a forwarding address (§2.3). A border router
    /// originates the type-5 itself and leaves both out (§2.4).
    async fn originate_nssa(&mut self) {
        self.local.refresh();
        let nssa_areas: Vec<Ipv4Addr> = self
            .areas
            .keys()
            .copied()
            .filter(|a| self.is_nssa(*a))
            .collect();
        for area in nssa_areas {
            let mut want = BTreeMap::new();
            for (prefix, External { metric, next_hop }) in &self.externals {
                let forwarding_address = self.nssa_forwarding_address(area, *next_hop);
                // Type-7 (RFC 3101): the N/P-bit, not the E-bit.
                let options = forwarding_address.map_or(0, |_| OPT_NP);
                let body = LsaBody::AsExternal(AsExternalLsa {
                    network_mask: len_to_mask(prefix.len()),
                    external_type2: true,
                    metric: *metric,
                    forwarding_address: forwarding_address.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    route_tag: 0,
                });
                want.insert(*prefix, (options, body));
            }
            if self.is_abr() && self.wants_nssa_default(area) {
                want.insert(default_route(), (0, self.nssa_default()));
            }
            self.originate_networks(area, LsType::Nssa, want).await;
        }
    }

    /// The forwarding address of a type-7 LSA we originate into the NSSA `area` for a
    /// route via `next_hop` (RFC 3101 §2.3): the next hop itself if the area has a route
    /// to it, because it is on one of our networks there, or else an address of ours in
    /// the area, a loopback one first. `None` if the LSA is not to be translated.
    fn nssa_forwarding_address(
        &self,
        area: Ipv4Addr,
        next_hop: Option<Ipv4Addr>,
    ) -> Option<Ipv4Addr> {
        if self.is_abr() {
            return None;
        }
        let ifaces = || {
            self.ifaces
                .iter()
                .filter(|i| i.area == area && self.local.is_up(&i.name))
        };
        let mut subnets = ifaces().flat_map(Iface::subnets);
        let direct = next_hop
            .filter(|gw| !self.local.contains(*gw))
            .filter(|gw| subnets.any(|(net, len)| on_same_subnet(*gw, net, len)));
        let is_local = |addr: &Ipv4Addr| self.local.contains(*addr);
        let loopbacks = self.loopbacks.iter().filter(|lo| lo.area == area);
        direct
            .or_else(|| loopbacks.flat_map(|lo| &lo.addrs).copied().find(is_local))
            .or_else(|| {
                ifaces()
                    .filter(|i| is_local(&i.addr))
                    .min_by_key(|i| i.mask_len != 32)
                    .map(|i| i.addr)
            })
            .or_else(|| {
                // The first address of the interface was removed while we run.
                ifaces().flat_map(Iface::subnets).find_map(|(net, len)| {
                    let mut addrs = self.local.ipv4();
                    addrs.find(|addr| on_same_subnet(*addr, net, len))
                })
            })
    }

    /// Fold a redistribution change from the central router into the external set
    /// and re-originate. OSPFv2 is IPv4-only, so non-IPv4 routes are ignored. When
    /// the ASBR status flips (first external added / last removed) the Router-LSA's
    /// E-bit changes, so it (and the summaries) are re-originated too.
    async fn apply_redistribution(&mut self, r: Redistribution) {
        let was_asbr = self.is_asbr();
        match r {
            Redistribution::Announce(route) => {
                if !route.prefix.is_ipv4() {
                    return;
                }
                let metric = self.cfg.redistribute_metric;
                let external = External {
                    metric,
                    next_hop: next_hop(&route),
                };
                if self.externals.insert(route.prefix, external) == Some(external) {
                    return; // already redistributed like this — nothing to do
                }
                info!(prefix = %route.prefix, metric, "OSPF redistributing external route (type-5)");
            }
            Redistribution::Withdraw(prefix) => {
                if self.externals.remove(&prefix).is_none() {
                    return; // not one of ours
                }
                info!(%prefix, "OSPF withdrawing redistributed external route");
            }
        }
        if self.is_asbr() != was_asbr {
            // The E-bit on our Router-LSA just changed; re-flood it.
            self.reoriginate_and_flood().await;
        }
        self.originate_externals().await;
        self.run_spf_and_announce().await;
    }

    /// The DR's interface address on `iface` if we are fully adjacent to it.
    fn transit_dr_addr(&self, iface: &Iface) -> Option<Ipv4Addr> {
        let dr = iface.fsm.dr;
        if dr.is_unspecified() {
            return None;
        }
        let adjacent = if dr == self.cfg.router_id {
            iface.neighbors.values().any(|n| n.is_adjacent())
        } else {
            iface
                .neighbors
                .values()
                .any(|n| n.fsm.router_id == dr && n.is_adjacent())
        };
        adjacent.then(|| self.router_id_to_addr(iface, dr))
    }

    /// The Network-LSA we should originate for `idx` as its DR, or `None`.
    fn build_network_lsa(&self, idx: usize) -> Option<Lsa> {
        let iface = &self.ifaces[idx];
        if !iface.fsm.iface_type.elects_dr() || iface.fsm.dr != self.cfg.router_id {
            return None;
        }
        let mut attached = vec![self.cfg.router_id];
        for n in iface.neighbors.values().filter(|n| n.is_adjacent()) {
            attached.push(n.fsm.router_id);
        }
        if attached.len() < 2 {
            return None;
        }
        Some(Lsa {
            header: self.self_header(LsType::Network, iface.addr, self.area_options(iface.area)),
            body: LsaBody::Network(NetworkLsa {
                network_mask: len_to_mask(iface.mask_len),
                attached_routers: attached,
            }),
        })
    }

    /// A header for an LSA we originate (sequence/checksum/length filled later).
    fn self_header(&self, ls_type: LsType, link_state_id: Ipv4Addr, options: u8) -> LsaHeader {
        LsaHeader {
            ls_age: 0,
            // The Options E-bit must match the area's external capability (RFC 2328
            // §12.1.2): 0 in a stub/NSSA area, OPT_E elsewhere. AS-external (type-5)
            // LSAs are always OPT_E; type-7 carry the N/P-bit. Callers pass the
            // right value (`area_options` for area-scoped LSAs) rather than a
            // hardcoded OPT_E, which was wrong for every stub/NSSA self-LSA.
            options,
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
        let db = self.lsdb_mut(scope)?;
        let held = db.get(&key);
        let is_current = held.is_some_and(|held| {
            i64::from(held.header.ls_seq) + 1 == next_seq
                && held.header.ls_age.max(lsa.header.ls_age) < MAX_AGE
                && held.header.options == lsa.header.options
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

    /// Originate the LSAs of `want` that are new or changed, and age out those of
    /// `before`, the keys of the last time, that are no longer wanted. Returns what to
    /// flood.
    fn replace_originated(
        &mut self,
        scope: Ipv4Addr,
        before: &HashSet<LsaKey>,
        want: BTreeMap<LsaKey, Lsa>,
    ) -> Vec<Lsa> {
        let db = self.lsdb_of(scope);
        let retired: Vec<Lsa> = before
            .iter()
            .filter(|key| !want.contains_key(key))
            .filter_map(|key| db.get(key).cloned())
            .map(|mut lsa| {
                lsa.header.ls_age = MAX_AGE;
                lsa
            })
            .collect();
        // New LSAs first: a network may have moved to one from an LSA that changes now.
        let (known, new): (Vec<Lsa>, Vec<Lsa>) = want
            .into_values()
            .partition(|lsa| before.contains(&lsa.key()));
        new.into_iter()
            .chain(known)
            .chain(retired)
            .filter_map(|lsa| self.install_originated(scope, lsa))
            .collect()
    }

    /// Advance every LSDB's age by `secs` (RFC 2328 §14) and remove any LSA that
    /// has thereby reached MaxAge — a foreign LSA whose originator stopped
    /// refreshing it, or one we deliberately flushed. Re-runs SPF when a removal
    /// changed the topology. Our own LSAs are refreshed by the LSRefreshTime
    /// timer before they can age out, so this only reaps genuinely-dead LSAs and
    /// keeps the database bounded across neighbour churn.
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
            let db = self.lsdb_mut(*scope);
            db.is_none_or(|db| db.get(key).is_none())
        });
        for key in &gone {
            self.lsa_seqs.remove(key);
        }
        !gone.is_empty()
    }

    /// The database of `scope`, an area or [`AS_SCOPE`], to change it.
    fn lsdb_mut(&mut self, scope: Ipv4Addr) -> Option<&mut Lsdb> {
        if scope == AS_SCOPE {
            Some(&mut self.external_lsdb)
        } else {
            Some(&mut self.areas.get_mut(&scope)?.lsdb)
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
        self.external_lsdb.remove_max_aged(&pending);
    }

    /// Age out the summaries, type-7 and Network-LSAs of ours that a neighbour returned and
    /// that we have not originated again within `LEFTOVER_SECS` (RFC 2328 §13.4). They are
    /// from before a restart, or could not be withdrawn because the link was down. The
    /// neighbours would keep them for up to an hour. Right after the restart is too early: the routes from
    /// other neighbours are not there yet, and an LSA that is aged out and comes back
    /// within a second is ignored at first (MinLSArrival).
    async fn flush_leftovers(&mut self, now: u64) {
        let Some(known_at) = self.routes_known_since(now) else {
            return;
        };
        let mut due = Vec::new();
        for (area, state) in &self.areas {
            for lsa in state.lsdb.iter() {
                let key = lsa.key();
                let is_leftover = can_be_leftover(key.0)
                    && key.2 == self.cfg.router_id
                    && lsa.header.ls_age < MAX_AGE
                    && !self.originates_network(*area, &key);
                let since = self.lsa_installed_at.get(&(*area, key));
                if is_leftover
                    && now >= since.map_or(known_at, |at| known_at.max(*at)) + LEFTOVER_SECS
                {
                    due.push((*area, lsa.clone()));
                }
            }
        }
        for (area, mut lsa) in due {
            info!(id = %lsa.header.link_state_id, ls_type = ?lsa.header.ls_type, "OSPF withdrawing an old LSA of ours that a neighbour returned");
            lsa.header.ls_age = MAX_AGE;
            if let Some(lsa) = self.install_originated(area, lsa) {
                self.flood_lsa(area, &lsa).await;
            }
        }
    }

    /// Since when, after our start, the neighbours have told us what they know: every link
    /// has a Full one, also those we still wait for, and none is still in the exchange, or the
    /// time for it is over. In a graceful restart it is the end
    /// of the grace period, because a change of our LSAs before ends it (RFC 3623 §3.2).
    fn routes_known_since(&mut self, now: u64) -> Option<u64> {
        let wait = u64::from(self.cfg.dead_interval);
        let (all_full, latest) = if self.cfg.graceful_restart {
            (false, wait.max(self.cfg.grace_period.into()))
        } else {
            let is_full = |n: &OspfNeighbor| n.fsm.state == NeighborState::Full;
            let in_exchange = |n: &OspfNeighbor| {
                use NeighborState::{ExStart, Exchange, Loading};
                matches!(n.fsm.state, ExStart | Exchange | Loading)
            };
            let mut links = self.ifaces.iter().filter(|i| !i.passive);
            let known = links.all(|i| {
                let mut neighbors = i.neighbors.values();
                neighbors.clone().any(is_full) && !neighbors.any(in_exchange)
            });
            (known && self.waiting.is_empty(), wait)
        };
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

    /// Re-originate all of this router's LSAs into every area (Router-LSA, the
    /// Network-LSAs it is DR for, and — as an ABR — the inter-area Summary-LSAs),
    /// flushing those it should no longer originate, and flood each.
    async fn reoriginate_and_flood(&mut self) {
        let areas: Vec<Ipv4Addr> = self.areas.keys().copied().collect();
        for area in areas {
            let router = self.build_router_lsa(area);
            let router = self.install_originated(area, router);

            let want: BTreeMap<LsaKey, Lsa> = (0..self.ifaces.len())
                .filter(|idx| self.ifaces[*idx].area == area)
                .filter_map(|idx| self.build_network_lsa(idx))
                .map(|lsa| (lsa.key(), lsa))
                .collect();
            let slot = &mut self.areas.get_mut(&area).unwrap().originated_networks;
            let before = mem::replace(slot, want.keys().copied().collect());
            let networks = self.replace_originated(area, &before, want);

            for lsa in router.iter().chain(&networks) {
                self.flood_lsa(area, lsa).await;
            }
        }
        self.originate_summaries().await;
    }

    /// Originate the inter-area Summary-LSAs (§12.4.3) an area border router
    /// injects: into the backbone, every non-backbone area's intra-area routes;
    /// into each non-backbone area, the routes of all other areas, also those known
    /// only from the summaries in the backbone.
    async fn originate_summaries(&mut self) {
        let areas: Vec<Ipv4Addr> = self.areas.keys().copied().collect();
        if !self.is_abr() {
            // Our interfaces may just have become ones in a single area: we do not reach the
            // others any more.
            for area in areas {
                for kind in [LsType::SummaryNetwork, LsType::SummaryAsbr] {
                    self.originate_networks(area, kind, BTreeMap::new()).await;
                }
            }
            if !mem::take(&mut self.translated).is_empty() {
                self.originate_type_5().await;
            }
            return;
        }
        let intra: BTreeMap<Ipv4Addr, spf::SpfResult> =
            areas.iter().map(|a| (*a, self.intra_area(*a))).collect();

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
        // A path through an area without type-5 LSAs does not count for them.
        let with_externals = || intra.iter().filter(|(area, _)| !self.no_externals(**area));
        asbrs_beyond.retain(|id, _| with_externals().all(|(_, res)| !res.routers.contains_key(id)));

        for &dest in &areas {
            // The backbone gets only what is inside our areas, or the summaries would go round.
            let sources = areas.iter().filter(|a| **a != dest);
            let routes = sources
                .flat_map(|a| &intra[a].routes)
                .chain(beyond.iter().filter(|_| dest != BACKBONE))
                .filter(|r| r.cost < LS_INFINITY);
            // The lowest cost to each destination network.
            let mut want_routes: BTreeMap<Prefix, u32> = BTreeMap::new();
            for r in routes {
                let slot = want_routes.entry(r.prefix).or_insert(r.cost);
                *slot = (*slot).min(r.cost);
            }
            // The area needs no summary for what is inside it.
            for r in &intra[&dest].routes {
                want_routes.remove(&r.prefix);
            }
            // Into a totally-stubby / totally-NSSA ("no-summary") area the ABR
            // suppresses the inter-area type-3 summaries entirely — the injected
            // default below (a type-3 default for a stub, a type-7 default for an
            // NSSA) stands in for every destination outside the area.
            if self.no_summary(dest) {
                want_routes.clear();
            }
            // Into a stub area (RFC 2328 §3.6) the ABR injects a default route in
            // place of the AS-external LSAs the area never sees — a type-3 summary
            // for 0.0.0.0/0 at the configured cost. For a plain stub the ordinary
            // inter-area summaries are still sent too; a totally-stubby area cleared
            // them just above, so only this default remains.
            if self.is_stub(dest) {
                want_routes.insert(default_route(), self.cfg.stub_default_cost);
            }

            let options = self.area_options(dest);
            let want = want_routes
                .into_iter()
                .map(|(prefix, metric)| {
                    let network_mask = len_to_mask(prefix.len());
                    let body = LsaBody::Summary(SummaryLsa {
                        network_mask,
                        metric,
                    });
                    (prefix, (options, body))
                })
                .collect();
            self.originate_networks(dest, LsType::SummaryNetwork, want)
                .await;
            let asbrs = self.asbr_summaries(dest, &intra, &asbrs_beyond);
            self.originate_networks(dest, LsType::SummaryAsbr, asbrs)
                .await;
        }
        // As an ABR, inject the type-7 default into any totally-NSSA area, and
        // translate any NSSA type-7 LSAs to type-5 for the rest of the AS.
        self.originate_nssa().await;
        self.translate_nssa(&intra).await;
    }

    /// The ASBR-summaries (type 4) for the area `dest`: the AS boundary routers of the other
    /// areas (`intra`) and, outside the backbone, those `beyond` other border routers
    /// (§12.4.3). An area without type-5 LSAs needs none, and those in an NSSA announce
    /// type 7 only. Their Link State ID is the Router ID, like that of a host route.
    fn asbr_summaries(
        &self,
        dest: Ipv4Addr,
        intra: &BTreeMap<Ipv4Addr, spf::SpfResult>,
        beyond: &BTreeMap<Ipv4Addr, AsbrPath>,
    ) -> BTreeMap<Prefix, (u8, LsaBody)> {
        let mut costs: BTreeMap<Ipv4Addr, u32> = BTreeMap::new();
        if self.no_externals(dest) {
            return BTreeMap::new();
        }
        for (area, res) in intra {
            if *area == dest || self.no_externals(*area) {
                continue;
            }
            for (id, path) in spf::asbrs(&self.areas[area].lsdb, res, self.cfg.router_id) {
                let slot = costs.entry(id).or_insert(path.cost);
                *slot = (*slot).min(path.cost);
            }
        }
        if dest != BACKBONE {
            costs.extend(beyond.iter().map(|(id, path)| (*id, path.cost)));
        }
        let options = self.area_options(dest);
        costs
            .into_iter()
            // The area needs no help with a router inside it.
            .filter(|(id, _)| !intra[&dest].routers.contains_key(id))
            .filter(|(_, metric)| *metric < LS_INFINITY)
            .filter_map(|(id, metric)| {
                let network_mask = Ipv4Addr::UNSPECIFIED;
                let body = LsaBody::Summary(SummaryLsa {
                    network_mask,
                    metric,
                });
                Some((Prefix::new(id.into(), 32).ok()?, (options, body)))
            })
            .collect()
    }

    /// The type-7 default route (`0.0.0.0/0`) for an NSSA that wants one from its area
    /// border router. Two kinds want it (see [`Ospf::wants_nssa_default`]): a
    /// **totally-NSSA**, which carries neither AS-external (type-5) nor inter-area
    /// (type-3) summaries, so its internal routers reach every destination outside the
    /// area through this default; and a **plain NSSA** listed in `nssa-default-areas`
    /// (RFC 3101 §2.3), which keeps its summaries but still needs a path to the
    /// AS-external destinations an NSSA never carries. The LSA is identical in both cases:
    /// it is originated without the P-bit, so that no ABR translates the default into a
    /// type-5 for the rest of the AS. The cost is the same `stub_default_cost` a stub
    /// default uses.
    fn nssa_default(&self) -> LsaBody {
        LsaBody::AsExternal(AsExternalLsa {
            network_mask: len_to_mask(0),
            external_type2: true,
            metric: self.cfg.stub_default_cost,
            forwarding_address: Ipv4Addr::UNSPECIFIED,
            route_tag: 0,
        })
    }

    /// Translate the NSSA type-7 LSAs held in each not-so-stubby area into AS-external
    /// type-5 LSAs and flood them into the rest of the AS (RFC 3101 §3.2). Only an
    /// ABR translates (this is reached only after the `is_abr` guard in
    /// [`Ospf::originate_summaries`]), and only an LSA with the P-bit and a forwarding
    /// address that it could use itself, so the ASBR and the address have to be reachable
    /// in the area (`intra`, the SPF results by area). The type-5 has the same address:
    /// traffic need not pass the translator. The translator election (§3.1) is left for
    /// later, every ABR of the area translates.
    async fn translate_nssa(&mut self, intra: &BTreeMap<Ipv4Addr, spf::SpfResult>) {
        let nssa_areas: Vec<Ipv4Addr> = self
            .areas
            .keys()
            .copied()
            .filter(|a| self.is_nssa(*a))
            .collect();
        // The best type-7 LSA for each network: type 1 before type 2, then the cost, then
        // the higher Router ID. Several ASBRs can have the same route.
        let mut best = BTreeMap::new();
        let own = self.own_networks();
        for area in &nssa_areas {
            let routes = by_prefix(&intra[area].routes);
            let paths = ForwardingPaths {
                routes: &routes,
                excluded: &HashSet::new(),
                own: &own,
                local: self.local.addrs(),
            };
            let reachable = |asbr: &Ipv4Addr| intra[area].routers.contains_key(asbr);
            for (lsa, address) in self.foreign_externals(&self.areas[area].lsdb, LsType::Nssa) {
                let LsaBody::AsExternal(external) = &lsa.body else {
                    continue;
                };
                if lsa.header.options & OPT_NP == 0 {
                    continue;
                }
                let asbr = lsa.header.advertising_router;
                let path = reachable(&asbr).then(|| paths.resolve(address)).flatten();
                let Some((distance, _)) = path else {
                    debug!(id = %lsa.header.link_state_id, router = %asbr, %address, "NSSA external not translated: no path to its forwarding address in the area");
                    continue;
                };
                let cost = if external.external_type2 {
                    (external.metric, distance)
                } else {
                    (external.metric.saturating_add(distance), 0)
                };
                let rank = (external.external_type2, cost, Reverse(asbr));
                // Its Link State ID is the choice of the ASBR; ours is another matter.
                let len = u32::from(external.network_mask).leading_ones() as u8;
                let Ok(network) = Prefix::new(lsa.header.link_state_id.into(), len) else {
                    continue;
                };
                let slot = best.entry(network).or_insert((rank, *external));
                if rank < slot.0 {
                    *slot = (rank, *external);
                }
            }
        }
        self.translated = best.into_iter().map(|(n, (_, body))| (n, body)).collect();
        self.originate_type_5().await;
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
        let db = self.lsdb_mut(scope)?;
        Some(withdraw(db, foreign.clone()))
    }

    /// Have all our LSAs that a neighbour in `area` can hold originated again.
    ///
    /// An old copy of ours can have the same number and checksum as the LSA we originate
    /// now, although the content differs: the checksum is a sum modulo 255 and the same for
    /// 10.0.0.0/8 and 10.0.0.0/16. All routers take the two for one instance then (RFC
    /// 2328 §13.1). We cannot tell which LSAs this concerns, since some neighbours do not
    /// describe what we have described with the same number and checksum (RFC 5243).
    fn supersede_old_copies(&mut self, area: Ipv4Addr) {
        for ((scope, _), next_seq) in &mut self.lsa_seqs {
            if [area, AS_SCOPE].contains(scope) {
                *next_seq += 1;
            }
        }
    }

    /// On reaching Full: re-originate our LSAs, flood them and re-run SPF.
    async fn on_adjacency_full(&mut self, idx: usize, nbr_id: Ipv4Addr) {
        info!(interface = %self.ifaces[idx].name, neighbor = %nbr_id, "OSPF adjacency Full");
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
        let area = self.ifaces[idx].area;
        let external = (!self.no_externals(area)).then_some(&self.external_lsdb);
        let lsas: Vec<Lsa> = external
            .into_iter()
            .chain([&self.areas[&area].lsdb])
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
        let packets = self.update_packets(iface, lsas);
        send_all(&iface.sock, addr, &packets).await;
    }

    /// Graceful-restart restarting side (RFC 3623 §2): flood a link-local Grace-LSA on
    /// every interface, asking each Full neighbour to hold our adjacency for the grace
    /// period while we restart. Sent once, just before the OSPF task exits.
    async fn originate_grace_lsas(&self) {
        let period = self.cfg.grace_period;
        for iface in &self.ifaces {
            let grace = wren_ospf::grace::GraceLsa {
                grace_period: period,
                reason: wren_ospf::grace::RestartReason::SoftwareRestart,
                interface_address: iface.addr,
            };
            let lsa = Lsa {
                header: LsaHeader {
                    ls_age: 0,
                    options: self.area_options(iface.area),
                    ls_type: LsType::OpaqueLink,
                    link_state_id: wren_ospf::lsa::opaque_link_state_id(
                        wren_ospf::grace::OPAQUE_TYPE_GRACE,
                        0,
                    ),
                    advertising_router: self.cfg.router_id,
                    ls_seq: INITIAL_SEQUENCE_NUMBER,
                    ls_checksum: 0,
                    length: 0,
                },
                body: LsaBody::Opaque(OpaqueLsa {
                    data: grace.encode(),
                }),
            };
            let bytes = self.packet(
                iface,
                Body::LinkStateUpdate(LinkStateUpdate { lsas: vec![lsa] }),
            );
            let mut sent = 0;
            for n in iface.neighbors.values() {
                if n.fsm.state == NeighborState::Full {
                    send(&iface.sock, n.addr, &bytes).await;
                    sent += 1;
                }
            }
            if sent > 0 {
                info!(interface = %iface.name, grace_period = period, neighbours = sent, "OSPF graceful-restart: flooded Grace-LSA");
            }
        }
    }

    /// Premature-age our own LSAs before a normal stop (RFC 2328 §14.1).
    /// Otherwise a configuration restart can leave a removed external route in
    /// every neighbour's FIB for MaxAge. Never withdraw another router's LSAs.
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
            self.flood_external_except(&lsa, Ipv4Addr::UNSPECIFIED)
                .await;
        }
    }

    /// Flood one LSA to every neighbour on an interface in `area` that needs it.
    async fn flood_lsa(&mut self, area: Ipv4Addr, lsa: &Lsa) {
        self.flood_lsa_except(area, lsa, Ipv4Addr::UNSPECIFIED)
            .await;
    }

    /// Flood one LSA to every neighbour in `area` that needs it (§13.3: from Exchange
    /// on, see [`OspfNeighbor::takes_flooded`]) except the one at `except`, recording
    /// it on each recipient's retransmission list (§13.5) so it is resent until
    /// acknowledged.
    async fn flood_lsa_except(&mut self, area: Ipv4Addr, lsa: &Lsa, except: Ipv4Addr) {
        for idx in 0..self.ifaces.len() {
            if self.ifaces[idx].area == area {
                self.flood_on(idx, lsa, except).await;
            }
        }
    }

    /// Flood an AS-external (type-5) LSA AS-wide: to every neighbour that needs it in
    /// every area except the one at `except`, recording it on each recipient's
    /// retransmission list (§13.5). Stub and NSSA areas carry no type-5 LSAs.
    async fn flood_external_except(&mut self, lsa: &Lsa, except: Ipv4Addr) {
        for idx in 0..self.ifaces.len() {
            if !self.no_externals(self.ifaces[idx].area) {
                self.flood_on(idx, lsa, except).await;
            }
        }
    }

    /// The part of the flooding that concerns one interface.
    async fn flood_on(&mut self, idx: usize, lsa: &Lsa, except: Ipv4Addr) {
        let mut targets = Vec::new();
        for n in self.ifaces[idx].neighbors.values_mut() {
            if n.takes_flooded(&lsa.header) && n.addr != except {
                let entry = (lsa.clone(), LastSent::now());
                n.retransmit_list.insert(lsa.key(), entry);
                targets.push(n.addr);
            }
        }
        if targets.is_empty() {
            return;
        }
        let iface = &self.ifaces[idx];
        let update = LinkStateUpdate {
            lsas: vec![lsa.clone()],
        };
        let bytes = self.packet(iface, Body::LinkStateUpdate(update));
        for addr in targets {
            send(&iface.sock, addr, &bytes).await;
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
        self.local.refresh(); // for the translation of type-7 LSAs
        self.originate_summaries().await;
        self.run_spf_and_announce().await;
        self.last_spf = Some(tokio::time::Instant::now());
    }

    /// The SPF of one area.
    fn intra_area(&self, area: Ipv4Addr) -> SpfResult {
        let ifaces = self.ifaces.iter().filter(|i| i.area == area);
        let neighbors: Vec<P2pNeighbor> = ifaces
            .flat_map(|i| {
                let all = i.neighbors.values();
                let adjacent = all.filter(|n| n.is_adjacent());
                adjacent.map(|n| P2pNeighbor {
                    router_id: n.fsm.router_id,
                    local: i.addr,
                    addr: n.addr,
                })
            })
            .collect();
        spf::compute(&self.areas[&area].lsdb, self.cfg.router_id, &neighbors)
    }

    /// Run an SPF per area, fold in the inter-area routes (§16.2) and reconcile
    /// the announced routes with the router. Intra-area routes win over inter-area
    /// (§16): a prefix reachable intra-area is never overridden by a summary.
    async fn run_spf_and_announce(&mut self) {
        self.local.refresh();
        let uses_forwarding = std::iter::once((&self.external_lsdb, LsType::AsExternal))
            .chain(self.areas.values().map(|a| (&a.lsdb, LsType::Nssa)))
            .flat_map(|(lsdb, ls_type)| self.foreign_externals(lsdb, ls_type))
            .any(|(_, address)| !address.is_unspecified());
        self.uses_forwarding = uses_forwarding;
        let areas: Vec<Ipv4Addr> = self.areas.keys().copied().collect();
        let mut chosen: BTreeMap<Prefix, SpfRoute> = BTreeMap::new();
        // The best reachability to each router across areas (for the external calc).
        let mut merged = spf::SpfResult::default();
        // The routes of `chosen` through a stub area or an NSSA, and the results for the
        // NSSAs alone: the forwarding address of an external may take only some paths.
        let mut no_externals = HashSet::new();
        let mut nssas = Vec::new();

        // Intra-area routes (best by cost across areas).
        for area in &areas {
            let res = self.intra_area(*area);
            if self.is_nssa(*area) {
                nssas.push((*area, res.clone()));
            }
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
                        if self.no_externals(*area) {
                            no_externals.insert(r.prefix);
                        } else {
                            no_externals.remove(&r.prefix);
                        }
                        chosen.insert(r.prefix, r);
                    }
                }
            }
        }
        let intra_prefixes: HashSet<Prefix> = chosen.keys().copied().collect();
        let routers = merged.routers.len();

        // Inter-area routes: an ABR examines only the backbone; a non-ABR all its areas (RFC
        // 3509 §2.2).
        let inside: HashSet<Ipv4Addr> = merged.routers.keys().copied().collect();
        let sources = if self.is_abr() {
            vec![BACKBONE]
        } else {
            areas.clone()
        };
        for area in sources {
            let res = self.intra_area(area);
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

        // AS-external routes (§16.4) — least preferred: only for prefixes not
        // already covered by an intra- or inter-area route.
        let own = self.own_networks();
        let internal = chosen.clone();
        let paths = ForwardingPaths {
            routes: &internal,
            excluded: &no_externals,
            own: &own,
            local: self.local.addrs(),
        };
        self.log_unusable_externals(&self.external_lsdb, LsType::AsExternal, paths);
        for r in spf::external_routes(&self.external_lsdb, &merged, paths, self.cfg.router_id) {
            chosen.entry(r.prefix).or_insert(r);
        }
        // NSSA type-7 externals (RFC 3101): the type-7 LSAs in each NSSA area's own
        // database, computed like AS-externals but with the paths of that area only. A
        // router inside an NSSA reaches its externals this way without the type-5s the
        // area never receives.
        for (area, res) in &nssas {
            let lsdb = &self.areas[area].lsdb;
            let paths = ForwardingPaths {
                routes: &by_prefix(&res.routes),
                excluded: &HashSet::new(),
                own: &own,
                local: self.local.addrs(),
            };
            self.log_unusable_externals(lsdb, LsType::Nssa, paths);
            for r in spf::nssa_routes(lsdb, res, paths, self.cfg.router_id) {
                chosen.entry(r.prefix).or_insert(r);
            }
        }

        // One line per run at info — the counts say whether the tree reached
        // anybody; the routes themselves are debug.
        info!(
            routers,
            externals = self.external_lsdb.iter_type(LsType::AsExternal).count(),
            routes = chosen.len(),
            "OSPF SPF done"
        );
        debug!(
            routers = ?merged.routers,
            nexthops = ?merged.router_nexthops,
            routes = ?chosen
                .iter()
                .map(|(p, r)| format!("{p} cost {} via {:?}", r.cost, r.gateways))
                .collect::<Vec<_>>(),
            "OSPF SPF result"
        );
        // A route with no gateway is one of two things, and neither is for the
        // FIB: the segment this router sits on itself (§16.1 puts every directly
        // attached network on the tree at one hop, and the kernel's own connected
        // route already covers it — the router refuses to touch those anyway), or
        // a destination whose next hop could not be resolved from the neighbour's
        // LSA. `to_route` turns an empty gateway set into an on-link next hop with
        // no interface, which the netlink backend writes as interface index 0 —
        // `No such device`, retried every reconcile tick for as long as the
        // adjacency lasts. Keep such a prefix off the announced set entirely.
        chosen.retain(|prefix, r| {
            let keep = !r.gateways.is_empty();
            if !keep {
                debug!(%prefix, cost = r.cost, "OSPF route has no gateway (directly attached or unresolved); not installed");
            }
            keep
        });
        let new_prefixes: HashSet<Prefix> = chosen.keys().copied().collect();
        let vrf_table = self.cfg.vrf_table;
        for r in chosen.values() {
            let _ = self
                .updates
                .send(RouteUpdate::Announce(r.to_route().with_table(vrf_table)))
                .await;
        }
        let gone: Vec<Prefix> = self.announced.difference(&new_prefixes).copied().collect();
        for prefix in gone {
            let _ = self
                .updates
                .send(RouteUpdate::Withdraw {
                    table: vrf_table,
                    prefix,
                    protocol: wren_core::Protocol::Ospf,
                    source: 0,
                })
                .await;
        }
        self.announced = new_prefixes;
    }

    // --- Timers -----------------------------------------------------------

    /// Stop helping the neighbours on `idx` that have come back, or whose grace period is over
    /// (RFC 3623 §3.2). Returns whether that changes our LSAs.
    fn end_help(&mut self, idx: usize, now: u64) -> bool {
        let mut ended = false;
        let mut changed = false;
        let keys = self.ifaces[idx].neighbors.keys().copied();
        let no_adjacency: HashSet<Ipv4Addr> =
            keys.filter(|key| !self.adjacency_ok(idx, *key)).collect();
        for (key, n) in &mut self.ifaces[idx].neighbors {
            let Some(helper) = n.helper else { continue };
            let id = n.fsm.router_id;
            if helper.was_down && n.fsm.state == NeighborState::Full {
                info!(neighbor = %id, "OSPF graceful-restart helper: neighbour restart complete, exiting helper mode");
            } else if helper.was_down
                && n.fsm.state == NeighborState::TwoWay
                && no_adjacency.contains(key)
            {
                // It came back with another role, and so without an adjacency with us.
                info!(neighbor = %id, "OSPF graceful-restart helper: neighbour is back without its role, exiting helper mode");
                changed = true;
            } else if now >= helper.deadline {
                info!(neighbor = %id, "OSPF graceful-restart helper: grace period expired, exiting helper mode");
                changed = true; // it may not be Full yet
            } else {
                continue;
            }
            n.helper = None;
            n.helped_until = Some(now);
            ended = true;
        }
        // Until now it kept its role on the LAN.
        ended && self.run_interface_event(idx, InterfaceEvent::NeighborChange) || changed
    }

    async fn age_neighbors(&mut self, now: u64) {
        let dead_interval = self.cfg.dead_interval as u64;
        let mut changed = false;
        for idx in 0..self.ifaces.len() {
            if self.end_help(idx, now) {
                changed = true;
                self.reeval_adjacencies(idx).await;
            }
        }
        for idx in 0..self.ifaces.len() {
            let dead: Vec<Ipv4Addr> = self.ifaces[idx]
                .neighbors
                .iter()
                // A neighbour we are helping through a graceful restart is exempt from
                // the inactivity timeout — its adjacency is held so forwarding survives.
                .filter(|(_, n)| {
                    now.saturating_sub(n.last_seen) >= dead_interval && n.helper.is_none()
                })
                .map(|(id, _)| *id)
                .collect();
            for id in dead {
                if let Some(mut n) = self.ifaces[idx].neighbors.remove(&id) {
                    n.fsm
                        .handle(NeighborEvent::InactivityTimer, NeighborContext::default());
                    info!(interface = %self.ifaces[idx].name, neighbor = %id, "OSPF neighbour dead (inactivity)");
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
    /// the neighbour leaves Full or disappears. A no-op unless `[ospf] bfd` is set.
    /// The BFD engine reports a session going down on [`Self::bfd_notify`], which the
    /// run loop turns into [`Self::force_neighbor_down`].
    async fn reconcile_bfd(&mut self) {
        if !self.cfg.bfd {
            return;
        }
        let mut full: HashSet<Ipv4Addr> = HashSet::new();
        for iface in &self.ifaces {
            for n in iface.neighbors.values() {
                if n.fsm.state == NeighborState::Full {
                    full.insert(n.addr);
                }
            }
        }
        let added: Vec<Ipv4Addr> = full.difference(&self.bfd_registered).copied().collect();
        for peer in added {
            let _ = self
                .bfd_register
                .send(crate::bfd::BfdCommand::Register {
                    peer: std::net::IpAddr::V4(peer),
                    scope_id: 0,
                    table: self.cfg.vrf_table,
                    path: crate::bfd_path::PathOptions::SINGLE_HOP,
                    consumer: crate::bfd::BfdConsumer::Ospf,
                    notify: self.bfd_notify.clone(),
                    auth: None, // OSPF uses the global [bfd] key
                })
                .await;
        }
        let removed: Vec<Ipv4Addr> = self.bfd_registered.difference(&full).copied().collect();
        for peer in removed {
            let _ = self
                .bfd_register
                .send(crate::bfd::BfdCommand::Deregister {
                    peer: std::net::IpAddr::V4(peer),
                    scope_id: 0,
                    table: self.cfg.vrf_table,
                    local: None,
                    consumer: crate::bfd::BfdConsumer::Ospf,
                })
                .await;
        }
        self.bfd_registered = full;
    }

    /// Tear down the adjacency to the neighbour at `peer` (a BFD-reported path
    /// failure), mirroring [`Self::age_neighbors`]: remove the neighbour, drive its
    /// FSM down, re-run the interface's DR election and adjacency evaluation, and
    /// re-originate / re-run SPF. The BFD reconcile then drops the stale session.
    async fn force_neighbor_down(&mut self, peer: Ipv4Addr) {
        let mut changed = false;
        for idx in 0..self.ifaces.len() {
            let found = self.ifaces[idx]
                .neighbors
                .iter()
                .find(|(_, n)| n.addr == peer)
                .map(|(id, n)| (*id, n.helper.is_some()));
            let Some((id, is_helped)) = found else {
                continue;
            };
            // Hold the adjacency of a neighbour we are helping through a graceful restart
            // (RFC 3623 §3.2): a BFD-reported path failure during its restart must not
            // tear it down, or forwarding would flap — exactly what GR prevents.
            if is_helped {
                debug!(neighbor = %id, %peer, "OSPF graceful-restart helper: ignoring BFD-down during restart");
                continue;
            }
            if let Some(mut n) = self.ifaces[idx].neighbors.remove(&id) {
                n.fsm
                    .handle(NeighborEvent::InactivityTimer, NeighborContext::default());
                info!(interface = %self.ifaces[idx].name, neighbor = %id, %peer, "OSPF neighbour down (BFD)");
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

    /// Resend the initial (I/M/MS) Database Description to any neighbour still in
    /// ExStart, so a lost or crossed init does not deadlock the negotiation.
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
                    options: self.dd_options(iface.area),
                    flags: DD_FLAG_INIT | DD_FLAG_MORE | DD_FLAG_MASTER,
                    dd_sequence,
                    lsa_headers: vec![],
                };
                let bytes = self.dd_packet(iface, dd);
                send(&iface.sock, addr, &bytes).await;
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
                let packets = self.update_packets(iface, lsas);
                send_all(&iface.sock, addr, &packets).await;
                if resend_request {
                    self.send_lsr(idx, nbr_id).await;
                }
                if resend_dd {
                    self.resend_dd(idx, nbr_id).await;
                }
            }
        }
    }

    /// Notice a local address or an interface that came or went while we run, like the
    /// virtual address of a VRRP router. It decides whether an external with this
    /// forwarding address is used, and which one our own type-7 LSAs have.
    async fn follow_local_addresses(&mut self) {
        let originates_nssa =
            !self.externals.is_empty() && self.areas.keys().any(|a| self.is_nssa(*a));
        if !self.uses_forwarding && !originates_nssa {
            return;
        }
        self.local.refresh();
        if !self.local.take_change() {
            return;
        }
        if originates_nssa {
            self.originate_nssa().await;
        }
        if self.uses_forwarding {
            self.schedule_spf();
        }
    }

    /// Notice an interface MTU that was changed while we run.
    fn refresh_mtus(&mut self) {
        for iface in &mut self.ifaces {
            iface.mtu.refresh(&*iface.sock, &iface.name, Family::V4);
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
        // A passive interface stays silent — its subnet is still advertised (a
        // stub link in the Router-LSA), but no Hello ever leaves it.
        if iface.passive {
            return;
        }
        let hello = Hello {
            network_mask: len_to_mask(iface.mask_len),
            hello_interval: self.cfg.hello_interval,
            // The E-bit advertises AS-external capability; it is cleared in a
            // stub area so two stub routers agree (RFC 2328 §3.6, §9.5).
            options: self.area_options(iface.area),
            router_priority: iface.fsm.priority,
            dead_interval: self.cfg.dead_interval,
            designated_router: self.router_id_to_addr(iface, iface.fsm.dr),
            backup_designated_router: self.router_id_to_addr(iface, iface.fsm.bdr),
            neighbors: iface
                .neighbors
                .values()
                .filter(|n| n.fsm.state >= NeighborState::Init)
                .map(|n| n.fsm.router_id)
                .collect(),
        };
        let bytes = self.packet(iface, Body::Hello(hello));
        send(&iface.sock, ALL_SPF_ROUTERS, &bytes).await;
    }

    // --- Helpers ----------------------------------------------------------

    /// The networks we are attached to and advertise. An address on a loopback is none:
    /// no other host can be there.
    fn own_networks(&self) -> Vec<(Ipv4Addr, u8)> {
        self.ifaces.iter().flat_map(Iface::subnets).collect()
    }

    /// The external LSAs of other routers in `lsdb` that are not flushed, each with its
    /// forwarding address.
    fn foreign_externals<'a>(
        &'a self,
        lsdb: &'a Lsdb,
        ls_type: LsType,
    ) -> impl Iterator<Item = (&'a Lsa, Ipv4Addr)> {
        lsdb.iter_type(ls_type)
            .filter(|lsa| {
                lsa.header.advertising_router != self.cfg.router_id && lsa.header.ls_age < MAX_AGE
            })
            .filter_map(|lsa| match &lsa.body {
                LsaBody::AsExternal(body) => Some((lsa, body.forwarding_address)),
                _ => None,
            })
    }

    /// Name the externals that yield no route because of their forwarding address.
    fn log_unusable_externals(&self, lsdb: &Lsdb, ls_type: LsType, paths: ForwardingPaths<'_>) {
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        for (lsa, address) in self.foreign_externals(lsdb, ls_type) {
            if !address.is_unspecified() && paths.resolve(address).is_none() {
                debug!(id = %lsa.header.link_state_id, router = %lsa.header.advertising_router, %address, "OSPF external not used: no internal path to its forwarding address, or it is our own");
            }
        }
    }

    fn iface_index(&self, ifindex: u32) -> Option<usize> {
        self.ifaces.iter().position(|i| i.ifindex == ifindex)
    }

    /// Whether `area` is configured as a stub area (RFC 2328 §3.6): no AS-external
    /// LSAs, the E-bit cleared in Hellos, an ABR-injected default route.
    fn is_stub(&self, area: Ipv4Addr) -> bool {
        self.cfg.stub_areas.contains(&area)
    }

    /// Whether `area` is configured as a not-so-stubby area (NSSA, RFC 3101).
    fn is_nssa(&self, area: Ipv4Addr) -> bool {
        self.cfg.nssa_areas.contains(&area)
    }

    /// Whether `area` is a totally-stubby area (a "no-summary" stub).
    fn is_totally_stubby(&self, area: Ipv4Addr) -> bool {
        self.cfg.totally_stubby_areas.contains(&area)
    }

    /// Whether `area` is a totally-NSSA area (a "no-summary" NSSA).
    fn is_totally_nssa(&self, area: Ipv4Addr) -> bool {
        self.cfg.totally_nssa_areas.contains(&area)
    }

    /// Whether an ABR should inject a type-7 default route (`0.0.0.0/0`) into `area` —
    /// true both for a totally-NSSA (where the default stands in for the suppressed
    /// summaries and externals) and for a plain NSSA explicitly listed in
    /// `nssa-default-areas` (RFC 3101 §2.3), which keeps its summaries but still needs
    /// a path to the AS-external destinations an NSSA never carries.
    fn wants_nssa_default(&self, area: Ipv4Addr) -> bool {
        self.is_totally_nssa(area) || self.cfg.nssa_default_areas.contains(&area)
    }

    /// Whether an ABR should suppress inter-area (type-3) summaries into `area` —
    /// true for both totally-stubby and totally-NSSA "no-summary" areas, whose
    /// internal routers reach everything outside the area through an injected
    /// default instead.
    fn no_summary(&self, area: Ipv4Addr) -> bool {
        self.is_totally_stubby(area) || self.is_totally_nssa(area)
    }

    /// Whether `area` carries no AS-external (type-5) LSAs — true for both stub and
    /// NSSA areas, which differ only in that an NSSA also carries type-7.
    fn no_externals(&self, area: Ipv4Addr) -> bool {
        self.is_stub(area) || self.is_nssa(area)
    }

    /// The OSPF Options for packets exchanged in `area`: the E-bit (AS-external
    /// capable) is set only in a normal area, and the N-bit (NSSA-capable) only in
    /// an NSSA. The relevant bits must match across Hellos *and* Database
    /// Description packets for an adjacency to form (RFC 2328 §3.6, RFC 3101).
    fn area_options(&self, area: Ipv4Addr) -> u8 {
        if self.is_nssa(area) {
            OPT_NP
        } else if self.is_stub(area) {
            0
        } else {
            OPT_E
        }
    }

    /// The Options for Database Description packets in `area`. The O-bit there has a neighbour
    /// send us its opaque LSAs (RFC 5250), and so the Grace-LSA before a planned restart.
    fn dd_options(&self, area: Ipv4Addr) -> u8 {
        self.area_options(area) | OPT_O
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

    /// The database of `scope`, an area or [`AS_SCOPE`].
    fn lsdb_of(&self, scope: Ipv4Addr) -> &Lsdb {
        if scope == AS_SCOPE {
            &self.external_lsdb
        } else {
            &self.areas[&scope].lsdb
        }
    }

    /// The database that holds `ls_type`: the AS-wide external database for
    /// type-5, otherwise the area's database.
    fn lsdb_for(&self, area: Ipv4Addr, ls_type: LsType) -> &Lsdb {
        if ls_type == LsType::AsExternal {
            &self.external_lsdb
        } else {
            &self.areas[&area].lsdb
        }
    }

    /// Whether the relevant database lacks an instance of `h` at least as recent.
    fn need_lsa(&self, area: Ipv4Addr, h: &LsaHeader) -> bool {
        match self.lsdb_for(area, h.ls_type).header(&h.key()) {
            None => true,
            Some(cur) => h.compare_recency(cur) == std::cmp::Ordering::Greater,
        }
    }

    /// Whether the neighbour's `h`, an LSA of ours, is much older than the one we hold with
    /// the same number and checksum, and so from before a restart.
    fn is_old_copy(&self, area: Ipv4Addr, h: &LsaHeader) -> bool {
        let Some(held) = self.lsdb_for(area, h.ls_type).header(&h.key()) else {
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

    /// Every LSA header to describe on an adjacency in `area`: the area's own
    /// database plus the AS-wide external (type-5) LSAs.
    fn db_headers(&self, area: Ipv4Addr) -> Vec<LsaHeader> {
        let mut headers: Vec<LsaHeader> = self.areas[&area].lsdb.iter().map(|l| l.header).collect();
        // Stub and NSSA areas carry no AS-external (type-5) LSAs, so they are left
        // out of the Database Description too — otherwise a neighbour would request
        // a type-5 we will never flood into the area and stall in Loading. (A type-7
        // LSA lives in the area lsdb above, so an NSSA still summarises those.)
        if !self.no_externals(area) {
            headers.extend(self.external_lsdb.iter().map(|l| l.header));
        }
        headers
    }

    /// Encode a packet to send on `iface`. Send what is encoded in the same order: the
    /// sequence number in it rises.
    fn packet(&self, iface: &Iface, body: Body) -> Vec<u8> {
        let header = Header {
            router_id: self.cfg.router_id,
            area_id: iface.area,
        };
        Packet { header, body }.encode_auth(&self.send_auth(iface))
    }

    /// The authentication to stamp on a packet sent on `iface`: the configured one, for
    /// MD5 with the next cryptographic sequence number. RFC 2328 §D.3 allows equal
    /// numbers, but some receivers do not.
    fn send_auth(&self, iface: &Iface) -> Auth {
        match &self.cfg.auth {
            Auth::Md5 { key_id, key, .. } => {
                let max = u64::from(u32::MAX);
                let seq = self.seq_store.next(&iface.crypto_seq, clock_secs(), max);
                Auth::Md5 {
                    key_id: *key_id,
                    key: key.clone(),
                    seq: seq as u32,
                }
            }
            other => other.clone(),
        }
    }

    /// The largest packet body that leaves `iface` without IP fragmentation.
    fn max_body(&self, iface: &Iface) -> usize {
        max_body_len(iface.mtu.get(), &self.cfg.auth)
    }

    /// `lsas` as Link State Updates that fit the MTU of `iface`.
    fn update_packets(&self, iface: &Iface, lsas: Vec<Lsa>) -> Vec<Vec<u8>> {
        LinkStateUpdate::split(lsas, self.max_body(iface))
            .into_iter()
            .map(|u| self.packet(iface, Body::LinkStateUpdate(u)))
            .collect()
    }

    /// Acknowledgments for `headers` that fit the MTU of `iface`.
    fn ack_packets(&self, iface: &Iface, headers: Vec<LsaHeader>) -> Vec<Vec<u8>> {
        LinkStateAck::split(headers, self.max_body(iface))
            .into_iter()
            .map(|a| self.packet(iface, Body::LinkStateAck(a)))
            .collect()
    }

    fn dd_packet(&self, iface: &Iface, dd: DatabaseDescription) -> Vec<u8> {
        self.packet(iface, Body::DatabaseDescription(dd))
    }

    fn addr_to_router_id(&self, idx: usize, addr: Ipv4Addr) -> Ipv4Addr {
        let iface = &self.ifaces[idx];
        if addr.is_unspecified() {
            Ipv4Addr::UNSPECIFIED
        } else if addr == iface.addr {
            self.cfg.router_id
        } else {
            iface
                .neighbors
                .values()
                .find(|n| n.addr == addr)
                .map(|n| n.fsm.router_id)
                .unwrap_or(Ipv4Addr::UNSPECIFIED)
        }
    }

    fn router_id_to_addr(&self, iface: &Iface, rid: Ipv4Addr) -> Ipv4Addr {
        if rid.is_unspecified() {
            Ipv4Addr::UNSPECIFIED
        } else if rid == self.cfg.router_id {
            iface.addr
        } else {
            iface
                .neighbors
                .values()
                .find(|n| n.fsm.router_id == rid)
                .map_or(Ipv4Addr::UNSPECIFIED, |n| n.addr)
        }
    }
}

/// `routes` by their prefix.
fn by_prefix(routes: &[SpfRoute]) -> BTreeMap<Prefix, SpfRoute> {
    routes.iter().map(|r| (r.prefix, r.clone())).collect()
}

/// The 2-Way-or-better neighbours as election candidates (§9.4), and those that we help
/// through a restart, with the role they had.
fn candidates(iface: &Iface) -> Vec<Candidate> {
    iface
        .neighbors
        .values()
        .filter(|n| n.fsm.is_bidirectional() || n.helper.is_some())
        .map(OspfNeighbor::candidate)
        .collect()
}

/// Send `bytes` to `dst` (port-less raw IP), warning on error.
#[cfg(not(test))]
async fn send(sock: &UdpSocket, dst: Ipv4Addr, bytes: &[u8]) {
    if let Err(e) = sock.send_to(bytes, (dst, 0)).await {
        warn!(%dst, error = %e, "sending OSPF packet");
    }
}

/// In the tests the packets are kept for them to deliver.
#[cfg(test)]
async fn send(_: &UdpSocket, _: Ipv4Addr, bytes: &[u8]) {
    exchange_tests::SENT.with_borrow_mut(|sent| sent.push(bytes.to_vec()));
}

/// [`send`] each of `packets` to `dst`.
async fn send_all(sock: &UdpSocket, dst: Ipv4Addr, packets: &[Vec<u8>]) {
    for bytes in packets {
        send(sock, dst, bytes).await;
    }
}

/// Spawn a task reading raw OSPF datagrams from one interface into `pkt_tx`.
fn spawn_receiver(
    sock: Arc<UdpSocket>,
    ifindex: u32,
    pkt_tx: mpsc::Sender<RawPacket>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; RECV_BUF];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, SocketAddr::V4(src))) => {
                    let pkt = RawPacket {
                        ifindex,
                        src: *src.ip(),
                        data: buf[..n].to_vec(),
                    };
                    if pkt_tx.send(pkt).await.is_err() {
                        break;
                    }
                }
                Ok((_, SocketAddr::V6(_))) => {}
                Err(e) => {
                    warn!(ifindex, error = %e, "OSPF receive failed");
                    break;
                }
            }
        }
    })
}

/// The OSPF payload of a received raw IPv4 datagram (skip the IP header by IHL).
fn strip_ip_header(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 20 || (data[0] >> 4) != 4 {
        return None;
    }
    let ihl = (data[0] & 0x0f) as usize * 4;
    if ihl < 20 || data.len() < ihl {
        return None;
    }
    Some(&data[ihl..])
}

/// The external destinations among the static routes. OSPFv2 is IPv4-only.
fn static_externals(routes: &[RedistRoute]) -> BTreeMap<Prefix, External> {
    let ipv4 = routes.iter().filter(|r| r.prefix.is_ipv4());
    ipv4.map(|r| {
        let external = External {
            metric: r.metric,
            next_hop: r.next_hop,
        };
        (r.prefix, external)
    })
    .collect()
}

fn default_route() -> Prefix {
    Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("0 is a valid length")
}

/// The contiguous IPv4 netmask for a prefix length.
fn len_to_mask(len: u8) -> Ipv4Addr {
    let bits = if len == 0 {
        0
    } else {
        u32::MAX << (32 - len as u32)
    };
    Ipv4Addr::from(bits)
}

/// What makes two Database Descriptions in a row duplicates (RFC 2328 §10.6): the
/// same I, M and MS bits, Options and DD sequence number.
type DdIdentity = (u8, u8, u32);

fn dd_identity(dd: &DatabaseDescription) -> DdIdentity {
    let flags = dd.flags & (DD_FLAG_INIT | DD_FLAG_MORE | DD_FLAG_MASTER);
    (flags, dd.options, dd.dd_sequence)
}

// ---------------------------------------------------------------------------
// Socket + interface-address setup (libc, like the RIP runner).
// ---------------------------------------------------------------------------

fn open_ospf_socket(ifname: &str) -> Result<(u32, std::net::UdpSocket)> {
    let cname = std::ffi::CString::new(ifname).context("interface name has an interior NUL")?;
    // SAFETY: `cname` is a valid NUL-terminated string for the call's duration.
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        anyhow::bail!("interface {ifname:?} not found");
    }

    // SAFETY: a raw socket; the fd is taken into ownership immediately below.
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            IP_PROTOCOL as libc::c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .context("socket(AF_INET, SOCK_RAW, 89) — needs CAP_NET_RAW");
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

    join_group(fd, ALL_SPF_ROUTERS, ifindex).context("IP_ADD_MEMBERSHIP 224.0.0.5")?;
    join_group(fd, ALL_D_ROUTERS, ifindex).context("IP_ADD_MEMBERSHIP 224.0.0.6")?;
    // SAFETY: ip_mreqn is plain POD; all fields are filled.
    let mut mreq: libc::ip_mreqn = unsafe { mem::zeroed() };
    mreq.imr_ifindex = ifindex as libc::c_int;
    setsockopt_struct(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq)
        .context("IP_MULTICAST_IF")?;
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, 0)?;
    setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, 1)?;

    Ok((ifindex, sock))
}

fn join_group(fd: i32, group: Ipv4Addr, ifindex: u32) -> Result<()> {
    // SAFETY: ip_mreqn is plain POD; we set the group and interface index.
    let mut mreq: libc::ip_mreqn = unsafe { mem::zeroed() };
    mreq.imr_multiaddr.s_addr = u32::from(group).to_be();
    mreq.imr_ifindex = ifindex as libc::c_int;
    setsockopt_struct(fd, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreq)
}

/// The IPv4 addresses of `ifname`, the primary first.
fn ipv4_addrs(all: &IfaceAddrs, ifname: &str) -> Vec<(Ipv4Addr, connected::IfaceAddr)> {
    let v4 = all.of(ifname).iter().filter_map(|a| match a.addr {
        IpAddr::V4(addr) => Some((addr, a.clone())),
        IpAddr::V6(_) => None,
    });
    v4.collect()
}

/// The addresses of the loopback `ifname` that OSPF advertises.
fn loopback_addrs(all: &IfaceAddrs, ifname: &str) -> Vec<Ipv4Addr> {
    let addrs = ipv4_addrs(all, ifname);
    addrs.into_iter().map(|(addr, _)| addr).collect()
}

/// The subnets to advertise for an interface besides that of its first address, the
/// primary: all of them, or none if `wanted` is false.
fn more_subnets(addrs: &[(Ipv4Addr, connected::IfaceAddr)], wanted: bool) -> Vec<(Ipv4Addr, u8)> {
    if !wanted {
        return Vec::new();
    }
    let addrs: Vec<_> = addrs.iter().map(|(_, a)| a.clone()).collect();
    let primary = addrs.first().and_then(|a| a.network());
    connected::networks(&addrs)
        .into_iter()
        .filter(|net| Some(*net) != primary)
        .filter_map(|net| match net.addr() {
            IpAddr::V4(addr) => Some((addr, net.len())),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// Remove from a neighbour's retransmission list every LSA the acknowledged
/// headers confirm (RFC 2328 §13.7). An entry is cleared only when the ack is for
/// the same or a newer instance than the one we hold pending — an ack for a stale
/// instance leaves the newer copy on the list so it keeps being retransmitted. The
/// withdrawal of an LSA is newer than the live one with the same number (§13.1).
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

/// Whether we can have LSAs of this type in an area at one time and not at another, so that a
/// neighbour can hold one that we no longer originate.
fn can_be_leftover(ls_type: LsType) -> bool {
    matches!(
        ls_type,
        LsType::Network | LsType::SummaryNetwork | LsType::SummaryAsbr | LsType::Nssa
    )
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

// Shared with the OSPFv3 runner on purpose: the same tests against its own types.
#[cfg(test)]
#[allow(clippy::duplicate_mod)]
#[path = "ospf_exchange_tests.rs"]
mod exchange_tests;

#[cfg(test)]
#[path = "ospf_network_id_tests.rs"]
mod network_id_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn a_source_is_on_link_only_within_the_interface_mask() {
        use super::on_same_subnet;
        use std::net::Ipv4Addr;
        let me = Ipv4Addr::new(10, 7, 0, 1);
        assert!(on_same_subnet(Ipv4Addr::new(10, 7, 0, 2), me, 24));
        // The peer's second subnet on the same wire is not our network.
        assert!(!on_same_subnet(Ipv4Addr::new(192, 168, 1, 2), me, 24));
        assert!(on_same_subnet(Ipv4Addr::new(192, 168, 1, 2), me, 0));
        assert!(!on_same_subnet(Ipv4Addr::new(10, 7, 0, 2), me, 32));
        assert!(on_same_subnet(me, me, 32));
    }

    use super::exchange_tests::{
        announced_into, asbrs_announced_into, links_announced, pass, sent, told_about,
        two_full_links, Link,
    };
    use super::*;

    #[test]
    fn only_retired_self_externals_are_purged_after_restart() {
        let mut lsa = router_lsa([10, 9, 0, 0], [1, 1, 1, 1], 9);
        lsa.header.ls_type = LsType::AsExternal;
        lsa.header.length = 0;
        lsa.body = LsaBody::AsExternal(AsExternalLsa {
            network_mask: Ipv4Addr::new(255, 255, 255, 0),
            external_type2: true,
            metric: 20,
            forwarding_address: Ipv4Addr::UNSPECIFIED,
            route_tag: 0,
        });
        lsa.stamp();
        let own_id = lsa.header.advertising_router;
        let retired = retired_self_external(own_id, false, &lsa).unwrap();
        assert_eq!(retired.header.ls_age, MAX_AGE);
        assert_eq!(retired.header.ls_seq, lsa.header.ls_seq);
        assert_eq!(retired.body, lsa.body);
        assert!(retired_self_external(own_id, true, &lsa).is_none());
        assert!(retired_self_external(Ipv4Addr::new(2, 2, 2, 2), false, &lsa).is_none());
        assert!(retired_self_external(own_id, false, &router_lsa([1; 4], [1; 4], 9)).is_none());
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

    #[test]
    fn render_ospf_database_groups_areas_then_externals() {
        let lsa = |area, t, id: [u8; 4], adv: [u8; 4], flags: Option<u8>| OspfLsaInfo {
            area,
            ls_type: t,
            link_state_id: Ipv4Addr::from(id),
            advertising_router: Ipv4Addr::from(adv),
            seq: -2_147_483_647, // first sequence number (0x80000001)
            age: 42,
            router_flags: flags,
        };
        assert_eq!(render_ospf_database(&[]), "no ospf lsas\n");
        let out = render_ospf_database(&[
            lsa(
                Some(Ipv4Addr::new(0, 0, 0, 0)),
                LsType::Router,
                [1, 1, 1, 1],
                [1, 1, 1, 1],
                Some(0),
            ),
            lsa(None, LsType::AsExternal, [10, 9, 0, 0], [2, 2, 2, 2], None),
        ]);
        assert!(out.contains(
            "area 0.0.0.0 router id 1.1.1.1 adv-router 1.1.1.1 seq 0x80000001 age 42 flags none"
        ));
        assert!(out.contains("as-external external id 10.9.0.0 adv-router 2.2.2.2 seq 0x80000001"));
        // Only a Router-LSA has them, so nothing else grows a flags column.
        assert!(!out
            .lines()
            .any(|l| l.starts_with("as-external") && l.contains("flags")));
    }

    /// The flags a Router-LSA carries are named, not printed as a hex byte.
    ///
    /// The E bit is the one that matters and the one that went missing: without
    /// it, RFC 2328 §16.4 makes every AS-external LSA this router originates
    /// unusable to a conforming neighbour, which faithfully floods them and
    /// installs none. An operator staring at that needs to be able to see the
    /// bit, and "0x02" is not seeing it.
    #[test]
    fn a_router_lsa_says_in_words_whether_it_is_an_asbr() {
        let lsa = |flags: u8| OspfLsaInfo {
            area: Some(Ipv4Addr::new(0, 0, 0, 0)),
            ls_type: LsType::Router,
            link_state_id: Ipv4Addr::new(1, 1, 1, 1),
            advertising_router: Ipv4Addr::new(1, 1, 1, 1),
            seq: -2_147_483_647,
            age: 1,
            router_flags: Some(flags),
        };
        assert!(render_ospf_database(&[lsa(RTR_FLAG_E)]).contains("flags asbr"));
        assert!(render_ospf_database(&[lsa(RTR_FLAG_B)]).contains("flags abr"));
        assert!(render_ospf_database(&[lsa(RTR_FLAG_B | RTR_FLAG_E)]).contains("flags abr,asbr"));
        assert!(render_ospf_database(&[lsa(0)]).contains("flags none"));
    }

    #[test]
    fn len_to_mask_is_contiguous() {
        assert_eq!(len_to_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(len_to_mask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(len_to_mask(32), Ipv4Addr::new(255, 255, 255, 255));
    }

    #[test]
    fn strip_ip_header_skips_by_ihl() {
        let mut pkt = vec![0x45u8; 20];
        pkt[0] = 0x45;
        pkt.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(strip_ip_header(&pkt), Some(&[0xaa, 0xbb][..]));
        assert_eq!(strip_ip_header(&[0x60; 20]), None);
        assert_eq!(strip_ip_header(&[0x45; 10]), None);
    }

    pub(super) fn router_lsa(id: [u8; 4], adv: [u8; 4], seq: i32) -> Lsa {
        Lsa {
            header: LsaHeader {
                ls_age: 0,
                options: 0,
                ls_type: LsType::Router,
                link_state_id: Ipv4Addr::from(id),
                advertising_router: Ipv4Addr::from(adv),
                ls_seq: seq,
                ls_checksum: 0,
                length: 0,
            },
            body: LsaBody::Router(wren_ospf::lsa::RouterLsa {
                flags: 0,
                links: vec![],
            }),
        }
    }

    #[test]
    fn lsack_clears_matching_instance_but_keeps_stale_ack() {
        // A neighbour has two LSAs pending on its retransmission list.
        let a = router_lsa([1, 1, 1, 1], [1, 1, 1, 1], 5);
        let b = router_lsa([2, 2, 2, 2], [2, 2, 2, 2], 9);
        let mut rxmt = HashMap::new();
        rxmt.insert(a.key(), (a.clone(), LastSent::now()));
        rxmt.insert(b.key(), (b.clone(), LastSent::now()));

        // An ack for A's current instance clears it; a *stale* ack for B (an
        // earlier sequence than the one we flooded) must NOT clear B.
        let ack_a = a.header;
        let mut stale_b = b.header;
        stale_b.ls_seq = 3; // older than the pending seq 9
        clear_acked_lsas(&mut rxmt, &[ack_a, stale_b]);

        assert!(
            !rxmt.contains_key(&a.key()),
            "current-instance ack clears the entry"
        );
        assert!(
            rxmt.contains_key(&b.key()),
            "stale ack keeps the newer pending instance"
        );

        // A fresh ack for B's real instance now clears it.
        clear_acked_lsas(&mut rxmt, &[b.header]);
        assert!(rxmt.is_empty(), "matching ack for B clears the last entry");
    }

    /// The slave (lower Router ID) and the master of the database exchanges below.
    pub(super) const LOW: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    pub(super) const HIGH: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// A speaker with `lsas` LSAs and one neighbour, `peer`, in ExStart, on an
    /// interface with MTU `mtu`. What it sends goes nowhere; the tests carry the
    /// Database Descriptions over themselves.
    pub(super) async fn speaker(router_id: Ipv4Addr, peer: Ipv4Addr, mtu: u16, lsas: u32) -> Ospf {
        let cfg = OspfConfig {
            router_id,
            iface_type: InterfaceType::PointToPoint,
            priority: 1,
            cost: 10,
            hello_interval: 10,
            dead_interval: 40,
            interfaces: Vec::new(),
            passive_interfaces: HashSet::new(),
            redistribute: Vec::new(),
            redistribute_metric: 20,
            stub_areas: HashSet::new(),
            stub_default_cost: 1,
            nssa_areas: HashSet::new(),
            totally_stubby_areas: HashSet::new(),
            totally_nssa_areas: HashSet::new(),
            nssa_default_areas: HashSet::new(),
            auth: Auth::Null,
            auth_replay_protection: true,
            mtu_ignore: false,
            secondary_subnets: true,
            graceful_restart: false,
            grace_period: 120,
            bfd: false,
            vrf_table: wren_core::RT_TABLE_MAIN,
        };
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut neighbor = OspfNeighbor::new(peer, Ipv4Addr::LOCALHOST, 0);
        neighbor.fsm.state = NeighborState::ExStart;
        let iface = Iface {
            name: "test0".into(),
            ifindex: 1,
            addr: Ipv4Addr::LOCALHOST,
            mask_len: 24,
            more_subnets: Vec::new(),
            area: BACKBONE,
            sock: Arc::new(sock),
            receiver: Receiver::none(),
            mtu: LinkMtu::fixed(mtu),
            fsm: Interface::new(router_id, 1, InterfaceType::PointToPoint),
            neighbors: HashMap::from([(peer, neighbor)]),
            wait_deadline: None,
            passive: false,
            crypto_seq: AtomicU64::new(0),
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
            waiting: Waiting::new("OSPF"),
            areas: BTreeMap::from([(BACKBONE, area)]),
            external_lsdb: Lsdb::new(),
            externals: BTreeMap::new(),
            translated: BTreeMap::new(),
            network_ids: HashMap::new(),
            lsa_seqs: HashMap::new(),
            lsa_installed_at: HashMap::new(),
            next_dd_seq: 0,
            spf_due: None,
            last_spf: None,
            announced: HashSet::new(),
            updates: mpsc::channel(1).0,
            bfd_register: mpsc::channel(1).0,
            bfd_notify: mpsc::channel(1).0,
            bfd_registered: HashSet::new(),
            seq_store: SeqStore::default(),
            local: LocalAddrs::fixed(&[], &["test0", "test1"]),
            uses_forwarding: false,
            routes_known_at: None,
        }
    }

    /// Have `speaker` authenticate with a sequence number.
    pub(super) fn authenticate(speaker: &mut Ospf) {
        speaker.cfg.auth = Auth::Md5 {
            key_id: 1,
            key: b"secret".to_vec(),
            seq: 0,
        };
    }

    /// The cryptographic sequence number of an encoded packet.
    pub(super) fn number(packet: &[u8]) -> Option<u64> {
        wren_ospf::packet::crypto_seq(packet).map(u64::from)
    }

    /// A route to redistribute.
    pub(super) fn external_route() -> wren_core::Route {
        wren_core::Route::new(
            "198.51.100.0/24".parse().unwrap(),
            wren_core::Protocol::Static,
            vec![wren_core::NextHop::via("192.0.2.1".parse().unwrap())],
            0,
        )
    }

    /// A packet as the receiver task hands it over, with an IPv4 header in front.
    pub(super) fn raw(packet: &[u8]) -> RawPacket {
        let mut data = vec![0; 20];
        data[0] = 0x45;
        data.extend_from_slice(packet);
        RawPacket {
            ifindex: 1,
            src: Ipv4Addr::LOCALHOST,
            data,
        }
    }

    /// The databases of a speaker with one interface.
    /// The network that `attach` gives an interface.
    pub(super) fn attached(net: u8) -> Prefix {
        Prefix::new(Ipv4Addr::new(10, 0, net, 0).into(), 24).unwrap()
    }

    /// The network that a summary is for, and its cost.
    pub(super) fn summary_network(lsa: &Lsa) -> Option<(Prefix, u32)> {
        let LsaBody::Summary(body) = &lsa.body else {
            return None;
        };
        let len = u32::from(body.network_mask).leading_ones() as u8;
        let is_network = lsa.header.ls_type == LsType::SummaryNetwork;
        let network = Prefix::new(lsa.header.link_state_id.into(), len).unwrap();
        is_network.then_some((network, body.metric))
    }

    pub(super) fn set_metric(lsa: &mut Lsa, metric: u32) {
        let LsaBody::Summary(body) = &mut lsa.body else {
            unreachable!()
        };
        body.metric = metric;
    }

    /// The AS boundary router that an LSA describes, and its cost.
    pub(super) fn summary_asbr(lsa: &Lsa) -> Option<(Ipv4Addr, u32)> {
        match &lsa.body {
            LsaBody::Summary(body) if lsa.header.ls_type == LsType::SummaryAsbr => {
                Some((lsa.header.link_state_id, body.metric))
            }
            _ => None,
        }
    }

    pub(super) fn asbr_summary_of(abr: Ipv4Addr, asbr: Ipv4Addr, metric: u32) -> Lsa {
        let mut lsa = external_lsa(LsType::SummaryAsbr, OPT_E, "0.0.0.0");
        lsa.header.link_state_id = asbr;
        lsa.header.advertising_router = abr;
        lsa.body = LsaBody::Summary(SummaryLsa {
            network_mask: Ipv4Addr::UNSPECIFIED,
            metric,
        });
        lsa
    }

    pub(super) fn external_route_of(asbr: Ipv4Addr) -> (Prefix, Lsa) {
        let mut lsa = external_lsa(LsType::AsExternal, OPT_E, "0.0.0.0");
        lsa.header.advertising_router = asbr;
        lsa.stamp();
        ("203.0.113.0/24".parse().unwrap(), lsa)
    }

    /// OSPFv2 finds the next hop in the Router-LSA.
    pub(super) fn learn_link_lsa(_: &mut Ospf, _: Ipv4Addr) {}

    /// The neighbour's end of the link `n` below.
    pub(super) fn far_end(n: u8) -> IpAddr {
        Ipv4Addr::new(10, 0, n, 2).into()
    }

    /// A speaker with the interfaces 8 and 9 to the same router, `HIGH`.
    pub(super) async fn two_links() -> Ospf {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let mut lsa = router_lsa(HIGH.octets(), HIGH.octets(), 1);
        let LsaBody::Router(body) = &mut lsa.body else {
            unreachable!()
        };
        // In the opposite order.
        for n in [9, 8] {
            body.links.push(RouterLink {
                link_id: LOW,
                link_data: Ipv4Addr::new(10, 0, n, 2),
                link_type: RouterLinkType::PointToPoint,
                metric: 10,
            });
        }
        for n in [8, 9] {
            attach(&mut speaker, BACKBONE, n);
            let neighbor = OspfNeighbor::new(HIGH, Ipv4Addr::new(10, 0, n, 2), 0);
            let iface = speaker.ifaces.last_mut().unwrap();
            iface.neighbors.insert(HIGH, neighbor);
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
        iface.addr = lan_addr(LOW);
        iface.fsm = Interface::new(LOW, 1, InterfaceType::Broadcast);
        iface.fsm.handle(InterfaceEvent::InterfaceUp, &[]);
        iface.neighbors.clear();
        speaker
    }

    /// The address of the router `10.0.0.n` on the LAN, not its router ID.
    fn lan_addr(id: Ipv4Addr) -> Ipv4Addr {
        match id.octets()[3] {
            0 => id,
            n => Ipv4Addr::new(192, 0, 2, n),
        }
    }

    pub(super) async fn lan_hello(speaker: &mut Ospf, said: exchange_tests::LanHello) {
        let hello = Hello {
            network_mask: len_to_mask(24),
            hello_interval: 10,
            options: OPT_E,
            router_priority: said.priority,
            dead_interval: 40,
            designated_router: lan_addr(said.dr),
            backup_designated_router: lan_addr(said.bdr),
            neighbors: said.hears.to_vec(),
        };
        let src = lan_addr(said.from);
        let to = &mut *speaker;
        to.handle_hello(0, src, said.from, src, &hello, 0).await;
    }

    /// The first Database Description of the router `from` on the LAN.
    pub(super) async fn lan_dd(speaker: &mut Ospf, from: Ipv4Addr) {
        speaker
            .handle_dd(0, lan_addr(from), &init_dd(1500, 7))
            .await;
    }

    pub(super) fn lan_neighbor(speaker: &mut Ospf, id: Ipv4Addr) -> &mut OspfNeighbor {
        let iface = &mut speaker.ifaces[0];
        iface.neighbors.get_mut(&lan_addr(id)).unwrap()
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
        Some(Ipv4Addr::new(10, 0, 0, link.link_id.octets()[3]))
    }

    /// `HIGH` sends a Hello on the interface `idx` that does not list us.
    pub(super) async fn one_way_hello(speaker: &mut Ospf, idx: usize, now: u64) {
        hello(speaker, idx, Vec::new(), now).await;
    }

    /// `HIGH` sends a Hello on the interface `idx` that lists `neighbors`.
    async fn hello(speaker: &mut Ospf, idx: usize, neighbors: Vec<Ipv4Addr>, now: u64) {
        let hello = Hello {
            network_mask: len_to_mask(speaker.ifaces[idx].mask_len),
            hello_interval: speaker.cfg.hello_interval,
            options: OPT_E,
            router_priority: 1,
            dead_interval: speaker.cfg.dead_interval,
            designated_router: Ipv4Addr::UNSPECIFIED,
            backup_designated_router: Ipv4Addr::UNSPECIFIED,
            neighbors,
        };
        let addr = speaker.ifaces[idx].neighbors[&HIGH].addr;
        speaker
            .handle_hello(idx, HIGH, HIGH, addr, &hello, now)
            .await;
    }

    /// `id` is a Full neighbour in `area` as well, over an interface with the address that
    /// the links in the Router-LSAs have.
    pub(super) fn meet_in(speaker: &mut Ospf, area: Ipv4Addr, id: Ipv4Addr) {
        let addr = speaker.ifaces[0].addr;
        let mut others = speaker.ifaces.iter_mut().skip(1);
        let iface = others.find(|i| i.area == area).unwrap();
        iface.addr = addr;
        let mut neighbor = OspfNeighbor::new(id, ip("10.9.9.9"), 0);
        neighbor.fsm.state = NeighborState::Full;
        iface.neighbors.insert(id, neighbor);
    }

    pub(super) fn add_neighbor(speaker: &mut Ospf, id: Ipv4Addr, state: NeighborState) {
        let mut neighbor = OspfNeighbor::new(id, Ipv4Addr::UNSPECIFIED, 0);
        neighbor.fsm.state = state;
        speaker.ifaces[0].neighbors.insert(id, neighbor);
    }

    pub(super) fn become_asbr(speaker: &mut Ospf) {
        let external = External {
            metric: 20,
            next_hop: None,
        };
        let network = "198.51.100.0/24".parse().unwrap();
        speaker.externals.insert(network, external);
    }

    pub(super) const SUMMARY: LsType = LsType::SummaryNetwork;

    /// The place of the backbone in `lsdbs`.
    pub(super) const AREA_DB: usize = 0;

    pub(super) fn lsdbs(speaker: &Ospf) -> [&Lsdb; 2] {
        [&speaker.areas[&BACKBONE].lsdb, &speaker.external_lsdb]
    }

    pub(super) fn neighbor(speaker: &Ospf) -> &OspfNeighbor {
        speaker.ifaces[0].neighbors.values().next().unwrap()
    }

    /// Give a speaker a second neighbour, in Loading and still asking for `wanted`.
    pub(super) fn second_neighbor(speaker: &mut Ospf, id: Ipv4Addr, wanted: &[LsaHeader]) {
        let mut n = OspfNeighbor::new(id, Ipv4Addr::new(127, 0, 0, 2), 0);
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
            options: OPT_E,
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

    /// "test0" does not exist, so it counts as deleted.
    #[tokio::test]
    async fn a_deleted_interface_leaves_the_router_lsa_and_is_waited_for() {
        let mut speaker = speaker(HIGH, LOW, 1500, 0).await;
        let iface = &mut speaker.ifaces[0];
        iface.neighbors.get_mut(&LOW).unwrap().fsm.state = NeighborState::Full;
        iface.fsm.handle(InterfaceEvent::InterfaceUp, &[]);
        speaker.reoriginate_and_flood().await;
        let links = |speaker: &Ospf| {
            let lsa = speaker.areas[&BACKBONE].lsdb.iter().next().unwrap();
            match &lsa.body {
                LsaBody::Router(r) => (r.links.len(), lsa.header.ls_seq),
                other => panic!("{other:?}"),
            }
        };
        let (before, seq) = links(&speaker);
        assert!(before > 0);

        let (pkt_tx, _pkt_rx) = mpsc::channel(1);
        speaker.follow_interfaces(&pkt_tx, 5).await;
        assert!(speaker.ifaces.is_empty() && !speaker.waiting.is_empty());
        let (after, newer) = links(&speaker);
        assert!(after == 0 && newer > seq);
    }

    /// What an area border router originates, besides its own networks.
    #[tokio::test]
    async fn a_border_router_that_is_none_any_more_withdraws_what_it_originated_as_one() {
        const OTHER: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);
        let mut speaker = speaker(HIGH, LOW, 1500, 0).await;
        speaker.cfg.nssa_areas.insert(OTHER);
        speaker.cfg.nssa_default_areas.insert(OTHER);
        attach(&mut speaker, OTHER, 2);
        speaker.reoriginate_and_flood().await;
        let network = Prefix::new("203.0.113.0".parse().unwrap(), 24).unwrap();
        let LsaBody::AsExternal(body) = external_lsa(LsType::Nssa, OPT_NP, "10.0.2.9").body else {
            unreachable!()
        };
        speaker.translated.insert(network, body);
        speaker.originate_type_5().await;
        let ages = |speaker: &Ospf| -> Vec<u16> {
            let of = |db: &Lsdb, kind| -> Vec<u16> {
                db.iter_type(kind).map(|l| l.header.ls_age).collect()
            };
            [
                of(&speaker.areas[&BACKBONE].lsdb, LsType::SummaryNetwork),
                of(&speaker.areas[&OTHER].lsdb, LsType::SummaryNetwork),
                of(&speaker.areas[&OTHER].lsdb, LsType::Nssa),
                of(&speaker.external_lsdb, LsType::AsExternal),
            ]
            .concat()
        };
        assert_eq!(ages(&speaker), [0; 4]);

        speaker.ifaces.pop();
        assert!(!speaker.is_abr());
        speaker.originate_externals().await;
        speaker.reoriginate_and_flood().await;
        assert_eq!(ages(&speaker), [MAX_AGE; 4]);
    }

    /// The LSAs from before a restart are not withdrawn as long as a link may still come
    /// whose neighbours we need the routes from.
    #[tokio::test]
    async fn the_routes_are_not_known_while_an_interface_is_waited_for() {
        let mut speaker = speaker(HIGH, LOW, 1500, 0).await;
        let dead = u64::from(speaker.cfg.dead_interval);
        speaker.ifaces.clear();
        speaker.waiting.add("test0", BACKBONE);
        assert_eq!(speaker.routes_known_since(1), None);
        assert_eq!(speaker.routes_known_since(dead + 3), Some(dead));
    }

    /// "lo" always exists; the address on it does not.
    #[tokio::test]
    async fn a_loopback_whose_addresses_changed_is_read_again() {
        let mut speaker = speaker(HIGH, LOW, 1500, 0).await;
        speaker.ifaces.clear();
        speaker.loopbacks = vec![Loopback {
            name: "lo".into(),
            addrs: vec![Ipv4Addr::new(192, 0, 2, 77)],
            area: BACKBONE,
        }];
        let (pkt_tx, _pkt_rx) = mpsc::channel(1);
        speaker.follow_interfaces(&pkt_tx, 5).await;
        let stale = |lo: &Loopback| lo.addrs.contains(&Ipv4Addr::new(192, 0, 2, 77));
        assert!(!speaker.loopbacks.iter().any(stale));
        assert_eq!(speaker.loopbacks.is_empty(), !speaker.waiting.is_empty());
    }

    /// On a broadcast link neighbours are keyed by address, and addresses need not
    /// sort like Router IDs: the Router IDs alone decide who is master (§10.8).
    #[tokio::test]
    async fn the_router_id_and_not_the_address_decides_the_master() {
        for (router_id, peer, address, state) in [
            // The neighbour has the higher Router ID: we follow its sequence.
            (
                LOW,
                HIGH,
                Ipv4Addr::new(9, 0, 0, 1),
                NeighborState::Exchange,
            ),
            // It has the lower one: it is the slave and has to answer our DD.
            (
                HIGH,
                LOW,
                Ipv4Addr::new(11, 0, 0, 1),
                NeighborState::ExStart,
            ),
        ] {
            let mut speaker = speaker(router_id, peer, 1500, 1).await;
            let n = speaker.ifaces[0].neighbors.remove(&peer).unwrap();
            speaker.ifaces[0].neighbors.insert(address, n);
            speaker.handle_dd(0, address, &init_dd(1500, 7)).await;
            assert_eq!(neighbor(&speaker).fsm.state, state);
        }
    }

    /// AS-external LSAs do not exist in a stub area: a neighbour that describes one
    /// there is not believed (§10.6). Asking for it, and then dropping the answer,
    /// would keep the adjacency in Loading.
    #[tokio::test]
    async fn an_external_lsa_described_in_a_stub_area_restarts_the_exchange() {
        const LOW: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
        const HIGH: Ipv4Addr = Ipv4Addr::new(2, 2, 2, 2);
        let mut external = router_lsa([198, 51, 100, 0], [9, 9, 9, 9], 5).header;
        external.ls_type = LsType::AsExternal;
        for kind in ["normal", "stub", "nssa"] {
            let set_up = |cfg: &mut OspfConfig| {
                match kind {
                    "stub" => cfg.stub_areas.insert(BACKBONE),
                    "nssa" => cfg.nssa_areas.insert(BACKBONE),
                    _ => false,
                };
            };
            let expected = if kind == "normal" {
                (NeighborState::Exchange, 1)
            } else {
                (NeighborState::ExStart, 0)
            };
            let outcome = |s: &Ospf| (neighbor(s).fsm.state, neighbor(s).request_list.len());

            let mut slave = speaker(LOW, HIGH, 1500, 0).await;
            set_up(&mut slave.cfg);
            slave.handle_dd(0, HIGH, &init_dd(1500, 7)).await;
            let dd = DatabaseDescription {
                flags: DD_FLAG_MASTER | DD_FLAG_MORE,
                dd_sequence: 8,
                lsa_headers: vec![external],
                ..init_dd(1500, 0)
            };
            slave.handle_dd(0, HIGH, &dd).await;
            assert_eq!(outcome(&slave), expected, "slave, {kind} area");

            // The master gets the first headers with the answer that ends ExStart.
            let mut master = speaker(HIGH, LOW, 1500, 0).await;
            set_up(&mut master.cfg);
            master.ifaces[0].neighbors.get_mut(&LOW).unwrap().dd_seq = 5;
            let dd = DatabaseDescription {
                flags: DD_FLAG_MORE,
                dd_sequence: 5,
                ..dd
            };
            master.handle_dd(0, LOW, &dd).await;
            assert_eq!(outcome(&master), expected, "master, {kind} area");
        }
    }

    /// The stub links of a speaker's Router-LSA for `area`, as (network, mask, metric).
    fn stubs(speaker: &Ospf, area: Ipv4Addr) -> Vec<(String, String, u16)> {
        let LsaBody::Router(router) = speaker.build_router_lsa(area).body else {
            panic!("not a router LSA");
        };
        router
            .links
            .iter()
            .filter(|l| l.link_type == RouterLinkType::Stub)
            .map(|l| (l.link_id.to_string(), l.link_data.to_string(), l.metric))
            .collect()
    }

    fn link(network: &str, mask: &str, metric: u16) -> (String, String, u16) {
        (network.into(), mask.into(), metric)
    }

    #[tokio::test]
    async fn a_loopback_address_is_a_host_route_without_cost() {
        let other = Ipv4Addr::new(0, 0, 0, 1);
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        speaker.ifaces[0].addr = Ipv4Addr::new(10, 0, 0, 1);
        speaker.loopbacks = vec![Loopback {
            name: "lo".into(),
            addrs: vec![Ipv4Addr::new(10, 255, 0, 1), Ipv4Addr::new(10, 255, 1, 1)],
            area: BACKBONE,
        }];
        let host = "255.255.255.255";
        assert_eq!(
            stubs(&speaker, BACKBONE),
            [
                link("10.0.0.0", "255.255.255.0", 10),
                link("10.255.0.1", host, 0),
                link("10.255.1.1", host, 0),
            ]
        );
        assert!(!speaker.is_abr());
        let shown = render_ospf_interfaces(&speaker.iface_infos());
        assert!(
            shown.contains("lo area 0.0.0.0 10.255.1.1 state Loopback pri 0"),
            "{shown}"
        );

        // In an area of its own it makes this router an area border router.
        speaker.loopbacks[0].area = other;
        assert_eq!(stubs(&speaker, BACKBONE).len(), 1);
        assert_eq!(stubs(&speaker, other).len(), 2);
        assert!(speaker.is_abr());
    }

    #[tokio::test]
    async fn every_subnet_of_an_interface_is_advertised_once() {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        let addrs = [
            (Ipv4Addr::new(10, 0, 0, 1), 24),
            (Ipv4Addr::new(10, 1, 2, 100), 32), // inside a subnet listed after it
            (Ipv4Addr::new(10, 1, 2, 1), 24),
            (Ipv4Addr::new(10, 0, 0, 9), 24), // the subnet of the first address
            (Ipv4Addr::new(10, 0, 0, 100), 32),
            (Ipv4Addr::new(192, 0, 2, 7), 32),
        ]
        .map(|(addr, len)| {
            let on_eth0 = connected::IfaceAddr {
                addr: addr.into(),
                len,
                other_end: None,
                loopback: false,
            };
            (addr, on_eth0)
        });
        speaker.ifaces[0].addr = addrs[0].0;
        speaker.ifaces[0].more_subnets = more_subnets(&addrs, true);
        let expected = [
            link("10.0.0.0", "255.255.255.0", 10),
            link("10.1.2.0", "255.255.255.0", 10),
            link("192.0.2.7", "255.255.255.255", 10),
        ];
        assert_eq!(stubs(&speaker, BACKBONE), expected);

        speaker.ifaces[0].passive = true;
        assert_eq!(stubs(&speaker, BACKBONE), expected);

        speaker.ifaces[0].more_subnets = more_subnets(&addrs, false);
        assert_eq!(stubs(&speaker, BACKBONE), expected[..1]);
    }

    // --- Forwarding addresses and NSSAs -----------------------------------

    pub(super) const NSSA: Ipv4Addr = Ipv4Addr::new(0, 0, 0, 1);

    pub(super) fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    /// Router LOW with one interface, 10.1.0.1/24 in `area`, and on it the router HIGH
    /// at 10.1.0.2, which has the network 192.0.2.0/24 behind it.
    pub(super) async fn beside_a_router(area: Ipv4Addr) -> Ospf {
        let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
        if area == NSSA {
            speaker.cfg.nssa_areas.insert(NSSA);
        }
        speaker.ifaces[0].addr = ip("10.1.0.1");
        speaker.ifaces[0].area = area;
        speaker.local = LocalAddrs::fixed(&["10.1.0.1"], &["test0"]);
        let neighbor = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
        neighbor.fsm.state = NeighborState::Full;
        neighbor.addr = ip("10.1.0.2");
        let mut db = Area::new();
        for (id, peer, addr, network) in [
            (LOW, HIGH, "10.1.0.1", "10.1.0.0"),
            (HIGH, LOW, "10.1.0.2", "192.0.2.0"),
        ] {
            let mut lsa = router_lsa(id.octets(), id.octets(), 1);
            let LsaBody::Router(body) = &mut lsa.body else {
                unreachable!()
            };
            body.flags = RTR_FLAG_E;
            body.links = vec![
                RouterLink {
                    link_id: peer,
                    link_data: ip(addr),
                    link_type: RouterLinkType::PointToPoint,
                    metric: 10,
                },
                RouterLink {
                    link_id: ip(network),
                    link_data: len_to_mask(24),
                    link_type: RouterLinkType::Stub,
                    metric: 10,
                },
            ];
            db.lsdb.install(lsa);
        }
        speaker.areas = BTreeMap::from([(area, db)]);
        speaker
    }

    /// A stub area and an NSSA get no ASBRs, because they have no type-5 LSAs, and without
    /// summaries they get no networks either, only the default route (RFC 2328 §3.6).
    #[tokio::test]
    async fn an_area_without_externals_gets_no_asbrs() {
        for (is_nssa, no_summary) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut link = Link::border_routers().await;
            become_asbr(&mut link.sides[1]);
            link.now += 2;
            link.sides[1].reoriginate_and_flood().await;
            link.collect(1);
            link.run_spf().await;
            let speaker = &mut link.sides[0];
            assert_eq!(asbrs_announced_into(speaker, NSSA), [(HIGH, 10)]);

            let cfg = &mut speaker.cfg;
            let (areas, no_summary_areas) = match is_nssa {
                true => (&mut cfg.nssa_areas, &mut cfg.totally_nssa_areas),
                false => (&mut cfg.stub_areas, &mut cfg.totally_stubby_areas),
            };
            areas.insert(NSSA);
            no_summary_areas.extend(no_summary.then_some(NSSA));
            speaker.originate_summaries().await;
            assert_eq!(asbrs_announced_into(speaker, NSSA), []);
            let mut networks = announced_into(speaker, NSSA);
            assert_eq!(networks.remove(&default_route()).is_some(), !is_nssa);
            assert_eq!(networks.is_empty(), no_summary, "{networks:?}");
        }
    }

    /// A neighbour sends its Grace-LSA only to a router that calls itself opaque-capable in its
    /// Database Descriptions (RFC 5250). It then lists its opaque LSAs in its own;
    /// we keep none, and to wait for one we asked for would never end.
    #[tokio::test]
    async fn opaque_lsas_are_welcome_but_not_requested() {
        let mut speaker = speaker(LOW, HIGH, 1500, 1).await;
        sent();
        speaker.start_dd_exchange(0, HIGH).await;
        pass(Duration::from_secs(1)).await;
        speaker.retransmit_init_dds().await;
        speaker.negotiation_done(0, HIGH, true, 5).await;
        let options: Vec<u8> = sent()
            .iter()
            .filter_map(
                |p| match Packet::decode_auth(p, &speaker.cfg.auth).ok()?.body {
                    Body::DatabaseDescription(dd) => Some(dd.options),
                    _ => None,
                },
            )
            .collect();
        assert_eq!(options, [OPT_E | OPT_O; 3]);

        let mut headers = Vec::new();
        for ls_type in [
            LsType::OpaqueLink,
            LsType::OpaqueArea,
            LsType::OpaqueAs,
            LsType::Router,
        ] {
            let mut lsa = router_lsa([4, 0, 0, 0], [4, 0, 0, 0], 1);
            lsa.header.ls_type = ls_type;
            headers.push(lsa.header);
        }
        speaker.process_dd_headers(0, HIGH, &headers);
        let requested: Vec<LsType> = neighbor(&speaker)
            .request_list
            .keys()
            .map(|k| k.0)
            .collect();
        assert_eq!(requested, [LsType::Router]);
    }

    /// `HIGH` restarts within 20 seconds: its Grace-LSA, `ls_age` seconds old, arrives on the
    /// interface `idx` from the neighbour `from`.
    async fn announce_restart(speaker: &mut Ospf, idx: usize, from: Ipv4Addr, age: u16, now: u64) {
        let grace = wren_ospf::grace::GraceLsa {
            grace_period: 20,
            reason: wren_ospf::grace::RestartReason::SoftwareRestart,
            interface_address: Ipv4Addr::new(10, 0, 0, 2),
        };
        let mut lsa = router_lsa([3, 0, 0, 0], HIGH.octets(), 1);
        lsa.header.ls_type = LsType::OpaqueLink;
        lsa.header.ls_age = age;
        lsa.body = LsaBody::Opaque(OpaqueLsa {
            data: grace.encode(),
        });
        let update = LinkStateUpdate { lsas: vec![lsa] };
        speaker.handle_lsu(idx, from, update, now).await;
    }

    fn helps(speaker: &Ospf) -> Vec<bool> {
        let all = speaker.ifaces.iter().flat_map(|i| i.neighbors.values());
        all.map(|n| n.helper.is_some()).collect()
    }

    /// A helper keeps the restarting neighbour in its LSAs and routes until it is Full again,
    /// or the grace period is over (RFC 3623 section 3).
    #[tokio::test]
    async fn a_restarting_neighbour_stays_a_next_hop() {
        use NeighborState::{Full, Init};
        for comes_back in [true, false] {
            let (mut speaker, network) = two_full_links().await;
            for idx in 0..2 {
                announce_restart(&mut speaker, idx, HIGH, 0, 0).await;
            }
            // It goes on for a while before it stops: that is not its return.
            for now in 1..4 {
                for idx in 0..2 {
                    hello(&mut speaker, idx, vec![LOW], now).await;
                }
                speaker.age_neighbors(now).await;
                assert_eq!(helps(&speaker), [true, true], "second {now}");
            }

            for (idx, now) in [(0, 5), (1, 7)] {
                one_way_hello(&mut speaker, idx, now).await;
                assert_eq!(speaker.ifaces[idx].neighbors[&HIGH].fsm.state, Init);
                speaker.age_neighbors(now).await;
                speaker.reoriginate_and_flood().await; // for another reason
                assert_eq!(links_announced(&speaker), 2);
                let told = told_about(&mut speaker, network).await;
                assert_eq!(told, Some(vec![far_end(8), far_end(9)]));
                if comes_back {
                    let high = speaker.ifaces[idx].neighbors.get_mut(&HIGH).unwrap();
                    high.fsm.state = Full;
                    speaker.age_neighbors(now).await;
                    assert_eq!(helps(&speaker), [false, idx == 0]);
                }
            }
            if comes_back {
                assert_eq!(links_announced(&speaker), 2);
                continue;
            }
            let (tx, mut rx) = mpsc::channel(100);
            speaker.updates = tx;
            speaker.age_neighbors(20).await;
            assert_eq!(helps(&speaker), [false, false]);
            assert_eq!(links_announced(&speaker), 0);
            assert!(rx.try_recv().is_ok(), "the routes are computed again");
        }
    }

    /// Only the link that was in order before the restart is held. One on which the neighbour
    /// did not hear us then must not become a next hop by its restart.
    #[tokio::test]
    async fn a_link_that_was_broken_before_the_restart_is_not_held() {
        let (mut speaker, network) = two_full_links().await;
        one_way_hello(&mut speaker, 0, 1).await;
        for idx in 0..2 {
            announce_restart(&mut speaker, idx, HIGH, 0, 2).await;
        }
        assert_eq!(helps(&speaker), [false, true]);
        one_way_hello(&mut speaker, 1, 3).await;
        assert_eq!(links_announced(&speaker), 1);
        let told = told_about(&mut speaker, network).await;
        assert_eq!(told, Some(vec![far_end(9)]));
    }

    /// The grace period began when the neighbour originated the Grace-LSA.
    #[tokio::test]
    async fn the_age_of_a_grace_lsa_counts_towards_the_grace_period() {
        for (age, until) in [(0, Some(120)), (15, Some(105)), (20, None)] {
            let (mut speaker, _) = two_full_links().await;
            announce_restart(&mut speaker, 0, HIGH, age, 100).await;
            let helper = speaker.ifaces[0].neighbors[&HIGH].helper;
            assert_eq!(helper.map(|h| h.deadline), until, "age {age}");
        }
    }

    /// The DR of a LAN can send the Grace-LSA of another router again after the return. That
    /// is no new restart. One that was originated after the return is, whatever its number.
    #[tokio::test]
    async fn an_old_grace_lsa_does_not_start_the_help_again() {
        let (mut speaker, _) = two_full_links().await;
        announce_restart(&mut speaker, 0, HIGH, 0, 10).await;
        one_way_hello(&mut speaker, 0, 13).await;
        let set_full = |speaker: &mut Ospf| {
            let high = speaker.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
            high.fsm.state = NeighborState::Full;
        };
        set_full(&mut speaker);
        speaker.age_neighbors(15).await;
        assert_eq!(helps(&speaker), [false, false]);
        announce_restart(&mut speaker, 0, HIGH, 7, 17).await;
        assert_eq!(helps(&speaker), [false, false]);
        announce_restart(&mut speaker, 0, HIGH, 1, 20).await;
        assert_eq!(helps(&speaker), [true, false]);
    }

    /// After a graceful restart a router takes the role back that the others still give it
    /// (RFC 3623 section 2). Without it the backup would take over, and all routes over the
    /// LAN change.
    #[tokio::test]
    async fn a_role_is_taken_back_after_a_graceful_restart() {
        const THIRD: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
        const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
        let says = |from, dr, bdr| exchange_tests::LanHello {
            from,
            priority: 5,
            dr,
            bdr,
            hears: &[LOW],
        };
        for (graceful, hellos, expected) in [
            (true, vec![says(HIGH, LOW, HIGH)], (LOW, HIGH)),
            // The third router does not tell us who the backup is: we have not heard it.
            (true, vec![says(THIRD, LOW, HIGH)], (NONE, NONE)),
            (
                true,
                vec![says(THIRD, LOW, HIGH), says(HIGH, LOW, HIGH)],
                (LOW, HIGH),
            ),
            (
                true,
                vec![says(THIRD, HIGH, LOW), says(HIGH, HIGH, LOW)],
                (HIGH, LOW),
            ),
            (
                true,
                vec![says(HIGH, THIRD, HIGH), says(THIRD, THIRD, HIGH)],
                (THIRD, HIGH),
            ),
            // Without a graceful restart the others have let us go.
            (false, vec![says(HIGH, HIGH, LOW)], (NONE, NONE)),
        ] {
            let mut speaker = lan_speaker().await;
            speaker.cfg.graceful_restart = graceful;
            for said in &hellos {
                lan_hello(&mut speaker, *said).await;
            }
            let fsm = speaker.ifaces[0].fsm;
            assert_eq!((fsm.dr, fsm.bdr), expected);
        }

        // Nobody else can be the backup.
        let mut speaker = lan_speaker().await;
        speaker.cfg.graceful_restart = true;
        let mut said = says(HIGH, LOW, NONE);
        said.priority = 0;
        lan_hello(&mut speaker, said).await;
        assert_eq!(speaker.ifaces[0].fsm.state, InterfaceState::Dr);
        let state = lan_neighbor(&mut speaker, HIGH).fsm.state;
        assert_eq!(state, NeighborState::ExStart);
    }

    /// The help ends when the neighbour comes back with another role and there is no adjacency
    /// between it and us any more.
    #[tokio::test]
    async fn the_help_ends_when_no_adjacency_is_due() {
        const THIRD: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
        const FOURTH: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 4);
        let says = |from, dr, bdr| exchange_tests::LanHello {
            from,
            priority: 5,
            dr,
            bdr,
            hears: &[LOW],
        };
        let mut speaker = lan_speaker().await;
        for from in [THIRD, HIGH, FOURTH, THIRD] {
            lan_hello(&mut speaker, says(from, HIGH, THIRD)).await;
        }
        for id in [HIGH, THIRD] {
            lan_neighbor(&mut speaker, id).fsm.state = NeighborState::Full;
        }
        let from = lan_neighbor(&mut speaker, THIRD).addr;
        announce_restart(&mut speaker, 0, from, 0, 0).await;
        assert!(lan_neighbor(&mut speaker, HIGH).helper.is_some());
        let mut deaf = says(HIGH, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
        deaf.hears = &[];
        lan_hello(&mut speaker, deaf).await;
        speaker.age_neighbors(1).await;
        assert!(lan_neighbor(&mut speaker, HIGH).helper.is_some());

        lan_hello(&mut speaker, says(HIGH, THIRD, FOURTH)).await;
        lan_hello(&mut speaker, says(FOURTH, THIRD, FOURTH)).await;
        lan_hello(&mut speaker, says(THIRD, THIRD, FOURTH)).await;
        speaker.age_neighbors(2).await;
        let high = lan_neighbor(&mut speaker, HIGH);
        assert_eq!(high.fsm.state, NeighborState::TwoWay);
        assert!(high.helper.is_none());
    }

    /// On a LAN a router that restarts gracefully names its role only in its second Hello. If
    /// all adjacencies are complete before, the restart is over, and another helper may elect
    /// a designated router without it. Its routes stay meanwhile, so there is no hurry.
    #[tokio::test]
    async fn a_helped_neighbour_on_a_lan_first_names_its_role() {
        for (iface_type, expected) in [
            (InterfaceType::Broadcast, NeighborState::Init),
            (InterfaceType::PointToPoint, NeighborState::Exchange),
        ] {
            let mut low = speaker(LOW, HIGH, 1500, 0).await;
            low.cfg.iface_type = iface_type;
            low.ifaces[0].fsm = Interface::new(LOW, 1, iface_type);
            low.ifaces[0].fsm.handle(InterfaceEvent::InterfaceUp, &[]);
            low.ifaces[0].fsm.dr = HIGH;
            let high = low.ifaces[0].neighbors.get_mut(&HIGH).unwrap();
            high.fsm.state = NeighborState::Init;
            high.helper = Some(GrHelper {
                deadline: 60,
                was_down: true,
            });
            low.handle_dd(0, HIGH, &init_dd(1500, 7)).await;
            assert_eq!(neighbor(&low).fsm.state, expected, "{iface_type:?}");

            // The help ends and that Hello never came: now the next one counts.
            if expected == NeighborState::Init {
                low.ifaces[0].neighbors.get_mut(&HIGH).unwrap().last_seen = 59;
                low.age_neighbors(60).await;
                assert!(neighbor(&low).helper.is_none());
                low.handle_dd(0, HIGH, &init_dd(1500, 8)).await;
                assert_ne!(neighbor(&low).fsm.state, NeighborState::Init);
            }
        }
    }

    /// On a LAN a neighbour is known by its address, and its Grace-LSA can come from another
    /// router, the DR. The restarting router keeps its role: with another DR the network of
    /// the LAN, and every route over it, would be gone for a moment.
    #[tokio::test]
    async fn a_designated_router_keeps_its_role_while_it_restarts() {
        const THIRD: Ipv4Addr = Ipv4Addr::new(3, 3, 3, 3);
        let [ours, high, third] = [1, 2, 3].map(|n| Ipv4Addr::new(10, 0, 0, n));
        for comes_back in [true, false] {
            let mut speaker = speaker(LOW, HIGH, 1500, 0).await;
            speaker.cfg.iface_type = InterfaceType::Broadcast;
            let iface = &mut speaker.ifaces[0];
            iface.addr = ours;
            iface.fsm = Interface::new(LOW, 0, InterfaceType::Broadcast);
            iface.fsm.state = InterfaceState::DrOther;
            (iface.fsm.dr, iface.fsm.bdr) = (HIGH, THIRD);
            iface.neighbors.clear();
            for (id, addr) in [(HIGH, high), (THIRD, third)] {
                let mut neighbor = OspfNeighbor::new(id, addr, 0);
                neighbor.fsm.state = NeighborState::Full;
                neighbor.fsm.priority = 1;
                (neighbor.fsm.declared_dr, neighbor.fsm.declared_bdr) = (HIGH, THIRD);
                iface.neighbors.insert(addr, neighbor);
            }
            speaker.reoriginate_and_flood().await;
            let transit = |speaker: &Ospf| match speaker.build_router_lsa(BACKBONE).body {
                LsaBody::Router(body) => body
                    .links
                    .iter()
                    .find(|l| l.link_type == RouterLinkType::Transit)
                    .map(|l| l.link_id),
                _ => unreachable!(),
            };
            assert_eq!(transit(&speaker), Some(high));

            announce_restart(&mut speaker, 0, third, 0, 0).await;
            let helped = |s: &Ospf, addr| s.ifaces[0].neighbors[&addr].helper.is_some();
            assert!(helped(&speaker, high) && !helped(&speaker, third));
            let mut hello = Hello {
                network_mask: len_to_mask(24),
                hello_interval: 10,
                options: OPT_E,
                router_priority: 1,
                dead_interval: 40,
                designated_router: Ipv4Addr::UNSPECIFIED,
                backup_designated_router: Ipv4Addr::UNSPECIFIED,
                neighbors: Vec::new(),
            };
            speaker.handle_hello(0, high, HIGH, high, &hello, 5).await;
            assert_eq!(speaker.ifaces[0].fsm.dr, HIGH);
            assert_eq!(transit(&speaker), Some(high));
            if comes_back {
                (hello.designated_router, hello.backup_designated_router) = (high, third);
                hello.neighbors = vec![LOW, THIRD];
                speaker.handle_hello(0, high, HIGH, high, &hello, 7).await;
                let n = speaker.ifaces[0].neighbors.get_mut(&high).unwrap();
                n.fsm.state = NeighborState::Full;
                speaker.age_neighbors(8).await;
                assert!(!helped(&speaker, high));
            } else {
                speaker.ifaces[0]
                    .neighbors
                    .get_mut(&third)
                    .unwrap()
                    .last_seen = 19;
                speaker.age_neighbors(20).await;
                assert!(!helped(&speaker, high));
            }
            let dr = if comes_back { high } else { third };
            assert_eq!(transit(&speaker), Some(dr));
        }
    }

    /// Others use the type-5 LSAs that a border router of an NSSA translates only if it says
    /// that it is an ASBR, and only from that do other border routers announce it (RFC 3101
    /// section 3.1).
    #[tokio::test]
    async fn a_border_router_of_an_nssa_is_an_asbr_elsewhere() {
        let (area_2, stub) = (ip("0.0.0.2"), ip("0.0.0.3"));
        let flags = |speaker: &Ospf, area| match speaker.build_router_lsa(area).body {
            LsaBody::Router(body) => body.flags,
            _ => unreachable!(),
        };
        let mut translator = beside_a_router(NSSA).await;
        translator.cfg.stub_areas.insert(stub);
        attach(&mut translator, area_2, 5);
        assert_eq!(flags(&translator, area_2), 0); // no backbone, so no border router
        attach(&mut translator, stub, 6);
        attach(&mut translator, BACKBONE, 7);
        for (area, expected) in [
            (BACKBONE, RTR_FLAG_B | RTR_FLAG_E),
            (area_2, RTR_FLAG_B | RTR_FLAG_E),
            (stub, RTR_FLAG_B),
            (NSSA, RTR_FLAG_B),
        ] {
            assert_eq!(flags(&translator, area), expected, "area {area}");
        }

        // The next border router, between the backbone and area 2.
        let mut speaker = beside_a_router(BACKBONE).await;
        attach(&mut speaker, area_2, 5);
        let lsdb = &mut speaker.areas.get_mut(&BACKBONE).unwrap().lsdb;
        let from_translator = |l: &&Lsa| l.header.advertising_router == HIGH;
        let mut lsa = lsdb.iter().find(from_translator).unwrap().clone();
        let LsaBody::Router(body) = &mut lsa.body else {
            unreachable!()
        };
        body.flags = flags(&translator, BACKBONE);
        lsa.header.ls_seq += 1;
        lsdb.install(lsa);
        speaker.originate_summaries().await;
        let lsdb = &speaker.areas[&area_2].lsdb;
        let asbrs: Vec<_> = lsdb.iter().filter_map(summary_asbr).collect();
        assert_eq!(asbrs, [(HIGH, 10)]);
    }

    /// An ASBR in an NSSA announces type 7 only, so nobody outside needs the way to it. What
    /// another border router says about the way to it still counts.
    #[tokio::test]
    async fn an_asbr_in_an_nssa_is_announced_only_for_another_area() {
        let (area_2, abr) = (ip("0.0.0.2"), ip("9.9.9.9"));
        let mut speaker = beside_a_router(NSSA).await;
        attach(&mut speaker, area_2, 5);
        attach(&mut speaker, BACKBONE, 6);
        let backbone = beside_a_router(BACKBONE)
            .await
            .areas
            .remove(&BACKBONE)
            .unwrap();
        let mut area = Area::new();
        for lsa in backbone.lsdb.iter() {
            let mut lsa = lsa.clone();
            let LsaBody::Router(body) = &mut lsa.body else {
                unreachable!()
            };
            body.flags = RTR_FLAG_B;
            let link_id = &mut body.links[0].link_id;
            for id in [
                link_id,
                &mut lsa.header.link_state_id,
                &mut lsa.header.advertising_router,
            ] {
                *id = if *id == HIGH { abr } else { *id };
            }
            area.lsdb.install(lsa);
        }
        speaker.areas.insert(BACKBONE, area);
        meet_in(&mut speaker, BACKBONE, abr);
        let announced = |speaker: &Ospf, area| -> Vec<_> {
            let own = |l: &&Lsa| l.header.advertising_router == LOW && l.header.ls_age < MAX_AGE;
            let lsdb = &speaker.areas[&area].lsdb;
            lsdb.iter().filter(own).filter_map(summary_asbr).collect()
        };
        speaker.originate_summaries().await;
        assert_eq!(announced(&speaker, area_2), []);
        assert_eq!(announced(&speaker, BACKBONE), []);

        let lsdb = &mut speaker.areas.get_mut(&BACKBONE).unwrap().lsdb;
        lsdb.install(asbr_summary_of(abr, HIGH, 7));
        speaker.originate_summaries().await;
        assert_eq!(announced(&speaker, area_2), [(HIGH, 17)]);
        assert_eq!(announced(&speaker, BACKBONE), []);
        assert_eq!(announced(&speaker, NSSA), []);
    }

    /// Give `speaker` another interface, on the network `net` in `area`.
    pub(super) fn attach(speaker: &mut Ospf, area: Ipv4Addr, net: u8) {
        speaker.ifaces.push(Iface {
            name: "test1".into(),
            ifindex: 2,
            addr: Ipv4Addr::new(10, 0, net, 1),
            mask_len: 24,
            more_subnets: Vec::new(),
            area,
            sock: speaker.ifaces[0].sock.clone(),
            receiver: Receiver::none(),
            mtu: LinkMtu::fixed(1500),
            fsm: Interface::new(LOW, 1, InterfaceType::PointToPoint),
            neighbors: HashMap::new(),
            wait_deadline: None,
            passive: false,
            crypto_seq: AtomicU64::new(0),
        });
        speaker.areas.entry(area).or_insert_with(Area::new);
    }

    /// An external LSA of HIGH for 203.0.113.0/24.
    pub(super) fn external_lsa(ls_type: LsType, options: u8, forwarding_address: &str) -> Lsa {
        Lsa {
            header: LsaHeader {
                ls_age: 1,
                options,
                ls_type,
                link_state_id: ip("203.0.113.0"),
                advertising_router: HIGH,
                ls_seq: INITIAL_SEQUENCE_NUMBER,
                ls_checksum: 0,
                length: 0,
            },
            body: LsaBody::AsExternal(AsExternalLsa {
                network_mask: len_to_mask(24),
                external_type2: true,
                metric: 20,
                forwarding_address: ip(forwarding_address),
                route_tag: 0,
            }),
        }
    }

    /// The gateway `speaker` announces for 203.0.113.0/24.
    async fn gateway(speaker: &mut Ospf) -> Option<IpAddr> {
        let (tx, mut rx) = mpsc::channel(100);
        speaker.updates = tx;
        speaker.run_spf_and_announce().await;
        let mut gateway = None;
        while let Ok(update) = rx.try_recv() {
            if let RouteUpdate::Announce(route) = update {
                if route.prefix.to_string() == "203.0.113.0/24" {
                    gateway = route.nexthops[0].gateway;
                }
            }
        }
        gateway
    }

    #[tokio::test]
    async fn an_external_goes_to_its_forwarding_address() {
        for (area, ls_type, options) in [
            (BACKBONE, LsType::AsExternal, OPT_E),
            (NSSA, LsType::Nssa, OPT_NP),
        ] {
            for (forwarding_address, expected) in [
                ("0.0.0.0", Some("10.1.0.2")),    // to the ASBR
                ("10.1.0.9", Some("10.1.0.9")),   // on our own network: straight to it
                ("192.0.2.33", Some("10.1.0.2")), // the path to that network
                ("10.2.0.9", Some("10.2.0.9")),   // on a further subnet of our interface
                ("10.1.0.1", None),               // that is us
                ("198.51.100.1", None),           // no path
            ] {
                let mut speaker = beside_a_router(area).await;
                let further = (ip("10.2.0.0"), 24);
                speaker.ifaces[0].more_subnets = vec![further];
                let mut router_lsa = speaker.build_router_lsa(area);
                router_lsa.header.ls_seq = 2;
                speaker
                    .areas
                    .get_mut(&area)
                    .unwrap()
                    .lsdb
                    .originate(router_lsa);
                let lsa = external_lsa(ls_type, options, forwarding_address);
                if ls_type == LsType::Nssa {
                    speaker.areas.get_mut(&area).unwrap().lsdb.install(lsa);
                } else {
                    speaker.external_lsdb.install(lsa);
                }
                assert_eq!(
                    gateway(&mut speaker).await,
                    expected.map(|gw| IpAddr::V4(ip(gw))),
                    "{ls_type:?} with {forwarding_address}"
                );
            }
        }
    }

    /// The peer's static route goes via the virtual address of a pair of routers, and we
    /// are one of them. The address may also be on an interface without OSPF.
    #[tokio::test]
    async fn a_forwarding_address_that_moves_to_us_and_away_is_followed() {
        for (area, ls_type, options) in [
            (BACKBONE, LsType::AsExternal, OPT_E),
            (NSSA, LsType::Nssa, OPT_NP),
        ] {
            for (address, elsewhere) in [("10.1.0.9", "10.1.0.9"), ("192.0.2.33", "10.1.0.2")] {
                let mut speaker = beside_a_router(area).await;
                let lsa = external_lsa(ls_type, options, address);
                if ls_type == LsType::Nssa {
                    speaker.areas.get_mut(&area).unwrap().lsdb.install(lsa);
                } else {
                    speaker.external_lsdb.install(lsa);
                }
                let elsewhere = Some(IpAddr::V4(ip(elsewhere)));
                assert_eq!(gateway(&mut speaker).await, elsewhere, "{address}");
                speaker.local = LocalAddrs::fixed(&["10.1.0.1", address], &["test0"]);
                assert_eq!(gateway(&mut speaker).await, None, "{address} is ours");
                speaker.local = LocalAddrs::fixed(&["10.1.0.1"], &["test0"]);
                assert_eq!(gateway(&mut speaker).await, elsewhere, "{address}");
            }
        }
    }

    /// A type-5 LSA is not used through an area that does not carry type-5 LSAs: the
    /// routers there would not know the destination (RFC 3101 §2.5 (3)).
    #[tokio::test]
    async fn a_type_5_does_not_go_through_an_nssa() {
        let mut speaker = beside_a_router(NSSA).await;
        attach(&mut speaker, BACKBONE, 0);
        for address in ["192.0.2.33", "10.1.0.9"] {
            speaker
                .external_lsdb
                .install(external_lsa(LsType::AsExternal, OPT_E, address));
            assert_eq!(gateway(&mut speaker).await, None, "{address}");
        }
    }

    /// The options and the forwarding address of the type-7 LSA `speaker` originates
    /// for a static route to 203.0.113.0/24 via `next_hop`.
    async fn own_type_7(speaker: &mut Ospf, next_hop: wren_core::NextHop) -> (u8, String) {
        let route = wren_core::Route::new(
            "203.0.113.0/24".parse().unwrap(),
            wren_core::Protocol::Static,
            vec![next_hop],
            0,
        );
        speaker
            .apply_redistribution(Redistribution::Announce(route))
            .await;
        let lsas: Vec<&Lsa> = speaker.areas[&NSSA].lsdb.iter_type(LsType::Nssa).collect();
        let [lsa] = lsas[..] else {
            panic!("{lsas:?}");
        };
        let LsaBody::AsExternal(body) = &lsa.body else {
            unreachable!()
        };
        (lsa.header.options, body.forwarding_address.to_string())
    }

    /// RFC 3101 §2.3: a type-7 LSA with the P-bit needs a forwarding address.
    #[tokio::test]
    async fn a_type_7_to_be_translated_has_a_forwarding_address() {
        let via = |gw: &str| wren_core::NextHop::via(gw.parse().unwrap());
        // The next hop, if it is on a network of the NSSA.
        let mut speaker = beside_a_router(NSSA).await;
        let own = own_type_7(&mut speaker, via("10.1.0.9")).await;
        assert_eq!(own, (OPT_NP, "10.1.0.9".into()));
        // Otherwise an address of our own there. The LSA follows the next hop.
        let own = own_type_7(&mut speaker, via("172.16.0.1")).await;
        assert_eq!(own, (OPT_NP, "10.1.0.1".into()));

        // A further subnet of the interface is a network of the NSSA, too, and a loopback
        // address there comes before that of an interface.
        let mut speaker = beside_a_router(NSSA).await;
        speaker.ifaces[0].more_subnets = vec![(ip("10.2.0.0"), 24)];
        let own = own_type_7(&mut speaker, via("10.2.0.9")).await;
        assert_eq!(own, (OPT_NP, "10.2.0.9".into()));
        speaker.loopbacks = vec![Loopback {
            name: "lo".into(),
            addrs: vec![ip("10.255.0.1"), ip("10.255.0.2")],
            area: NSSA,
        }];
        speaker.local = LocalAddrs::fixed(&["10.1.0.1", "10.255.0.1", "10.255.0.2"], &["test0"]);
        let own = own_type_7(&mut speaker, via("172.16.0.1")).await;
        assert_eq!(own, (OPT_NP, "10.255.0.1".into()));
        // That one has left us.
        speaker.local = LocalAddrs::fixed(&["10.1.0.1", "10.255.0.2"], &["test0"]);
        let own = own_type_7(&mut speaker, via("172.16.0.2")).await;
        assert_eq!(own, (OPT_NP, "10.255.0.2".into()));
        // Not the next hop if that is us as well, and not an address of an interface
        // that is down. Without any, the LSA is not to be translated.
        speaker.local = LocalAddrs::fixed(&["10.1.0.1", "10.1.0.9"], &["test0"]);
        let own = own_type_7(&mut speaker, via("10.1.0.9")).await;
        assert_eq!(own, (OPT_NP, "10.1.0.1".into()));
        speaker.local = LocalAddrs::fixed(&["10.1.0.1"], &[]);
        for next_hop in ["172.16.0.1", "10.1.0.9"] {
            let own = own_type_7(&mut speaker, via(next_hop)).await;
            assert_eq!(own, (0, "0.0.0.0".into()), "{next_hop}");
        }

        // The first address of the interface is gone, but another one of its networks is
        // there. The one outside of them is not known in the area.
        for (local, expected) in [
            (["10.0.9.1", "10.1.0.77"], (OPT_NP, "10.1.0.77")),
            (["10.0.9.1", "10.2.0.77"], (OPT_NP, "10.2.0.77")),
            (["10.0.9.1", "172.16.0.9"], (0, "0.0.0.0")),
        ] {
            let mut speaker = beside_a_router(NSSA).await;
            speaker.ifaces[0].more_subnets = vec![(ip("10.2.0.0"), 24)];
            speaker.local = LocalAddrs::fixed(&local, &["test0"]);
            let own = own_type_7(&mut speaker, via("172.16.0.1")).await;
            assert_eq!(own, (expected.0, expected.1.into()));
        }

        // A border router originates the type 5 itself: no P-bit (§2.4).
        let mut speaker = beside_a_router(NSSA).await;
        attach(&mut speaker, BACKBONE, 0);
        let own = own_type_7(&mut speaker, via("10.1.0.9")).await;
        assert_eq!(own, (0, "0.0.0.0".into()));
        assert_eq!(speaker.external_lsdb.iter().count(), 1);
    }

    /// Only another forwarding address makes a new type-7 LSA, not every look at the
    /// interfaces.
    #[tokio::test]
    async fn a_type_7_is_originated_again_only_with_another_address() {
        let mut speaker = beside_a_router(NSSA).await;
        let via = wren_core::NextHop::via("10.1.0.9".parse().unwrap());
        own_type_7(&mut speaker, via).await;
        let seq = |speaker: &Ospf| {
            let mut lsas = speaker.areas[&NSSA].lsdb.iter_type(LsType::Nssa);
            lsas.next().unwrap().header.ls_seq
        };
        let first = seq(&speaker);
        speaker.local = LocalAddrs::fixed(&["10.1.0.1", "172.17.0.1"], &["test0"]);
        speaker.originate_nssa().await;
        assert_eq!(seq(&speaker), first);
        speaker.local = LocalAddrs::fixed(&["10.1.0.1", "10.1.0.9"], &["test0"]);
        speaker.originate_nssa().await;
        assert_eq!(seq(&speaker), first + 1);
    }

    /// The type-7 LSAs of two ASBRs for one network become one type-5 LSA, which stays as
    /// it is. Two networks with the same address have a summary each.
    #[tokio::test]
    async fn one_asbr_of_several_is_translated() {
        let third = ip("10.0.0.3");
        let mut speaker = beside_a_router(NSSA).await;
        attach(&mut speaker, BACKBONE, 0);
        let area = &mut speaker.areas.get_mut(&NSSA).unwrap().lsdb;
        let mut router = area
            .iter()
            .find(|l| l.header.advertising_router == HIGH)
            .unwrap()
            .clone();
        let LsaBody::Router(body) = &mut router.body else {
            unreachable!()
        };
        // The networks 192.0.2.0/24 and /25, and the second ASBR.
        body.links.extend([
            RouterLink {
                link_data: len_to_mask(25),
                ..body.links[1]
            },
            RouterLink {
                link_id: third,
                ..body.links[0]
            },
        ]);
        router.header.ls_seq += 1;
        router.header.length = 0;
        area.install(router);
        let mut asbr = router_lsa(third.octets(), third.octets(), 1);
        let LsaBody::Router(body) = &mut asbr.body else {
            unreachable!()
        };
        body.flags = RTR_FLAG_E;
        body.links = vec![RouterLink {
            link_id: HIGH,
            link_data: ip("10.1.0.3"),
            link_type: RouterLinkType::PointToPoint,
            metric: 10,
        }];
        area.install(asbr);
        for (router, address, metric) in [(HIGH, "10.1.0.2", 20), (third, "192.0.2.3", 10)] {
            let mut lsa = external_lsa(LsType::Nssa, OPT_NP, address);
            lsa.header.advertising_router = router;
            let LsaBody::AsExternal(body) = &mut lsa.body else {
                unreachable!()
            };
            body.metric = metric;
            area.install(lsa);
        }

        let own = |speaker: &Ospf| -> Vec<Lsa> {
            [&speaker.areas[&BACKBONE].lsdb, &speaker.external_lsdb]
                .into_iter()
                .flat_map(|db| db.iter().cloned())
                .collect()
        };
        speaker.originate_summaries().await;
        let first = own(&speaker);
        // 10.1.0.0, 192.0.2.0 with both masks, 203.0.113.0
        assert_eq!(first.len(), 4, "{first:?}");
        let LsaBody::AsExternal(translated) = &first[3].body else {
            unreachable!()
        };
        assert_eq!(translated.metric, 10); // the better one
        speaker.originate_summaries().await;
        assert_eq!(own(&speaker), first);
    }

    #[tokio::test]
    async fn a_border_router_translates_only_usable_type_7_lsas() {
        for (options, address, translated) in [
            (OPT_NP, "192.0.2.33", true),
            (OPT_NP, "10.1.0.2", true),
            (0, "192.0.2.33", false),        // P-bit clear
            (OPT_NP, "0.0.0.0", false),      // no forwarding address
            (OPT_NP, "198.51.100.1", false), // unreachable
        ] {
            let mut speaker = beside_a_router(NSSA).await;
            attach(&mut speaker, BACKBONE, 0);
            let area = speaker.areas.get_mut(&NSSA).unwrap();
            area.lsdb
                .install(external_lsa(LsType::Nssa, options, address));
            speaker.originate_summaries().await;
            let addresses: Vec<String> = speaker
                .external_lsdb
                .iter()
                .map(|lsa| match &lsa.body {
                    LsaBody::AsExternal(body) => body.forwarding_address.to_string(),
                    _ => unreachable!(),
                })
                .collect();
            let expected: &[&str] = if translated { &[address] } else { &[] };
            assert_eq!(addresses, expected, "options {options:#x}, {address}");
        }
    }
}
