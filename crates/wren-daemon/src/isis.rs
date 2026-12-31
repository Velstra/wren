//! # The IS-IS socket runner (ISO/IEC 10589, RFC 1195)
//!
//! The async transport that turns the pure `wren-isis` library (PDU/TLV codec,
//! the link-state database, the adjacency FSM, the DIS election and the §7.2 SPF)
//! into a live IS-IS speaker. Every protocol *decision* lives in the library; this
//! module does the I/O and sequencing the library cannot — and it is Wren's
//! **first layer-2 runner**: IS-IS rides directly on the data link, not on IP.
//!
//! * One `AF_PACKET`/`SOCK_DGRAM` socket **per interface**, bound to the interface
//!   and joined to the two IS-IS multicast MACs `AllL1ISs`/`AllL2ISs` via
//!   `PACKET_ADD_MEMBERSHIP`. Frames are IEEE 802.2 LLC (DSAP = SSAP = `0xFE`,
//!   control = `0x03`) carrying the IS-IS PDU; the kernel adds/strips the 802.3 MAC
//!   header for us (`SOCK_DGRAM`), and a received frame's source MAC is the
//!   neighbour's SNPA.
//! * Periodic Hellos drive neighbour discovery through the three-state adjacency
//!   FSM (`Down → Initializing → Up`), and on a LAN the §8.4.5 DIS election.
//! * This router originates its own LSP — area address, supported protocols,
//!   interface addresses, IS reachability (to the LAN pseudonode or the p2p
//!   neighbour) and the connected IP prefixes — and (as DIS) the pseudonode LSP,
//!   flooding both.
//! * CSNP/PSNP reconcile the databases (the library's `evaluate_csnp` decides what
//!   to request and what to send), the §7.2 SPF runs per level, and the resulting
//!   routes are announced to the central router (RIB).
//!
//! `AF_PACKET` needs `CAP_NET_RAW`; the `unshare -Urn` netns used to smoke-test
//! the other runners grants it.
//!
//! **Scope.** This is a working dual-stack single-area speaker (broadcast and
//! point-to-point, L1/L2). Deliberately left for later, all without reshaping this
//! code: the point-to-point three-way-handshake TLV (p2p adjacencies come up
//! classic two-way here), SRM/SSN retransmit lists (flooding is reflood-on-change
//! plus periodic CSNP reconciliation) and fragments of a pseudonode LSP, which has
//! room for about 130 routers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::fmt::Write as _;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tracing::{debug, error, info, warn};

use wren_core::{NextHop, Prefix, Protocol, Route};
use wren_isis::adjacency::AdjEvent;
use wren_isis::adjacency::{AdjState, Adjacency};
use wren_isis::auth::IsisAuth;
use wren_isis::dis::{elect_dis, DisCandidate};
use wren_isis::fragments::{LinkState, LspPacker, LSP_HEADER_LEN, LSP_MAX_LEN};
use wren_isis::lsdb::{must_outrun, CsnpSync, Lsdb};
use wren_isis::pdu::{Csnp, LanHello, Lsp, P2pHello, Pdu, PduBody, Psnp};
use wren_isis::spf;
use wren_isis::tlv::{ExtIpReach, ExtIsReach, Ipv6Reach, LspEntry, Tlv};
use wren_isis::{
    AreaAddress, IsLevel, LspId, SystemId, ALL_L1_ISS, ALL_L2_ISS, LLC_CONTROL, LLC_SAP,
    NLPID_IPV4, NLPID_IPV6,
};

use crate::connected::{self, IfaceAddrs};
use crate::ended::connected_source;
use crate::links::Housekeeping;
use crate::router::{Redistribution, RouteUpdate};
use crate::sockopt::setsockopt_struct;
use crate::waiting::{Receiver, Waiting};

/// The lifetime stamped on an originated LSP (seconds). Refreshed before expiry.
const LSP_LIFETIME: u16 = 1200;
/// The most neighbours we record per interface. Authentication is optional, so on
/// an unauthenticated link an attacker spoofing a stream of distinct system IDs
/// could otherwise grow the neighbour table without bound (OOM). A real LAN has far
/// fewer than this.
const MAX_NEIGHBORS_PER_IFACE: usize = 1024;
/// The most neighbours to list in a LAN Hello, which has to fit in one packet.
const MAX_HELLO_NEIGHBORS: usize = 200;
/// Re-originate our LSPs once their remaining lifetime drops below this.
const LSP_REFRESH_BELOW: u16 = 300;
/// The DIS sends its Hellos this many times as often as the others, with a holding time
/// that is as much shorter, so that its failure is noticed soon (ISO 10589 §8.4.3).
const DIS_HELLO_FACTOR: u64 = 3;
/// The least time between two Hellos, or two changes of the LAN ID, that a neighbour
/// sets off on one interface. Without it one that keeps changing its mind has us send a
/// Hello and an LSP for each of its frames. Also the least time between two changes of
/// our LSPs for redistributed routes.
const MIN_CHANGE_INTERVAL: Duration = Duration::from_secs(1);
/// The least time between two warnings that another router originates our LSP.
const WARN_INTERVAL: Duration = Duration::from_secs(60);
/// How often (seconds) the housekeeping timer ages the database and the holding
/// timers, and re-runs the SPF.
const HOUSEKEEPING_SECS: u64 = 1;
/// How often the DIS sends a CSNP describing its database (seconds).
const CSNP_SECS: u64 = 10;
/// The most LSP Entries to place in one CSNP before starting a new fragment
/// (ISO 10589 §9.10). Each entry is 16 bytes, so 64 entries are ~1 KB, in five
/// TLVs of up to 15 entries. With the PDU header and an optional authentication
/// TLV, this fits a 1492-byte 802.2 LLC MTU with margin. A larger database is
/// described in several CSNPs instead of one oversized (dropped) frame.
const MAX_CSNP_LSP_ENTRIES: usize = 64;
/// Receive buffer; an IS-IS PDU fits comfortably in a link MTU.
const RECV_BUF: usize = 9000;

/// `ETH_P_802_2` — the AF_PACKET protocol selecting 802.2 LLC frames.
const ETH_P_802_2: u16 = 0x0004;

/// An IS-IS interface's link type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IfaceType {
    /// A multi-access LAN that elects a Designated IS.
    Broadcast,
    /// A direct link to a single neighbour (no DIS).
    PointToPoint,
}

/// One configured IS-IS interface.
pub struct IsisIfaceCfg {
    /// The interface name.
    pub name: String,
    /// Its link type.
    pub iface_type: IfaceType,
}

/// The resolved IS-IS configuration for a run.
pub struct IsisConfig {
    /// This router's 6-byte System ID.
    pub system_id: SystemId,
    /// The area this router belongs to.
    pub area: AreaAddress,
    /// The level(s) this router runs (L1 intra-area, L2 backbone, or both).
    pub level: IsLevel,
    /// This router's DIS-election priority.
    pub priority: u8,
    /// The metric advertised for each interface's links.
    pub metric: u32,
    /// The metric advertised for routes redistributed from the RIB (their IP/IPv6
    /// reachability TLVs). Defaults to the interface metric when unset upstream.
    pub redistribute_metric: u32,
    /// HelloInterval in seconds.
    pub hello_interval: u64,
    /// The holding-time multiplier (HoldingTime = hello_interval × this).
    pub holding_multiplier: u16,
    /// The interfaces IS-IS runs on.
    pub interfaces: Vec<IsisIfaceCfg>,
    /// Leak Level-2 (backbone) prefixes down into this router's Level-1 area (RFC
    /// 5302), advertised in the L1 LSP with the up/down bit set. Only meaningful on
    /// an L1L2 router; the reverse (L1 → L2) is always on.
    pub leak_l2_to_l1: bool,
    /// Run BFD (RFC 5880) to each neighbour with an up adjacency and tear the
    /// adjacency down at once when BFD reports the path failed (RFC 5882).
    pub bfd: bool,
    /// The VRF (kernel routing table) this IS-IS instance installs into. Every route
    /// it computes — its connected reachability and SPF results, both address
    /// families — is stamped with this table, so an IS-IS instance bound to a VRF
    /// (`[isis] vrf = "…"`) keeps its routes in the VRF's table instead of the main
    /// table. Defaults to [`wren_core::RT_TABLE_MAIN`] for the default VRF.
    pub vrf_table: u32,
    /// How PDUs are authenticated (ISO 10589 §9.8 cleartext, or RFC 5310 HMAC).
    /// When `Some`, every PDU we send carries a matching Authentication TLV and
    /// every received PDU must too, or it is dropped. `None` disables it.
    pub auth: Option<IsisAuth>,
}

/// Map a single level to its database / per-neighbour-array index.
fn lidx(level: IsLevel) -> usize {
    if matches!(level, IsLevel::L2) {
        1
    } else {
        0
    }
}

/// The multicast MAC a PDU of `level` is sent to.
fn level_mac(level: IsLevel) -> [u8; 6] {
    if level.has_l2() && !level.has_l1() {
        ALL_L2_ISS
    } else {
        ALL_L1_ISS
    }
}

/// The System ID in a node ID.
fn system_of(node: &spf::NodeId) -> SystemId {
    let mut sys = [0u8; 6];
    sys.copy_from_slice(&node[..6]);
    SystemId(sys)
}

/// Build the 7-byte node ID (System ID + pseudonode number) used in TLV 22.
fn node_id(sys: SystemId, pseudonode: u8) -> [u8; 7] {
    let mut n = [0u8; 7];
    n[..6].copy_from_slice(&sys.0);
    n[6] = pseudonode;
    n
}

/// A neighbour's addresses on the link we share with it, one per family.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct NbrAddrs {
    v4: Option<Ipv4Addr>,
    /// Whether `v4` is on no network of ours here, as on an unnumbered link.
    v4_onlink: bool,
    v6: Option<Ipv6Addr>,
    /// Whether we announce an IPv6 address on the link too, so that the neighbour can
    /// open a BFD session over IPv6 as well.
    v6_mutual: bool,
    /// The family it has addresses of, but none that we can use as a next hop.
    off_link: Option<&'static str>,
}

impl NbrAddrs {
    /// The address for a BFD session, IPv4 first, with the interface scope an IPv6
    /// link-local one needs. On an unnumbered link IPv6 goes first if both ends have it:
    /// the IPv4 address is the neighbour's on all such links, and a session with it is on
    /// none in particular, so parallel links would share one.
    fn bfd(&self, ifindex: u32) -> Option<BfdPeer> {
        let v6 = |a: Ipv6Addr| {
            let scope = if is_link_local(&a) { ifindex } else { 0 };
            (IpAddr::V6(a), scope)
        };
        let v6_first =
            self.v4_onlink && self.v6_mutual && self.v6.is_some_and(|a| is_link_local(&a));
        self.v4
            .filter(|_| !v6_first)
            .map(|a| (IpAddr::V4(a), 0))
            .or_else(|| self.v6.map(v6))
    }
}

/// The address of a BFD session, with the interface index if it is a link-local one.
type BfdPeer = (IpAddr, u32);

/// A neighbour on one interface: its per-level adjacency FSMs plus runtime facts.
struct Nbr {
    snpa: [u8; 6],
    priority: u8,
    last_seen: u64,
    holding: u16,
    /// The adjacency FSM per level (`[L1, L2]`), present once a Hello is seen.
    adj: [Option<Adjacency>; 2],
    /// The LAN ID (DIS System ID + pseudonode) the neighbour advertised, per level.
    lan_id: [Option<(SystemId, u8)>; 2],
    /// The neighbour's addresses on this link, from the IP Interface Address TLVs of
    /// its last Hello (TLV 132 for IPv4, 232 for IPv6): the next hops of the routes
    /// through it, and its BFD peer address. IS-IS adjacencies are over SNPA/MAC, so
    /// this is the only place where a neighbour's address on the link appears.
    addrs: NbrAddrs,
    /// Those TLVs, to choose from again when our own addresses change.
    addr_tlvs: Vec<Tlv>,
    /// The peer of our BFD session with it, and the one before, until when that stays.
    bfd_peer: Option<BfdPeer>,
    old_bfd_peer: Option<(BfdPeer, Instant)>,
    /// Whether we have warned that `addrs` lacks a next hop.
    off_link_warned: bool,
    /// The neighbour's Extended Local Circuit ID from its RFC 5303 three-way TLV on
    /// a point-to-point link, cached so our next Hello can echo it back (letting the
    /// neighbour confirm the link is bidirectional). `None` on LAN circuits or until
    /// a three-way Hello is heard.
    p2p_neighbor_ext_id: Option<u32>,
}

impl Nbr {
    fn new(snpa: [u8; 6], holding: u16) -> Self {
        Nbr {
            snpa,
            priority: 0,
            last_seen: 0,
            holding,
            adj: [None, None],
            lan_id: [None, None],
            addrs: NbrAddrs::default(),
            addr_tlvs: Vec::new(),
            bfd_peer: None,
            old_bfd_peer: None,
            off_link_warned: false,
            p2p_neighbor_ext_id: None,
        }
    }

    /// Take the addresses `addrs`, chosen from those in the `tlvs` of its last Hello. If they
    /// are of no use, warn once: the routes over this neighbour are missing, while the
    /// adjacency looks healthy.
    fn set_addrs(&mut self, addrs: NbrAddrs, tlvs: &[Tlv], sys: SystemId, ifname: &str) {
        if let Some(family) = addrs.off_link.filter(|_| !self.off_link_warned) {
            warn!(neighbor = %sys, interface = %ifname, family, "this IS-IS neighbour announces no address that can be a next hop on the link: no routes of that family over it");
            self.off_link_warned = true;
        }
        self.addrs = addrs;
        let has_addrs = |t: &&Tlv| {
            matches!(
                t,
                Tlv::Ipv4InterfaceAddresses(_) | Tlv::Ipv6InterfaceAddresses(_)
            )
        };
        self.addr_tlvs = tlvs.iter().filter(has_addrs).cloned().collect();
    }

    /// The peers to have a BFD session with at `now`. When the addresses change, the
    /// session moves to another one, and the old one stays for the time `stay`: the
    /// neighbour takes its end for a dead path if we leave it before it has moved too.
    fn follow_bfd(
        &mut self,
        ifindex: u32,
        now: Instant,
        stay: Duration,
    ) -> impl Iterator<Item = BfdPeer> {
        let peer = self.addrs.bfd(ifindex).filter(|_| self.up_any());
        if peer.is_none() {
            self.old_bfd_peer = None;
        } else if peer != self.bfd_peer {
            self.old_bfd_peer = self.bfd_peer.map(|old| (old, now + stay));
        }
        self.bfd_peer = peer;
        self.old_bfd_peer = self.old_bfd_peer.filter(|(_, until)| *until > now);
        peer.into_iter()
            .chain(self.old_bfd_peer.map(|(old, _)| old))
    }

    fn up(&self, lidx: usize) -> bool {
        self.adj[lidx].as_ref().is_some_and(|a| a.is_up())
    }

    /// Whether this neighbour has an up adjacency at any level.
    fn up_any(&self) -> bool {
        self.up(0) || self.up(1)
    }
}

/// One IS-IS-speaking interface and its per-interface state.
struct Iface {
    name: String,
    ifindex: u32,
    snpa: [u8; 6],
    iface_type: IfaceType,
    /// This circuit's local ID, used as the pseudonode number when we are the DIS.
    local_circuit_id: u8,
    sock: Arc<PacketSock>,
    receiver: Receiver,
    v4: Vec<Ipv4Addr>,
    v6: Vec<Ipv6Addr>,
    /// The networks attached to this interface.
    networks: Vec<Prefix>,
    /// The addresses at the other end of a point-to-point address.
    peers: Vec<IpAddr>,
    neighbors: HashMap<SystemId, Nbr>,
    /// The elected LAN ID (DIS System ID + pseudonode) per level.
    dis: [Option<LanId>; 2],
    /// Whether we are the DIS per level.
    is_dis: [bool; 2],
    /// The LAN ID before the last change of DIS, per level, until all have moved.
    old_lan: [Option<OldLan>; 2],
    /// When the current LAN ID ends, per level, if its DIS is gone and the next one has
    /// not named the LAN.
    lan_ends: [Option<Instant>; 2],
    /// When the LAN ID may change again, per level, and whether it is to.
    lan_settled: [Instant; 2],
    lan_pending: [bool; 2],
    /// The pseudonode LSP sequence number we have originated, per level.
    pn_seq: [u32; 2],
    /// As [`OwnFragment::settled`] and [`OwnFragment::is_disputed`], for the pseudonode
    /// LSP, per level.
    pn_settled: [Option<Instant>; 2],
    pn_disputed: [bool; 2],
    /// When our next Hello is due, per level. A point-to-point link has one for all
    /// levels, under the first.
    next_hello: [Instant; 2],
    /// Whether our last Hello is out of date and the next must not wait, per level, and
    /// the earliest time to send that one.
    hello_changed: [bool; 2],
    hello_settled: [Instant; 2],
    /// Whether to send our own LSP to a new neighbour, per level, and the earliest time
    /// for that.
    own_lsp_due: [bool; 2],
    own_lsp_settled: [Instant; 2],
}

/// What an interface that is waited for is started with.
struct Circuit {
    iface_type: IfaceType,
    local_circuit_id: u8,
    /// Of the interface before, if it is created again.
    pn_seq: [u32; 2],
}

/// The outcome of a DIS election.
enum Election {
    /// No neighbour is up, so there is no LAN to speak of.
    Alone,
    /// The winner has not given the LAN an ID yet.
    Unnamed,
    /// The LAN ID of the winner, which may be us.
    Lan(LanId),
}

/// The System ID of a DIS and the pseudonode number it gave the LAN.
type LanId = (SystemId, u8);

/// A LAN ID that a new one has replaced. The routers of a LAN do not notice a change of
/// DIS at the same moment, and two of them reach each other only over a pseudonode that
/// both list. So we list the old one beside the new until every neighbour names the new
/// one, at the latest until `until`.
#[derive(Clone, Copy, Debug)]
struct OldLan {
    id: LanId,
    until: Instant,
}

impl Iface {
    /// Take over the addresses the interface has now. `router` is that of the router itself,
    /// see [`router_address`]. Returns whether anything changed.
    fn follow_addresses(
        &mut self,
        addrs: &[connected::IfaceAddr],
        router: Option<Ipv4Addr>,
    ) -> bool {
        let (mut v4, v6) = iface_ips(addrs);
        if v4.is_empty() && self.iface_type == IfaceType::PointToPoint {
            // The neighbour needs some address to send to, or has no IPv4 over us.
            v4.extend(router);
        }
        let networks = connected::networks(addrs);
        let peers = addrs.iter().filter_map(|a| a.other_end).collect();
        if (&self.v4, &self.v6, &self.networks, &self.peers) == (&v4, &v6, &networks, &peers) {
            return false;
        }
        (self.v4, self.v6) = (v4, v6);
        (self.networks, self.peers) = (networks, peers);
        self.hello_changed = [true, true];
        // Other addresses of the neighbours may be the ones on our networks now.
        let mut neighbors = std::mem::take(&mut self.neighbors);
        for (sys, nbr) in &mut neighbors {
            let tlvs = std::mem::take(&mut nbr.addr_tlvs);
            nbr.off_link_warned = false;
            nbr.set_addrs(self.neighbor_addrs(&tlvs), &tlvs, *sys, &self.name);
        }
        self.neighbors = neighbors;
        true
    }

    /// The LAN IDs our own LSP lists at `li`: the current one and the one it replaced.
    fn lans(&self, li: usize) -> impl Iterator<Item = LanId> {
        let old = self.old_lan[li].map(|old| old.id);
        self.dis[li].into_iter().chain(old)
    }

    /// The addresses to reach a neighbour at on this link, out of those its Hello
    /// lists. For IPv4 that is one on a network of ours here. If there is none, a
    /// point-to-point link is unnumbered, and the first address is as good as any: only
    /// this neighbour can be at the other end. On a LAN it could be anywhere, so there
    /// it is no next hop. For IPv6 it is the link-local one. A Hello may list no other kind
    /// (RFC 5308 §3), but wren up to 0.6 does, and lists those first.
    fn neighbor_addrs(&self, tlvs: &[Tlv]) -> NbrAddrs {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for t in tlvs {
            match t {
                Tlv::Ipv4InterfaceAddresses(a) => v4.extend(
                    a.iter()
                        .copied()
                        .filter(|a| usable_v4(a) && !self.v4.contains(a)),
                ),
                Tlv::Ipv6InterfaceAddresses(a) => v6.extend(
                    a.iter()
                        .copied()
                        .filter(|a| usable_v6(a) && !self.v6.contains(a)),
                ),
                _ => {}
            }
        }
        let attached =
            |a: IpAddr| self.networks.iter().any(|n| n.contains(a)) || self.peers.contains(&a);
        let on_v4 = v4.iter().find(|a| attached(IpAddr::V4(**a))).copied();
        let unnumbered = v4
            .first()
            .filter(|_| on_v4.is_none() && self.iface_type == IfaceType::PointToPoint)
            .copied();
        let on_v6 = v6.iter().find(|a| is_link_local(a)).copied();
        let off_link = if on_v4.or(unnumbered).is_none() && !v4.is_empty() {
            Some("IPv4")
        } else if on_v6.is_none() && !v6.is_empty() {
            Some("IPv6")
        } else {
            None
        };
        NbrAddrs {
            v4: on_v4.or(unnumbered),
            v4_onlink: unnumbered.is_some(),
            v6: on_v6,
            v6_mutual: self.v6.iter().any(is_link_local),
            off_link,
        }
    }
}

/// The central IS-IS state, owned by one task.
struct Isis {
    cfg: IsisConfig,
    ifaces: Vec<Iface>,
    /// Loopback interfaces: no neighbours, but networks to advertise.
    loopbacks: Vec<String>,
    /// The interfaces that cannot be used yet.
    waiting: Waiting<Circuit>,
    /// The link-state database per level (`[L1, L2]`).
    dbs: [Lsdb; 2],
    /// Our own (non-pseudonode) LSP, per level.
    own: [OwnLsp; 2],
    /// Whether redistributed routes changed that our LSPs do not have yet, and when they
    /// may be originated for that again.
    redist_changed: bool,
    redist_settled: Instant,
    /// Our connected IPv4/IPv6 prefixes (advertised as IP reachability; also
    /// announced to the RIB as `Connected`, so they are filtered from SPF output).
    v4_reach: Vec<Prefix>,
    v6_reach: Vec<Prefix>,
    /// The interface of each of them, as announced to the RIB.
    connected: BTreeMap<Prefix, String>,
    /// Whether the router was told which ones there are, and so which are left from the
    /// engine before this one.
    is_told: bool,
    /// Routes redistributed from the RIB (other protocols), advertised as IP/IPv6
    /// reachability in our own LSP at their stored metric. Prefix → metric.
    ext_v4: BTreeMap<Prefix, u32>,
    ext_v6: BTreeMap<Prefix, u32>,
    /// Inter-level leaked prefixes (L1L2 routers only, RFC 5302), recomputed after
    /// every SPF from the per-level route sets and folded into our own LSP:
    /// [`Self::leaked_into_l2`] carries L1 intra-area prefixes advertised up into L2
    /// (up/down bit clear), [`Self::leaked_into_l1`] carries L2 backbone prefixes
    /// advertised down into L1 (up/down bit set) when `leak_l2_to_l1` is on. Each maps
    /// prefix → best metric.
    leaked_into_l2: BTreeMap<Prefix, u32>,
    leaked_into_l1: BTreeMap<Prefix, u32>,
    /// Whether the last Level-2 SPF reached another area: the attached bit of our
    /// Level-1 LSP (ISO 10589 §7.2.9.2).
    attached: bool,
    /// The prefixes currently announced to the router, for withdraw reconciliation.
    announced: HashSet<Prefix>,
    updates: mpsc::Sender<RouteUpdate>,
    /// BFD (RFC 5880): the channel to the BFD engine to register/deregister
    /// per-neighbour sessions, the notify sender included in each registration (the
    /// engine reports a session going down on it), and the set of `(address, scope)`
    /// pairs currently registered (the neighbours with an up adjacency that advertise
    /// an IP). Unused when `cfg.bfd` is false.
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    bfd_registered: HashSet<(IpAddr, u32)>,
}

/// Our own LSP at one level: a set of fragments that change independently.
#[derive(Default)]
struct OwnLsp {
    packer: LspPacker,
    /// The fragments that we have originated, by their number.
    fragments: BTreeMap<u8, OwnFragment>,
    /// How many entries found no room in any fragment.
    left_out: usize,
    /// When we last logged that another router originates our LSP.
    warned: Option<Instant>,
}

/// One fragment of our own LSP.
#[derive(Default)]
struct OwnFragment {
    /// The sequence number of its last instance.
    seq: u32,
    /// Its content and attached bit, or `None` if we have purged it.
    content: Option<(Vec<Tlv>, u8)>,
    /// Until when we do not answer a neighbour's copy again, and whether one waits for an
    /// answer. Two routers with the same System ID would otherwise answer each other
    /// without a pause.
    settled: Option<Instant>,
    is_disputed: bool,
}

/// A frame received on one interface, handed to the central task. Shared
/// with the SPB runner, which uses the same socket plumbing.
pub(crate) struct RxFrame {
    pub(crate) idx: usize,
    pub(crate) src: [u8; 6],
    pub(crate) data: Vec<u8>,
}

/// A `show isis …` query, answered by the IS-IS task itself out of the state it
/// owns (its interfaces, their per-level adjacencies and the DIS election).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IsisQuery {
    /// The adjacencies on every interface, per level, with their state.
    Neighbors,
    /// The IS-IS interfaces, with their type, level and elected DIS.
    Interfaces,
    /// The link-state database — every LSP held, per level.
    Database,
}

/// A control-socket query plus the channel to answer it on.
pub type IsisQueryRequest = crate::query::QueryRequest<IsisQuery>;

/// One adjacency (a neighbour at one level), snapshotted for the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IsisNeighborInfo {
    /// The neighbour's System ID.
    pub system_id: SystemId,
    /// The neighbour's SNPA (its MAC on a LAN).
    pub snpa: [u8; 6],
    /// The local interface the neighbour is on.
    pub iface: String,
    /// The level this adjacency runs at (1 or 2).
    pub level: u8,
    /// The adjacency state.
    pub state: AdjState,
}

/// One IS-IS interface, snapshotted for the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IsisIfaceInfo {
    /// The interface name.
    pub name: String,
    /// Whether the circuit is a LAN or a point-to-point link.
    pub iface_type: IfaceType,
    /// The level(s) the circuit runs.
    pub level: IsLevel,
    /// The elected DIS LAN ID per level (`[L1, L2]`), and whether it is us.
    pub dis: [Option<(SystemId, u8)>; 2],
    /// Whether this router is the DIS, per level (`[L1, L2]`).
    pub is_dis: [bool; 2],
}

/// One LSP held in the link-state database, snapshotted for the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IsisLspInfo {
    /// The level whose database holds this LSP (1 or 2).
    pub level: u8,
    /// The LSP's identifier (system-id.pseudonode-fragment).
    pub lsp_id: LspId,
    /// The LSP's sequence number (higher is newer).
    pub seq: u32,
    /// The LSP's Fletcher checksum.
    pub checksum: u16,
    /// Remaining lifetime in seconds (0 == purged/expired).
    pub lifetime: u16,
    /// The 4-bit ATT (attached) flags — non-zero on an L1L2 router drawing a
    /// default route towards the backbone.
    pub attached: u8,
    /// The Partition-Repair bit.
    pub partition: bool,
    /// The LSP Database Overload bit.
    pub overload: bool,
}

/// The short name of an adjacency state, as shown by `show isis neighbors`.
fn adj_state_name(s: AdjState) -> &'static str {
    match s {
        AdjState::Down => "Down",
        AdjState::Initializing => "Init",
        AdjState::Up => "Up",
    }
}

/// The short name of a level set, as shown by `show isis interfaces`.
/// Whether a LAN Hello's priority change should re-run the DIS election. Only an
/// *up* neighbour is a candidate (ISO 10589 §8.4.5), so a priority change on a
/// neighbour that is not up changes no election input and must not trigger one.
fn dis_election_input_changed(up: bool, old_priority: u8, new_priority: u8) -> bool {
    up && old_priority != new_priority
}

/// The lowest and highest possible LSP-IDs — the endpoints a CSNP series must span.
fn lsp_id_min() -> LspId {
    LspId::new(SystemId::ZERO, 0, 0)
}
fn lsp_id_max() -> LspId {
    LspId::new(SystemId::new([0xff; 6]), 0xff, 0xff)
}
/// The LSP ID right after `id` in CSNP order (the 8 octets as one number);
/// `id` itself if it is the maximum.
fn lsp_id_after(id: LspId) -> LspId {
    let mut b = Vec::with_capacity(8);
    id.encode(&mut b);
    let mut n = [0u8; 8];
    n.copy_from_slice(&b);
    let next = u64::from_be_bytes(n).saturating_add(1).to_be_bytes();
    LspId::decode(&next).unwrap_or(id)
}

/// Split a database summary (LSP Entries in ascending LSP-ID order) into CSNP
/// fragments of at most `max_per` entries each (ISO 10589 §9.10), returning per
/// fragment its `(start, end, entries)`. A large database does not fit one CSNP —
/// the PDU would exceed the link MTU and be dropped — so it is described across
/// several. The fragment ranges are contiguous, disjoint and span the whole ID
/// space (the first starts at the minimum LSP-ID, the last ends at the maximum,
/// and each fragment starts at the LSP-ID right after the previous one's end),
/// so a neighbour can still detect,
/// in any range, an LSP it holds that we no longer advertise. An empty database
/// yields a single empty fragment covering the whole space.
pub(crate) fn csnp_fragments(
    entries: Vec<LspEntry>,
    max_per: usize,
) -> Vec<(LspId, LspId, Vec<LspEntry>)> {
    if entries.is_empty() {
        return vec![(lsp_id_min(), lsp_id_max(), Vec::new())];
    }
    let max_per = max_per.max(1);
    let chunks: Vec<Vec<LspEntry>> = entries.chunks(max_per).map(<[LspEntry]>::to_vec).collect();
    let n = chunks.len();
    let mut frags = Vec::with_capacity(n);
    for (i, chunk) in chunks.into_iter().enumerate() {
        // Start right after the previous fragment's last LSP-ID, so the ranges
        // join with neither a gap nor an overlap (a shared boundary would have
        // the next fragment describe, without listing it, an LSP the previous
        // one lists); the very first fragment starts at the minimum. End at
        // this chunk's last LSP-ID; the very last fragment ends at the maximum.
        let start = if i == 0 {
            lsp_id_min()
        } else {
            frags
                .last()
                .map(|(_, prev_end, _): &(LspId, LspId, Vec<LspEntry>)| lsp_id_after(*prev_end))
                .unwrap_or_else(lsp_id_min)
        };
        let end = if i == n - 1 {
            lsp_id_max()
        } else {
            chunk.last().unwrap().lsp_id
        };
        frags.push((start, end, chunk));
    }
    frags
}

fn level_name(l: IsLevel) -> &'static str {
    match l {
        IsLevel::L1 => "l1",
        IsLevel::L2 => "l2",
        IsLevel::L1L2 => "l1l2",
    }
}

/// Render the IS-IS adjacencies, one per line (à la `show isis neighbor`).
pub fn render_isis_neighbors(neighbors: &[IsisNeighborInfo]) -> String {
    if neighbors.is_empty() {
        return "no isis adjacencies\n".to_string();
    }
    let mut out = String::new();
    for n in neighbors {
        let _ = writeln!(
            out,
            "{} via {} dev {} level {} state {}",
            n.system_id,
            mac_str(&n.snpa),
            n.iface,
            n.level,
            adj_state_name(n.state),
        );
    }
    out
}

/// Render the IS-IS interfaces, one per line (à la `show isis interface`).
pub fn render_isis_interfaces(ifaces: &[IsisIfaceInfo]) -> String {
    if ifaces.is_empty() {
        return "no isis interfaces\n".to_string();
    }
    let kind = |t: IfaceType| match t {
        IfaceType::Broadcast => "broadcast",
        IfaceType::PointToPoint => "point-to-point",
    };
    let mut out = String::new();
    for i in ifaces {
        let _ = write!(
            out,
            "{} type {} level {}",
            i.name,
            kind(i.iface_type),
            level_name(i.level),
        );
        // The DIS only exists on a broadcast circuit; show it per active level.
        for (lidx, level_no) in [(0usize, 1u8), (1usize, 2u8)] {
            if let Some((sys, pn)) = i.dis[lidx] {
                let me = if i.is_dis[lidx] { " (self)" } else { "" };
                let _ = write!(out, " dis-l{level_no} {sys}.{pn:02}{me}");
            }
        }
        out.push('\n');
    }
    out
}

/// Render the link-state database, one LSP per line (à la `show isis database`).
/// The `att/p/ol` column mirrors FRR/Cisco: the Attached, Partition and Overload
/// bits. The ATT field shows `1` when any of the four attached-metric flags is set.
pub fn render_isis_database(lsps: &[IsisLspInfo]) -> String {
    if lsps.is_empty() {
        return "no isis lsps\n".to_string();
    }
    let mut out = String::new();
    for l in lsps {
        let att = u8::from(l.attached != 0);
        let p = u8::from(l.partition);
        let ol = u8::from(l.overload);
        let _ = writeln!(
            out,
            "level {} lsp {} seq {:#010x} chksum {:#06x} lifetime {} att/p/ol {}/{}/{}",
            l.level, l.lsp_id, l.seq, l.checksum, l.lifetime, att, p, ol,
        );
    }
    out
}

/// Run IS-IS with `cfg`, forwarding learned routes to `updates`. Runs until `shutdown`
/// fires.
///
/// `redist` carries RIB best-path routes the central router pushes for
/// redistribution; IS-IS advertises each (as Extended-IP / IPv6 reachability in
/// its own LSP, at `cfg.redistribute_metric`) and removes it again when its best
/// path goes away, at once or together with other changes within a second. `queries`
/// carries the operator's `show isis …` requests, answered out of the live state.
#[allow(clippy::too_many_arguments)] // engine entry point: config + every I/O channel, incl. the shutdown signal
pub async fn run(
    cfg: IsisConfig,
    updates: mpsc::Sender<RouteUpdate>,
    mut redist: mpsc::Receiver<Redistribution>,
    mut queries: mpsc::Receiver<IsisQueryRequest>,
    bfd_register: mpsc::Sender<crate::bfd::BfdCommand>,
    bfd_notify: mpsc::Sender<crate::bfd_path::Target>,
    mut bfd_down: mpsc::Receiver<crate::bfd_path::Target>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    // A loopback has no neighbours; its addresses are advertised all the same.
    let mut links = cfg.interfaces.iter();
    if links.all(|ic| connected::is_loopback(&ic.name)) {
        warn!("IS-IS is enabled but no interface with neighbours is configured — nothing to do");
        return Ok(());
    }
    let mut waiting = Waiting::new("IS-IS");
    for (i, ic) in cfg.interfaces.iter().enumerate() {
        let circuit = Circuit {
            iface_type: ic.iface_type,
            local_circuit_id: (i as u8) + 1,
            pn_seq: [0, 0],
        };
        waiting.add(&ic.name, circuit);
    }

    // One receiver task per interface funnels frames into a single channel so the
    // central task below is the sole owner of the databases.
    let (tx, mut rx) = mpsc::channel::<RxFrame>(256);

    let mut isis = Isis {
        cfg,
        ifaces: Vec::new(),
        loopbacks: Vec::new(),
        waiting,
        dbs: [Lsdb::new(), Lsdb::new()],
        own: Default::default(),
        redist_settled: Instant::now(),
        redist_changed: false,
        v4_reach: Vec::new(),
        v6_reach: Vec::new(),
        connected: BTreeMap::new(),
        is_told: false,
        ext_v4: BTreeMap::new(),
        ext_v6: BTreeMap::new(),
        leaked_into_l2: BTreeMap::new(),
        leaked_into_l1: BTreeMap::new(),
        attached: false,
        announced: HashSet::new(),
        updates,
        bfd_register,
        bfd_notify,
        bfd_registered: HashSet::new(),
    };

    isis.follow_interfaces(&tx).await;
    // Originate our initial LSP(s) and send the first Hellos.
    for level in isis.active_levels() {
        isis.reoriginate(level).await;
    }
    isis.send_due_hellos(Instant::now()).await;

    let start = Instant::now();
    let mut csnp = tokio::time::interval(Duration::from_secs(CSNP_SECS));
    csnp.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // On its own: the database ages by the ticks of the other one.
    let links = tokio::time::interval(Duration::from_secs(HOUSEKEEPING_SECS));
    let names = isis.cfg.interfaces.iter().map(|i| &i.name);
    let mut links = Housekeeping::new(links, names);
    let mut house = tokio::time::interval(Duration::from_secs(HOUSEKEEPING_SECS));
    house.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            // Graceful shutdown (M10): IS-IS has no goodbye PDU, so exit cleanly
            // and let neighbors drop the adjacency on hold-time expiry.
            // (Purging self-originated LSPs is a follow-up.)
            _ = shutdown.changed() => {
                info!("IS-IS shutting down");
                return Ok(());
            }
            Some(frame) = rx.recv() => {
                isis.handle_frame(frame, start.elapsed().as_secs()).await;
            }
            _ = tokio::time::sleep_until(isis.next_hello().into()) => {}
            _ = csnp.tick() => isis.send_csnps().await,
            _ = links.tick() => isis.follow_and_originate(&tx).await,
            _ = house.tick() => {
                isis.housekeeping(start.elapsed().as_secs()).await;
                isis.run_spf_and_announce().await;
            }
            Some(r) = redist.recv() => isis.apply_redistribution(r).await,
            Some(req) = queries.recv() => {
                let answer = match req.query {
                    IsisQuery::Neighbors => render_isis_neighbors(&isis.neighbor_infos()),
                    IsisQuery::Interfaces => render_isis_interfaces(&isis.iface_infos()),
                    IsisQuery::Database => render_isis_database(&isis.lsp_infos()),
                };
                let _ = req.respond.send(answer);
            }
            // BFD (RFC 5880) reported a neighbour's forwarding path down: tear that
            // adjacency down at once (RFC 5882 §4.4), exactly as a holding-time
            // expiry would, instead of waiting for the holding time.
            Some(down) = bfd_down.recv() => isis.force_neighbor_down(down).await,
        }
        // On time, and at once after a change that the neighbours are to know of.
        isis.send_due_hellos(Instant::now()).await;
        // Keep the set of registered BFD sessions in step with the up adjacencies
        // (a no-op when `[isis] bfd` is off).
        isis.reconcile_bfd().await;
    }
}

impl Isis {
    /// [`Self::follow_interfaces`], and tell the neighbours if that changed anything.
    async fn follow_and_originate(&mut self, tx: &mpsc::Sender<RxFrame>) {
        if self.follow_interfaces(tx).await {
            for level in self.active_levels() {
                self.reoriginate(level).await;
            }
            self.run_spf_and_announce().await;
        }
    }

    /// Let go of the interfaces that are gone, start on those waited for that can be used
    /// now, and follow the addresses of all. Returns whether anything changed, so that our
    /// LSPs have to be originated again.
    async fn follow_interfaces(&mut self, tx: &mpsc::Sender<RxFrame>) -> bool {
        let let_go = self.let_go_of_interfaces().await;
        // Failing to read the addresses does not mean that there are none.
        let addrs = IfaceAddrs::read().context("reading the interface addresses");
        let opened = self.open_interfaces(&addrs, tx);
        let Ok(addrs) = addrs else {
            return let_go || opened;
        };
        let router = router_address(&self.cfg.interfaces, &addrs);
        let mut changed = let_go || opened;
        for iface in &mut self.ifaces {
            changed |= iface.follow_addresses(addrs.of(&iface.name), router);
        }
        self.follow_networks(&addrs).await || changed
    }

    /// Wait again for the interfaces that are gone. Returns whether there were any.
    async fn let_go_of_interfaces(&mut self) -> bool {
        let is_lost = |i: &Iface| i.receiver.is_lost("IS-IS", &i.name, i.ifindex);
        let ifaces = std::mem::take(&mut self.ifaces).into_iter();
        let (lost, kept): (Vec<_>, Vec<_>) = ifaces.partition(is_lost);
        self.ifaces = kept;
        let any = !lost.is_empty();
        for iface in lost {
            for (sys, _) in iface.neighbors.iter().filter(|(_, n)| n.up_any()) {
                info!(neighbor = %sys, interface = %iface.name, "IS-IS adjacency down (interface)");
            }
            let mut pn_seq = iface.pn_seq;
            // The LAN's pseudonode LSP, if it was ours.
            let pn_id = LspId::new(self.cfg.system_id, iface.local_circuit_id, 0);
            for level in self.active_levels() {
                if self.dbs[lidx(level)].contains(&pn_id) {
                    // The purge takes a sequence number that the next instance has to beat.
                    pn_seq[lidx(level)] = pn_seq[lidx(level)].saturating_add(1);
                    self.flush_lsp(level, pn_id).await;
                }
            }
            let circuit = Circuit {
                iface_type: iface.iface_type,
                local_circuit_id: iface.local_circuit_id,
                pn_seq,
            };
            self.waiting.add(iface.name, circuit);
        }
        any
    }

    /// Start on the interfaces waited for that can be used now. Returns whether there were
    /// any.
    fn open_interfaces(&mut self, addrs: &Result<IfaceAddrs>, tx: &mpsc::Sender<RxFrame>) -> bool {
        let opened = self.waiting.poll(|name, _| {
            addrs.as_ref().map_err(|e| anyhow::anyhow!("{e:#}"))?;
            let link = !connected::is_loopback(name);
            link.then(|| open_isis_socket(name)).transpose()
        });
        let any = !opened.is_empty();
        for (name, circuit, opened) in opened {
            let Some((ifindex, snpa, sock)) = opened else {
                self.loopbacks.push(name);
                continue;
            };
            info!(interface = %name, ifindex, snpa = %mac_str(&snpa), "IS-IS listening (802.2 LLC)");
            let sock = Arc::new(sock);
            let receiver = spawn_receiver(ifindex as usize, sock.clone(), tx.clone());
            self.ifaces.push(Iface {
                name,
                ifindex,
                snpa,
                iface_type: circuit.iface_type,
                local_circuit_id: circuit.local_circuit_id,
                sock,
                receiver: Receiver::new(receiver),
                v4: Vec::new(),
                v6: Vec::new(),
                networks: Vec::new(),
                peers: Vec::new(),
                neighbors: HashMap::new(),
                dis: [None, None],
                is_dis: [false, false],
                old_lan: [None, None],
                lan_ends: [None, None],
                lan_settled: [Instant::now(); 2],
                lan_pending: [false, false],
                pn_seq: circuit.pn_seq,
                pn_settled: [None, None],
                pn_disputed: [false, false],
                next_hello: [Instant::now(); 2],
                hello_changed: [false, false],
                hello_settled: [Instant::now(); 2],
                own_lsp_due: [false, false],
                own_lsp_settled: [Instant::now(); 2],
            });
        }
        any
    }

    /// Take over the connected networks of our interfaces: they are advertised as IP
    /// reachability and registered in the RIB as Connected (the kernel already owns them).
    /// Returns whether they changed.
    async fn follow_networks(&mut self, addrs: &IfaceAddrs) -> bool {
        let links = self.ifaces.iter().map(|i| &i.name);
        let found = addrs.attached(links.chain(&self.loopbacks)).into_iter();
        let found: BTreeMap<Prefix, String> = found.map(|net| (net.prefix, net.ifname)).collect();
        let is_changed = found != self.connected;
        if !is_changed && self.is_told {
            return false;
        }
        let source = connected_source("isis");
        for prefix in self.connected.keys().filter(|p| !found.contains_key(p)) {
            info!(%prefix, "IS-IS no longer advertising connected network");
            let withdraw = RouteUpdate::Withdraw {
                table: self.cfg.vrf_table,
                prefix: *prefix,
                protocol: Protocol::Connected,
                source,
            };
            let _ = self.updates.send(withdraw).await;
        }
        for (prefix, ifname) in &found {
            if self.connected.get(prefix) == Some(ifname) {
                continue;
            }
            info!(%prefix, interface = %ifname, "IS-IS advertising connected network");
            let nexthops = vec![NextHop::dev(ifname.clone())];
            let route = Route::new(*prefix, Protocol::Connected, nexthops, 0);
            let route = route.with_table(self.cfg.vrf_table).with_source(source);
            let _ = self.updates.send(RouteUpdate::Announce(route)).await;
            // It takes precedence over a redistributed route.
            self.ext_v4.remove(prefix);
            self.ext_v6.remove(prefix);
        }
        if !self.is_told {
            self.is_told = true;
            let attached = RouteUpdate::Attached {
                engine: "isis",
                table: self.cfg.vrf_table,
                networks: found.keys().copied().collect(),
            };
            let _ = self.updates.send(attached).await;
        }
        (self.v4_reach, self.v6_reach) = found.keys().partition(|p| p.is_ipv4());
        self.connected = found;
        is_changed
    }

    /// Snapshot every adjacency (neighbour × active level), for `show isis
    /// neighbors`. Sorted by (interface, System ID, level) for a stable listing.
    fn neighbor_infos(&self) -> Vec<IsisNeighborInfo> {
        let mut out = Vec::new();
        for iface in &self.ifaces {
            let mut ids: Vec<&SystemId> = iface.neighbors.keys().collect();
            ids.sort_by_key(|id| id.0);
            for id in ids {
                let n = &iface.neighbors[id];
                for (lidx, level_no) in [(0usize, 1u8), (1usize, 2u8)] {
                    if let Some(adj) = &n.adj[lidx] {
                        out.push(IsisNeighborInfo {
                            system_id: *id,
                            snpa: n.snpa,
                            iface: iface.name.clone(),
                            level: level_no,
                            state: adj.state,
                        });
                    }
                }
            }
        }
        out
    }

    /// Snapshot every IS-IS interface, for `show isis interfaces`.
    fn iface_infos(&self) -> Vec<IsisIfaceInfo> {
        self.ifaces
            .iter()
            .map(|iface| IsisIfaceInfo {
                name: iface.name.clone(),
                iface_type: iface.iface_type,
                level: self.cfg.level,
                dis: iface.dis,
                is_dis: iface.is_dis,
            })
            .collect()
    }

    /// Snapshot every LSP in every active level's database, for `show isis
    /// database`. Ordered by (level, LSP ID) for a stable listing.
    fn lsp_infos(&self) -> Vec<IsisLspInfo> {
        let mut out = Vec::new();
        for level in self.active_levels() {
            let lidx = match level {
                IsLevel::L1 => 0,
                IsLevel::L2 => 1,
                IsLevel::L1L2 => continue, // active_levels() never yields L1L2
            };
            let level_no = lidx as u8 + 1;
            let mut lsps: Vec<&Lsp> = self.dbs[lidx].iter().collect();
            lsps.sort_by_key(|lsp| lsp.lsp_id);
            for lsp in lsps {
                out.push(IsisLspInfo {
                    level: level_no,
                    lsp_id: lsp.lsp_id,
                    seq: lsp.sequence_number,
                    checksum: lsp.checksum,
                    lifetime: lsp.remaining_lifetime,
                    attached: lsp.attached,
                    partition: lsp.partition,
                    overload: lsp.overload,
                });
            }
        }
        out
    }

    /// The levels this router runs.
    fn active_levels(&self) -> Vec<IsLevel> {
        match self.cfg.level {
            IsLevel::L1 => vec![IsLevel::L1],
            IsLevel::L2 => vec![IsLevel::L2],
            IsLevel::L1L2 => vec![IsLevel::L1, IsLevel::L2],
        }
    }

    /// Whether we have at least one Up Level-2 adjacency.
    fn have_l2_adjacency(&self) -> bool {
        self.ifaces
            .iter()
            .any(|f| f.neighbors.values().any(|n| n.up(1)))
    }

    /// Whether a Level-2 SPF reached a router of another area. Ours alone does not
    /// make us attached: the routers of our area have no use for a default route to
    /// a backbone that leads nowhere else.
    fn reaches_other_area(&self, level2: &spf::SpfResult) -> bool {
        level2.nodes.keys().any(|node| {
            let id = LspId::new(system_of(node), node[6], 0);
            self.dbs[lidx(IsLevel::L2)].get(&id).is_some_and(|lsp| {
                let areas = area_addresses(&lsp.tlvs);
                !areas.is_empty() && !areas.contains(&self.cfg.area)
            })
        })
    }

    /// Our Up adjacencies at `level`, as the first hops of the SPF.
    fn first_hops(&self, level: IsLevel) -> Vec<spf::FirstHop> {
        let li = lidx(level);
        let mut out = Vec::new();
        for iface in &self.ifaces {
            let lans: Vec<_> = match iface.iface_type {
                IfaceType::PointToPoint => vec![None],
                // Without a LAN in our LSP there is no path over it.
                IfaceType::Broadcast => iface
                    .lans(li)
                    .map(|(sys, pn)| Some(node_id(sys, pn)))
                    .collect(),
            };
            let mut up: Vec<_> = iface.neighbors.iter().filter(|(_, n)| n.up(li)).collect();
            up.sort_by_key(|(sys, _)| sys.0);
            for lan in lans {
                out.extend(up.iter().map(|(sys, n)| spf::FirstHop {
                    neighbor: **sys,
                    lan,
                    iface: iface.name.clone(),
                    v4: n.addrs.v4,
                    v4_onlink: n.addrs.v4_onlink,
                    v6: n.addrs.v6,
                }));
            }
        }
        out
    }

    // --- frame dispatch ----------------------------------------------------

    async fn handle_frame(&mut self, frame: RxFrame, now: u64) {
        // Ignore our own looped-back transmissions (AF_PACKET delivers them too).
        let of_frame = |i: &Iface| i.ifindex as usize == frame.idx;
        let Some(idx) = self.ifaces.iter().position(of_frame) else {
            return; // from before we let go of the interface
        };
        if frame.src == self.ifaces[idx].snpa {
            return;
        }
        let Some(pdu_bytes) = strip_llc(&frame.data) else {
            return;
        };
        // Authentication (ISO 10589 §9.8, RFC 5310): when authentication is
        // configured, every PDU must carry a matching Authentication TLV or it is
        // dropped — without this any on-link host could form adjacencies and inject
        // LSPs. Checked on the raw bytes and *before* decoding: the RFC 5310 digest
        // covers the encoded PDU, and an unauthenticated frame is then never parsed.
        if !verify_pdu_auth(self.cfg.auth.as_ref(), pdu_bytes) {
            debug!("dropping IS-IS PDU with missing/invalid authentication");
            return;
        }
        let pdu = match Pdu::decode(pdu_bytes) {
            Ok(p) => p,
            Err(e) => {
                debug!(error = %e, "dropping malformed IS-IS PDU");
                return;
            }
        };
        match pdu.body {
            PduBody::LanHello(h) => self.process_lan_hello(idx, h, frame.src, now).await,
            PduBody::P2pHello(h) => self.process_p2p_hello(idx, h, frame.src, now).await,
            PduBody::Lsp(l) => self.process_lsp(idx, l, pdu_bytes).await,
            PduBody::Csnp(c) => self.process_csnp(idx, c).await,
            PduBody::Psnp(p) => self.process_psnp(idx, p).await,
        }
    }

    /// Prepend the Authentication TLV (ISO 10589 §9.8: it is the first TLV) when
    /// authentication is configured, so every PDU we send is authenticated. For a
    /// cleartext password the TLV is final here; for RFC 5310 it carries a
    /// placeholder that [`Self::encode_pdu`] overwrites with the digest, which can
    /// only be computed once the PDU has been encoded. A no-op otherwise.
    fn push_auth(&self, tlvs: &mut Vec<Tlv>) {
        if let Some(auth) = &self.cfg.auth {
            tlvs.insert(0, auth_tlv(auth));
        }
    }

    /// Encode a PDU we send and authenticate it. Every transmit path goes through
    /// here, because an RFC 5310 digest covers the encoded bytes and so cannot be
    /// applied by [`Self::push_auth`] — an `.encode()` that skipped this would emit
    /// an Apad placeholder where the digest belongs. (Re-flooding a *received* LSP
    /// is different: those bytes carry the originator's digest and are forwarded
    /// verbatim.)
    ///
    /// Lists of neighbours, addresses and prefixes that do not fit in one TLV are split
    /// here (see [`Tlv::split`]).
    fn encode_pdu(&self, mut pdu: Pdu) -> Vec<u8> {
        let tlvs = match &mut pdu.body {
            PduBody::LanHello(h) => &mut h.tlvs,
            PduBody::P2pHello(h) => &mut h.tlvs,
            PduBody::Lsp(l) => &mut l.tlvs,
            PduBody::Csnp(c) => &mut c.tlvs,
            PduBody::Psnp(p) => &mut p.tlvs,
        };
        *tlvs = mem::take(tlvs).into_iter().flat_map(Tlv::split).collect();
        let mut bytes = pdu.encode();
        if let Some(auth) = &self.cfg.auth {
            auth.seal(&mut bytes);
        }
        bytes
    }

    async fn process_lan_hello(&mut self, idx: usize, h: LanHello, src: [u8; 6], now: u64) {
        let level = h.level;
        if !self.cfg.level_active(level) {
            return;
        }
        // Level-1 adjacencies require a matching area address.
        if level == IsLevel::L1 && !area_addresses(&h.tlvs).contains(&self.cfg.area) {
            return;
        }
        let li = lidx(level);
        let our_snpa = self.ifaces[idx].snpa;
        let lists_us = lan_neighbors(&h.tlvs).contains(&our_snpa);
        let event = if lists_us {
            AdjEvent::HelloTwoWay
        } else {
            AdjEvent::HelloOneWay
        };

        let holding = h.holding_time;
        let addrs = self.ifaces[idx].neighbor_addrs(&h.tlvs);
        let (up_changed, dis_input_changed) = {
            let iface = &mut self.ifaces[idx];
            // Bound the neighbour table: refuse a brand-new neighbour once it is
            // full, so an on-link attacker spoofing distinct system IDs cannot grow
            // it without limit (IS-IS adjacency auth is not yet implemented).
            if !iface.neighbors.contains_key(&h.source_id)
                && iface.neighbors.len() >= MAX_NEIGHBORS_PER_IFACE
            {
                return;
            }
            let nbr = iface
                .neighbors
                .entry(h.source_id)
                .or_insert_with(|| Nbr::new(src, holding));
            let old_priority = nbr.priority;
            nbr.snpa = src;
            nbr.priority = h.priority;
            nbr.last_seen = now;
            nbr.holding = holding;
            nbr.set_addrs(addrs, &h.tlvs, h.source_id, &iface.name);
            let old_lan_id = nbr.lan_id[li].replace((h.lan_id.0, h.lan_id.1));
            // It waits to be listed in our Hello.
            iface.hello_changed[li] |= nbr.adj[li].is_none();
            let adj = nbr.adj[li].get_or_insert_with(|| Adjacency::new(h.source_id, level));
            let was_up = adj.is_up();
            adj.handle(event);
            let up_now = adj.is_up();
            // The DIS election (ISO 10589 §8.4.5) ranks up neighbours by advertised
            // priority. A priority change on a neighbour that is up — and therefore a
            // candidate — can move the DIS even though the adjacency stayed up, so it
            // must trigger a re-election too, not only up/down transitions. So must
            // a new LAN ID: the DIS names the LAN after we have seen it come up.
            let dis_input_changed = dis_election_input_changed(up_now, old_priority, h.priority)
                || (up_now && old_lan_id != nbr.lan_id[li]);
            (was_up != up_now, dis_input_changed)
        };

        // Our own LSP lists the LAN by its DIS, so it follows the election as well as
        // the adjacencies.
        let dis_changed = (up_changed || dis_input_changed) && self.run_dis(idx, level).await;
        if up_changed || dis_changed {
            self.reoriginate(level).await;
        }
        if up_changed && self.is_up(idx, &h.source_id, li) {
            self.ifaces[idx].own_lsp_due[li] = true;
            self.send_own_lsps().await;
        }
    }

    /// Whether the adjacency with `sys` on interface `idx` is up.
    fn is_up(&self, idx: usize, sys: &SystemId, li: usize) -> bool {
        self.ifaces[idx]
            .neighbors
            .get(sys)
            .is_some_and(|n| n.up(li))
    }

    async fn process_p2p_hello(&mut self, idx: usize, h: P2pHello, src: [u8; 6], now: u64) {
        let holding = h.holding_time;
        let addrs = self.ifaces[idx].neighbor_addrs(&h.tlvs);
        // RFC 5303 three-way handshake: the link is bidirectional only once the
        // neighbour's three-way TLV echoes OUR System ID + Extended Local Circuit
        // ID (proving it has heard us); until then it is one-way. A neighbour that
        // omits the TLV is a classic two-way peer (RFC 5303 §3.2 back-compat).
        let our_ext_id = self.ifaces[idx].local_circuit_id as u32;
        let our_sysid = self.cfg.system_id.0;
        let three_way = p2p_three_way(&h.tlvs);
        let event = match three_way {
            Some((_, Some((nid, ncid)))) if nid == our_sysid && ncid == our_ext_id => {
                AdjEvent::HelloTwoWay
            }
            Some(_) => AdjEvent::HelloOneWay,
            None => AdjEvent::HelloTwoWay,
        };
        let mut changed_levels = Vec::new();
        for level in self.active_levels() {
            if !h.circuit_type.level_active(level) {
                continue;
            }
            if level == IsLevel::L1 && !area_addresses(&h.tlvs).contains(&self.cfg.area) {
                continue;
            }
            let li = lidx(level);
            let iface = &mut self.ifaces[idx];
            // Bound the neighbour table (see MAX_NEIGHBORS_PER_IFACE).
            if !iface.neighbors.contains_key(&h.source_id)
                && iface.neighbors.len() >= MAX_NEIGHBORS_PER_IFACE
            {
                return;
            }
            let nbr = iface
                .neighbors
                .entry(h.source_id)
                .or_insert_with(|| Nbr::new(src, holding));
            nbr.snpa = src;
            nbr.last_seen = now;
            nbr.holding = holding;
            nbr.set_addrs(addrs, &h.tlvs, h.source_id, &iface.name);
            // Cache the neighbour's Extended Local Circuit ID so our next Hello can
            // echo it back and let it reach two-way.
            if let Some((their_ext, _)) = three_way {
                nbr.p2p_neighbor_ext_id = Some(their_ext);
            }
            let adj = nbr.adj[li].get_or_insert_with(|| Adjacency::new(h.source_id, level));
            let was_up = adj.is_up();
            adj.handle(event);
            if was_up != adj.is_up() {
                changed_levels.push(level);
            }
        }
        for level in changed_levels {
            self.reoriginate(level).await;
            if self.is_up(idx, &h.source_id, lidx(level)) {
                self.ifaces[idx].own_lsp_due[lidx(level)] = true;
                self.send_own_lsps().await;
            }
        }
    }

    async fn process_lsp(&mut self, idx: usize, lsp: Lsp, raw: &[u8]) {
        let level = lsp.level;
        if !self.cfg.level_active(level) {
            return;
        }
        let li = lidx(level);
        // ISO 10589 §7.3.16.1: reclaim our own LSP rather than let a foreign
        // instance displace it. A stale pre-restart copy, or a forged
        // high-sequence purge of our own LSP-ID, would otherwise erase us from the
        // topology — our next refresh, one number higher, could not beat it. Adopt the
        // higher sequence and re-originate so our real LSP (a fresh, full-lifetime
        // instance) supersedes the foreign one. The same holds for the pseudonode
        // LSP of every LAN on which we are the DIS.
        // A fragment that we do not originate is purged.
        if lsp.lsp_id.system_id == self.cfg.system_id && lsp.lsp_id.pseudonode == 0 {
            self.process_own_fragment(idx, lsp).await;
            return;
        }
        if lsp.lsp_id.system_id == self.cfg.system_id && lsp.lsp_id.fragment == 0 {
            let pn = lsp.lsp_id.pseudonode;
            let ours = self.dbs[li].get(&lsp.lsp_id);
            let outrun = |own_seq| ours.is_some_and(|current| must_outrun(&lsp, own_seq, current));
            if let Some(lan) = self
                .ifaces
                .iter()
                .position(|i| i.local_circuit_id == pn)
                .filter(|lan| self.originates_pseudonode(*lan, li))
            {
                if outrun(self.ifaces[lan].pn_seq[li]) {
                    let iface = &mut self.ifaces[lan];
                    let is_newer = lsp.sequence_number > iface.pn_seq[li];
                    let is_settled = iface.pn_settled[li].is_none_or(|s| s <= Instant::now());
                    iface.pn_seq[li] = lsp.sequence_number;
                    iface.pn_disputed[li] = true;
                    if is_newer {
                        self.warn_disputed(&lsp, is_settled);
                    }
                    if is_settled {
                        self.answer_disputed_pseudonode(lan, level).await;
                    }
                    return;
                }
                if ours.is_some() {
                    // While an answer waits, the stored LSP is older than our number.
                    return;
                }
            }
        }
        // ISO 10589 §7.3.16.4: a purge of an LSP that we do not have is acknowledged and
        // not stored. Otherwise two routers could give it back to each other for ever.
        if lsp.remaining_lifetime == 0 && !self.dbs[li].contains(&lsp.lsp_id) {
            self.acknowledge(idx, &lsp).await;
            return;
        }
        if self.dbs[li].install(lsp).changed() {
            // Flood the new LSP out of every other interface running this level.
            self.flood(level, raw, Some(idx)).await;
        }
    }

    async fn process_csnp(&mut self, idx: usize, csnp: Csnp) {
        let level = csnp.level;
        if !self.cfg.level_active(level) {
            return;
        }
        let li = lidx(level);
        let entries = lsp_entries(&csnp.tlvs);
        let sync = self.dbs[li].evaluate_csnp(&entries, csnp.start_lsp_id, csnp.end_lsp_id);
        self.apply_sync(idx, level, &sync).await;
    }

    /// Handle a PSNP per ISO 10589 §7.3.15.2. An entry equal to our copy is an
    /// acknowledgement and needs nothing — answering it with the LSP made two
    /// speakers that acknowledge on point-to-point links resend the same LSPs
    /// to each other forever. Only an entry older than ours (a request carries
    /// sequence number 0) gets our copy, and a newer one is requested.
    async fn process_psnp(&mut self, idx: usize, psnp: Psnp) {
        let level = psnp.level;
        if !self.cfg.level_active(level) {
            return;
        }
        let li = lidx(level);
        let sync = self.dbs[li].evaluate_psnp(&lsp_entries(&psnp.tlvs));
        self.apply_sync(idx, level, &sync).await;
    }

    /// Send the LSPs the neighbour lacks or holds an older copy of, and request
    /// the ones we lack or hold an older copy of with a PSNP.
    async fn apply_sync(&mut self, idx: usize, level: IsLevel, sync: &CsnpSync) {
        let li = lidx(level);
        for id in &sync.send {
            if let Some(lsp) = self.dbs[li].get(id) {
                let bytes = self.encode_pdu(Pdu {
                    max_area_addresses: 0,
                    body: PduBody::Lsp(lsp.clone()),
                });
                self.send_on(idx, level, &bytes).await;
            }
        }
        if !sync.request.is_empty() {
            let psnp = self.build_psnp(level, &sync.request);
            self.send_on(idx, level, &psnp).await;
        }
    }

    // --- DIS election ------------------------------------------------------

    /// Run the LAN DIS election for `(idx, level)` and re-originate or flush our
    /// pseudonode LSP accordingly (point-to-point interfaces have no DIS). Returns
    /// whether the LANs our own LSP must point at changed.
    async fn run_dis(&mut self, idx: usize, level: IsLevel) -> bool {
        if self.ifaces[idx].iface_type != IfaceType::Broadcast {
            return false;
        }
        let li = lidx(level);
        let now = Instant::now();
        let until = now + Duration::from_secs(self.holding_time(false).into());
        let elected = self.elect_lan(idx, li);
        let iface = &mut self.ifaces[idx];
        let before: Vec<LanId> = iface.lans(li).collect();
        let ends = iface.lan_ends[li].take();
        iface.lan_pending[li] = false;
        match elected {
            Election::Alone => {
                iface.old_lan[li] = None;
                self.set_lan(idx, li, None);
            }
            // Its Hellos name the LAN only once it has elected itself. Until then
            // there is no new pseudonode to point at, and the old one goes on: if it
            // is ours, we stay the DIS. That of a router that is gone has an end.
            Election::Unnamed => {
                let gone = |(sys, _): &LanId| {
                    *sys != self.cfg.system_id
                        && !iface.neighbors.get(sys).is_some_and(|n| n.up(li))
                };
                if iface.dis[li].as_ref().is_some_and(gone) {
                    let ends = ends.unwrap_or(until);
                    if ends <= now {
                        self.set_lan(idx, li, None);
                    } else {
                        iface.lan_ends[li] = Some(ends);
                    }
                }
            }
            Election::Lan(id) if iface.dis[li] != Some(id) => {
                if now < iface.lan_settled[li] {
                    iface.lan_ends[li] = ends;
                    iface.lan_pending[li] = true;
                } else {
                    if iface.dis[li].is_some() {
                        iface.lan_settled[li] = now + MIN_CHANGE_INTERVAL;
                    }
                    let until = ends.unwrap_or(until);
                    iface.old_lan[li] = iface.dis[li].map(|id| OldLan { id, until });
                    self.set_lan(idx, li, Some(id));
                }
            }
            Election::Lan(_) => {}
        }
        self.drop_old_lan(idx, li);
        // Our pseudonode LSP lists our up neighbours, and run_dis runs on every
        // adjacency up/down: a stale list would misrepresent the LAN in every SPF
        // until the next refresh.
        if self.pseudonode_outdated(idx, li) {
            self.reoriginate_pseudonode(idx, level).await;
        }
        before != self.ifaces[idx].lans(li).collect::<Vec<_>>()
    }

    /// Elect the DIS among us and our up neighbours.
    fn elect_lan(&self, idx: usize, li: usize) -> Election {
        let iface = &self.ifaces[idx];
        let mut cands: Vec<DisCandidate> = iface
            .neighbors
            .iter()
            .filter(|(_, n)| n.up(li))
            .map(|(sys, n)| DisCandidate::new(*sys, n.snpa, n.priority))
            .collect();
        if cands.is_empty() {
            return Election::Alone;
        }
        let ours = self.cfg.system_id;
        cands.push(DisCandidate::new(ours, iface.snpa, self.cfg.priority));
        let named = elect_dis(&cands).and_then(|winner| {
            if winner.system_id == ours {
                return Some((ours, iface.local_circuit_id));
            }
            iface.neighbors[&winner.system_id].lan_id[li]
                .filter(|(sys, pn)| *sys == winner.system_id && *pn != 0)
        });
        named.map_or(Election::Unnamed, Election::Lan)
    }

    /// Make `lan` the LAN ID of an interface, and tell the neighbours at once.
    fn set_lan(&mut self, idx: usize, li: usize, lan: Option<LanId>) {
        let is_dis = lan.is_some_and(|(sys, _)| sys == self.cfg.system_id);
        let iface = &mut self.ifaces[idx];
        iface.hello_changed[li] |= iface.dis[li] != lan;
        if iface.is_dis[li] != is_dis {
            iface.next_hello[li] = Instant::now(); // from now on at another interval
        }
        iface.dis[li] = lan;
        iface.is_dis[li] = is_dis;
    }

    /// Forget the old LAN ID once all neighbours name the new one, or its time is up.
    fn drop_old_lan(&mut self, idx: usize, li: usize) {
        let iface = &mut self.ifaces[idx];
        let moved = |n: &Nbr| !n.up(li) || n.lan_id[li] == iface.dis[li];
        if iface.old_lan[li].is_some_and(|old| old.until <= Instant::now())
            || iface.neighbors.values().all(moved)
        {
            iface.old_lan[li] = None;
        }
    }

    /// The LANs with a LAN ID whose time is up, or a change of it that had to wait.
    fn due_lans(&self) -> Vec<(usize, IsLevel)> {
        let now = Instant::now();
        let mut out = Vec::new();
        for (idx, iface) in self.ifaces.iter().enumerate() {
            for level in self.active_levels() {
                let li = lidx(level);
                if iface.old_lan[li].is_some_and(|old| old.until <= now)
                    || iface.lan_ends[li].is_some_and(|ends| ends <= now)
                    || (iface.lan_pending[li] && iface.lan_settled[li] <= now)
                {
                    out.push((idx, level));
                }
            }
        }
        out
    }

    // --- redistribution ---------------------------------------------------

    /// Fold a redistribution change from the central router into our originated
    /// reachability: an announced route is advertised in our LSP (Extended-IP for
    /// IPv4, IPv6-Reachability with the external bit for IPv6) at
    /// `cfg.redistribute_metric`; a withdrawal removes it. A change is
    /// announced at once, or together with others after [`MIN_CHANGE_INTERVAL`]. A prefix
    /// we already advertise as a connected network takes precedence and is left untouched.
    async fn apply_redistribution(&mut self, r: Redistribution) {
        let metric = self.cfg.redistribute_metric;
        let changed = match r {
            Redistribution::Announce(route) => {
                let p = route.prefix;
                if self.v4_reach.contains(&p) || self.v6_reach.contains(&p) {
                    false // our own connected network wins
                } else if p.is_ipv4() {
                    self.ext_v4.insert(p, metric) != Some(metric)
                } else {
                    self.ext_v6.insert(p, metric) != Some(metric)
                }
            }
            Redistribution::Withdraw(prefix) => {
                if prefix.is_ipv4() {
                    self.ext_v4.remove(&prefix).is_some()
                } else {
                    self.ext_v6.remove(&prefix).is_some()
                }
            }
        };
        self.redist_changed |= changed;
        self.originate_redistributed().await;
    }

    /// Originate our LSPs for the redistributed routes that changed: at once for a single
    /// change, and once per second while they go on. Thousands of routes come one by one.
    async fn originate_redistributed(&mut self) {
        if !self.redist_changed || Instant::now() < self.redist_settled {
            return;
        }
        for level in self.active_levels() {
            self.reoriginate(level).await;
        }
        self.redist_changed = false;
        self.redist_settled = Instant::now() + MIN_CHANGE_INTERVAL;
    }

    // --- origination & flooding -------------------------------------------

    /// Bring our own LSP for `level` up to date: originate the fragments that changed, and
    /// purge those that are empty now.
    async fn reoriginate(&mut self, level: IsLevel) {
        let li = lidx(level);
        let state = self.link_state(level);
        // The attached bit and these TLVs count in fragment zero only.
        let attached = u8::from(level == IsLevel::L1 && self.attached);
        let head = [
            Tlv::AreaAddresses(vec![self.cfg.area.clone()]),
            Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
        ];
        let mut auth = Vec::new();
        if let Some(a) = &self.cfg.auth {
            auth_tlv(a).encode(&mut auth);
        }
        let room = LSP_MAX_LEN - LSP_HEADER_LEN - auth.len();
        let own = &mut self.own[li];
        let packed = own.packer.pack(&head, &state, room);
        let was_full = own.left_out > 0;
        own.left_out = packed.left_out;
        if own.left_out > 0 && !was_full {
            error!(
                level = level_name(level),
                left_out = own.left_out,
                "all 256 IS-IS LSP fragments are full: this router does not announce all its prefixes"
            );
        } else if was_full && own.left_out == 0 {
            info!(
                level = level_name(level),
                "the IS-IS LSP has room for all prefixes again"
            );
        }

        let is_empty = |(n, f): (&u8, &OwnFragment)| {
            (f.content.is_some() && !packed.fragments.contains_key(n)).then_some(*n)
        };
        let empty: Vec<u8> = own.fragments.iter().filter_map(is_empty).collect();
        let mut changed = Vec::new();
        for (n, tlvs) in packed.fragments {
            let content = Some((tlvs, if n == 0 { attached } else { 0 }));
            let fragment = own.fragments.entry(n).or_default();
            if fragment.content != content {
                fragment.content = content;
                changed.push(n);
            }
        }
        for n in changed {
            self.originate_fragment(level, n).await;
        }
        for n in empty {
            if let Some(fragment) = self.own[li].fragments.get_mut(&n) {
                fragment.content = None;
            }
            self.purge_fragment(level, n).await;
        }
    }

    /// Originate the next instance of fragment `n` of our own LSP and flood it.
    async fn originate_fragment(&mut self, level: IsLevel, n: u8) {
        let Some(fragment) = self.own[lidx(level)].fragments.get_mut(&n) else {
            return;
        };
        let Some((mut tlvs, attached)) = fragment.content.clone() else {
            return;
        };
        fragment.seq = fragment.seq.saturating_add(1);
        fragment.is_disputed = false;
        let sequence_number = fragment.seq;
        self.push_auth(&mut tlvs);
        let lsp = Lsp {
            level,
            remaining_lifetime: LSP_LIFETIME,
            lsp_id: LspId::new(self.cfg.system_id, 0, n),
            sequence_number,
            checksum: 0,
            partition: false,
            attached,
            overload: false,
            is_type: self.cfg.level,
            tlvs,
        };
        self.store_and_flood(level, lsp).await;
    }

    /// Purge fragment `n` of our own LSP from the domain: flood its header with a lifetime
    /// of zero (ISO 10589 §7.3.16.4). A purge wins at an equal sequence number.
    async fn purge_fragment(&mut self, level: IsLevel, n: u8) {
        let li = lidx(level);
        let lsp_id = LspId::new(self.cfg.system_id, 0, n);
        let fragment = self.own[li].fragments.entry(n).or_default();
        fragment.is_disputed = false;
        let mut lsp = Lsp {
            level,
            remaining_lifetime: 0,
            lsp_id,
            sequence_number: fragment.seq,
            checksum: 0,
            partition: false,
            attached: 0,
            overload: false,
            is_type: self.cfg.level,
            tlvs: vec![],
        };
        self.push_auth(&mut lsp.tlvs);
        self.dbs[li].remove(&lsp_id);
        let bytes = self.encode_pdu(Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp),
        });
        self.flood(level, &bytes, None).await;
    }

    /// Handle a copy of a fragment of our own LSP that a neighbour sent.
    async fn process_own_fragment(&mut self, idx: usize, lsp: Lsp) {
        let (level, n) = (lsp.level, lsp.lsp_id.fragment);
        let li = lidx(level);
        let own = &mut self.own[li];
        let fragment = own.fragments.entry(n).or_default();
        let must_answer = if fragment.content.is_none() {
            // From before a restart, or the neighbour missed the purge.
            lsp.remaining_lifetime != 0
        } else {
            let stored = self.dbs[li].get(&lsp.lsp_id);
            stored.is_none_or(|current| must_outrun(&lsp, fragment.seq, current))
        };
        let is_newer = lsp.sequence_number > fragment.seq;
        fragment.seq = fragment.seq.max(lsp.sequence_number);
        if !must_answer {
            if fragment.content.is_none() {
                self.acknowledge(idx, &lsp).await;
            }
            return;
        }
        let now = Instant::now();
        let is_settled = fragment.settled.is_none_or(|settled| settled <= now);
        fragment.is_disputed = true;

        if is_newer {
            self.warn_disputed(&lsp, is_settled);
        }
        if is_settled {
            self.answer_disputed(level, n).await;
        }
    }

    /// Warn that a neighbour sent a newer copy of our LSP, if it is not only one from
    /// before a restart: another one came shortly before, or it has the largest number.
    fn warn_disputed(&mut self, lsp: &Lsp, is_settled: bool) {
        let now = Instant::now();
        let warned = &mut self.own[lidx(lsp.level)].warned;
        if (is_settled && lsp.sequence_number != u32::MAX)
            || warned.is_some_and(|at| now - at < WARN_INTERVAL)
        {
            return;
        }
        *warned = Some(now);
        warn!(
            level = level_name(lsp.level),
            pseudonode = lsp.lsp_id.pseudonode,
            fragment = lsp.lsp_id.fragment,
            sequence_number = lsp.sequence_number,
            "received a newer IS-IS LSP with our own system ID: another router may use the same ID, or someone forges our LSPs"
        );
    }

    /// Outrun the copy of our pseudonode LSP for `(idx, level)` that a neighbour sent.
    async fn answer_disputed_pseudonode(&mut self, idx: usize, level: IsLevel) {
        self.ifaces[idx].pn_settled[lidx(level)] = Some(Instant::now() + MIN_CHANGE_INTERVAL);
        self.reoriginate_pseudonode(idx, level).await;
    }

    /// Outrun the copy of fragment `n` that a neighbour sent, or purge it if we do not
    /// use that fragment.
    async fn answer_disputed(&mut self, level: IsLevel, n: u8) {
        let Some(fragment) = self.own[lidx(level)].fragments.get_mut(&n) else {
            return;
        };
        fragment.settled = Some(Instant::now() + MIN_CHANGE_INTERVAL);
        if fragment.content.is_some() {
            self.originate_fragment(level, n).await;
        } else {
            self.purge_fragment(level, n).await;
        }
    }

    /// Answer the copies that had to wait.
    async fn answer_all_disputed(&mut self) {
        let now = Instant::now();
        for level in self.active_levels() {
            let is_due = |f: &OwnFragment| f.is_disputed && f.settled.is_none_or(|s| s <= now);
            let fragments = self.own[lidx(level)].fragments.iter();
            let due: Vec<u8> = fragments
                .filter(|(_, f)| is_due(f))
                .map(|(n, _)| *n)
                .collect();
            for n in due {
                self.answer_disputed(level, n).await;
            }
            for idx in 0..self.ifaces.len() {
                let (iface, li) = (&self.ifaces[idx], lidx(level));
                if iface.pn_disputed[li] && iface.pn_settled[li].is_none_or(|s| s <= now) {
                    self.answer_disputed_pseudonode(idx, level).await;
                }
            }
        }
    }

    /// Send the fragments of our own LSP on the interfaces where an adjacency came up, at
    /// most once per [`MIN_CHANGE_INTERVAL`] on each. A new neighbour would otherwise wait
    /// for the next CSNP to get those that did not change.
    async fn send_own_lsps(&mut self) {
        let now = Instant::now();
        for idx in 0..self.ifaces.len() {
            for level in self.active_levels() {
                let li = lidx(level);
                let iface = &mut self.ifaces[idx];
                if !iface.own_lsp_due[li] || now < iface.own_lsp_settled[li] {
                    continue;
                }
                iface.own_lsp_due[li] = false;
                iface.own_lsp_settled[li] = now + MIN_CHANGE_INTERVAL;
                for n in self.own[li].fragments.keys() {
                    let id = LspId::new(self.cfg.system_id, 0, *n);
                    if let Some(lsp) = self.dbs[li].get(&id) {
                        let bytes = self.encode_pdu(Pdu {
                            max_area_addresses: 0,
                            body: PduBody::Lsp(lsp.clone()),
                        });
                        self.send_on(idx, level, &bytes).await;
                    }
                }
            }
        }
    }

    /// Re-originate our pseudonode LSP for `(idx, level)` if we are the DIS, or were it
    /// and have neighbours that still use it; otherwise flush the one we had.
    async fn reoriginate_pseudonode(&mut self, idx: usize, level: IsLevel) {
        let li = lidx(level);
        let pn = self.ifaces[idx].local_circuit_id;
        let pn_id = LspId::new(self.cfg.system_id, pn, 0);
        self.ifaces[idx].pn_disputed[li] = false;
        if self.originates_pseudonode(idx, li) {
            let reach = self.lan_members(idx, li);
            let seq = &mut self.ifaces[idx].pn_seq[li];
            *seq = seq.saturating_add(1);
            let lsp = Lsp {
                level,
                remaining_lifetime: LSP_LIFETIME,
                lsp_id: pn_id,
                sequence_number: self.ifaces[idx].pn_seq[li],
                checksum: 0,
                partition: false,
                attached: 0,
                overload: false,
                is_type: self.cfg.level,
                tlvs: {
                    let mut tlvs = vec![Tlv::ExtendedIsReachability(reach)];
                    self.push_auth(&mut tlvs);
                    tlvs
                },
            };
            self.store_and_flood(level, lsp).await;
        } else if self.dbs[li].contains(&pn_id) {
            // The purge takes a sequence number that the next instance has to beat.
            let seq = &mut self.ifaces[idx].pn_seq[li];
            *seq = seq.saturating_add(1);
            self.flush_lsp(level, pn_id).await;
        }
    }

    /// The routers on a LAN, as its pseudonode LSP lists them.
    fn lan_members(&self, idx: usize, li: usize) -> Vec<ExtIsReach> {
        let up = self.ifaces[idx].neighbors.iter().filter(|(_, n)| n.up(li));
        let mut members: Vec<SystemId> = up.map(|(sys, _)| *sys).collect();
        members.sort_by_key(|sys| sys.0);
        members.insert(0, self.cfg.system_id);
        let entry = |sys: SystemId| ExtIsReach {
            neighbor_id: node_id(sys, 0),
            metric: 0,
            sub_tlvs: vec![],
        };
        members.into_iter().map(entry).collect()
    }

    /// Whether our pseudonode LSP is missing, superfluous or lists other routers than
    /// are there.
    fn pseudonode_outdated(&self, idx: usize, li: usize) -> bool {
        let pn_id = LspId::new(self.cfg.system_id, self.ifaces[idx].local_circuit_id, 0);
        let listed = self.dbs[li].get(&pn_id).map(|lsp| {
            let reach = lsp.tlvs.iter().filter_map(|t| match t {
                Tlv::ExtendedIsReachability(reach) => Some(reach),
                _ => None,
            });
            reach.flatten().cloned().collect::<Vec<_>>()
        });
        match listed {
            None => self.originates_pseudonode(idx, li),
            Some(listed) => {
                !self.originates_pseudonode(idx, li) || listed != self.lan_members(idx, li)
            }
        }
    }

    fn originates_pseudonode(&self, idx: usize, li: usize) -> bool {
        let iface = &self.ifaces[idx];
        iface.is_dis[li] || iface.lans(li).any(|(sys, _)| sys == self.cfg.system_id)
    }

    /// What this router announces at `level`.
    fn link_state(&self, level: IsLevel) -> LinkState {
        let li = lidx(level);
        let v4_addrs = self.ifaces.iter().flat_map(|f| f.v4.clone()).collect();
        // Link-local addresses are for Hellos only (RFC 5308 §3).
        let v6_addrs = self
            .ifaces
            .iter()
            .flat_map(|f| f.v6.iter().copied().filter(|a| !is_link_local(a)))
            .collect();

        // IS reachability: on a LAN point at the pseudonode; on p2p at the neighbour.
        let mut reach = Vec::new();
        for iface in &self.ifaces {
            match iface.iface_type {
                IfaceType::Broadcast => {
                    reach.extend(iface.lans(li).map(|(sys, pn)| ExtIsReach {
                        neighbor_id: node_id(sys, pn),
                        metric: self.cfg.metric,
                        sub_tlvs: vec![],
                    }));
                }
                IfaceType::PointToPoint => {
                    let up = iface.neighbors.iter().filter(|(_, nbr)| nbr.up(li));
                    let mut up: Vec<SystemId> = up.map(|(sys, _)| *sys).collect();
                    // In a fixed order, for another one would count as a change.
                    up.sort_by_key(|sys| sys.0);
                    reach.extend(up.into_iter().map(|sys| ExtIsReach {
                        neighbor_id: node_id(sys, 0),
                        metric: self.cfg.metric,
                        sub_tlvs: vec![],
                    }));
                }
            }
        }
        // IP reachability: our connected prefixes, then any redistributed (external)
        // ones. Redistributed IPv6 prefixes set the external bit (RFC 5308).
        let mut v4r: Vec<ExtIpReach> = self
            .v4_reach
            .iter()
            .map(|p| ExtIpReach {
                metric: self.cfg.metric,
                up_down: false,
                prefix_len: p.len(),
                prefix: as_v4(p.addr()),
                sub_tlvs: None,
            })
            .collect();
        v4r.extend(self.ext_v4.iter().map(|(p, metric)| ExtIpReach {
            metric: *metric,
            up_down: false,
            prefix_len: p.len(),
            prefix: as_v4(p.addr()),
            sub_tlvs: None,
        }));
        let mut v6r: Vec<Ipv6Reach> = self
            .v6_reach
            .iter()
            .map(|p| Ipv6Reach {
                metric: self.cfg.metric,
                up_down: false,
                external: false,
                prefix_len: p.len(),
                prefix: as_v6(p.addr()),
                sub_tlvs: None,
            })
            .collect();
        v6r.extend(self.ext_v6.iter().map(|(p, metric)| Ipv6Reach {
            metric: *metric,
            up_down: false,
            external: true,
            prefix_len: p.len(),
            prefix: as_v6(p.addr()),
            sub_tlvs: None,
        }));

        // Inter-level leaked prefixes (RFC 5302): L1 intra-area prefixes advertised
        // up into L2 with the up/down bit clear, L2 backbone prefixes advertised down
        // into L1 with it set (so no L1L2 router leaks them back up). Split by family.
        let leaked = if level == IsLevel::L2 {
            &self.leaked_into_l2
        } else {
            &self.leaked_into_l1
        };
        let up_down = level == IsLevel::L1;
        // Until the next SPF, a prefix can be redistributed and still be leaked too.
        let leaked = leaked
            .iter()
            .filter(|(p, _)| !self.ext_v4.contains_key(p) && !self.ext_v6.contains_key(p));
        for (p, metric) in leaked {
            if p.addr().is_ipv4() {
                v4r.push(ExtIpReach {
                    metric: *metric,
                    up_down,
                    prefix_len: p.len(),
                    prefix: as_v4(p.addr()),
                    sub_tlvs: None,
                });
            } else {
                v6r.push(Ipv6Reach {
                    metric: *metric,
                    up_down,
                    external: false,
                    prefix_len: p.len(),
                    prefix: as_v6(p.addr()),
                    sub_tlvs: None,
                });
            }
        }

        LinkState {
            neighbors: reach,
            v4_addrs,
            v6_addrs,
            v4_reach: v4r,
            v6_reach: v6r,
        }
    }

    /// Encode an LSP (filling its checksum), store the verified copy and flood it.
    async fn store_and_flood(&mut self, level: IsLevel, lsp: Lsp) {
        let li = lidx(level);
        let bytes = self.encode_pdu(Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp),
        });
        // Re-decode so the stored copy carries the computed Fletcher checksum (so a
        // reflooded copy of our own LSP never looks "more recent" than ours).
        if let Ok(Pdu {
            body: PduBody::Lsp(stored),
            ..
        }) = Pdu::decode(&bytes)
        {
            self.dbs[li].store_own(stored);
        }
        self.flood(level, &bytes, None).await;
    }

    /// Purge an LSP from the domain: re-flood it at zero remaining lifetime and
    /// drop it from our database.
    async fn flush_lsp(&mut self, level: IsLevel, id: LspId) {
        let li = lidx(level);
        let Some(mut lsp) = self.dbs[li].remove(&id) else {
            return;
        };
        lsp.remaining_lifetime = 0;
        lsp.sequence_number = lsp.sequence_number.saturating_add(1);
        let bytes = self.encode_pdu(Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp),
        });
        self.flood(level, &bytes, None).await;
    }

    /// Flood `bytes` (an encoded LSP PDU) out of every interface running `level`,
    /// optionally skipping the interface it arrived on.
    async fn flood(&self, level: IsLevel, bytes: &[u8], except: Option<usize>) {
        let mac = level_mac(level);
        let targets: Vec<(Arc<PacketSock>, u32)> = self
            .ifaces
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != except)
            .map(|(_, f)| (f.sock.clone(), f.ifindex))
            .collect();
        for (sock, ifindex) in targets {
            if let Err(e) = sock.send(bytes, mac, ifindex).await {
                warn!(error = %e, "flooding IS-IS LSP");
            }
        }
    }

    /// Send an encoded PDU out of one interface to the `level` multicast.
    async fn send_on(&self, idx: usize, level: IsLevel, bytes: &[u8]) {
        let sock = self.ifaces[idx].sock.clone();
        let ifindex = self.ifaces[idx].ifindex;
        if let Err(e) = sock.send(bytes, level_mac(level), ifindex).await {
            warn!(error = %e, "sending IS-IS PDU");
        }
    }

    // --- Hellos & sequence-number PDUs ------------------------------------

    /// The interval of our Hellos in seconds, as the DIS of a LAN or not.
    fn hello_interval(&self, is_dis: bool) -> u64 {
        if is_dis {
            (self.cfg.hello_interval / DIS_HELLO_FACTOR).max(1)
        } else {
            self.cfg.hello_interval.max(1)
        }
    }

    /// The holding time in our Hellos: interval × multiplier, in a 16-bit field.
    fn holding_time(&self, is_dis: bool) -> u16 {
        // Compute in u64 and clamp: the product can exceed the field, and wrapping to a
        // tiny holding time would tear the adjacency down almost immediately.
        self.hello_interval(is_dis)
            .saturating_mul(self.cfg.holding_multiplier.into())
            .min(u16::MAX.into()) as u16
    }

    /// The levels an interface sends Hellos of its own for: all on a LAN, and only the
    /// first on a point-to-point link, whose Hello is for every level.
    fn hello_levels(&self, iface: &Iface) -> Vec<IsLevel> {
        let mut levels = self.active_levels();
        if iface.iface_type == IfaceType::PointToPoint {
            levels.truncate(1);
        }
        levels
    }

    /// When the next Hello of any interface is due.
    fn next_hello(&self) -> Instant {
        self.ifaces
            .iter()
            .flat_map(|f| {
                self.hello_levels(f).into_iter().map(|l| {
                    let li = lidx(l);
                    let changed = f.hello_changed[li].then_some(f.hello_settled[li]);
                    changed.map_or(f.next_hello[li], |at| at.min(f.next_hello[li]))
                })
            })
            .min()
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(self.hello_interval(false)))
    }

    /// Send the Hellos whose time has come at `now` or whose contents have changed. The
    /// latter do not move the next regular one (ISO 10589 §8.4.3), and are at least
    /// [`MIN_CHANGE_INTERVAL`] apart; the last of them has the final contents.
    async fn send_due_hellos(&mut self, now: Instant) {
        for idx in 0..self.ifaces.len() {
            for level in self.hello_levels(&self.ifaces[idx]) {
                let li = lidx(level);
                let iface = &self.ifaces[idx];
                let due = iface.next_hello[li] <= now;
                let changed = iface.hello_changed[li];
                if !due && !(changed && iface.hello_settled[li] <= now) {
                    continue;
                }
                let (mac, bytes) = match iface.iface_type {
                    IfaceType::Broadcast => (level_mac(level), self.lan_hello(iface, level)),
                    IfaceType::PointToPoint => (ALL_L1_ISS, self.p2p_hello(iface)),
                };
                let interval = Duration::from_secs(self.hello_interval(iface.is_dis[li]));
                let iface = &mut self.ifaces[idx];
                if changed {
                    iface.hello_changed[li] = false;
                    iface.hello_settled[li] = now + MIN_CHANGE_INTERVAL;
                }
                if due {
                    iface.next_hello[li] = now + interval;
                }
                let (sock, ifindex) = (iface.sock.clone(), iface.ifindex);
                if let Err(e) = sock.send(&bytes, mac, ifindex).await {
                    warn!(interface = %self.ifaces[idx].name, error = %e, "sending IS-IS Hello");
                }
            }
        }
    }

    fn lan_hello(&self, iface: &Iface, level: IsLevel) -> Vec<u8> {
        let li = lidx(level);
        let mut tlvs = self.hello_tlvs(iface);
        let mut heard: Vec<&Nbr> = iface.neighbors.values().collect();
        heard.retain(|n| n.adj[li].is_some());
        // Those that are up come first, for a neighbour that is not listed goes down.
        heard.sort_by_key(|n| (!n.up(li), n.snpa));
        heard.truncate(MAX_HELLO_NEIGHBORS);
        let snpas: Vec<[u8; 6]> = heard.iter().map(|n| n.snpa).collect();
        if !snpas.is_empty() {
            tlvs.push(Tlv::LanNeighbors(snpas));
        }
        self.encode_pdu(Pdu {
            max_area_addresses: 0,
            body: PduBody::LanHello(LanHello {
                level,
                circuit_type: self.cfg.level,
                source_id: self.cfg.system_id,
                holding_time: self.holding_time(iface.is_dis[li]),
                priority: self.cfg.priority,
                // Before the election, the LAN that would be ours. Wren up to 0.6 takes
                // the LAN ID only from the Hello that brings the adjacency up, and would
                // keep an empty one.
                lan_id: iface.dis[li].unwrap_or((self.cfg.system_id, iface.local_circuit_id)),
                tlvs,
            }),
        })
    }

    fn p2p_hello(&self, iface: &Iface) -> Vec<u8> {
        let mut tlvs = self.hello_tlvs(iface);
        // RFC 5303 three-way handshake: advertise our adjacency state on this circuit
        // and, once we have heard the neighbour, echo its System ID + Extended Local
        // Circuit ID so it can confirm the link is bidirectional. A p2p circuit has at
        // most one neighbour.
        let nbr = iface.neighbors.iter().next();
        let adj_state = match nbr {
            Some((_, n)) if n.up(0) || n.up(1) => 0, // Up
            Some(_) => 1,                            // Initializing
            None => 2,                               // Down
        };
        let neighbor = nbr.and_then(|(sysid, n)| n.p2p_neighbor_ext_id.map(|ext| (sysid.0, ext)));
        tlvs.push(Tlv::P2pThreeWay {
            adj_state,
            ext_local_circuit_id: iface.local_circuit_id as u32,
            neighbor,
        });
        self.encode_pdu(Pdu {
            max_area_addresses: 0,
            body: PduBody::P2pHello(P2pHello {
                circuit_type: self.cfg.level,
                source_id: self.cfg.system_id,
                holding_time: self.holding_time(false),
                local_circuit_id: iface.local_circuit_id,
                tlvs,
            }),
        })
    }

    /// The common TLVs every Hello carries (area, protocols, interface addresses).
    fn hello_tlvs(&self, iface: &Iface) -> Vec<Tlv> {
        let mut tlvs = vec![
            Tlv::AreaAddresses(vec![self.cfg.area.clone()]),
            Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
        ];
        if !iface.v4.is_empty() {
            tlvs.push(Tlv::Ipv4InterfaceAddresses(iface.v4.clone()));
        }
        // Only link-local ones here (RFC 5308 §3): FRR takes the first of the list for
        // its next hop, and installs no route over any other kind.
        let v6: Vec<Ipv6Addr> = iface.v6.iter().copied().filter(is_link_local).collect();
        if !v6.is_empty() {
            tlvs.push(Tlv::Ipv6InterfaceAddresses(v6));
        }
        self.push_auth(&mut tlvs);
        tlvs
    }

    async fn send_csnps(&mut self) {
        let mut to_send: Vec<(usize, [u8; 6], Vec<u8>)> = Vec::new();
        for (idx, iface) in self.ifaces.iter().enumerate() {
            for level in self.active_levels() {
                let li = lidx(level);
                // On a LAN only the DIS sends CSNPs; on point-to-point both ends do.
                let send = match iface.iface_type {
                    IfaceType::Broadcast => iface.is_dis[li],
                    IfaceType::PointToPoint => true,
                };
                if !send {
                    continue;
                }
                for bytes in self.build_csnps(level, iface.local_circuit_id) {
                    to_send.push((idx, level_mac(level), bytes));
                }
            }
        }
        for (idx, mac, bytes) in to_send {
            let sock = self.ifaces[idx].sock.clone();
            let ifindex = self.ifaces[idx].ifindex;
            if let Err(e) = sock.send(&bytes, mac, ifindex).await {
                warn!(error = %e, "sending IS-IS CSNP");
            }
        }
    }

    /// Build the CSNPs that together describe the `level` database.
    ///
    /// A single CSNP cannot describe a large database — the PDU would exceed the
    /// link MTU (ISO 10589 §9.10). Split the summary into MTU-sized fragments,
    /// each covering a contiguous LSP-ID range; the ranges tile the whole ID
    /// space so a neighbour still detects any LSP it holds that we have purged.
    fn build_csnps(&self, level: IsLevel, local_circuit_id: u8) -> Vec<Vec<u8>> {
        csnp_fragments(self.dbs[lidx(level)].summary(), MAX_CSNP_LSP_ENTRIES)
            .into_iter()
            .map(|(start, end, chunk)| {
                let mut tlvs = Tlv::lsp_entries(&chunk);
                self.push_auth(&mut tlvs);
                self.encode_pdu(Pdu {
                    max_area_addresses: 0,
                    body: PduBody::Csnp(Csnp {
                        level,
                        source_id: (self.cfg.system_id, local_circuit_id),
                        start_lsp_id: start,
                        end_lsp_id: end,
                        tlvs,
                    }),
                })
            })
            .collect()
    }

    /// Build a PSNP requesting `ids` (the fields we don't know are left zero).
    fn build_psnp(&self, level: IsLevel, ids: &[LspId]) -> Vec<u8> {
        let request = |id: &LspId| LspEntry {
            remaining_lifetime: 0,
            lsp_id: *id,
            sequence_number: 0,
            checksum: 0,
        };
        self.psnp_of(level, &ids.iter().map(request).collect::<Vec<_>>())
    }

    /// Acknowledge a purge that we do not store, or the neighbour sends it again. Only on
    /// a point-to-point link: on a LAN, LSPs are not acknowledged.
    async fn acknowledge(&self, idx: usize, purge: &Lsp) {
        if self.ifaces[idx].iface_type != IfaceType::PointToPoint {
            return;
        }
        let entry = LspEntry {
            remaining_lifetime: purge.remaining_lifetime,
            lsp_id: purge.lsp_id,
            sequence_number: purge.sequence_number,
            checksum: purge.checksum,
        };
        let psnp = self.psnp_of(purge.level, &[entry]);
        self.send_on(idx, purge.level, &psnp).await;
    }

    fn psnp_of(&self, level: IsLevel, entries: &[LspEntry]) -> Vec<u8> {
        self.encode_pdu(Pdu {
            max_area_addresses: 0,
            body: PduBody::Psnp(Psnp {
                level,
                source_id: (self.cfg.system_id, 0),
                tlvs: {
                    let mut tlvs = Tlv::lsp_entries(entries);
                    self.push_auth(&mut tlvs);
                    tlvs
                },
            }),
        })
    }

    // --- timers ------------------------------------------------------------

    async fn housekeeping(&mut self, now: u64) {
        // Expire neighbours whose holding time has elapsed.
        let mut dead_levels: Vec<IsLevel> = Vec::new();
        let mut redo_dis: Vec<(usize, IsLevel)> = Vec::new();
        for idx in 0..self.ifaces.len() {
            let dead: Vec<SystemId> = self.ifaces[idx]
                .neighbors
                .iter()
                .filter(|(_, n)| now.saturating_sub(n.last_seen) >= n.holding as u64)
                .map(|(s, _)| *s)
                .collect();
            for sys in dead {
                if let Some(nbr) = self.ifaces[idx].neighbors.remove(&sys) {
                    self.ifaces[idx].hello_changed = [true, true];
                    for level in self.active_levels() {
                        if nbr.up(lidx(level)) {
                            if !dead_levels.contains(&level) {
                                dead_levels.push(level);
                            }
                            redo_dis.push((idx, level));
                        }
                    }
                    info!(neighbor = %sys, interface = %self.ifaces[idx].name, "IS-IS adjacency down (holding time expired)");
                }
            }
        }
        for (idx, level) in redo_dis {
            self.run_dis(idx, level).await;
        }
        for (idx, level) in self.due_lans() {
            if self.run_dis(idx, level).await && !dead_levels.contains(&level) {
                dead_levels.push(level);
            }
        }
        for level in dead_levels {
            self.reoriginate(level).await;
        }

        self.originate_redistributed().await;
        self.answer_all_disputed().await;
        self.send_own_lsps().await;

        // Age the databases and refresh our own LSPs before they expire.
        let mut refresh: Vec<(IsLevel, u8)> = Vec::new();
        let mut refresh_pn: Vec<(usize, IsLevel)> = Vec::new();
        for level in self.active_levels() {
            let li = lidx(level);
            self.dbs[li].age(HOUSEKEEPING_SECS as u16);
            self.dbs[li].sweep_purged(HOUSEKEEPING_SECS as u16);
            for n in self.own[li].fragments.keys() {
                let low = self.dbs[li]
                    .get(&LspId::new(self.cfg.system_id, 0, *n))
                    .is_some_and(|l| l.remaining_lifetime < LSP_REFRESH_BELOW);
                if low {
                    refresh.push((level, *n));
                }
            }
            // Every pseudonode LSP we originate (one per LAN where we are DIS) must
            // be refreshed on the same schedule as our own LSP. Otherwise the
            // pseudonode ages out at LSP_LIFETIME (1200 s) even on a stable LAN and
            // SPF loses every node reachable *through* that pseudonode — a LAN-wide
            // blackhole. reoriginate_pseudonode already only fires on DIS *identity*
            // changes, never periodically, so without this the refresh never runs.
            for idx in 0..self.ifaces.len() {
                if !self.ifaces[idx].is_dis[li] {
                    continue;
                }
                let pn_id = LspId::new(self.cfg.system_id, self.ifaces[idx].local_circuit_id, 0);
                let low = self.dbs[li]
                    .get(&pn_id)
                    .is_some_and(|l| l.remaining_lifetime < LSP_REFRESH_BELOW);
                if low {
                    refresh_pn.push((idx, level));
                }
            }
        }
        for (level, n) in refresh {
            self.originate_fragment(level, n).await;
        }
        for (idx, level) in refresh_pn {
            self.reoriginate_pseudonode(idx, level).await;
        }
    }

    /// Keep the BFD (RFC 5880) registrations in step with the set of neighbours that
    /// have an up adjacency *and* advertise an IP: register a session as such a
    /// neighbour appears, deregister it as the neighbour goes down or disappears. A
    /// no-op unless `[isis] bfd` is set. The BFD engine reports a session going down
    /// on [`Self::bfd_notify`], which the run loop turns into
    /// [`Self::force_neighbor_down`].
    async fn reconcile_bfd(&mut self) {
        if !self.cfg.bfd {
            return;
        }
        // By then the neighbour has heard from us, or it is down.
        let stay = Duration::from_secs(self.holding_time(false).into());
        let now = Instant::now();
        let mut want: HashSet<BfdPeer> = HashSet::new();
        for iface in &mut self.ifaces {
            for n in iface.neighbors.values_mut() {
                want.extend(n.follow_bfd(iface.ifindex, now, stay));
            }
        }
        let added: Vec<(IpAddr, u32)> = want.difference(&self.bfd_registered).copied().collect();
        for (addr, scope) in added {
            let _ = self
                .bfd_register
                .send(crate::bfd::BfdCommand::Register {
                    peer: addr,
                    scope_id: scope,
                    table: self.cfg.vrf_table,
                    path: crate::bfd_path::PathOptions::SINGLE_HOP,
                    consumer: crate::bfd::BfdConsumer::Isis,
                    notify: self.bfd_notify.clone(),
                    auth: None, // IS-IS uses the global [bfd] key
                })
                .await;
        }
        let removed: Vec<(IpAddr, u32)> = self.bfd_registered.difference(&want).copied().collect();
        for (addr, scope) in removed {
            let _ = self
                .bfd_register
                .send(crate::bfd::BfdCommand::Deregister {
                    peer: addr,
                    scope_id: scope,
                    table: self.cfg.vrf_table,
                    local: None,
                    consumer: crate::bfd::BfdConsumer::Isis,
                })
                .await;
        }
        self.bfd_registered = want;
    }

    /// Tear down the adjacency to the neighbour `down` (a BFD-reported path
    /// failure), mirroring the holding-time expiry in [`Self::housekeeping`]: remove
    /// the neighbour, re-run any affected DIS election, re-originate the LSP and
    /// re-run SPF. The BFD reconcile then drops the stale session.
    async fn force_neighbor_down(&mut self, down: crate::bfd_path::Target) {
        let mut dead_levels: Vec<IsLevel> = Vec::new();
        let mut redo_dis: Vec<(usize, IsLevel)> = Vec::new();
        for idx in 0..self.ifaces.len() {
            let iface = &self.ifaces[idx];
            let is_down = |n: &Nbr| {
                let addr = n.addrs.bfd(iface.ifindex);
                addr.is_some_and(|(peer, scope)| down.is_neighbour(peer, scope))
            };
            let sys = iface
                .neighbors
                .iter()
                .find(|(_, n)| is_down(n))
                .map(|(s, _)| *s);
            let Some(sys) = sys else { continue };
            if let Some(nbr) = self.ifaces[idx].neighbors.remove(&sys) {
                self.ifaces[idx].hello_changed = [true, true];
                for level in self.active_levels() {
                    if nbr.up(lidx(level)) {
                        if !dead_levels.contains(&level) {
                            dead_levels.push(level);
                        }
                        redo_dis.push((idx, level));
                    }
                }
                info!(neighbor = %sys, interface = %self.ifaces[idx].name, peer = %down.peer, "IS-IS adjacency down (BFD)");
            }
        }
        for (idx, level) in redo_dis {
            self.run_dis(idx, level).await;
        }
        let any_dead = !dead_levels.is_empty();
        for level in dead_levels {
            self.reoriginate(level).await;
        }
        if any_dead {
            self.run_spf_and_announce().await;
        }
    }

    // --- SPF → RIB ---------------------------------------------------------

    async fn run_spf_and_announce(&mut self) {
        // What we leak into a level is in our own LSP there, and can hide the path of
        // another router to the prefix. So once that changes, look again. (It settles:
        // what goes up depends on nothing that we leak, and what goes down only on what
        // goes up.)
        let best = loop {
            let best = self.best_routes().await;
            if !self.update_leaks(&best).await {
                break best;
            }
        };
        let chosen: BTreeMap<Prefix, Route> = best
            .into_values()
            .filter_map(|b| b.route.to_route())
            .map(|r| (r.prefix, r))
            .collect();

        let current: HashSet<Prefix> = chosen.keys().copied().collect();
        let vrf_table = self.cfg.vrf_table;
        for route in chosen.into_values() {
            let _ = self
                .updates
                .send(RouteUpdate::Announce(route.with_table(vrf_table)))
                .await;
        }
        let gone: Vec<Prefix> = self
            .announced
            .iter()
            .filter(|p| !current.contains(p))
            .copied()
            .collect();
        for prefix in gone {
            let _ = self
                .updates
                .send(RouteUpdate::Withdraw {
                    table: vrf_table,
                    prefix,
                    protocol: Protocol::Isis,
                    source: 0,
                })
                .await;
        }
        self.announced = current;
    }

    /// Run the SPF of each level and choose the route to every prefix that others
    /// advertise. It can be one without a usable next hop: the others count on us to
    /// take that path, and a router on a worse one could send the packets back to us.
    /// Keeps the attached bit up to date.
    async fn best_routes(&mut self) -> BTreeMap<Prefix, BestRoute> {
        let mut best: BTreeMap<Prefix, BestRoute> = BTreeMap::new();
        // The default routes to the attached routers of our area, for want of a better.
        let mut attached_defaults = Vec::new();
        let mut attached = false;
        for level in self.active_levels() {
            let li = lidx(level);
            let hops = self.first_hops(level);
            let result = spf::compute(&self.dbs[li], self.cfg.system_id, level, &hops);
            if level == IsLevel::L2 {
                attached = self.cfg.level.has_l1() && self.reaches_other_area(&result);
            }
            attached_defaults.extend(result.attached_defaults);
            for route in result.routes {
                // Our own connected prefixes are announced as Connected already.
                let connected =
                    self.v4_reach.contains(&route.prefix) || self.v6_reach.contains(&route.prefix);
                if connected || (route.own && route.nexthops.is_empty()) {
                    continue;
                }
                let new = BestRoute { level, route };
                match best.get(&new.route.prefix) {
                    Some(known) if known.rank() <= new.rank() => {}
                    _ => {
                        best.insert(new.route.prefix, new);
                    }
                }
            }
        }
        // Only a router that has no working Level 2 follows the attached bit (ISO
        // 10589 §7.2.9): two that have one would send each other what neither knows.
        // An adjacency is enough here, since other implementations set the bit for
        // that alone, also where all routers are in one area.
        if !self.have_l2_adjacency() {
            for route in attached_defaults {
                best.entry(route.prefix).or_insert(BestRoute {
                    level: IsLevel::L1,
                    route,
                });
            }
        }
        if attached != self.attached {
            info!(attached, "IS-IS attachment to other areas changed");
            self.attached = attached;
            self.reoriginate(IsLevel::L1).await;
        }
        best
    }

    /// Recompute the inter-level (L1↔L2) leaked prefix sets from the routes in use and
    /// re-originate any LSP whose leaked prefixes changed (RFC 5302). Only an L1L2
    /// router leaks: L1 prefixes go up into L2, but none that came down from there, and
    /// — when `leak_l2_to_l1` is set — L2 prefixes go down into L1 with the up/down bit
    /// set. Returns whether anything changed.
    async fn update_leaks(&mut self, best: &BTreeMap<Prefix, BestRoute>) -> bool {
        if self.cfg.level != IsLevel::L1L2 {
            return false;
        }
        let into_l2 = self.leaked_from(best, |b| b.level == IsLevel::L1 && !b.route.down);
        let down = self.cfg.leak_l2_to_l1;
        let into_l1 = self.leaked_from(best, |b| down && b.level == IsLevel::L2);
        let (l2_changed, l1_changed) = (
            into_l2 != self.leaked_into_l2,
            into_l1 != self.leaked_into_l1,
        );
        self.leaked_into_l2 = into_l2;
        self.leaked_into_l1 = into_l1;
        if l2_changed {
            self.reoriginate(IsLevel::L2).await;
        }
        if l1_changed {
            self.reoriginate(IsLevel::L1).await;
        }
        l2_changed || l1_changed
    }

    /// The prefixes and metrics of the `wanted` routes that lead somewhere, without any
    /// prefix that we redistribute: those are in both LSPs already.
    fn leaked_from(
        &self,
        best: &BTreeMap<Prefix, BestRoute>,
        wanted: impl Fn(&BestRoute) -> bool,
    ) -> BTreeMap<Prefix, u32> {
        best.values()
            .filter(|b| wanted(b) && !b.route.nexthops.is_empty())
            .map(|b| (b.route.prefix, b.route.cost))
            .filter(|(p, _)| !self.ext_v4.contains_key(p) && !self.ext_v6.contains_key(p))
            .collect()
    }
}

/// The route in use for a prefix, and the level it was found at.
struct BestRoute {
    level: IsLevel,
    route: spf::SpfRoute,
}

impl BestRoute {
    /// The order of preference, the lowest first (RFC 5302 §3.2, RFC 5308 §5): the
    /// level and the up/down bit come before the metric. A level-1 path stays inside
    /// the area; a prefix that came down is preferably reached over level 2 itself.
    fn rank(&self) -> (u8, u32) {
        let order = match (self.level, self.route.down) {
            (IsLevel::L1, false) => 1,
            (_, false) => 2,
            (IsLevel::L1, true) => 4,
            (_, true) => 3,
        };
        (order, self.route.cost)
    }
}

impl IsisConfig {
    /// Whether this router runs `level` (a single L1 or L2).
    fn level_active(&self, level: IsLevel) -> bool {
        self.level.level_active(level)
    }
}

/// Helper extension: whether a level set includes a single level.
trait LevelSet {
    fn level_active(self, level: IsLevel) -> bool;
}
impl LevelSet for IsLevel {
    fn level_active(self, level: IsLevel) -> bool {
        match level {
            IsLevel::L1 => self.has_l1(),
            IsLevel::L2 => self.has_l2(),
            IsLevel::L1L2 => self.has_l1() || self.has_l2(),
        }
    }
}

// ---------------------------------------------------------------------------
// TLV extraction helpers
// ---------------------------------------------------------------------------

fn area_addresses(tlvs: &[Tlv]) -> Vec<AreaAddress> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::AreaAddresses(a) => Some(a),
            _ => None,
        })
        .flatten()
        .cloned()
        .collect()
}

fn lan_neighbors(tlvs: &[Tlv]) -> Vec<[u8; 6]> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::LanNeighbors(m) => Some(m),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

/// The RFC 5303 three-way fields read off a point-to-point Hello: the sender's
/// Extended Local Circuit ID and, once it has heard us, the neighbour it echoes
/// (System ID + Extended Local Circuit ID).
type P2pThreeWayFields = (u32, Option<([u8; 6], u32)>);

/// Extract the RFC 5303 three-way adjacency fields from a Hello's TLVs, if present.
fn p2p_three_way(tlvs: &[Tlv]) -> Option<P2pThreeWayFields> {
    tlvs.iter().find_map(|t| match t {
        Tlv::P2pThreeWay {
            ext_local_circuit_id,
            neighbor,
            ..
        } => Some((*ext_local_circuit_id, *neighbor)),
        _ => None,
    })
}

/// Whether an address in a Hello can be a next hop at all.
fn usable_v4(a: &Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast())
}

/// As [`usable_v4`], for IPv6.
fn usable_v6(a: &Ipv6Addr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast())
}

/// Whether an address is an IPv6 link-local one (`fe80::/10`).
fn is_link_local(a: &Ipv6Addr) -> bool {
    (a.segments()[0] & 0xffc0) == 0xfe80
}

fn lsp_entries(tlvs: &[Tlv]) -> Vec<LspEntry> {
    let mut out = Vec::new();
    for t in tlvs {
        if let Tlv::LspEntries(e) = t {
            out.extend_from_slice(e);
        }
    }
    out
}

fn as_v4(addr: IpAddr) -> Ipv4Addr {
    match addr {
        IpAddr::V4(a) => a,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    }
}

fn as_v6(addr: IpAddr) -> Ipv6Addr {
    match addr {
        IpAddr::V6(a) => a,
        IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
    }
}

// ---------------------------------------------------------------------------
// Config parsing (used by the daemon's `build_isis_config`)
// ---------------------------------------------------------------------------

/// Parse a System ID written as three dotted 16-bit groups, e.g. `1921.6800.1001`.
pub fn parse_system_id(s: &str) -> Result<SystemId> {
    let hex: String = s.chars().filter(|c| *c != '.').collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("system-id {s:?} must be 12 hex digits, e.g. \"1921.6800.1001\"");
    }
    let mut b = [0u8; 6];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex checked");
    }
    Ok(SystemId(b))
}

/// Parse an area address written as hex (dots ignored), e.g. `49.0001` → `49 00 01`.
pub fn parse_area(s: &str) -> Result<AreaAddress> {
    let hex: String = s.chars().filter(|c| *c != '.').collect();
    if hex.is_empty() || hex.len() % 2 != 0 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("area {s:?} must be an even number of hex digits, e.g. \"49.0001\"");
    }
    let bytes = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex checked"))
        .collect();
    Ok(AreaAddress(bytes))
}

/// Derive a System ID from an IPv4 Router ID (the four octets in the low bytes).
pub fn system_id_from_router_id(rid: Ipv4Addr) -> SystemId {
    let o = rid.octets();
    SystemId([0, 0, o[0], o[1], o[2], o[3]])
}

// ---------------------------------------------------------------------------
// AF_PACKET socket plumbing
// ---------------------------------------------------------------------------

/// An owned raw fd that closes itself on drop (wrapped by [`AsyncFd`]).
struct RawSock(RawFd);
impl AsRawFd for RawSock {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}
impl Drop for RawSock {
    fn drop(&mut self) {
        // SAFETY: we own this fd exclusively; closing it once is correct.
        unsafe { libc::close(self.0) };
    }
}

/// A non-blocking AF_PACKET socket registered with tokio's reactor.
pub(crate) struct PacketSock {
    fd: AsyncFd<RawSock>,
    /// What was to be sent.
    #[cfg(test)]
    sent: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl PacketSock {
    /// A datagram socket that is not a packet socket: every send fails, but is recorded.
    #[cfg(test)]
    fn for_tests() -> Self {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a local socket");
        socket.set_nonblocking(true).expect("non-blocking");
        let raw = RawSock(std::os::fd::IntoRawFd::into_raw_fd(socket));
        Self {
            // SAFETY: as in `open_isis_socket`: RawSock owns the open descriptor.
            fd: unsafe { AsyncFd::register(raw) }.expect("a reactor"),
            sent: Default::default(),
        }
    }

    /// Receive one LLC frame, returning its payload (LLC header onward) and the
    /// source MAC (the neighbour's SNPA).
    async fn recv(&self) -> io::Result<(Vec<u8>, [u8; 6])> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| recvfrom_ll(inner.get_ref().as_raw_fd())) {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Send one IS-IS PDU to `dst` out of `ifindex`, framed in an 802.2 LLC header
    /// (DSAP = SSAP = `0xFE`, control = `0x03` UI). The kernel prepends the 802.3
    /// MAC header; the receiver strips this LLC header with [`strip_llc`].
    pub(crate) async fn send(&self, pdu: &[u8], dst: [u8; 6], ifindex: u32) -> io::Result<()> {
        #[cfg(test)]
        self.sent.lock().unwrap().push(pdu.to_vec());
        let mut frame = Vec::with_capacity(3 + pdu.len());
        frame.extend_from_slice(&[LLC_SAP, LLC_SAP, LLC_CONTROL]);
        frame.extend_from_slice(pdu);
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| sendto_ll(inner.get_ref().as_raw_fd(), &frame, dst, ifindex))
            {
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }
}

/// Transient receive errors in a row after which a receiver gives up on its
/// interface (a socket that keeps failing would otherwise spin).
const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 100;
/// The pause after a transient receive error other than `ENETDOWN`.
const RECV_ERROR_BACKOFF: Duration = Duration::from_millis(10);

/// Spawn a receiver task funnelling frames from one interface into `tx`. The
/// handle tells a caller that reopens interfaces when the receiver has ended.
pub(crate) fn spawn_receiver(
    idx: usize,
    sock: Arc<PacketSock>,
    tx: mpsc::Sender<RxFrame>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(receive_loop(
        idx,
        move || {
            let sock = sock.clone();
            async move { sock.recv().await }
        },
        tx,
    ))
}

/// The receiver's loop over `recv`. Ends when the task `tx` feeds is gone,
/// whether or not a frame arrives (so a quiet interface does not keep its socket
/// open past its runner), on an error that leaves the socket unusable, and
/// after [`MAX_CONSECUTIVE_RECV_ERRORS`] transient errors in a row. A link
/// going down is not an error of the socket and never counts towards that.
async fn receive_loop<F, Fut>(idx: usize, mut recv: F, tx: mpsc::Sender<RxFrame>)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<(Vec<u8>, [u8; 6])>>,
{
    let mut errors = 0u32;
    loop {
        let received = tokio::select! {
            received = recv() => received,
            () = tx.closed() => return,
        };
        match received {
            Ok((data, src)) => {
                errors = 0;
                if tx.send(RxFrame { idx, src, data }).await.is_err() {
                    return; // central task gone
                }
            }
            Err(e) if e.raw_os_error() == Some(libc::ENETDOWN) => {
                // Reported once per link going down: however often the link
                // flaps, the socket is fine.
                errors = 0;
                info!(error = %e, "IS-IS receive: the interface went down; still listening");
            }
            Err(e) if receive_error_is_transient(&e) => {
                errors += 1;
                if errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                    warn!(error = %e, errors, "IS-IS receive keeps failing; giving up on the interface");
                    return;
                }
                debug!(error = %e, "IS-IS receive failed; retrying");
                tokio::time::sleep(RECV_ERROR_BACKOFF).await;
            }
            Err(e) => {
                warn!(error = %e, "IS-IS receive failed");
                return;
            }
        }
    }
}

/// Whether a receive error leaves the socket usable. When its interface goes
/// down the kernel reports `ENETDOWN` once on an `AF_PACKET` socket bound to
/// it (to whichever of `recvfrom` and `sendto` comes first) and resumes
/// delivery when the interface comes back up; ending the receiver on it would
/// leave the interface deaf after every link flap.
fn receive_error_is_transient(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENETDOWN | libc::EINTR | libc::ENOBUFS)
    )
}

/// Open an AF_PACKET/SOCK_DGRAM socket for IS-IS on `ifname`: 802.2 LLC, bound to
/// the interface and joined to both IS-IS multicast MACs. Returns its kernel
/// index, its MAC (our SNPA) and the registered socket.
pub(crate) fn open_isis_socket(ifname: &str) -> Result<(u32, [u8; 6], PacketSock)> {
    let cname = CString::new(ifname).context("interface name has an interior NUL")?;
    // SAFETY: `cname` is a valid NUL-terminated string for the call's duration.
    let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if ifindex == 0 {
        anyhow::bail!("interface {ifname:?} not found");
    }

    let proto = (ETH_P_802_2.to_be()) as libc::c_int;
    // SAFETY: a plain socket(2); the fd is checked and owned immediately below.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            proto,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .context("socket(AF_PACKET, SOCK_DGRAM) — needs CAP_NET_RAW");
    }
    let guard = RawSock(fd);

    // Bind to the interface so we only see (and send on) its frames.
    // SAFETY: a zeroed sockaddr_ll with family/protocol/ifindex set is a valid addr.
    let mut sa: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sa.sll_family = libc::AF_PACKET as libc::c_ushort;
    sa.sll_protocol = ETH_P_802_2.to_be();
    sa.sll_ifindex = ifindex as libc::c_int;
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("bind AF_PACKET to {ifname:?} (needs CAP_NET_RAW)"));
    }

    // Join the two IS-IS multicast groups so the NIC delivers their frames.
    add_membership(fd, ifindex, ALL_L1_ISS).context("joining AllL1ISs")?;
    add_membership(fd, ifindex, ALL_L2_ISS).context("joining AllL2ISs")?;

    let snpa = read_mac(ifname).with_context(|| format!("reading MAC of {ifname:?}"))?;
    let sock = PacketSock {
        // SAFETY: RawSock exclusively owns the open descriptor and keeps it
        // unchanged until AsyncFd deregisters it and drops the owner.
        fd: unsafe { AsyncFd::register(guard) }
            .context("registering AF_PACKET socket with tokio")?,
        #[cfg(test)]
        sent: Default::default(),
    };
    Ok((ifindex, snpa, sock))
}

/// Join a layer-2 multicast group on `ifindex` (`PACKET_ADD_MEMBERSHIP`).
fn add_membership(fd: RawFd, ifindex: u32, mac: [u8; 6]) -> Result<()> {
    // SAFETY: packet_mreq is plain POD; we fill all the relevant fields.
    let mut mreq: libc::packet_mreq = unsafe { mem::zeroed() };
    mreq.mr_ifindex = ifindex as libc::c_int;
    mreq.mr_type = libc::PACKET_MR_MULTICAST as libc::c_ushort;
    mreq.mr_alen = 6;
    mreq.mr_address[..6].copy_from_slice(&mac);
    setsockopt_struct(fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &mreq)
}

/// `recvfrom` an 802.2 frame, returning its payload and source MAC.
fn recvfrom_ll(fd: RawFd) -> io::Result<(Vec<u8>, [u8; 6])> {
    let mut buf = vec![0u8; RECV_BUF];
    // SAFETY: zeroed sockaddr_ll is a valid receive address buffer.
    let mut sa: libc::sockaddr_ll = unsafe { mem::zeroed() };
    let mut salen = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    // SAFETY: buf and sa are valid, sized buffers for the duration of the call.
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            0,
            &mut sa as *mut _ as *mut libc::sockaddr,
            &mut salen,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&sa.sll_addr[..6]);
    Ok((buf, mac))
}

/// `sendto` an 802.2 frame `frame` to `dst` out of `ifindex`. The 802.3 length
/// field is the frame length, carried in `sll_protocol`.
fn sendto_ll(fd: RawFd, frame: &[u8], dst: [u8; 6], ifindex: u32) -> io::Result<()> {
    // SAFETY: zeroed sockaddr_ll with the link-layer fields set is a valid dest.
    let mut sa: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sa.sll_family = libc::AF_PACKET as libc::c_ushort;
    sa.sll_protocol = (frame.len() as u16).to_be();
    sa.sll_ifindex = ifindex as libc::c_int;
    sa.sll_halen = 6;
    sa.sll_addr[..6].copy_from_slice(&dst);
    // SAFETY: frame and sa are valid for the call; sizes match.
    let n = unsafe {
        libc::sendto(
            fd,
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            0,
            &sa as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Read an interface's MAC address from `/sys/class/net/<ifname>/address`.
fn read_mac(ifname: &str) -> Result<[u8; 6]> {
    const SIOCGIFHWADDR: libc::c_ulong = 0x8927;
    let name = ifname.as_bytes();
    if name.len() >= libc::IF_NAMESIZE {
        anyhow::bail!("interface name {ifname:?} too long");
    }
    // A throwaway datagram socket to carry the ioctl. Unlike `/sys/class/net`, the
    // `SIOCGIFHWADDR` ioctl is network-namespace-aware, so it works inside an
    // `unshare -Urn` namespace (where sysfs still reflects the initial namespace).
    // SAFETY: a plain socket(2); `guard` owns the fd and closes it on return.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("socket(AF_INET) for SIOCGIFHWADDR");
    }
    let guard = RawSock(fd);
    // `struct ifreq`: a 16-byte name, then `ifr_hwaddr` (a `sockaddr` whose 2-byte
    // family is followed by 14 bytes of data — the MAC is its first six octets).
    let mut ifr = [0u8; 40];
    ifr[..name.len()].copy_from_slice(name);
    // SAFETY: `ifr` is a 40-byte `ifreq` buffer; SIOCGIFHWADDR fills it in place.
    let rc = unsafe { libc::ioctl(guard.0, SIOCGIFHWADDR, ifr.as_mut_ptr()) };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SIOCGIFHWADDR {ifname:?}"));
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&ifr[18..24]); // 16 (name) + 2 (sa_family) → sa_data
    Ok(mac)
}

/// Render a MAC address for logging.
pub(crate) fn mac_str(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The IPv4 and IPv6 addresses of an interface, used as IS-IS interface addresses in
/// our Hellos and LSPs. IPv6 link-locals are kept.
fn iface_ips(addrs: &[connected::IfaceAddr]) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for a in addrs {
        match a.addr {
            IpAddr::V4(addr) => v4.push(addr),
            IpAddr::V6(addr) => v6.push(addr),
        }
    }
    (v4, v6)
}

/// The IPv4 address of the router itself rather than of a network: the first host
/// address on one of its IS-IS interfaces, normally a loopback or dummy.
fn router_address(interfaces: &[IsisIfaceCfg], all: &IfaceAddrs) -> Option<Ipv4Addr> {
    let addrs = interfaces.iter().flat_map(|ic| all.of(&ic.name));
    addrs
        .filter(|a| a.network().is_some_and(|n| n.len() == 32))
        .find_map(|a| match a.addr {
            IpAddr::V4(addr) => Some(addr),
            IpAddr::V6(_) => None,
        })
}

/// Strip the IS-IS 802.2 LLC header (DSAP = SSAP = `0xFE`, control = `0x03`),
/// returning the IS-IS PDU bytes, or `None` if it is not an IS-IS LLC frame.
pub(crate) fn strip_llc(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < 3
        || payload[0] != LLC_SAP
        || payload[1] != LLC_SAP
        || payload[2] != LLC_CONTROL
    {
        return None;
    }
    Some(&payload[3..])
}

/// The Authentication TLV an outgoing PDU carries under `auth`, as it goes on the
/// wire before sealing. Shared by the runner and its tests so both build the TLV
/// the same way.
pub(crate) fn auth_tlv(auth: &IsisAuth) -> Tlv {
    Tlv::Authentication {
        auth_type: auth.auth_type(),
        data: auth.placeholder(),
    }
}

/// Whether an encoded PDU satisfies `auth`: with authentication disabled every PDU
/// passes; otherwise it must carry an Authentication TLV that matches — the
/// configured password (ISO 10589 §9.8) or a digest over these very bytes (RFC
/// 5310). Pulled out of the runner so the accept/reject logic is unit-testable
/// without a live IS-IS instance.
pub(crate) fn verify_pdu_auth(auth: Option<&IsisAuth>, bytes: &[u8]) -> bool {
    match auth {
        None => true,
        Some(auth) => auth.verify(bytes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An L2 instance that is the DIS on its only interface, which sends into
    /// a closed socket.
    fn dis_instance() -> Isis {
        let cfg = IsisConfig {
            system_id: SystemId::new([2, 0, 0, 0, 0, 1]),
            area: AreaAddress(vec![0x49]),
            level: IsLevel::L2,
            priority: 64,
            metric: 10,
            redistribute_metric: 10,
            hello_interval: 1,
            holding_multiplier: 3,
            interfaces: vec![],
            leak_l2_to_l1: false,
            bfd: false,
            vrf_table: wren_core::RT_TABLE_MAIN,
            auth: None,
        };
        let iface = Iface {
            name: "isist-absent0".into(),
            ifindex: 0,
            snpa: [2, 0, 0, 0, 0, 1],
            iface_type: IfaceType::Broadcast,
            local_circuit_id: 1,
            sock: Arc::new(PacketSock::for_tests()),
            receiver: Receiver::none(),
            v4: vec![],
            v6: vec![],
            networks: vec![],
            peers: vec![],
            neighbors: HashMap::new(),
            dis: [None, None],
            is_dis: [false, true],
            old_lan: [None, None],
            lan_ends: [None, None],
            lan_settled: [Instant::now(); 2],
            lan_pending: [false, false],
            pn_seq: [0, 0],
            pn_settled: [None, None],
            pn_disputed: [false, false],
            next_hello: [Instant::now() + Duration::from_secs(3600); 2],
            hello_changed: [false, false],
            hello_settled: [Instant::now(); 2],
            own_lsp_due: [false, false],
            own_lsp_settled: [Instant::now(); 2],
        };
        Isis {
            cfg,
            ifaces: vec![iface],
            loopbacks: vec![],
            waiting: Waiting::new("IS-IS"),
            dbs: [Lsdb::new(), Lsdb::new()],
            own: Default::default(),
            redist_settled: Instant::now(),
            redist_changed: false,
            v4_reach: vec![],
            v6_reach: vec![],
            connected: BTreeMap::new(),
            is_told: false,
            ext_v4: BTreeMap::new(),
            ext_v6: BTreeMap::new(),
            leaked_into_l2: BTreeMap::new(),
            leaked_into_l1: BTreeMap::new(),
            attached: false,
            announced: HashSet::new(),
            updates: mpsc::channel(1).0,
            bfd_register: mpsc::channel(1).0,
            bfd_notify: mpsc::channel(1).0,
            bfd_registered: HashSet::new(),
        }
    }

    /// The interface of [`dis_instance`] does not exist, so it counts as deleted.
    #[tokio::test]
    async fn a_deleted_interface_takes_its_networks_and_pseudonode_along() {
        let mut isis = dis_instance();
        let (updates, mut to_rib) = mpsc::channel(8);
        isis.updates = updates;
        isis.ifaces[0].ifindex = 7;
        let addrs = IfaceAddrs::for_tests(&[("isist-absent0", "10.0.0.1", 24)]);
        assert!(isis.follow_networks(&addrs).await);
        assert_eq!(isis.v4_reach, ["10.0.0.0/24".parse().unwrap()]);
        let announced = to_rib.try_recv();
        assert!(matches!(announced, Ok(RouteUpdate::Announce(_))));
        let attached = to_rib.try_recv();
        assert!(matches!(attached, Ok(RouteUpdate::Attached { .. })));
        isis.reoriginate(IsLevel::L2).await;
        isis.reoriginate_pseudonode(0, IsLevel::L2).await;
        let pn_id = LspId::new(isis.cfg.system_id, 1, 0);
        assert!(isis.dbs[1].contains(&pn_id));

        let (tx, _rx) = mpsc::channel(1);
        assert!(isis.follow_interfaces(&tx).await);
        assert!(isis.ifaces.is_empty() && !isis.waiting.is_empty());
        assert!(!isis.dbs[1].contains(&pn_id));
        assert!(isis.v4_reach.is_empty());
        assert!(matches!(
            to_rib.try_recv(),
            Ok(RouteUpdate::Withdraw {
                protocol: Protocol::Connected,
                ..
            })
        ));
        // The purge had the number 2, so the next instance has to be the third.
        assert_eq!(isis.waiting.items().next().unwrap().pn_seq, [0, 2]);
        // Nothing left to do on the next tick, and late frames are ignored.
        assert!(!isis.follow_interfaces(&tx).await);
        let frame = RxFrame {
            idx: 7,
            src: [2; 6],
            data: vec![0xfe, 0xfe, 3],
        };
        isis.handle_frame(frame, 0).await;
    }

    #[tokio::test]
    async fn a_network_that_moves_to_another_interface_is_announced_there() {
        let mut isis = dis_instance();
        let (updates, mut to_rib) = mpsc::channel(8);
        isis.updates = updates;
        isis.loopbacks = vec!["lo".into()];
        let device = |update| match update {
            Ok(RouteUpdate::Announce(route)) => route.nexthops[0].iface.clone().unwrap(),
            _ => panic!("no announcement"),
        };
        // Even with no network at all it says so, once.
        assert!(!isis.follow_networks(&IfaceAddrs::default()).await);
        let attached = to_rib.try_recv();
        assert!(matches!(
            attached,
            Ok(RouteUpdate::Attached { engine: "isis", networks, .. }) if networks.is_empty()
        ));
        for ifname in ["isist-absent0", "lo"] {
            let addrs = IfaceAddrs::for_tests(&[(ifname, "10.255.0.1", 32)]);
            assert!(isis.follow_networks(&addrs).await);
            assert_eq!(device(to_rib.try_recv()), ifname);
            assert!(to_rib.try_recv().is_err());
            assert!(!isis.follow_networks(&addrs).await);
        }
    }

    #[tokio::test]
    async fn a_point_to_point_link_without_an_address_keeps_that_of_the_router() {
        let addrs = IfaceAddrs::for_tests(&[
            ("lo", "10.255.0.1", 32),
            ("isist-absent0", "fe80::1", 64),
            ("numbered", "10.0.0.1", 24),
        ]);
        let cfg = |name: &str| IsisIfaceCfg {
            name: name.into(),
            iface_type: IfaceType::PointToPoint,
        };
        let router = router_address(&[cfg("isist-absent0"), cfg("lo")], &addrs);
        assert_eq!(router, Some(Ipv4Addr::new(10, 255, 0, 1)));

        let mut isis = dis_instance();
        let iface = &mut isis.ifaces[0];
        iface.iface_type = IfaceType::PointToPoint;
        assert!(iface.follow_addresses(addrs.of("isist-absent0"), router));
        assert_eq!(iface.v4, [Ipv4Addr::new(10, 255, 0, 1)]);
        assert!(!iface.follow_addresses(addrs.of("isist-absent0"), router));
        // One of its own takes its place, and the neighbours hear of it.
        iface.hello_changed = [false, false];
        assert!(iface.follow_addresses(addrs.of("numbered"), router));
        assert_eq!(iface.v4, [Ipv4Addr::new(10, 0, 0, 1)]);
        assert_eq!(iface.hello_changed, [true, true]);
    }

    /// The neighbour does not have to send another Hello for that.
    #[tokio::test]
    async fn an_address_that_comes_late_makes_the_neighbour_a_next_hop() {
        let mut isis = dis_instance();
        let hello = [Tlv::Ipv4InterfaceAddresses(vec![Ipv4Addr::new(
            10, 0, 0, 2,
        )])];
        let sys = SystemId::new([2, 0, 0, 0, 0, 2]);
        let iface = &mut isis.ifaces[0];
        let mut nbr = Nbr::new([2, 0, 0, 0, 0, 2], 30);
        nbr.set_addrs(iface.neighbor_addrs(&hello), &hello, sys, &iface.name);
        assert_eq!(nbr.addrs.v4, None);
        iface.neighbors.insert(sys, nbr);
        let addrs = IfaceAddrs::for_tests(&[("isist-absent0", "10.0.0.1", 24)]);
        assert!(iface.follow_addresses(addrs.of("isist-absent0"), None));
        let nbr = &iface.neighbors[&sys];
        assert_eq!(nbr.addrs.v4, Some(Ipv4Addr::new(10, 0, 0, 2)));
    }

    /// The other end leaves the old session when it hears of our new address. If we left it
    /// before, the neighbour would take the path for dead.
    #[tokio::test]
    async fn the_old_bfd_session_stays_until_the_neighbour_has_moved_too() {
        let mut isis = linked_instance(IsLevel::L2).0;
        let nbr = isis.ifaces[0].neighbors.get_mut(&lan_router(2)).unwrap();
        let (v4, v6) = (Ipv4Addr::new(10, 0, 0, 2), "fe80::2".parse().unwrap());
        nbr.addrs = NbrAddrs {
            v4: Some(v4),
            v4_onlink: true,
            v6: Some(v6),
            v6_mutual: false,
            off_link: None,
        };
        let (over_v4, over_v6) = ((IpAddr::V4(v4), 0), (IpAddr::V6(v6), 7));
        let (now, stay) = (Instant::now(), Duration::from_secs(9));
        let peers = |nbr: &mut Nbr, secs| {
            let at = now + Duration::from_secs(secs);
            nbr.follow_bfd(7, at, stay).collect::<Vec<_>>()
        };
        assert_eq!(peers(nbr, 0), [over_v4]);
        // We get a link-local address of our own.
        nbr.addrs.v6_mutual = true;
        assert_eq!(peers(nbr, 1), [over_v6, over_v4]);
        assert_eq!(peers(nbr, 9), [over_v6, over_v4]);
        assert_eq!(peers(nbr, 10), [over_v6]);
        // Not if the neighbour is down.
        nbr.addrs.v6_mutual = false;
        assert_eq!(peers(nbr, 11), [over_v4, over_v6]);
        nbr.adj = [None, None];
        assert_eq!(peers(nbr, 12), []);
    }

    /// Two links can have a neighbour with the same link-local address, while another
    /// address is the same neighbour on both.
    #[tokio::test]
    async fn bfd_takes_down_the_neighbour_on_its_own_interface_only() {
        for (peer, scoped) in [("fe80::2", true), ("10.0.0.2", false)] {
            let peer: IpAddr = peer.parse().unwrap();
            let mut isis = dis_instance();
            let second = dis_instance().ifaces.remove(0);
            isis.ifaces.push(second);
            for (iface, ifindex) in isis.ifaces.iter_mut().zip(1..) {
                iface.ifindex = ifindex;
                let mut nbr = Nbr::new([2, 0, 0, 0, 0, 2], 30);
                match peer {
                    IpAddr::V4(addr) => nbr.addrs.v4 = Some(addr),
                    IpAddr::V6(addr) => nbr.addrs.v6 = Some(addr),
                }
                let sys = SystemId::new([2, 0, 0, 0, 0, 2]);
                iface.neighbors.insert(sys, nbr);
            }
            isis.force_neighbor_down(crate::bfd_path::Target {
                peer,
                scope: if scoped { 2 } else { 0 },
                table: wren_core::RT_TABLE_MAIN,
            })
            .await;
            let lost = isis.ifaces.iter().map(|i| i.neighbors.is_empty());
            assert_eq!(lost.collect::<Vec<_>>(), [!scoped, true], "{peer}");
        }
    }

    /// An LSP of router `n` in `area`, linked to these routers.
    fn router_lsp(level: IsLevel, n: u8, area: u8, attached: bool, links: &[u8]) -> Lsp {
        let reach = links
            .iter()
            .map(|l| ExtIsReach {
                neighbor_id: node_id(SystemId::new([2, 0, 0, 0, 0, *l]), 0),
                metric: 10,
                sub_tlvs: vec![],
            })
            .collect();
        Lsp {
            level,
            remaining_lifetime: LSP_LIFETIME,
            lsp_id: LspId::new(SystemId::new([2, 0, 0, 0, 0, n]), 0, 0),
            sequence_number: 1,
            checksum: 0,
            partition: false,
            attached: u8::from(attached),
            overload: false,
            is_type: IsLevel::L1L2,
            tlvs: vec![
                Tlv::AreaAddresses(vec![AreaAddress(vec![area])]),
                Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
                Tlv::ExtendedIsReachability(reach),
                Tlv::ExtendedIpReachability(vec![ExtIpReach {
                    metric: 10,
                    up_down: false,
                    prefix_len: 24,
                    prefix: Ipv4Addr::new(192, 168, n, 0),
                    sub_tlvs: None,
                }]),
                // Of the whole router, not of the link to us.
                Tlv::Ipv4InterfaceAddresses(vec![Ipv4Addr::new(10, 255, 0, n)]),
            ],
        }
    }

    /// A router (number 1, area 0x49) at `level` with a point-to-point link to
    /// router 2, Up at every level it runs, and the routes it announces.
    fn linked_instance(level: IsLevel) -> (Isis, mpsc::Receiver<RouteUpdate>) {
        let mut isis = dis_instance();
        let (tx, rx) = mpsc::channel(16);
        isis.updates = tx;
        isis.cfg.level = level;
        let iface = &mut isis.ifaces[0];
        iface.iface_type = IfaceType::PointToPoint;
        iface.is_dis = [false, false];
        iface.v4 = vec![Ipv4Addr::new(10, 0, 0, 1)];
        iface.networks = vec!["10.0.0.0/24".parse().unwrap()];
        let two = SystemId::new([2, 0, 0, 0, 0, 2]);
        let mut nbr = Nbr::new([2, 0, 0, 0, 0, 2], 30);
        nbr.addrs = iface.neighbor_addrs(&[
            Tlv::Ipv4InterfaceAddresses(vec![Ipv4Addr::new(10, 0, 0, 2)]),
            Tlv::Ipv6InterfaceAddresses(vec!["fe80::2".parse().unwrap()]),
        ]);
        for l in [IsLevel::L1, IsLevel::L2] {
            if level.level_active(l) {
                let mut adj = Adjacency::new(two, l);
                adj.handle(AdjEvent::HelloTwoWay);
                assert!(adj.is_up());
                nbr.adj[lidx(l)] = Some(adj);
            }
        }
        iface.neighbors.insert(two, nbr);
        (isis, rx)
    }

    async fn announced_by(isis: &mut Isis, rx: &mut mpsc::Receiver<RouteUpdate>) -> Vec<Route> {
        for level in isis.active_levels() {
            isis.reoriginate(level).await;
        }
        isis.run_spf_and_announce().await;
        let mut out = Vec::new();
        while let Ok(update) = rx.try_recv() {
            if let RouteUpdate::Announce(r) = update {
                out.push(r);
            }
        }
        out
    }

    fn route<'a>(routes: &'a [Route], prefix: &str) -> Option<&'a Route> {
        routes.iter().find(|r| r.prefix.to_string() == prefix)
    }

    fn attached_in_own_l1_lsp(isis: &Isis) -> bool {
        let id = LspId::new(isis.cfg.system_id, 0, 0);
        isis.dbs[0].get(&id).unwrap().attached != 0
    }

    #[tokio::test]
    async fn routes_leave_by_the_interface_and_address_of_the_adjacency() {
        let (mut isis, mut rx) = linked_instance(IsLevel::L2);
        isis.dbs[1].install(router_lsp(IsLevel::L2, 2, 0x50, false, &[1]));
        let routes = announced_by(&mut isis, &mut rx).await;
        let far = route(&routes, "192.168.2.0/24").unwrap();
        assert_eq!(
            far.nexthops,
            vec![NextHop {
                gateway: Some("10.0.0.2".parse().unwrap()),
                iface: Some("isist-absent0".into()),
                weight: 1,
                onlink: false,
            }]
        );
    }

    /// The LSP of router 2, our neighbour, with only this prefix.
    fn lsp_with(level: IsLevel, prefix: &str, metric: u32, up_down: bool) -> Lsp {
        let mut lsp = router_lsp(level, 2, 0x49, false, &[1]);
        let prefix: Prefix = prefix.parse().unwrap();
        lsp.tlvs
            .retain(|t| !matches!(t, Tlv::ExtendedIpReachability(_)));
        lsp.tlvs.push(Tlv::ExtendedIpReachability(vec![ExtIpReach {
            metric,
            up_down,
            prefix_len: prefix.len(),
            prefix: as_v4(prefix.addr()),
            sub_tlvs: None,
        }]));
        lsp
    }

    /// The metric and the up/down bit of a prefix in our own LSP.
    fn advertised(isis: &Isis, level: IsLevel, prefix: &str) -> Option<(u32, bool)> {
        let prefix: Prefix = prefix.parse().unwrap();
        let id = LspId::new(isis.cfg.system_id, 0, 0);
        let lsp = isis.dbs[lidx(level)].get(&id)?;
        lsp.tlvs.iter().find_map(|t| match t {
            Tlv::ExtendedIpReachability(r) => r
                .iter()
                .find(|r| r.prefix_len == prefix.len() && r.prefix == as_v4(prefix.addr()))
                .map(|r| (r.metric, r.up_down)),
            _ => None,
        })
    }

    const FAR: &str = "192.168.7.0/24";

    /// We run both levels and leak both ways; router 2 has `FAR` at one of them.
    #[tokio::test]
    async fn a_leaked_prefix_goes_when_its_router_is_gone() {
        for (from, into) in [(IsLevel::L1, IsLevel::L2), (IsLevel::L2, IsLevel::L1)] {
            let (mut isis, mut rx) = linked_instance(IsLevel::L1L2);
            isis.cfg.leak_l2_to_l1 = true;
            isis.dbs[lidx(from)].install(lsp_with(from, FAR, 10, false));
            for _ in 0..3 {
                announced_by(&mut isis, &mut rx).await;
                assert_eq!(
                    advertised(&isis, into, FAR),
                    Some((20, into == IsLevel::L1))
                );
                assert_eq!(advertised(&isis, from, FAR), None, "back where it is from");
            }
            isis.dbs[lidx(from)].remove(&LspId::new(lan_router(2), 0, 0));
            let routes = announced_by(&mut isis, &mut rx).await;
            assert_eq!(route(&routes, FAR), None);
            assert_eq!(advertised(&isis, into, FAR), None);
            assert_eq!(advertised(&isis, from, FAR), None);
        }
    }

    #[tokio::test]
    async fn a_prefix_that_came_down_does_not_go_up_again() {
        let (mut isis, mut rx) = linked_instance(IsLevel::L1L2);
        isis.cfg.leak_l2_to_l1 = true;
        isis.dbs[0].install(lsp_with(IsLevel::L1, FAR, 10, true));
        let routes = announced_by(&mut isis, &mut rx).await;
        assert_eq!(route(&routes, FAR).unwrap().metric, 20, "used all the same");
        assert_eq!(advertised(&isis, IsLevel::L2, FAR), None);
        assert_eq!(advertised(&isis, IsLevel::L1, FAR), None);
    }

    /// Level 1, then level 2, then what another router leaked down; the metric only
    /// counts between equals.
    #[tokio::test]
    async fn the_level_of_a_route_comes_before_its_metric() {
        for (l1, l2, want) in [
            ((500, false), Some(1), 510),
            ((1, true), Some(500), 510),
            ((1, true), None, 11),
        ] {
            let (mut isis, mut rx) = linked_instance(IsLevel::L1L2);
            isis.dbs[0].install(lsp_with(IsLevel::L1, FAR, l1.0, l1.1));
            if let Some(metric) = l2 {
                isis.dbs[1].install(lsp_with(IsLevel::L2, FAR, metric, false));
            }
            let routes = announced_by(&mut isis, &mut rx).await;
            assert_eq!(route(&routes, FAR).unwrap().metric, want);
        }
    }

    /// The best path is over router 2, which has no usable address. What router 3
    /// leaked is no way out: its path can lead through us.
    #[tokio::test]
    async fn a_path_without_a_next_hop_is_not_replaced_by_a_worse_one() {
        for (level, worse) in [(IsLevel::L2, IsLevel::L1), (IsLevel::L1, IsLevel::L2)] {
            let (mut isis, mut rx) = linked_instance(IsLevel::L1L2);
            isis.cfg.leak_l2_to_l1 = true;
            let mut iface = linked_instance(IsLevel::L1L2).0.ifaces.remove(0);
            let nbr = iface.neighbors.drain().next().unwrap().1;
            iface.neighbors.insert(lan_router(3), nbr);
            iface.name = "isist-absent1".into();
            isis.ifaces.push(iface);
            isis.dbs[lidx(level)].install(lsp_with(level, FAR, 10, false));
            let mut leaked = lsp_with(worse, FAR, 1, worse == IsLevel::L1);
            leaked.lsp_id = LspId::new(lan_router(3), 0, 0);
            isis.dbs[lidx(worse)].install(leaked);
            let routes = announced_by(&mut isis, &mut rx).await;
            let used = &route(&routes, FAR).unwrap().nexthops[0];
            assert_eq!(used.iface.as_deref(), Some("isist-absent0"));

            let two = isis.ifaces[0].neighbors.get_mut(&lan_router(2)).unwrap();
            two.addrs.v4 = None;
            assert_eq!(route(&announced_by(&mut isis, &mut rx).await, FAR), None);
            assert_eq!(advertised(&isis, worse, FAR), None, "nor do we leak it");

            // Without router 2 the other path is the best.
            isis.dbs[lidx(level)].remove(&LspId::new(lan_router(2), 0, 0));
            let routes = announced_by(&mut isis, &mut rx).await;
            let used = &route(&routes, FAR).unwrap().nexthops[0];
            assert_eq!(used.iface.as_deref(), Some("isist-absent1"));
        }
    }

    /// Our own leaked copy must not hide the path that takes over.
    #[tokio::test]
    async fn the_other_level_takes_over_at_once() {
        let (mut isis, mut rx) = linked_instance(IsLevel::L1L2);
        isis.dbs[0].install(lsp_with(IsLevel::L1, FAR, 10, false));
        isis.dbs[1].install(lsp_with(IsLevel::L2, FAR, 300, false));
        let routes = announced_by(&mut isis, &mut rx).await;
        assert_eq!(route(&routes, FAR).unwrap().metric, 20);
        isis.dbs[0].remove(&LspId::new(lan_router(2), 0, 0));
        let routes = announced_by(&mut isis, &mut rx).await;
        assert_eq!(route(&routes, FAR).unwrap().metric, 310);
    }

    #[tokio::test]
    async fn a_level_1_router_follows_the_attached_bit() {
        let (mut isis, mut rx) = linked_instance(IsLevel::L1);
        isis.dbs[0].install(router_lsp(IsLevel::L1, 2, 0x49, true, &[1]));
        let routes = announced_by(&mut isis, &mut rx).await;
        for (default, gateway) in [("0.0.0.0/0", "10.0.0.2"), ("::/0", "fe80::2")] {
            let r = route(&routes, default).unwrap();
            assert_eq!(r.nexthops[0].gateway, Some(gateway.parse().unwrap()));
            assert_eq!(r.nexthops[0].iface.as_deref(), Some("isist-absent0"));
        }
        assert!(!attached_in_own_l1_lsp(&isis));
    }

    #[tokio::test]
    async fn a_router_with_a_working_level_2_does_not_follow_the_attached_bit() {
        // Router 2 sets the bit in both cases; we do if level 2 leads to another area.
        for (area, attached) in [(0x50, true), (0x49, false)] {
            let (mut isis, mut rx) = linked_instance(IsLevel::L1L2);
            isis.dbs[0].install(router_lsp(IsLevel::L1, 2, 0x49, true, &[1]));
            isis.dbs[1].install(router_lsp(IsLevel::L2, 2, 0x49, false, &[1, 3]));
            isis.dbs[1].install(router_lsp(IsLevel::L2, 3, area, false, &[2]));
            let routes = announced_by(&mut isis, &mut rx).await;
            assert!(routes.iter().all(|r| r.prefix.len() != 0));
            assert!(route(&routes, "192.168.3.0/24").is_some());
            assert_eq!(attached_in_own_l1_lsp(&isis), attached);

            // Level 2 is gone: now the bit counts, and ours is taken back. The
            // default route is not passed on as if it were a prefix of our area.
            for nbr in isis.ifaces[0].neighbors.values_mut() {
                nbr.adj[1] = None;
            }
            let routes = announced_by(&mut isis, &mut rx).await;
            assert!(route(&routes, "0.0.0.0/0").is_some());
            assert!(!attached_in_own_l1_lsp(&isis));
            assert!(isis.leaked_into_l2.keys().all(|p| p.len() != 0));
        }
    }

    #[tokio::test]
    async fn the_next_hop_is_the_hello_address_on_our_network() {
        let v4 = |list: &[&str]| {
            Tlv::Ipv4InterfaceAddresses(list.iter().map(|a| a.parse().unwrap()).collect())
        };
        let v6 = |list: &[&str]| {
            Tlv::Ipv6InterfaceAddresses(list.iter().map(|a| a.parse().unwrap()).collect())
        };
        let mut iface = dis_instance().ifaces.remove(0);
        iface.v4 = vec![Ipv4Addr::new(10, 0, 0, 1)];
        iface.networks = vec![
            "10.0.0.0/24".parse().unwrap(),
            "2001:db8::/64".parse().unwrap(),
        ];
        let got = |iface: &Iface, tlvs: &[Tlv]| {
            let a = iface.neighbor_addrs(tlvs);
            (
                a.v4.map(|a| a.to_string()).unwrap_or_default(),
                a.v6.map(|a| a.to_string()).unwrap_or_default(),
            )
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());

        // Several addresses: ours is no next hop, one of another network neither.
        let hello = [
            v4(&["172.16.0.2", "10.0.0.1", "10.0.0.2", "10.0.0.3"]),
            v6(&["2001:db8::2", "fe80::2"]),
        ];
        assert_eq!(got(&iface, &hello), pair("10.0.0.2", "fe80::2"));
        // A global IPv6 address is no next hop, on our network neither.
        let hello = [v6(&["2001:db8::2"])];
        assert_eq!(got(&iface, &hello), pair("", ""));
        assert_eq!(iface.neighbor_addrs(&hello).off_link, Some("IPv6"));
        // Nothing on our network: no next hop on a LAN. A point-to-point link is an
        // unnumbered one then.
        for (iface_type, via, off_link) in [
            (IfaceType::Broadcast, "", Some("IPv4")),
            (IfaceType::PointToPoint, "172.16.0.2", None),
        ] {
            iface.iface_type = iface_type;
            let hello = [v4(&["127.0.0.1", "172.16.0.2"]), v6(&["fe80::2"])];
            assert_eq!(got(&iface, &hello), pair(via, "fe80::2"));
            assert_eq!(iface.neighbor_addrs(&hello).off_link, off_link);
            assert_eq!(iface.neighbor_addrs(&hello).v4_onlink, off_link.is_none());
            let both = [v4(&["172.16.0.2", "10.0.0.2"])];
            assert_eq!(got(&iface, &both), pair("10.0.0.2", ""));
            assert!(!iface.neighbor_addrs(&both).v4_onlink);
            // A family that the neighbour does not have is nothing to warn about.
            assert_eq!(got(&iface, &[]), pair("", ""));
            assert_eq!(iface.neighbor_addrs(&[]).off_link, None);
            assert_eq!(iface.neighbor_addrs(&hello[1..]).off_link, None);
        }
        // An address with the neighbour's as its peer is a link to it.
        iface.peers = vec!["172.16.0.2".parse().unwrap()];
        assert_eq!(got(&iface, &[v4(&["172.16.0.2"])]), pair("172.16.0.2", ""));
        assert!(!iface.neighbor_addrs(&[v4(&["172.16.0.2"])]).v4_onlink);
    }

    /// RFC 5308 §3: link-local addresses in Hellos, the others in the LSP.
    #[tokio::test]
    async fn ipv6_addresses_go_where_they_belong() {
        let listed = |tlvs: &[Tlv]| -> Option<Vec<String>> {
            tlvs.iter().find_map(|t| match t {
                Tlv::Ipv6InterfaceAddresses(a) => Some(a.iter().map(|a| a.to_string()).collect()),
                _ => None,
            })
        };
        let mut isis = dis_instance();
        for (have, hello, lsp) in [
            (
                &["2001:db8::1", "fe80::1", "fd00::1"][..],
                Some(vec!["fe80::1".to_string()]),
                Some(vec!["2001:db8::1".to_string(), "fd00::1".to_string()]),
            ),
            (&["fe80::1"], Some(vec!["fe80::1".to_string()]), None),
            (
                &["2001:db8::1"],
                None,
                Some(vec!["2001:db8::1".to_string()]),
            ),
            (&[], None, None),
        ] {
            isis.ifaces[0].v6 = have.iter().map(|a| a.parse().unwrap()).collect();
            assert_eq!(listed(&isis.hello_tlvs(&isis.ifaces[0])), hello);
            isis.reoriginate(IsLevel::L2).await;
            let id = LspId::new(isis.cfg.system_id, 0, 0);
            assert_eq!(listed(&isis.dbs[1].get(&id).unwrap().tlvs), lsp);
        }
    }

    #[test]
    fn bfd_peers_at_the_next_hop_address() {
        let v6: Ipv6Addr = "fe80::2".parse().unwrap();
        let both = NbrAddrs {
            off_link: None,
            v4: Some(Ipv4Addr::new(10, 0, 0, 2)),
            v4_onlink: false,
            v6: Some(v6),
            v6_mutual: true,
        };
        assert_eq!(both.bfd(7), Some(("10.0.0.2".parse().unwrap(), 0)));
        let only_v6 = NbrAddrs { v4: None, ..both };
        assert_eq!(only_v6.bfd(7), Some((IpAddr::V6(v6), 7)));
        assert_eq!(NbrAddrs::default().bfd(7), None);
        // Unnumbered: IPv4 only if there is nothing else.
        let unnumbered = NbrAddrs {
            v4_onlink: true,
            ..both
        };
        assert_eq!(unnumbered.bfd(7), Some((IpAddr::V6(v6), 7)));
        let only_v4 = NbrAddrs {
            v6: None,
            ..unnumbered
        };
        assert_eq!(only_v4.bfd(7), Some(("10.0.0.2".parse().unwrap(), 0)));
    }

    /// If only one end of an unnumbered link has IPv6, both have to choose IPv4.
    #[tokio::test]
    async fn bfd_uses_the_same_family_at_both_ends_of_an_unnumbered_link() {
        let mut isis = linked_instance(IsLevel::L2).0;
        let mut session = |own: [&str; 2], other: [&str; 2]| {
            let mut hello = |[v4, v6]: [&str; 2]| {
                let iface = &mut isis.ifaces[0];
                iface.iface_type = IfaceType::PointToPoint;
                iface.networks.clear();
                iface.v4 = vec![v4.parse().unwrap()];
                iface.v6 = v6.split_whitespace().map(|a| a.parse().unwrap()).collect();
                isis.hello_tlvs(&isis.ifaces[0])
            };
            let heard = hello(other);
            hello(own);
            let addrs = isis.ifaces[0].neighbor_addrs(&heard);
            addrs.bfd(7).unwrap().0.is_ipv6()
        };
        for (a, b, over_v6) in [
            ("fe80::1", "fe80::2", true),
            ("fe80::1", "", false),
            ("fe80::1", "2001:db8::2", false),
            ("", "", false),
        ] {
            let (a, b) = (["10.255.0.1", a], ["10.255.0.2", b]);
            assert_eq!((session(a, b), session(b, a)), (over_v6, over_v6));
        }
    }

    /// Two unnumbered links to one router, which has the same IPv4 address on both, and
    /// here the same link-local one too: each link has its own session.
    #[tokio::test]
    async fn bfd_tells_parallel_unnumbered_links_apart() {
        let mut isis = linked_instance(IsLevel::L2).0;
        isis.ifaces
            .push(linked_instance(IsLevel::L2).0.ifaces.remove(0));
        let mut sessions = Vec::new();
        for (iface, ifindex) in isis.ifaces.iter_mut().zip(1..) {
            iface.ifindex = ifindex;
            let nbr = iface.neighbors.get_mut(&lan_router(2)).unwrap();
            nbr.addrs.v4_onlink = true;
            nbr.addrs.v6_mutual = true;
            sessions.push(nbr.addrs.bfd(ifindex).unwrap());
        }
        assert_ne!(sessions[0], sessions[1]);
        let (peer, scope) = sessions[1];
        isis.force_neighbor_down(crate::bfd_path::Target {
            peer,
            scope,
            table: wren_core::RT_TABLE_MAIN,
        })
        .await;
        let lost = isis.ifaces.iter().map(|i| i.neighbors.is_empty());
        assert_eq!(lost.collect::<Vec<_>>(), [false, true]);
    }

    /// Router `n` of a LAN, with the MAC address that ends in `n`.
    fn lan_router(n: u8) -> SystemId {
        SystemId::new([2, 0, 0, 0, 0, n])
    }

    /// [`hears_now`], long after the last change.
    async fn hears(isis: &mut Isis, level: IsLevel, n: u8, priority: u8, lan: Option<(u8, u8)>) {
        isis.ifaces[0].lan_settled = [Instant::now(); 2];
        isis.ifaces[0].hello_settled = [Instant::now(); 2];
        hears_now(isis, level, n, priority, lan).await;
    }

    /// Router `n` says Hello to router 1, at `level`, and names the LAN of `lan`.
    async fn hears_now(
        isis: &mut Isis,
        level: IsLevel,
        n: u8,
        priority: u8,
        lan: Option<(u8, u8)>,
    ) {
        let hello = LanHello {
            level,
            circuit_type: level,
            source_id: lan_router(n),
            holding_time: 30,
            priority,
            lan_id: lan.map_or((SystemId::ZERO, 0), |(n, pn)| (lan_router(n), pn)),
            tlvs: vec![
                Tlv::AreaAddresses(vec![isis.cfg.area.clone()]),
                Tlv::LanNeighbors(vec![isis.ifaces[0].snpa]),
            ],
        };
        isis.process_lan_hello(0, hello, lan_router(n).0, 1).await;
    }

    /// The LANs in the LSP of router 1, as (router, pseudonode).
    fn lans_in_our_lsp(isis: &Isis, level: IsLevel) -> Vec<(u8, u8)> {
        let id = LspId::new(isis.cfg.system_id, 0, 0);
        let Some(lsp) = isis.dbs[lidx(level)].get(&id) else {
            return Vec::new();
        };
        let reach = lsp.tlvs.iter().filter_map(|t| match t {
            Tlv::ExtendedIsReachability(r) => Some(r),
            _ => None,
        });
        reach
            .flatten()
            .map(|r| (r.neighbor_id[5], r.neighbor_id[6]))
            .collect()
    }

    fn has_our_pseudonode(isis: &Isis, level: IsLevel) -> bool {
        let id = LspId::new(isis.cfg.system_id, isis.ifaces[0].local_circuit_id, 0);
        isis.dbs[lidx(level)].contains(&id)
    }

    /// Router 1 of a LAN on which nobody has spoken yet.
    fn lan_instance(level: IsLevel) -> Isis {
        let mut isis = dis_instance();
        isis.cfg.level = level;
        isis.ifaces[0].is_dis = [false, false];
        isis
    }

    /// The runner decodes its LSP before it stores it, so a malformed LSP is not stored.
    #[tokio::test]
    async fn our_lsp_describes_more_than_one_tlv_holds() {
        let mut isis = dis_instance();
        let addrs: Vec<Ipv4Addr> = (1..=70).map(|i| [10, 1, 0, i].into()).collect();
        isis.ifaces[0].v4 = addrs.clone();
        let v4: Vec<Prefix> = (0..60)
            .map(|i| format!("10.9.{i}.0/24").parse().unwrap())
            .collect();
        let v6: Vec<Prefix> = (10..50)
            .map(|i| format!("2001:db8:{i}::/64").parse().unwrap())
            .collect();
        isis.ext_v4 = v4.iter().map(|p| (*p, 10)).collect();
        isis.ext_v6 = v6.iter().map(|p| (*p, 10)).collect();
        isis.reoriginate(IsLevel::L2).await;

        let id = LspId::new(isis.cfg.system_id, 0, 0);
        let lsp = isis.dbs[1].get(&id).expect("our LSP is stored");
        let (mut got_addrs, mut got_v4, mut got_v6) = (vec![], vec![], vec![]);
        for t in &lsp.tlvs {
            match t {
                Tlv::Ipv4InterfaceAddresses(a) => got_addrs.extend(a.iter().copied()),
                Tlv::ExtendedIpReachability(r) => got_v4.extend(r.iter().map(|r| r.prefix)),
                Tlv::Ipv6Reachability(r) => got_v6.extend(r.iter().map(|r| r.prefix)),
                _ => {}
            }
        }
        assert_eq!(got_addrs, addrs);
        assert_eq!(
            got_v4,
            v4.iter().map(|p| as_v4(p.addr())).collect::<Vec<_>>()
        );
        assert_eq!(
            got_v6,
            v6.iter().map(|p| as_v6(p.addr())).collect::<Vec<_>>()
        );
    }

    /// The fragments of our own LSP among these PDUs.
    fn own_lsps(pdus: Vec<PduBody>) -> Vec<Lsp> {
        let own = |pdu| match pdu {
            PduBody::Lsp(lsp) if lsp.lsp_id.pseudonode == 0 => Some(lsp),
            _ => None,
        };
        pdus.into_iter().filter_map(own).collect()
    }

    /// Redistribute `n` IPv4 networks, and originate our LSP for that.
    async fn redistributes(isis: &mut Isis, n: u32) {
        let net = |i: u32| Prefix::new(Ipv4Addr::from(0x0b00_0000 + i * 256).into(), 24);
        isis.ext_v4 = (0..n).map(|i| (net(i).unwrap(), 10)).collect();
        isis.reoriginate(IsLevel::L2).await;
    }

    /// The sequence numbers of the fragments of our level-2 LSP, and how many prefixes are
    /// in them.
    fn our_fragments(isis: &Isis) -> (BTreeMap<u8, u32>, usize) {
        let (mut seqs, mut prefixes) = (BTreeMap::new(), 0);
        let me = (isis.cfg.system_id, 0);
        for lsp in isis.dbs[1].iter() {
            if (lsp.lsp_id.system_id, lsp.lsp_id.pseudonode) != me {
                continue;
            }
            let bytes = Pdu {
                max_area_addresses: 0,
                body: PduBody::Lsp(lsp.clone()),
            }
            .encode();
            assert!(bytes.len() <= LSP_MAX_LEN, "{} bytes", bytes.len());
            assert!(verify_pdu_auth(isis.cfg.auth.as_ref(), &bytes));
            seqs.insert(lsp.lsp_id.fragment, lsp.sequence_number);
            for t in &lsp.tlvs {
                if let Tlv::ExtendedIpReachability(r) = t {
                    prefixes += r.len();
                }
            }
        }
        (seqs, prefixes)
    }

    #[tokio::test]
    async fn our_lsp_grows_and_shrinks_by_fragments() {
        let (key, key_id) = (b"key".to_vec(), 1);
        let hmac = IsisAuth::HmacSha256 { key, key_id };
        for auth in [
            None,
            Some(IsisAuth::Cleartext(b"password".to_vec())),
            Some(hmac),
        ] {
            let mut isis = dis_instance();
            isis.cfg.auth = auth;
            redistributes(&mut isis, 1000).await;
            let (full, prefixes) = our_fragments(&isis);
            assert_eq!(prefixes, 1000);
            assert_eq!(full, (0..6).map(|n| (n, 1)).collect());

            // Without a change, nothing is originated.
            isis.reoriginate(IsLevel::L2).await;
            assert_eq!(our_fragments(&isis), (full.clone(), 1000));

            // One prefix less is one new instance.
            redistributes(&mut isis, 999).await;
            let (seqs, prefixes) = our_fragments(&isis);
            assert_eq!(prefixes, 999);
            assert_eq!(
                seqs,
                (0..6).map(|n| (n, if n == 5 { 2 } else { 1 })).collect()
            );

            // The fragments that are empty are purged.
            sent(&isis);
            redistributes(&mut isis, 200).await;
            let (seqs, prefixes) = our_fragments(&isis);
            assert_eq!((prefixes, seqs.len()), (200, 2));
            let mut purged = own_lsps(sent(&isis));
            purged.retain(|lsp| lsp.remaining_lifetime == 0);
            let numbers: Vec<u8> = purged.iter().map(|lsp| lsp.lsp_id.fragment).collect();
            assert_eq!(numbers, [2, 3, 4, 5]);
            let is_auth = |t: &Tlv| matches!(t, Tlv::Authentication { .. });
            assert!(purged.iter().all(|lsp| lsp.tlvs.iter().all(is_auth)));

            // The next instance beats the purge.
            redistributes(&mut isis, 1000).await;
            let (seqs, prefixes) = our_fragments(&isis);
            assert_eq!((prefixes, seqs[&2], seqs[&5]), (1000, 2, 3));
        }
    }

    #[tokio::test]
    async fn fragments_from_before_a_restart_are_replaced_or_purged() {
        let mut old = dis_instance();
        redistributes(&mut old, 1000).await;
        let copy = |n: u8, seq: u32| {
            let id = LspId::new(old.cfg.system_id, 0, n);
            let mut lsp = old.dbs[1].get(&id).unwrap().clone();
            lsp.sequence_number = seq;
            lsp
        };
        let mut isis = dis_instance();
        redistributes(&mut isis, 300).await;
        assert_eq!(our_fragments(&isis).0, BTreeMap::from([(0, 1), (1, 1)]));

        // One that we still have.
        isis.process_lsp(0, copy(1, 40), &[]).await;
        assert_eq!(
            our_fragments(&isis),
            (BTreeMap::from([(0, 1), (1, 41)]), 300)
        );
        // One that we do not have any more: it does not get into our database.
        sent(&isis);
        isis.process_lsp(0, copy(4, 50), &[]).await;
        let [purge] = &own_lsps(sent(&isis))[..] else {
            panic!("no purge");
        };
        assert_eq!(purge.lsp_id, copy(4, 50).lsp_id);
        assert_eq!((purge.remaining_lifetime, purge.sequence_number), (0, 50));
        assert_eq!(
            our_fragments(&isis),
            (BTreeMap::from([(0, 1), (1, 41)]), 300)
        );
        assert_eq!(isis.own[1].fragments[&4].seq, 50);
        // Our purge coming back needs no other.
        let mut purge = copy(4, 50);
        purge.remaining_lifetime = 0;
        isis.process_lsp(0, purge, &[]).await;
        assert!(!isis.own[1].fragments[&4].is_disputed);
        // If the fragment is needed again, it beats the purge.
        redistributes(&mut isis, 1000).await;
        assert_eq!(our_fragments(&isis).0[&4], 51);
    }

    /// Pass what each of two routers sends to the other until both are quiet. Returns
    /// how many LSPs that were.
    async fn talk(a: &mut Isis, b: &mut Isis) -> usize {
        let mut count = 0;
        loop {
            let before = count;
            for swap in [false, true] {
                let (from, to) = if swap { (&*b, &mut *a) } else { (&*a, &mut *b) };
                for pdu in sent(from) {
                    if let PduBody::Lsp(lsp) = pdu {
                        count += 1;
                        to.process_lsp(0, lsp, &[]).await;
                    }
                }
            }
            assert!(count < 1000, "they answer each other without a pause");
            if count == before {
                return count;
            }
        }
    }

    #[tokio::test]
    async fn two_routers_with_our_system_id_do_not_answer_each_other_without_a_pause() {
        // Each is the DIS of a LAN, and their LANs have other routers.
        let (mut a, mut b) = (lan_instance(IsLevel::L2), lan_instance(IsLevel::L2));
        hears(&mut a, IsLevel::L2, 2, 0, None).await;
        hears(&mut b, IsLevel::L2, 3, 0, None).await;
        assert!(has_our_pseudonode(&a, IsLevel::L2) && has_our_pseudonode(&b, IsLevel::L2));
        redistributes(&mut a, 1000).await;
        redistributes(&mut b, 0).await;
        talk(&mut a, &mut b).await;
        assert!(a.own[1].warned.is_some() || b.own[1].warned.is_some());

        // An answer that waits goes out when a second has passed.
        let waits = |isis: &Isis| {
            let mut fragments = isis.own[1].fragments.values();
            (
                fragments.any(|f| f.is_disputed),
                isis.ifaces[0].pn_disputed[1],
            )
        };
        assert!(waits(&a).0 || waits(&b).0);
        assert!(waits(&a).1 || waits(&b).1);
        for isis in [&mut a, &mut b] {
            long_after(isis);
            isis.housekeeping(1).await;
            assert_eq!(waits(isis), (false, false));
        }
        assert!(talk(&mut a, &mut b).await > 0);
    }

    #[tokio::test]
    async fn a_forged_pseudonode_lsp_with_the_largest_number_does_no_harm() {
        let mut isis = dis_instance();
        isis.reoriginate_pseudonode(0, IsLevel::L2).await;
        let id = LspId::new(isis.cfg.system_id, 1, 0);
        let ours = isis.dbs[1].get(&id).unwrap().clone();
        isis.process_lsp(0, pre_restart(&ours, u32::MAX, 7), &[])
            .await;
        assert!(isis.own[1].warned.is_some());
        let now = isis.dbs[1].get(&id).unwrap();
        assert_eq!((now.sequence_number, &now.tlvs), (u32::MAX, &ours.tlvs));
        isis.reoriginate_pseudonode(0, IsLevel::L2).await;
        assert_eq!(isis.ifaces[0].pn_seq[1], u32::MAX);
    }

    #[tokio::test]
    async fn neighbours_that_come_up_get_our_lsp_once_per_second() {
        let mut isis = lan_instance(IsLevel::L2);
        redistributes(&mut isis, 1000).await;
        // Fragment 3 does not change when a neighbour comes up.
        let copies = |isis: &Isis| {
            let sent = own_lsps(sent(isis));
            sent.iter().filter(|lsp| lsp.lsp_id.fragment == 3).count()
        };
        assert_eq!(copies(&isis), 1);
        hears(&mut isis, IsLevel::L2, 2, 0, None).await;
        assert_eq!(copies(&isis), 1);
        // The next one waits, and is not forgotten.
        hears(&mut isis, IsLevel::L2, 3, 0, None).await;
        isis.housekeeping(1).await;
        assert_eq!(copies(&isis), 0);
        isis.ifaces[0].own_lsp_settled[1] = Instant::now();
        isis.housekeeping(1).await;
        isis.housekeeping(1).await;
        assert_eq!(copies(&isis), 1);
    }

    #[tokio::test]
    async fn only_fragment_zero_has_the_attached_bit() {
        let mut isis = dis_instance();
        isis.cfg.level = IsLevel::L1L2;
        isis.attached = true;
        redistributes(&mut isis, 1000).await;
        isis.reoriginate(IsLevel::L1).await;
        let attached = isis.dbs[0].iter().map(|l| (l.lsp_id.fragment, l.attached));
        let expected = (0..6).map(|n| (n, u8::from(n == 0)));
        assert_eq!(attached.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn every_fragment_is_refreshed() {
        let mut isis = dis_instance();
        redistributes(&mut isis, 1000).await;
        // Fragment 3 is younger than the others.
        for _ in 0..(LSP_LIFETIME - LSP_REFRESH_BELOW) {
            isis.dbs[1].age(1);
        }
        isis.originate_fragment(IsLevel::L2, 3).await;
        isis.housekeeping(1).await;
        assert_eq!(
            our_fragments(&isis),
            ((0..6).map(|n| (n, 2)).collect(), 1000)
        );
        for lsp in isis.dbs[1].iter() {
            assert!(lsp.remaining_lifetime >= LSP_LIFETIME - 1);
        }
    }

    #[tokio::test]
    async fn redistributed_routes_that_come_together_go_out_together() {
        let mut isis = dis_instance();
        isis.reoriginate(IsLevel::L2).await;
        let announced = |isis: &Isis| -> usize {
            let ours = isis.dbs[1].iter().filter(|l| l.lsp_id.pseudonode == 0);
            ours.flat_map(|l| &l.tlvs)
                .map(|t| match t {
                    Tlv::ExtendedIpReachability(r) => r.len(),
                    _ => 0,
                })
                .sum()
        };
        let nets: Vec<Prefix> = (0..100u32)
            .map(|i| Prefix::new(Ipv4Addr::from(0x0b00_0000 + i * 256).into(), 24).unwrap())
            .collect();
        for net in &nets {
            let route = Route::new(*net, Protocol::Static, vec![], 0);
            isis.apply_redistribution(Redistribution::Announce(route))
                .await;
        }
        // The first goes out at once, and the others when a second has passed.
        assert_eq!(announced(&isis), 1);
        isis.housekeeping(1).await;
        assert_eq!(announced(&isis), 1);
        isis.redist_settled = Instant::now();
        isis.housekeeping(1).await;
        assert_eq!(announced(&isis), 100);

        for net in &nets {
            isis.apply_redistribution(Redistribution::Withdraw(*net))
                .await;
        }
        isis.redist_settled = Instant::now();
        isis.housekeeping(1).await;
        assert_eq!(announced(&isis), 0);
    }

    #[tokio::test]
    async fn a_lan_can_have_more_routers_than_one_tlv_holds() {
        let mut isis = lan_instance(IsLevel::L2);
        for n in 2..=60 {
            hears(&mut isis, IsLevel::L2, n, 0, None).await;
        }
        assert!(isis.ifaces[0].is_dis[1]);
        isis.reoriginate_pseudonode(0, IsLevel::L2).await;
        // The stored LSP lists all routers. Otherwise every DIS election would originate
        // it again.
        assert!(has_our_pseudonode(&isis, IsLevel::L2));
        assert!(!isis.pseudonode_outdated(0, 1));

        // Each router finds its own address in our Hello.
        let hello = isis.lan_hello(&isis.ifaces[0], IsLevel::L2);
        let PduBody::LanHello(h) = Pdu::decode(&hello).expect("a valid Hello").body else {
            panic!("not a LAN Hello");
        };
        let mut heard = lan_neighbors(&h.tlvs);
        heard.sort_unstable();
        assert_eq!(heard, (2..=60).map(|n| lan_router(n).0).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_lan_hello_fits_in_a_packet_and_lists_those_that_are_up() {
        let mut isis = lan_instance(IsLevel::L2);
        hears(&mut isis, IsLevel::L2, 250, 0, None).await;
        // More routers that have not listed us.
        for n in 0..MAX_NEIGHBORS_PER_IFACE as u16 {
            let [a, b] = n.to_be_bytes();
            let sys = SystemId([1, 0, 0, 0, a, b]);
            let mut nbr = Nbr::new(sys.0, 30);
            nbr.adj[1] = Some(Adjacency::new(sys, IsLevel::L2));
            isis.ifaces[0].neighbors.insert(sys, nbr);
        }
        let hello = isis.lan_hello(&isis.ifaces[0], IsLevel::L2);
        assert!(hello.len() <= 1492, "{} bytes", hello.len());
        let PduBody::LanHello(h) = Pdu::decode(&hello).expect("a valid Hello").body else {
            panic!("not a LAN Hello");
        };
        assert!(lan_neighbors(&h.tlvs).contains(&lan_router(250).0));
    }

    /// The holding time of router `n` runs out.
    async fn dies(isis: &mut Isis, n: u8) {
        let nbr = isis.ifaces[0].neighbors.get_mut(&lan_router(n)).unwrap();
        nbr.holding = 0;
        isis.housekeeping(1).await;
    }

    #[tokio::test]
    async fn our_lsp_follows_the_lan_id_the_dis_announces() {
        let level = IsLevel::L2;
        let mut isis = lan_instance(level);
        // Up, but not elected in its own eyes yet: no LAN to point at.
        hears(&mut isis, level, 2, 64, None).await;
        assert!(isis.ifaces[0].neighbors[&lan_router(2)].up(1));
        assert_eq!(lans_in_our_lsp(&isis, level), []);
        // It names the LAN, and names it anew after a restart.
        for pn in [5, 6] {
            hears(&mut isis, level, 2, 64, Some((2, pn))).await;
            assert_eq!(lans_in_our_lsp(&isis, level), [(2, pn)]);
        }
        // It lowers its priority: we are the DIS and our LSP says so. The old LAN goes
        // when it names ours.
        hears(&mut isis, level, 2, 1, Some((2, 6))).await;
        assert!(isis.ifaces[0].is_dis[1]);
        assert_eq!(lans_in_our_lsp(&isis, level), [(1, 1), (2, 6)]);
        hears(&mut isis, level, 2, 1, Some((1, 1))).await;
        assert_eq!(lans_in_our_lsp(&isis, level), [(1, 1)]);
    }

    /// Three routers; 3 is the DIS and dies. 2 follows it, or we do.
    #[tokio::test]
    async fn the_lan_stays_in_our_lsp_when_the_dis_dies() {
        for level in [IsLevel::L1, IsLevel::L2] {
            let mut isis = lan_instance(level);
            hears(&mut isis, level, 3, 100, Some((3, 7))).await;
            hears(&mut isis, level, 2, 90, Some((3, 7))).await;
            dies(&mut isis, 3).await;
            assert_eq!(lans_in_our_lsp(&isis, level), [(3, 7)], "2 has no LAN yet");
            hears(&mut isis, level, 2, 90, Some((2, 4))).await;
            assert_eq!(
                lans_in_our_lsp(&isis, level),
                [(2, 4)],
                "2 has moved before us"
            );

            let mut isis = lan_instance(level);
            hears(&mut isis, level, 3, 100, Some((3, 7))).await;
            hears(&mut isis, level, 2, 10, Some((3, 7))).await;
            dies(&mut isis, 3).await;
            assert!(has_our_pseudonode(&isis, level));
            assert_eq!(lans_in_our_lsp(&isis, level), [(1, 1), (3, 7)]);
            hears(&mut isis, level, 2, 10, Some((1, 1))).await;
            assert_eq!(lans_in_our_lsp(&isis, level), [(1, 1)]);
        }
    }

    /// We are the DIS and a better one comes: ours serves until all have moved.
    #[tokio::test]
    async fn our_pseudonode_stays_until_no_neighbour_uses_it() {
        for level in [IsLevel::L1, IsLevel::L2] {
            let li = lidx(level);
            let mut isis = lan_instance(level);
            hears(&mut isis, level, 2, 10, Some((1, 1))).await;
            assert!(isis.ifaces[0].is_dis[li]);
            hears(&mut isis, level, 3, 100, None).await;
            assert!(isis.ifaces[0].is_dis[li], "3 has no LAN yet");
            hears(&mut isis, level, 3, 100, Some((3, 7))).await;
            assert!(!isis.ifaces[0].is_dis[li]);
            assert_eq!(lans_in_our_lsp(&isis, level), [(3, 7), (1, 1)]);
            assert!(has_our_pseudonode(&isis, level), "2 still uses it");
            let seq = isis.ifaces[0].pn_seq[li];
            hears(&mut isis, level, 2, 10, Some((3, 7))).await;
            assert_eq!(lans_in_our_lsp(&isis, level), [(3, 7)]);
            assert!(!has_our_pseudonode(&isis, level));
            assert_eq!(isis.ifaces[0].pn_seq[li], seq + 1, "the purge took one");
        }
    }

    /// One Hello and one LSP a second at most, however often a neighbour changes its
    /// mind, and the last word counts.
    #[tokio::test]
    async fn a_neighbour_that_keeps_changing_the_lan_id_is_not_followed_at_once() {
        let level = IsLevel::L2;
        let mut isis = lan_instance(level);
        isis.cfg.hello_interval = 10;
        hears(&mut isis, level, 3, 100, Some((3, 1))).await;
        hears(&mut isis, level, 3, 100, Some((3, 2))).await;
        isis.send_due_hellos(Instant::now()).await;
        let seq = isis.own[1].fragments[&0].seq;
        for pn in 3..=99 {
            hears_now(&mut isis, level, 3, 100, Some((3, pn))).await;
            isis.send_due_hellos(Instant::now()).await;
        }
        assert_eq!(isis.own[1].fragments[&0].seq, seq);
        assert!(!isis.ifaces[0].lans(1).any(|(_, pn)| pn == 99));
        isis.housekeeping(1).await;
        assert_eq!(isis.own[1].fragments[&0].seq, seq, "not yet");
        isis.ifaces[0].lan_settled[1] = Instant::now();
        isis.housekeeping(1).await;
        assert_eq!(lans_in_our_lsp(&isis, level), [(3, 99)]);
        // The Hello with it waits for its time too, and is not forgotten.
        assert!(isis.ifaces[0].hello_changed[1]);
        let at = isis.ifaces[0].hello_settled[1];
        assert!(at > Instant::now() && isis.next_hello() <= at);
        isis.send_due_hellos(at).await;
        assert!(!isis.ifaces[0].hello_changed[1]);
        assert!(isis.ifaces[0].hello_settled[1] > at);

        // We are the DIS, and one that is not changes the LAN ID.
        let mut isis = lan_instance(level);
        hears(&mut isis, level, 2, 10, Some((1, 1))).await;
        let seq = isis.ifaces[0].pn_seq[1];
        for pn in 1..=99 {
            hears_now(&mut isis, level, 2, 10, Some((2, pn))).await;
        }
        assert_eq!(isis.ifaces[0].pn_seq[1], seq);
    }

    /// The Hello that lists a neighbour for the first time names the LAN already.
    #[tokio::test]
    async fn hellos_name_our_lan_before_the_election() {
        let level = IsLevel::L2;
        let mut isis = lan_instance(level);
        let named = |isis: &Isis| {
            let hello = isis.lan_hello(&isis.ifaces[0], level);
            let Ok(Pdu {
                body: PduBody::LanHello(hello),
                ..
            }) = Pdu::decode(&hello)
            else {
                panic!("no LAN Hello");
            };
            hello.lan_id
        };
        assert_eq!(isis.ifaces[0].dis[1], None);
        let ours = (lan_router(1), isis.ifaces[0].local_circuit_id);
        assert_ne!(ours.1, 0);
        assert_eq!(named(&isis), ours);
        hears(&mut isis, level, 2, 200, Some((2, 4))).await;
        assert_eq!(named(&isis), (lan_router(2), 4));
    }

    /// The DIS dies, and the next one never names the LAN.
    #[tokio::test]
    async fn the_lan_of_a_dead_dis_ends_without_a_successor() {
        let level = IsLevel::L2;
        let mut isis = lan_instance(level);
        hears(&mut isis, level, 2, 200, Some((2, 4))).await;
        hears(&mut isis, level, 3, 100, None).await;
        assert!(isis.ifaces[0].lan_ends[1].is_none());
        dies(&mut isis, 2).await;
        assert_eq!(lans_in_our_lsp(&isis, level), [(2, 4)]);
        let ends = isis.ifaces[0].lan_ends[1].unwrap();
        // Its Hellos do not put that off.
        hears(&mut isis, level, 3, 101, None).await;
        assert_eq!(isis.ifaces[0].lan_ends[1], Some(ends));
        isis.ifaces[0].lan_ends[1] = Some(Instant::now());
        isis.housekeeping(1).await;
        assert_eq!(lans_in_our_lsp(&isis, level), []);
        hears(&mut isis, level, 3, 101, Some((3, 7))).await;
        assert_eq!(lans_in_our_lsp(&isis, level), [(3, 7)]);

        // If the LAN is ours, it goes on: we are still there.
        let mut isis = lan_instance(level);
        hears(&mut isis, level, 2, 10, Some((1, 1))).await;
        hears(&mut isis, level, 3, 100, None).await;
        assert!(isis.ifaces[0].is_dis[1] && isis.ifaces[0].lan_ends[1].is_none());
    }

    /// A neighbour that never names the new LAN does not keep the old one for ever.
    #[tokio::test]
    async fn an_old_lan_has_an_end() {
        let level = IsLevel::L2;
        let mut isis = lan_instance(level);
        hears(&mut isis, level, 2, 10, Some((1, 1))).await;
        hears(&mut isis, level, 3, 100, Some((3, 7))).await;
        isis.ifaces[0].old_lan[1].as_mut().unwrap().until = Instant::now();
        isis.housekeeping(1).await;
        assert_eq!(lans_in_our_lsp(&isis, level), [(3, 7)]);
        assert!(!has_our_pseudonode(&isis, level));
        // Without any neighbour there is no LAN.
        dies(&mut isis, 2).await;
        dies(&mut isis, 3).await;
        assert_eq!(lans_in_our_lsp(&isis, level), []);
    }

    #[tokio::test]
    async fn hellos_go_out_on_time_and_after_a_change() {
        let level = IsLevel::L2;
        let mut isis = lan_instance(level);
        isis.cfg.hello_interval = 10;
        assert!(!isis.ifaces[0].hello_changed[1]);
        // A new neighbour waits to be listed; the next regular Hello stays where it is.
        hears(&mut isis, level, 3, 100, None).await;
        assert!(isis.ifaces[0].hello_changed[1]);
        let regular = isis.ifaces[0].next_hello[1];
        isis.send_due_hellos(Instant::now()).await;
        assert!(!isis.ifaces[0].hello_changed[1]);
        assert_eq!(isis.ifaces[0].next_hello[1], regular);
        // The same Hello again changes nothing.
        hears(&mut isis, level, 3, 100, None).await;
        assert!(!isis.ifaces[0].hello_changed[1]);
        // The next interval is that of a DIS as soon as we are one, and back.
        for (priority, secs, holding) in [(1, 3, 9), (100, 10, 30)] {
            hears(&mut isis, level, 3, priority, Some((3, 7))).await;
            let now = Instant::now();
            assert!(isis.next_hello() <= now);
            isis.send_due_hellos(now).await;
            assert_eq!(isis.next_hello(), now + Duration::from_secs(secs));
            assert_eq!(isis.holding_time(isis.ifaces[0].is_dis[1]), holding);
        }
    }

    /// An LSP of ours that a neighbour still holds from before a restart.
    fn pre_restart(ours: &Lsp, seq: u32, checksum: u16) -> Lsp {
        let mut old = ours.clone();
        old.sequence_number = seq;
        old.checksum = checksum;
        old.tlvs = vec![];
        old
    }

    /// Long after the last answer to a copy of our LSP.
    fn long_after(isis: &mut Isis) {
        for fragment in isis.own[1].fragments.values_mut() {
            fragment.settled = None;
        }
        isis.ifaces[0].pn_settled = [None, None];
    }

    #[tokio::test]
    async fn pre_restart_copies_of_our_lsps_are_outrun() {
        for pseudonode in [0, 1] {
            let mut isis = dis_instance();
            isis.reoriginate(IsLevel::L2).await;
            isis.reoriginate_pseudonode(0, IsLevel::L2).await;
            let id = LspId::new(isis.cfg.system_id, pseudonode, 0);
            let ours = isis.dbs[1].get(&id).unwrap().clone();
            assert_eq!(ours.sequence_number, 1);

            // Our own copy coming back changes nothing.
            isis.process_lsp(0, ours.clone(), &[]).await;
            assert_eq!(isis.dbs[1].get(&id), Some(&ours));

            // At our sequence number, whichever checksum is larger.
            for (seq, flip) in [(1, 0x0001), (2, 0x8000)] {
                let old = pre_restart(&ours, seq, ours.checksum ^ flip);
                long_after(&mut isis);
                isis.process_lsp(0, old, &[]).await;
                let now = isis.dbs[1].get(&id).unwrap();
                assert_eq!(now.sequence_number, seq + 1, "pseudonode {pseudonode}");
                assert_eq!(now.tlvs, ours.tlvs);
            }

            // Above it, and a purge at it.
            long_after(&mut isis);
            isis.process_lsp(0, pre_restart(&ours, 40, 7), &[]).await;
            assert_eq!(isis.dbs[1].get(&id).unwrap().sequence_number, 41);
            let mut purge = pre_restart(&ours, 41, 0);
            purge.remaining_lifetime = 0;
            long_after(&mut isis);
            isis.process_lsp(0, purge, &[]).await;
            let now = isis.dbs[1].get(&id).unwrap();
            assert_eq!(now.sequence_number, 42);
            assert_ne!(now.remaining_lifetime, 0);
            assert_eq!(now.tlvs, ours.tlvs);
        }
    }

    /// What went out of the first interface since the last call.
    fn sent(isis: &Isis) -> Vec<PduBody> {
        let pdus = mem::take(&mut *isis.ifaces[0].sock.sent.lock().unwrap());
        let decode = |pdu: Vec<u8>| Pdu::decode(&pdu).expect("a valid PDU").body;
        pdus.into_iter().map(decode).collect()
    }

    #[tokio::test]
    async fn a_purge_of_an_unknown_lsp_is_not_stored() {
        let mut isis = dis_instance();
        isis.reoriginate(IsLevel::L2).await;
        let mut lsp = isis.dbs[1].iter().next().unwrap().clone();
        lsp.lsp_id = LspId::new(SystemId([9; 6]), 0, 3);
        let mut purge = lsp.clone();
        purge.remaining_lifetime = 0;
        purge.sequence_number += 1;

        sent(&isis);
        isis.process_lsp(0, purge.clone(), &[]).await;
        assert!(!isis.dbs[1].contains(&lsp.lsp_id));
        assert!(sent(&isis).is_empty());
        isis.ifaces[0].iface_type = IfaceType::PointToPoint;
        isis.process_lsp(0, purge.clone(), &[]).await;
        assert!(!isis.dbs[1].contains(&lsp.lsp_id));
        let [PduBody::Psnp(ack)] = &sent(&isis)[..] else {
            panic!("no acknowledgement");
        };
        let entry = lsp_entries(&ack.tlvs)[0];
        assert_eq!(entry.lsp_id, purge.lsp_id);
        assert_eq!(entry.sequence_number, purge.sequence_number);
        assert_eq!(
            (entry.remaining_lifetime, entry.checksum),
            (0, purge.checksum)
        );
        isis.process_lsp(0, lsp.clone(), &[]).await;
        isis.process_lsp(0, purge.clone(), &[]).await;
        assert_eq!(isis.dbs[1].get(&lsp.lsp_id), Some(&purge));
        for _ in 0..=60 {
            isis.housekeeping(1).await;
        }
        assert!(!isis.dbs[1].contains(&lsp.lsp_id));
    }

    /// What one call of a scripted receive source returns.
    type RecvFuture =
        std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<(Vec<u8>, [u8; 6])>> + Send>>;

    /// A receive source that yields `script` in order and then never returns.
    fn scripted(script: Vec<io::Result<(Vec<u8>, [u8; 6])>>) -> impl FnMut() -> RecvFuture {
        let mut script = script.into_iter();
        move || match script.next() {
            Some(r) => Box::pin(async move { r }),
            None => Box::pin(std::future::pending()),
        }
    }

    #[tokio::test]
    async fn the_receiver_survives_a_link_going_down_and_ends_with_its_runner() {
        let (tx, mut rx) = mpsc::channel(4);
        let down = || Err(io::Error::from_raw_os_error(libc::ENETDOWN));
        let task = tokio::spawn(receive_loop(
            3,
            scripted(vec![down(), down(), Ok((vec![1, 2], [9; 6]))]),
            tx,
        ));
        let frame = rx.recv().await.expect("the frame after the link came back");
        assert_eq!((frame.idx, frame.data, frame.src), (3, vec![1, 2], [9; 6]));
        // The source now stays quiet; dropping the runner's end must still end
        // the receiver, and with it the socket it holds.
        drop(rx);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("the receiver ends with its runner")
            .unwrap();
    }

    #[tokio::test]
    async fn any_number_of_link_flaps_never_makes_the_receiver_give_up() {
        let (tx, mut rx) = mpsc::channel(4);
        let mut script: Vec<_> = (0..MAX_CONSECUTIVE_RECV_ERRORS * 3)
            .map(|_| Err(io::Error::from_raw_os_error(libc::ENETDOWN)))
            .collect();
        // Interleaved with other transient errors, short of the cap each time.
        script.insert(10, Err(io::Error::from_raw_os_error(libc::ENOBUFS)));
        script.push(Ok((vec![7], [1; 6])));
        tokio::spawn(receive_loop(0, scripted(script), tx));
        let frame = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("still receiving")
            .expect("a frame");
        assert_eq!(frame.data, vec![7]);
    }

    #[tokio::test]
    async fn a_receiver_gives_up_after_persistent_errors_instead_of_spinning() {
        let (tx, _rx) = mpsc::channel(4);
        let script = (0..MAX_CONSECUTIVE_RECV_ERRORS + 50)
            .map(|_| Err(io::Error::from_raw_os_error(libc::ENOBUFS)))
            .collect();
        let task = tokio::spawn(receive_loop(0, scripted(script), tx));
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("the receiver gives up")
            .unwrap();
        // An unusable socket ends it at once.
        let (tx, _rx) = mpsc::channel(4);
        let bad = vec![Err(io::Error::from_raw_os_error(libc::EBADF))];
        tokio::time::timeout(Duration::from_secs(1), receive_loop(0, scripted(bad), tx))
            .await
            .expect("EBADF ends the receiver");
    }

    #[test]
    fn a_link_going_down_does_not_end_the_receiver() {
        let err = |n| io::Error::from_raw_os_error(n);
        assert!(receive_error_is_transient(&err(libc::ENETDOWN)));
        assert!(receive_error_is_transient(&err(libc::EINTR)));
        assert!(!receive_error_is_transient(&err(libc::EBADF)));
        assert!(!receive_error_is_transient(&io::Error::other("closed")));
    }

    fn lsp_entry(sys: u8) -> LspEntry {
        LspEntry {
            remaining_lifetime: 1000,
            lsp_id: LspId::new(SystemId::new([sys, sys, sys, sys, sys, sys]), 0, 0),
            sequence_number: 1,
            checksum: 0,
        }
    }

    /// Decode a CSNP or PSNP and return its LSP entries.
    fn received_entries(pdu: &[u8]) -> Vec<LspEntry> {
        match Pdu::decode(pdu).expect("the neighbour can decode it").body {
            PduBody::Csnp(c) => lsp_entries(&c.tlvs),
            PduBody::Psnp(p) => lsp_entries(&p.tlvs),
            _ => panic!("not an SNP"),
        }
    }

    #[tokio::test]
    async fn a_neighbour_reads_every_entry_of_a_csnp_and_a_psnp() {
        // The limits are 15 entries in a TLV and 64 in a CSNP.
        for n in [1u8, 15, 16, 64, 65, 200] {
            let mut isis = dis_instance();
            for sys in 1..=n {
                isis.dbs[1].install(Lsp {
                    level: IsLevel::L2,
                    remaining_lifetime: 1000,
                    lsp_id: lsp_entry(sys).lsp_id,
                    sequence_number: 1,
                    checksum: 0,
                    partition: false,
                    attached: 0,
                    overload: false,
                    is_type: IsLevel::L2,
                    tlvs: vec![],
                });
            }
            let summary = isis.dbs[1].summary();
            assert_eq!(summary.len(), usize::from(n));

            let csnps = isis.build_csnps(IsLevel::L2, 1);
            assert_eq!(csnps.len(), summary.len().div_ceil(MAX_CSNP_LSP_ENTRIES));
            let read: Vec<LspEntry> = csnps.iter().flat_map(|c| received_entries(c)).collect();
            assert_eq!(read, summary, "CSNPs for {n} LSPs");

            let ids: Vec<LspId> = summary.iter().map(|e| e.lsp_id).collect();
            let asked: Vec<LspId> = received_entries(&isis.build_psnp(IsLevel::L2, &ids))
                .iter()
                .map(|e| e.lsp_id)
                .collect();
            assert_eq!(asked, ids, "PSNP for {n} LSPs");
        }
    }

    #[test]
    fn csnp_fragments_tile_the_id_space() {
        // Empty database: one empty fragment spanning the whole space.
        let empty = csnp_fragments(vec![], 64);
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].0, lsp_id_min());
        assert_eq!(empty[0].1, lsp_id_max());
        assert!(empty[0].2.is_empty());

        // Fits one fragment: still spans min..max, carries every entry.
        let few: Vec<LspEntry> = (1..=3).map(lsp_entry).collect();
        let one = csnp_fragments(few.clone(), 64);
        assert_eq!(one.len(), 1);
        assert_eq!((one[0].0, one[0].1), (lsp_id_min(), lsp_id_max()));
        assert_eq!(one[0].2, few);

        // Larger than the cap: several fragments.
        let many: Vec<LspEntry> = (1..=10).map(lsp_entry).collect();
        let frags = csnp_fragments(many.clone(), 4);
        // 10 entries / 4 per fragment = 3 fragments.
        assert_eq!(frags.len(), 3);
        // No fragment exceeds the cap.
        assert!(frags.iter().all(|(_, _, c)| c.len() <= 4));
        // Endpoints span the whole space.
        assert_eq!(frags.first().unwrap().0, lsp_id_min());
        assert_eq!(frags.last().unwrap().1, lsp_id_max());
        // Ranges are contiguous and disjoint: each fragment starts right after
        // the previous one's end, which is its last entry.
        for pair in frags.windows(2) {
            assert_eq!(pair[1].0, lsp_id_after(pair[0].1));
            assert_eq!(pair[0].1, pair[0].2.last().unwrap().lsp_id);
            assert!(pair[1].2.iter().all(|e| e.lsp_id >= pair[1].0));
        }
        assert_eq!(
            lsp_id_after(LspId::new(SystemId::new([0, 0, 0, 0, 0, 1]), 0xff, 0xff)),
            LspId::new(SystemId::new([0, 0, 0, 0, 0, 2]), 0, 0)
        );
        assert_eq!(lsp_id_after(lsp_id_max()), lsp_id_max());
        // Every entry survives, in order.
        let flat: Vec<LspEntry> = frags.into_iter().flat_map(|(_, _, c)| c).collect();
        assert_eq!(flat, many);
    }

    #[test]
    fn dis_election_reruns_only_on_an_up_neighbours_priority_change() {
        // An up neighbour raising or lowering its priority moves an election input.
        assert!(dis_election_input_changed(true, 64, 100));
        assert!(dis_election_input_changed(true, 100, 0));
        // Same priority: nothing to re-elect.
        assert!(!dis_election_input_changed(true, 64, 64));
        // A neighbour that is not up is not a candidate, so its priority change must
        // not trigger a re-election.
        assert!(!dis_election_input_changed(false, 64, 100));
    }

    /// An encoded LSP carrying the Authentication TLV `auth` would put on the wire,
    /// sealed the way the runner's `encode_pdu` seals it.
    fn sealed_lsp(auth: Option<&IsisAuth>) -> Vec<u8> {
        let mut tlvs = Vec::new();
        if let Some(a) = auth {
            tlvs.push(auth_tlv(a));
        }
        let mut bytes = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(Lsp {
                level: IsLevel::L2,
                remaining_lifetime: 1000,
                lsp_id: LspId::new(SystemId::new([1, 1, 1, 1, 1, 1]), 0, 0),
                sequence_number: 1,
                checksum: 0,
                partition: false,
                attached: 0,
                overload: false,
                is_type: IsLevel::L2,
                tlvs,
            }),
        }
        .encode();
        if let Some(a) = auth {
            a.seal(&mut bytes);
        }
        bytes
    }

    #[test]
    fn isis_authentication_accepts_match_rejects_others() {
        let pw = IsisAuth::Cleartext(b"s3cret".to_vec());
        let wrong_pw = IsisAuth::Cleartext(b"wrong".to_vec());
        let no_auth = sealed_lsp(None);

        // Authentication disabled: every PDU passes, authenticated or not.
        assert!(verify_pdu_auth(None, &sealed_lsp(Some(&pw))));
        assert!(verify_pdu_auth(None, &no_auth));
        // Password configured: only a PDU carrying the matching TLV passes.
        assert!(verify_pdu_auth(Some(&pw), &sealed_lsp(Some(&pw))));
        assert!(!verify_pdu_auth(Some(&pw), &sealed_lsp(Some(&wrong_pw))));
        assert!(!verify_pdu_auth(Some(&pw), &no_auth));
    }

    #[test]
    fn hmac_authenticated_pdus_round_trip_through_send_and_receive() {
        // The wiring this pins down: `push_auth` inserts only a placeholder, so a PDU
        // is authentic only if the transmit path also *sealed* it. Both halves here
        // are the ones the runner uses — `auth_tlv` and `IsisAuth::seal` on the way
        // out, `verify_pdu_auth` on the way in.
        let auth = IsisAuth::HmacSha256 {
            key: b"s3cret".to_vec(),
            key_id: 7,
        };
        assert!(verify_pdu_auth(Some(&auth), &sealed_lsp(Some(&auth))));

        // An unsealed PDU — what an `.encode()` that bypassed `encode_pdu` would emit
        // — carries the Apad placeholder and must be rejected, not accepted.
        let mut unsealed = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(Lsp {
                level: IsLevel::L2,
                remaining_lifetime: 1000,
                lsp_id: LspId::new(SystemId::new([1, 1, 1, 1, 1, 1]), 0, 0),
                sequence_number: 1,
                checksum: 0,
                partition: false,
                attached: 0,
                overload: false,
                is_type: IsLevel::L2,
                tlvs: vec![auth_tlv(&auth)],
            }),
        }
        .encode();
        assert!(!verify_pdu_auth(Some(&auth), &unsealed));
        auth.seal(&mut unsealed);
        assert!(verify_pdu_auth(Some(&auth), &unsealed));

        // The two schemes are not interchangeable, and a cleartext password never
        // satisfies a router configured for HMAC.
        let pw = IsisAuth::Cleartext(b"s3cret".to_vec());
        assert!(!verify_pdu_auth(Some(&auth), &sealed_lsp(Some(&pw))));
        assert!(!verify_pdu_auth(Some(&pw), &sealed_lsp(Some(&auth))));
    }

    /// A purge is authenticated exactly like any other LSP — the checksum skip
    /// on a zero-lifetime LSP is not an unauthenticated injection path.
    ///
    /// A purge (Remaining Lifetime 0) withdraws an LSP from the whole domain, so
    /// an attacker who could inject one unauthenticated could blackhole any
    /// prefix. The decoder deliberately does NOT verify the Fletcher checksum of
    /// a purge — real routers zero it, and verifying it would reject every
    /// standard neighbour's purge and leave the dead LSP in the database — and
    /// that skip could look like a hole. It is not one: the checksum is not the
    /// control. `verify_pdu_auth` runs on the raw bytes BEFORE `Pdu::decode`, so
    /// a purge with missing or wrong authentication never reaches the decoder
    /// where the checksum would have been checked anyway. This pins that the two
    /// are independent: auth enforced, checksum skipped, no gap between them.
    ///
    /// (Verifying the checksum on purges would close nothing even if it were
    /// added: it is unkeyed, so anyone able to inject a purge can compute a
    /// valid one. Authentication is the only control that bounds purge
    /// injection, which is why the property under test is auth, not checksum.)
    #[test]
    fn a_purge_is_authenticated_like_any_lsp_despite_the_checksum_skip() {
        let auth = IsisAuth::HmacSha256 {
            key: b"s3cret".to_vec(),
            key_id: 7,
        };

        // A purge: zero remaining lifetime, zeroed checksum, empty body — the
        // shape ISO 10589 §7.3.16.4 floods to withdraw an LSP.
        let build_purge = |a: Option<&IsisAuth>| {
            let mut tlvs = Vec::new();
            if let Some(a) = a {
                tlvs.push(auth_tlv(a));
            }
            let mut bytes = Pdu {
                max_area_addresses: 0,
                body: PduBody::Lsp(Lsp {
                    level: IsLevel::L2,
                    remaining_lifetime: 0,
                    lsp_id: LspId::new(SystemId::new([2, 2, 2, 2, 2, 2]), 0, 0),
                    sequence_number: 9,
                    checksum: 0,
                    partition: false,
                    attached: 0,
                    overload: false,
                    is_type: IsLevel::L2,
                    tlvs,
                }),
            }
            .encode();
            if let Some(a) = a {
                a.seal(&mut bytes);
            }
            bytes
        };

        // The checksum skip works: a purge with a zero checksum decodes rather
        // than being rejected as BadChecksum (the interop half).
        let sealed = build_purge(Some(&auth));
        assert!(
            Pdu::decode(&sealed).is_ok(),
            "a zero-checksum purge must decode, not be rejected"
        );

        // And auth is still the gate: a sealed purge passes, an unauthenticated
        // one is dropped before it ever reaches the decoder.
        assert!(
            verify_pdu_auth(Some(&auth), &sealed),
            "an authenticated purge must be accepted"
        );
        assert!(
            !verify_pdu_auth(Some(&auth), &build_purge(None)),
            "a purge with no authentication must be dropped when auth is configured"
        );
        let wrong = IsisAuth::HmacSha256 {
            key: b"other".to_vec(),
            key_id: 7,
        };
        assert!(
            !verify_pdu_auth(Some(&auth), &build_purge(Some(&wrong))),
            "a purge sealed with the wrong key must be dropped"
        );
    }

    #[test]
    fn parses_system_id() {
        let id = parse_system_id("1921.6800.1001").unwrap();
        assert_eq!(id, SystemId::new([0x19, 0x21, 0x68, 0x00, 0x10, 0x01]));
        assert!(parse_system_id("19.21").is_err());
        assert!(parse_system_id("zzzz.6800.1001").is_err());
    }

    #[test]
    fn parses_area() {
        assert_eq!(
            parse_area("49.0001").unwrap(),
            AreaAddress(vec![0x49, 0, 1])
        );
        assert_eq!(parse_area("490000").unwrap(), AreaAddress(vec![0x49, 0, 0]));
        assert!(parse_area("49.001").is_err()); // odd digit count
        assert!(parse_area("").is_err());
    }

    #[test]
    fn derives_system_id_from_router_id() {
        let id = system_id_from_router_id(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(id, SystemId::new([0, 0, 10, 0, 0, 1]));
    }

    #[test]
    fn strips_llc_header() {
        // A minimal IS-IS LLC frame: DSAP/SSAP/control then a PDU starting 0x83.
        let frame = [0xFE, 0xFE, 0x03, 0x83, 0x14, 0x01];
        assert_eq!(strip_llc(&frame), Some(&[0x83, 0x14, 0x01][..]));
        // Not an IS-IS LLC frame (wrong SAP).
        assert_eq!(strip_llc(&[0xAA, 0xAA, 0x03, 0x83]), None);
        assert_eq!(strip_llc(&[0xFE, 0xFE]), None);
    }

    #[test]
    fn node_id_packs_system_and_pseudonode() {
        let n = node_id(SystemId::new([1, 2, 3, 4, 5, 6]), 7);
        assert_eq!(n, [1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn level_mac_selects_by_level() {
        assert_eq!(level_mac(IsLevel::L1), ALL_L1_ISS);
        assert_eq!(level_mac(IsLevel::L2), ALL_L2_ISS);
        assert_eq!(level_mac(IsLevel::L1L2), ALL_L1_ISS);
    }

    #[test]
    fn render_isis_database_lists_lsps_with_flags() {
        assert_eq!(render_isis_database(&[]), "no isis lsps\n");
        let lsp = IsisLspInfo {
            level: 2,
            lsp_id: LspId::new(SystemId::new([0, 0, 10, 0, 0, 1]), 0, 0),
            seq: 3,
            checksum: 0x1234,
            lifetime: 1198,
            attached: 0b0001,
            partition: false,
            overload: false,
        };
        let out = render_isis_database(&[lsp]);
        assert_eq!(
            out,
            "level 2 lsp 0000.0a00.0001.00-00 seq 0x00000003 chksum 0x1234 \
             lifetime 1198 att/p/ol 1/0/0\n"
        );
    }
}
