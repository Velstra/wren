//! # The BGP-4 TCP session runner (RFC 4271)
//!
//! The async transport that turns the pure `wren-bgp` library (the message and
//! path-attribute wire codec, the §9 decision process, the §3.2 RIBs and the §8
//! session FSM) into a live BGP speaker. Every protocol *decision* lives in the
//! library; this module does the I/O and sequencing the library cannot:
//!
//! * one TCP connection per peer — actively dialled (port 179) for normal peers,
//!   or accepted from a listener for `passive` peers — with length-prefixed
//!   message framing (a 19-byte header carries the length, then the body);
//! * the OPEN negotiation (AS check, Hold Time = `min(ours, theirs)`), the
//!   Keepalive (Hold/3) and Hold timers, all driving the per-peer [`BgpFsm`];
//! * executing the FSM's [`Action`]s — send OPEN/KEEPALIVE/NOTIFICATION, arm the
//!   timers, signal the session up/down;
//! * advertising this speaker's originated networks on reaching Established, and
//!   feeding received UPDATEs into the shared [`BgpRib`], whose best-path changes
//!   are announced to the central router (RIB).
//!
//! Per-peer session tasks own their socket and FSM; a single central task owns the
//! [`BgpRib`] and serialises every Loc-RIB change into a [`RouteUpdate`]. Binding
//! the listener on port 179 needs `CAP_NET_BIND_SERVICE` (the `unshare -Urn` netns
//! used to smoke-test the other runners grants it); active-connect works without.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::{sleep, sleep_until, timeout, Instant};
use tracing::{debug, info, warn};

use wren_bgp::attr::{
    reconstruct_as_path, AsPathSegment, Origin, PathAttribute, FLAG_OPTIONAL, FLAG_PARTIAL,
    FLAG_TRANSITIVE,
};
use wren_bgp::capability::{BgpRole, Capability, ADD_PATH_BOTH, ADD_PATH_RECEIVE, ADD_PATH_SEND};
use wren_bgp::community::format_community;
use wren_bgp::decision::{Path, DEFAULT_LOCAL_PREF};
use wren_bgp::evpn::{
    encap_ext_community, pmsi_ingress_replication, Esi, EvpnKey, EvpnNlri, Rd, TUNNEL_TYPE_VXLAN,
};
use wren_bgp::evpn_mh::MhTable;
use wren_bgp::evpn_rib::{
    build_router_mac, EviChange, EviTable, EvpnRib, EvpnRibEvent, IpVrfChange, IpVrfTable,
};
use wren_bgp::ext_community::format_ext_community;
use wren_bgp::flowspec::{Action as FsAction, FlowSpec};
use wren_bgp::flowspec_rib::{actions_of, FlowSpecNlri, FlowSpecRib, FlowSpecRibEvent};
use wren_bgp::fsm::{Action, BgpFsm, Event, State, CODE_CEASE, CODE_OPEN_MESSAGE};
use wren_bgp::large_community::format_large_community;
use wren_bgp::link_state::{BgpLsAttribute, LinkStateNlri, AFI_LINK_STATE, SAFI_LINK_STATE};
use wren_bgp::link_state_rib::{LinkStateEntry, LinkStateRib, LinkStateRibEvent};
use wren_bgp::message::{AddPath, DecodeError, Message, Notification, Open, Update};
use wren_bgp::rib::{BgpRib, RibEvent};
use wren_bgp::rpki::{Roa, RoaTable, Validity};
use wren_bgp::sr_policy::{SrPolicyEncoding, SrPolicyNlri, TunnelTlv, SAFI_SR_POLICY};
use wren_bgp::sr_policy_rib::{SrPolicyEntry, SrPolicyRib, SrPolicyRibEvent};
use wren_bgp::srv6::{behavior, build_service_sid, Srv6ServiceSid, Srv6ServiceTlv, Srv6Sid};
use wren_bgp::vpn::{decode_vpn_next_hop, encode_vpn_next_hop, VpnKey, VpnNlri, SAFI_MPLS_VPN};
use wren_bgp::{
    AFI_IPV4, AFI_IPV6, AFI_L2VPN, AS_TRANS, MAX_MESSAGE_LEN, PORT, SAFI_EVPN, SAFI_FLOWSPEC,
    SAFI_UNICAST, VERSION,
};

use wren_core::{Prefix, Protocol, Route};
use wren_filter::Filter;

use crate::bgp_vpn::{VpnAdvert, VpnChannels, VpnConfig, VpnOut, VpnState};
use crate::links;
use crate::monitor::{fanout as fanout_monitor, Feed, Subscriber};
use crate::router::{Redistribution, RouteUpdate};

// EVPN multihoming (RFC 7432 §8): segment config, origination, streaming, show.
mod evpn_mh;
pub(crate) use evpn_mh::resolve_segments;
pub use evpn_mh::EvpnSegmentCfg;
// What a session has announced to its peer.
mod announced;
use announced::{Announced, RouteSource};
// Splitting a session's byte stream into messages.
mod reader;
use reader::MessageReader;
// What the log says about an UPDATE with an error.
mod malformed;
use malformed::{hex, MalformedLog};

/// How long to wait for an outgoing TCP connection before retrying.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the connector backs off between connection attempts (a simple
/// stand-in for the §8 ConnectRetryTimer, which the connector owns here).
const CONNECT_RETRY: Duration = Duration::from_secs(5);
/// How often to look for the interface of a link-local peer while it does not exist.
const INTERFACE_RETRY: Duration = Duration::from_secs(1);
/// A far-future deadline used to mean "this timer is disabled".
const FAR: Duration = Duration::from_secs(86_400);
/// How long a session write may wait for a peer to drain its socket when the hold time
/// is 0 (keepalives disabled, so there is no hold time to tie it to): the "large"
/// four-minute hold time RFC 4271 §8.2.2 suggests while the OPEN is outstanding.
const WRITE_DEADLINE_NO_HOLD: Duration = Duration::from_secs(240);
/// Cease NOTIFICATION subcode 7, "Connection Collision Resolution" (RFC 4486 §4) —
/// sent to the connection that loses §6.8 collision detection.
const CEASE_COLLISION: u8 = 7;
/// Cease NOTIFICATION subcode 1, "Maximum Number of Prefixes Reached" (RFC 4486 §4) —
/// sent when a peer advertises more prefixes than its configured `max-prefix` limit.
const CEASE_MAXPREFIX: u8 = 1;
/// Cease NOTIFICATION subcode 2, "Administrative Shutdown" (RFC 4486 §4) — sent to
/// every peer when the daemon is shutting down gracefully (M10), so they tear the
/// session down immediately instead of waiting out the hold timer.
const CEASE_ADMIN: u8 = 2;
/// Cease NOTIFICATION subcode 3, "Peer De-configured" (RFC 4486 §4) — sent to a peer
/// whose neighbour statement was removed by a live configuration reload (SIGHUP), so
/// it tears the session down at once instead of waiting out the hold timer.
const CEASE_DECONFIGURED: u8 = 3;
/// Cease NOTIFICATION subcode 8, "Out of Resources" (RFC 4486 §4) — sent by a session
/// the central task evicted because its command queue overflowed: the Adj-RIB-Out we
/// advertised is no longer in sync, so the session is reset to resynchronise.
const CEASE_OUT_OF_RESOURCES: u8 = 8;
/// OPEN Message Error subcode 8, "Role Mismatch" (RFC 9234 §4.2) — sent when the peer's
/// advertised BGP Role is not the complement of our configured role.
const OPEN_ROLE_MISMATCH: u8 = 8;

/// A process-wide monotonic source of per-connection ids. Two connections to the
/// same peer (a simultaneous open) share a peer address but get distinct ids, so
/// the central task can tell the surviving session's events from a stale loser's.
static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);
/// Bound on the central task's inbound event queue.
const PEER_QUEUE: usize = 256;
/// Bound on the central→session origination command queue.
const CMD_QUEUE: usize = 256;

/// The resolved BGP configuration for a run.
pub struct BgpConfig {
    /// This speaker's Autonomous System number (4-octet, RFC 6793).
    pub local_as: u32,
    /// This speaker's BGP Identifier (router id).
    pub router_id: Ipv4Addr,
    /// The Hold Time proposed in our OPEN, in seconds.
    pub hold_time: u16,
    /// Whether the session of a directly connected peer ends as soon as its link goes down.
    pub fast_external_failover: bool,
    /// The configured peers.
    pub peers: Vec<BgpPeerCfg>,
    /// Networks this speaker originates into BGP (IPv4 and/or IPv6).
    pub originate: Vec<Prefix>,
    /// The IPv6 next hop advertised (next-hop-self) for the IPv6 unicast NLRI this
    /// speaker originates or redistributes (RFC 4760 MP_REACH_NLRI). Required to
    /// advertise any IPv6 route; without it IPv6 prefixes are held but not sent.
    pub next_hop6: Option<Ipv6Addr>,
    /// This route reflector's CLUSTER_ID (RFC 4456), used when reflecting between
    /// clients and other iBGP peers. Defaults to the router id.
    pub cluster_id: Ipv4Addr,
    /// COMMUNITIES (RFC 1997) attached to every originated route.
    pub communities: Vec<u32>,
    /// LARGE_COMMUNITY (RFC 8092) tags attached to every originated route.
    pub large_communities: Vec<(u32, u32, u32)>,
    /// EXTENDED_COMMUNITIES (RFC 4360) attached to every originated route.
    pub ext_communities: Vec<[u8; 8]>,
    /// The Confederation Identifier (RFC 5065): the AS this confederation presents
    /// to true external peers. `None` means no confederation (`local_as` is the
    /// externally visible AS).
    pub confederation_id: Option<u32>,
    /// The Member-AS numbers of the other sub-ASes in this confederation
    /// (RFC 5065); a peer whose `remote_as` is here is a confed-eBGP peer.
    pub confederation_members: Vec<u32>,
    /// The maximum number of equal-cost paths to install per destination as ECMP
    /// (BGP multipath). 1 (the default) is classic single-best-path forwarding.
    pub max_paths: usize,
    /// Address aggregates (RFC 4271 §9.2.2.2): a covering prefix advertised whenever
    /// a more-specific, locally-originated/redistributed route contributes to it.
    pub aggregates: Vec<Aggregate>,
    /// Static RPKI ROAs (RFC 6811) to validate the origin of received routes against.
    pub roas: Vec<Roa>,
    /// Drop received routes that RPKI origin validation classifies as Invalid
    /// (RFC 6811); `Valid` and `NotFound` are always accepted.
    pub rpki_reject_invalid: bool,
    /// The VRF (kernel routing table) this BGP instance installs its routes into.
    /// Defaults to [`wren_core::RT_TABLE_MAIN`] for the default VRF.
    pub vrf_table: u32,
    /// The VRF (L3 master) device name to bind every session socket to via
    /// `SO_BINDTODEVICE`, so the TCP connections to peers — and the inbound listener —
    /// use the VRF's routing table. `None` runs BGP in the default VRF (no bind).
    pub vrf_device: Option<String>,
    /// EVPN (RFC 7432) configuration: this VTEP's identity and the EVPN instances it
    /// participates in. `None` disables EVPN; it is carried only to neighbours that
    /// negotiate the L2VPN/EVPN family (and are configured with `evpn = true`).
    pub evpn: Option<EvpnConfig>,
    /// FlowSpec (RFC 8955) configuration: the flow rules this speaker originates.
    /// `None` disables origination; the family is carried only to neighbours that
    /// negotiate SAFI 133 (and are configured with `flowspec = true`). Received rules
    /// are installed into the FlowSpec RIB regardless of whether any are originated.
    pub flowspec: Option<FlowSpecConfig>,
    /// SR Policies (RFC 9256) this speaker originates over SAFI 73: each a candidate
    /// path `(NLRI, encoding)`. Advertised to neighbours configured with
    /// `srpolicy = true`. Received policies are installed into the SR Policy RIB
    /// regardless of whether any are originated.
    pub srpolicy_originate: Vec<(SrPolicyNlri, SrPolicyEncoding)>,
    /// Static BGP-LS (RFC 7752) objects this speaker originates over SAFI 71: each an
    /// NLRI plus its BGP-LS attribute. Advertised to neighbours configured with
    /// `link-state = true`. Received objects are installed into the BGP-LS RIB
    /// regardless of whether any are originated.
    pub link_state_originate: Vec<(LinkStateNlri, BgpLsAttribute)>,
    /// BGP/MPLS L3VPN (RFC 4364): the VRFs exporting to and importing from the
    /// VPN-IPv4 family, carried to neighbours configured with `vpnv4 = true`.
    pub vpn: VpnConfig,
}

/// Resolved FlowSpec (RFC 8955) configuration: the flow rules this speaker
/// originates to its FlowSpec-activated neighbours.
#[derive(Clone)]
pub struct FlowSpecConfig {
    /// The flow rules to originate (each a match specification plus its action).
    pub rules: Vec<FlowSpecRuleCfg>,
}

/// One resolved FlowSpec rule to originate: the flow specification (its match
/// components, under an AFI) and the traffic-filtering action that rides as an
/// extended community on the same UPDATE (RFC 8955 §7).
#[derive(Clone)]
pub struct FlowSpecRuleCfg {
    /// The flow specification (AFI + match components).
    pub nlri: FlowSpecNlri,
    /// The action applied to traffic the rule matches.
    pub action: FsAction,
}

/// Resolved EVPN (RFC 7432) configuration: this VTEP's identity and the EVPN
/// instances (MAC-VRFs) it participates in.
#[derive(Clone)]
pub struct EvpnConfig {
    /// This router's VTEP address — advertised as the BGP next hop of every EVPN
    /// route it originates and as the type-3 (IMET) originating router IP.
    pub vtep_ip: IpAddr,
    /// The SRv6 locator prefix `(address, prefix-len)` this VTEP programs service
    /// SIDs from (RFC 9252). When set, every originated EVPN route carries a
    /// Prefix-SID attribute with an SRv6 L2 Service TLV — EVPN-over-SRv6 rather
    /// than plain VXLAN. `None` for a VXLAN-only VTEP.
    pub srv6_locator: Option<(Ipv6Addr, u8)>,
    /// The EVPN instances (one per MAC-VRF / VNI).
    pub instances: Vec<EvpnInstanceCfg>,
    /// The tenant IP-VRFs (one per L3 VNI) for inter-subnet forwarding (RFC 9136).
    pub ip_vrfs: Vec<IpVrfCfg>,
    /// The multihomed Ethernet Segments this PE is attached to (RFC 7432 §8).
    pub segments: Vec<EvpnSegmentCfg>,
    /// The Route Distinguisher of this PE's Ethernet Segment and per-ES A-D routes:
    /// a type-1 RD `router-id:0` (RFC 7432 §8.1.1, §8.2.1).
    pub es_rd: Rd,
}

/// One resolved EVPN instance (EVI): its identifiers, Route Distinguisher, the
/// import/export Route Targets, and any static MACs to advertise as type-2 routes.
#[derive(Clone)]
pub struct EvpnInstanceCfg {
    /// The EVPN instance identifier.
    pub evi: u16,
    /// The VXLAN Network Identifier this instance bridges (24-bit).
    pub vni: u32,
    /// The Route Distinguisher stamped on every route this instance originates.
    pub rd: Rd,
    /// Route Targets this instance imports (a route is admitted to the EVI's MAC-VRF
    /// when its ext-communities intersect this set).
    pub rt_import: Vec<[u8; 8]>,
    /// Route Targets attached to every route this instance exports.
    pub rt_export: Vec<[u8; 8]>,
    /// Static MACs to advertise as type-2 MAC/IP routes, each with an optional IP for
    /// remote ARP/ND suppression.
    pub macs: Vec<([u8; 6], Option<IpAddr>)>,
}

/// A configured tenant IP-VRF (RFC 9136): the L3 context symmetric IRB routes in.
/// Separate from [`EvpnInstanceCfg`] because an IP-VRF has its own RD and Route
/// Targets — several bridged L2 VNIs normally share one routed L3 VNI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpVrfCfg {
    /// A name for this IP-VRF, for `show` output.
    pub name: String,
    /// The L3 VNI this tenant routes in.
    pub l3_vni: u32,
    /// The Route Distinguisher stamped on the type-5 routes it originates.
    pub rd: Rd,
    /// Route Targets admitting a type-5 route into this IP-VRF.
    pub rt_import: Vec<[u8; 8]>,
    /// Route Targets attached to every type-5 route it exports.
    pub rt_export: Vec<[u8; 8]>,
    /// The tenant's directly-attached subnets, advertised as type-5 IP Prefix
    /// routes so remote PEs route toward them through this VTEP.
    pub prefixes: Vec<Prefix>,
    /// This router's IRB MAC in this tenant, stamped on those routes as the
    /// Router's MAC Extended Community (RFC 9135). `None` only for an SRv6
    /// IP-VRF, where there is no inner Ethernet header to address.
    pub router_mac: Option<[u8; 6]>,
}

/// A configured address aggregate (RFC 4271 §9.2.2.2). The `prefix` is advertised
/// as a single route — carrying ATOMIC_AGGREGATE and AGGREGATOR — whenever at least
/// one strictly-more-specific route in this speaker's origination set (configured
/// `network`s and redistributed prefixes) falls inside it. With `summary_only` the
/// contributing more-specifics are suppressed from advertisement, leaving only the
/// aggregate. The aggregate is advertise-only: it is never installed in the local
/// FIB, and it does not aggregate routes learned from other BGP peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aggregate {
    /// The covering prefix to advertise.
    pub prefix: Prefix,
    /// Suppress the contributing more-specifics, advertising only the aggregate.
    pub summary_only: bool,
}

/// How a peer relates to this speaker, which drives the AS_PATH manipulation and
/// the OPEN's My-AS (RFC 4271 + RFC 5065).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PeerType {
    /// Same AS — or, in a confederation, same Member-AS. Interior BGP.
    Ibgp,
    /// A different Member-AS in the same confederation (RFC 5065): confed-eBGP.
    /// Treated as interior for the decision and LOCAL_PREF/next-hop, but the
    /// Member-AS is prepended to an AS_CONFED_SEQUENCE on egress.
    Confed,
    /// A true external AS, outside any confederation: eBGP.
    Ebgp,
}

/// Classify a peer from its `remote_as` against this speaker's Member-AS and the
/// confederation membership (RFC 5065 §4): same AS → iBGP, a configured member →
/// confed-eBGP, anything else → true eBGP.
fn classify(local_as: u32, members: &[u32], remote_as: u32) -> PeerType {
    if remote_as == local_as {
        PeerType::Ibgp
    } else if members.contains(&remote_as) {
        PeerType::Confed
    } else {
        PeerType::Ebgp
    }
}

/// The My-AS to place in the OPEN we send a peer: the effective external AS for a true
/// eBGP peer (RFC 5065 §4.2 — the Confederation Identifier when in a confederation), else
/// the effective (Member-)AS. Both inputs already fold in any per-neighbour `local-as`
/// override, so an override fully replaces the AS this session presents. Pulled out as a
/// pure function so the override wiring is unit-testable without a live socket.
fn open_my_as(peer_type: PeerType, eff_local_as: u32, eff_external_as: u32) -> u32 {
    if peer_type == PeerType::Ebgp {
        eff_external_as
    } else {
        eff_local_as
    }
}

/// Whether Wren initiates (dials) a session to a peer: yes unless it is `passive` (we
/// wait for it to connect) or administratively `shutdown` (we never bring it up). A
/// pure predicate so the connector-spawn gate is unit-testable.
fn should_initiate(passive: bool, shutdown: bool) -> bool {
    !passive && !shutdown
}

/// One configured BGP peer.
pub struct BgpPeerCfg {
    /// The peer's transport address — IPv4, or IPv6 for an unnumbered/RFC 5549
    /// session (the BGP TCP connection itself rides over IPv6).
    pub addr: IpAddr,
    /// The interface of a link-local peer address (`fe80::…%iface`), needed to dial it.
    /// `None` for global or IPv4 addresses. Kept by name: the interface may appear
    /// after us, or be created again with another index.
    pub scope: Option<String>,
    /// The peer's AS (eBGP if it differs from [`BgpConfig::local_as`]).
    pub remote_as: u32,
    /// Whether to wait for the peer to connect rather than dialling it.
    pub passive: bool,
    /// Whether this iBGP peer is a route-reflector client (RFC 4456).
    pub rr_client: bool,
    /// GTSM (RFC 5082) maximum hop count to this peer, if enabled (1 = directly
    /// connected). When set the session sends with TTL 255 and rejects received
    /// packets whose TTL is below `255 − (hops − 1)`.
    pub ttl_security: Option<u8>,
    /// TCP-MD5 signature password (RFC 2385) for this peer, if authentication is
    /// enabled. Installed on the socket before the handshake so the kernel signs and
    /// verifies every segment; the peer must share the same key.
    pub password: Option<String>,
    /// TCP-AO (RFC 5925) master key for this peer, if AO authentication is enabled.
    /// Mutually exclusive with [`Self::password`].
    pub ao_key: Option<String>,
    /// The TCP-AO key id (SendID and RecvID), meaningful only with [`Self::ao_key`].
    pub ao_key_id: u8,
    /// The maximum number of prefixes to accept from this peer before tearing the
    /// session down with a Cease (RFC 4486 §4). `None` means no limit.
    pub max_prefix: Option<u32>,
    /// Advertise a default route (`0.0.0.0/0`) to this peer unconditionally, with this
    /// router as the next hop (and without installing it locally).
    pub default_originate: bool,
    /// Inbound route policy (RFC-style import route-map): a filter applied to every
    /// route received from this peer before it enters the RIB. Reject drops the route;
    /// accept admits it, with any set-metric (→MED), set-preference (→LOCAL_PREF) or
    /// set-community modifications applied. `None` accepts everything unchanged.
    pub import: Option<Filter>,
    /// Outbound route policy (RFC-style export route-map): a filter applied to every
    /// route advertised to this peer — both originated/aggregate routes and propagated
    /// transit routes. Reject suppresses the advertisement; accept sends it with any
    /// set-community (and, for a propagated route, set-metric→MED / set-preference→
    /// LOCAL_PREF) modifications applied. `None` advertises everything unchanged.
    pub export: Option<Filter>,
    /// Whether RFC 8212 default-deny is enforced on this peer — the global
    /// `[bgp] ebgp-require-policy` already resolved against the neighbour's own
    /// `require-policy` override (see [`effective_require_policy`]), so the engine
    /// reads one settled answer per peer rather than combining two knobs at every
    /// gate. Only ever acted on for a true-eBGP session.
    pub require_policy: bool,
    /// This local speaker's BGP Role toward this peer (RFC 9234 §4), advertised in the
    /// Role capability and driving the Only-To-Customer route-leak procedures. `None`
    /// disables roles/OTC for this peer.
    pub role: Option<BgpRole>,
    /// Negotiate ADD-PATH (RFC 7911) with this peer for IPv4 unicast — keep every
    /// path the peer sends and advertise all candidate paths back to it.
    pub add_path: bool,
    /// Negotiate Extended Next Hop Encoding (RFC 5549) with this peer — exchange IPv4
    /// routes with an IPv6 next hop.
    pub ext_nexthop: bool,
    /// Negotiate the L2VPN/EVPN address family (AFI 25 / SAFI 70, RFC 7432) with this
    /// peer — advertise the EVPN Multiprotocol capability and carry EVPN routes to it.
    pub evpn: bool,
    /// Negotiate the FlowSpec address family (AFI 1/2 · SAFI 133, RFC 8955) with this
    /// peer — advertise the FlowSpec Multiprotocol capability, originate the configured
    /// rules to it, and install the rules it advertises into the FlowSpec RIB.
    pub flowspec: bool,
    /// Negotiate the SR Policy address family (AFI 1/2 · SAFI 73, RFC 9256) with this
    /// peer — advertise the SR Policy Multiprotocol capability, originate the configured
    /// policies to it, and install the policies it advertises into the SR Policy RIB.
    pub srpolicy: bool,
    /// Negotiate the BGP-LS address family (AFI 16388 · SAFI 71, RFC 7752) with this
    /// peer — advertise the BGP-LS Multiprotocol capability, originate the static
    /// Link-State objects to it, and install the objects it advertises into the RIB.
    pub link_state: bool,
    /// Negotiate the VPN-IPv4 address family (AFI 1 · SAFI 128, RFC 4364) with this
    /// peer — export the VRFs' VPN routes to it, and import the VPN routes it
    /// advertises into the VRFs whose import Route Targets they carry.
    pub vpnv4: bool,
    /// Override this speaker's AS for this session only (`local-as`): a full replacement
    /// used as the OPEN My-AS, in the eBGP/iBGP classification, and as the eBGP AS_PATH
    /// prepend toward this peer. `None` uses the global `local_as`.
    pub local_as: Option<u32>,
    /// Bind the outgoing TCP connection to this source address before dialling
    /// (`update-source`). Same family as [`Self::addr`]. `None` lets the kernel choose.
    /// Applies only to the connection we initiate, not a `passive` peer's inbound one.
    pub update_source: Option<IpAddr>,
    /// The session TTL for a multihop eBGP peer (`ebgp-multihop`, 1–255). Mutually
    /// exclusive with [`Self::ttl_security`] (GTSM). `None` leaves the default TTL.
    pub ebgp_multihop: Option<u8>,
    /// A free-form label shown in `show bgp neighbors` (`description`). No wire effect.
    pub description: Option<String>,
    /// Administratively shut this neighbour down (`shutdown`): never dial it, refuse its
    /// inbound connections, and show it as `admin-shutdown`. `false` is a live session.
    pub shutdown: bool,
    /// The Hold Time proposed in the OPEN to this peer (`hold-time`), overriding the
    /// global default for this session. `None` uses [`BgpConfig::hold_time`].
    pub hold_time: Option<u16>,
}

impl BgpPeerCfg {
    /// The transport authentication this peer's session uses (at most one scheme).
    /// TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925) apply to both IPv4 and IPv6 transport
    /// (A8-rest): the key is installed on the session socket with the peer's own address
    /// family, so an IPv6 (e.g. RFC 5549) peer is authenticated exactly like an IPv4 one.
    fn tcp_auth(&self) -> TcpAuth {
        if let Some(pw) = &self.password {
            TcpAuth::Md5(pw.clone())
        } else if let Some(key) = &self.ao_key {
            TcpAuth::Ao {
                key: key.clone(),
                key_id: self.ao_key_id,
            }
        } else {
            TcpAuth::None
        }
    }
}

/// The transport-layer authentication a BGP session installs on its TCP socket before
/// the handshake (so it protects the SYN). At most one scheme is active per peer.
#[derive(Clone)]
enum TcpAuth {
    /// No transport authentication.
    None,
    /// TCP-MD5 signature (RFC 2385) with the given password.
    Md5(String),
    /// TCP-AO (RFC 5925) with the given master key and key id (SendID == RecvID).
    Ao { key: String, key_id: u8 },
}

impl TcpAuth {
    /// Whether any authentication is configured (so the socket must be hand-built).
    fn is_enabled(&self) -> bool {
        !matches!(self, TcpAuth::None)
    }

    /// Install this scheme's key for `peer` on socket `fd`, before the handshake.
    /// `peer` may be IPv4 or IPv6, and `fd` a socket of either family that can reach it.
    fn install(&self, fd: i32, peer: IpAddr) -> std::io::Result<()> {
        match self {
            TcpAuth::None => Ok(()),
            TcpAuth::Md5(pw) => set_tcp_md5(fd, peer, pw),
            TcpAuth::Ao { key, key_id } => set_tcp_ao(fd, peer, key, *key_id),
        }
    }
}

/// The shared, read-only facts every session task needs.
struct Local {
    local_as: u32,
    router_id: Ipv4Addr,
    hold_time: u16,
    /// The IPv6 next-hop-self for originated IPv6 NLRI (RFC 4760), if configured.
    next_hop6: Option<Ipv6Addr>,
    /// This reflector's CLUSTER_ID (RFC 4456).
    cluster_id: Ipv4Addr,
    /// The Confederation Identifier (RFC 5065): the AS presented to true external
    /// peers. `None` means no confederation (`local_as` is the external AS).
    confed_id: Option<u32>,
    /// peer address → its properties, for matching inbound connections.
    peers: HashMap<IpAddr, PeerProps>,
    /// peer address → its outbound export filter (RFC-style export route-map), applied
    /// to every route this speaker advertises to that peer. Absent means advertise all.
    exports: HashMap<IpAddr, Filter>,
    /// The VRF (L3 master) device name to bind session sockets to (`SO_BINDTODEVICE`),
    /// or `None` for the default VRF. Connectors and the accept loop read it.
    vrf_device: Option<String>,
    /// The peers with an Established session right now, whichever side opened it.
    /// Shared (not copied) across the `Local` rebuilds of a live reload, so every
    /// connector sees the central task's current view.
    established: Arc<EstablishedPeers>,
}

/// The set of peers with an Established session, written by the central task and
/// read by the connectors. A connector must not dial a peer that is already
/// Established over the connection the peer opened (RFC 4271 §8.2.2: in
/// Established the ConnectRetryTimer is stopped and no connection is initiated).
/// A redial anyway is not harmless: FRR, for one, takes a new connection from an
/// Established peer as that peer having restarted and drops the working session —
/// so a session the peer opened was torn down at every connect-retry tick.
#[derive(Default)]
struct EstablishedPeers(std::sync::Mutex<HashSet<IpAddr>>);

impl EstablishedPeers {
    fn set(&self) -> std::sync::MutexGuard<'_, HashSet<IpAddr>> {
        // Nothing can panic while the lock is held, but a poisoned set is usable anyway.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert(&self, peer: IpAddr) {
        self.set().insert(peer);
    }

    fn remove(&self, peer: IpAddr) {
        self.set().remove(&peer);
    }

    fn contains(&self, peer: IpAddr) -> bool {
        self.set().contains(&peer)
    }
}

impl Local {
    /// The AS this speaker presents to a true external peer: the Confederation
    /// Identifier if configured, else its (Member-)AS (RFC 5065 §4.2).
    fn external_as(&self) -> u32 {
        self.confed_id.unwrap_or(self.local_as)
    }
}

/// A configured peer's properties, looked up by address for inbound connections.
#[derive(Clone, Copy)]
struct PeerProps {
    remote_as: u32,
    rr_client: bool,
    peer_type: PeerType,
    /// GTSM (RFC 5082) max hop count for this peer, applied to inbound connections.
    ttl_security: Option<u8>,
    /// The peer's `max-prefix` limit (RFC 4486 §4), if any.
    max_prefix: Option<u32>,
    /// Whether RFC 8212 default-deny is enforced on this peer (already resolved from
    /// the global setting and the neighbour's override). The import gate reads it here,
    /// since a received UPDATE is matched to its peer by address.
    require_policy: bool,
    /// Whether ADD-PATH (RFC 7911) is configured for this peer (IPv4 unicast).
    add_path: bool,
    /// Whether Extended Next Hop Encoding (RFC 5549) is configured for this peer.
    ext_nexthop: bool,
    /// Whether the L2VPN/EVPN family (RFC 7432) is configured for this peer.
    evpn: bool,
    /// Whether the FlowSpec family (RFC 8955) is configured for this peer.
    flowspec: bool,
    /// Whether the SR Policy family (RFC 9256, SAFI 73) is configured for this peer.
    srpolicy: bool,
    /// Whether the BGP-LS family (RFC 7752, SAFI 71) is configured for this peer.
    link_state: bool,
    /// Whether the VPN-IPv4 family (RFC 4364, SAFI 128) is configured for this peer.
    vpnv4: bool,
    /// This local speaker's BGP Role toward this peer (RFC 9234 §4), if configured —
    /// drives the Only-To-Customer route-leak procedures on received routes.
    role: Option<BgpRole>,
    /// Per-session AS override (`local-as`), applied to an inbound session's OPEN My-AS
    /// and eBGP AS_PATH prepend just as for a dialled one. `None` uses the global AS.
    local_as: Option<u32>,
    /// Multihop eBGP TTL (`ebgp-multihop`) for this peer, applied to the accepted socket.
    ebgp_multihop: Option<u8>,
    /// Per-session Hold Time override (`hold-time`) proposed in the OPEN. `None` = global.
    hold_time: Option<u16>,
    /// Whether this neighbour is administratively shut down (`shutdown`): its inbound
    /// connections are refused.
    shutdown: bool,
}

/// One prefix this speaker originates, with the COMMUNITIES to attach. The central
/// task owns the full origination set and pushes it to each session (via
/// [`SessionCmd`]); the session builds the per-peer UPDATE attributes itself
/// (AS_PATH, next-hop-self), so origination is decided in one place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginRoute {
    /// The originated prefix (IPv4 unicast).
    pub prefix: Prefix,
    /// COMMUNITIES (RFC 1997) to attach.
    pub communities: Vec<u32>,
    /// LARGE_COMMUNITY (RFC 8092) tags to attach.
    pub large_communities: Vec<(u32, u32, u32)>,
    /// EXTENDED_COMMUNITIES (RFC 4360) to attach.
    pub ext_communities: Vec<[u8; 8]>,
    /// This route is an address aggregate (RFC 4271 §9.2.2.2): it is advertised with
    /// ATOMIC_AGGREGATE and AGGREGATOR set.
    pub atomic_aggregate: bool,
}

/// A command from the central task to a per-peer session task: advertise or
/// withdraw originated routes, or propagate learned Loc-RIB routes onward. The
/// session acts on it only once Established.
#[derive(Clone)]
enum SessionCmd {
    /// Advertise these originated routes (a snapshot on session-up, or an
    /// incremental redistribution change afterwards).
    Advertise(Vec<OriginRoute>),
    /// Withdraw these prefixes (a redistributed source went away).
    Withdraw(Vec<Prefix>),
    /// Re-advertise these learned Loc-RIB best paths to this peer (the Adj-RIB-Out),
    /// applying the eBGP / iBGP propagation rules. The session decides per route
    /// whether and how to send it. ADD-PATH (RFC 7911) sessions ignore this — they
    /// are driven only by [`SessionCmd::AdvertiseAddPath`] / [`Self::WithdrawAddPath`].
    Propagate(Vec<PropRoute>),
    /// Withdraw these learned prefixes whose best path disappeared. ADD-PATH sessions
    /// ignore this (see [`Self::WithdrawAddPath`]).
    WithdrawPropagated(Vec<Prefix>),
    /// ADD-PATH (RFC 7911): advertise these learned paths, each under its assigned
    /// Path Identifier, to an ADD-PATH-send peer — more than one path per prefix.
    AdvertiseAddPath(Vec<AddPathRoute>),
    /// ADD-PATH: withdraw the given Path Identifiers for `prefix` from an
    /// ADD-PATH-send peer (a path that was advertised under one of them is gone).
    WithdrawAddPath(Prefix, Vec<u32>),
    /// Lose §6.8 collision detection: close this connection with a Cease, without
    /// reporting Down — the winning connection owns the peer's slot.
    Shutdown,
    /// The daemon is shutting down (M10): send a Cease "Administrative Shutdown"
    /// (RFC 4486 §4) and close, without reporting Down — the whole process is
    /// exiting, so there is no slot left to evict.
    CeaseAdmin,
    /// This neighbour was removed by a live configuration reload (SIGHUP): send a
    /// Cease "Peer De-configured" (RFC 4486 §4) and close, without reporting Down —
    /// the central task has already withdrawn the peer's routes and dropped its
    /// state, and its connector is cancelled so it will not re-dial.
    CeaseDeconfigured,
    /// The peer exceeded its `max-prefix` limit: close the connection with a Cease
    /// "Maximum Number of Prefixes Reached" (RFC 4486 §4) and report Down, on which
    /// the central task drops what the peer taught us in every address family. It has
    /// already damped the peer.
    CeaseOverLimit,
    /// BFD (RFC 5880) signalled the forwarding path to this peer is down (RFC 5882
    /// §3.2): close the connection with a Cease and **do** report Down, so the
    /// central task withdraws the peer's routes and the connector re-establishes
    /// once the path recovers — sub-second failover instead of the Hold Timer.
    BfdDown,
    /// The link to the peer went down. Ends the session like [`Self::BfdDown`].
    LinkDown,
    /// Send a ROUTE-REFRESH to the peer (RFC 2918), asking it to re-advertise its
    /// routes to us — triggered by the operator's `bgp refresh <peer>`.
    SendRefresh,
    /// Send the End-of-RIB marker(s) (RFC 4724 §2): we have finished the initial
    /// advertisement to this peer, so a graceful-restart helper on the other side
    /// knows the re-advertisement is complete. Pushed by the central task right
    /// after the origination snapshot and Loc-RIB propagation on Established.
    SendEndOfRib,
    /// Advertise these locally-originated EVPN routes (IMET + static MAC/IP) to an
    /// EVPN-activated peer (RFC 7432 §7).
    AdvertiseEvpn(Vec<EvpnOriginRoute>),
    /// Re-advertise these learned EVPN best routes (Adj-RIB-Out), next hop UNCHANGED
    /// on reflection (RFC 7432 §7.7). The session applies the propagation gate.
    PropagateEvpn(Vec<EvpnPropRoute>),
    /// Withdraw these EVPN routes (MP_UNREACH_NLRI, AFI 25 / SAFI 70), if the peer
    /// holds the one of this source.
    WithdrawEvpn(RouteSource, Vec<EvpnNlri>),
    /// Advertise these locally-originated FlowSpec rules (RFC 8955 §4) to a
    /// FlowSpec-activated peer, each with its traffic-filtering action ext-community.
    AdvertiseFlowSpec(Vec<FlowSpecRuleCfg>),
    /// Advertise these locally-originated SR Policies (RFC 9256, SAFI 73) to an
    /// SR-Policy-activated peer: each an NLRI plus its Tunnel Encapsulation contents.
    AdvertiseSrPolicy(Vec<(SrPolicyNlri, SrPolicyEncoding)>),
    /// Advertise these static BGP-LS objects (RFC 7752, SAFI 71) to a BGP-LS-activated
    /// peer: each an NLRI plus its BGP-LS attribute.
    AdvertiseLinkState(Vec<(LinkStateNlri, BgpLsAttribute)>),
    /// Advertise these VPN-IPv4 routes (RFC 4364) exported from local VRFs to a
    /// VPNv4-activated peer, next-hop-self.
    AdvertiseVpn(Vec<VpnAdvert>),
    /// Withdraw these VPN-IPv4 routes (MP_UNREACH_NLRI, AFI 1 / SAFI 128).
    WithdrawVpn(Vec<VpnNlri>),
}

/// One locally-originated EVPN route the central task asks a session to advertise:
/// the NLRI, the ext-communities to attach (its Route Targets plus the VXLAN
/// encapsulation community), and the next hop (our VTEP, raw octets).
#[derive(Clone)]
struct EvpnOriginRoute {
    nlri: EvpnNlri,
    ext_communities: Vec<[u8; 8]>,
    next_hop: Vec<u8>,
    /// The SRv6 service SID to attach as a Prefix-SID (RFC 9252), if the instance
    /// uses SRv6; `None` for a plain-VXLAN instance.
    srv6: Option<Vec<Srv6ServiceTlv>>,
    /// For a VXLAN IMET route, the VNI its PMSI Tunnel attribute (RFC 7432 §11.2,
    /// RFC 8365 §5.1.3) announces, the tunnel endpoint being the route's
    /// originating router IP. `None` for every other route.
    pmsi_vni: Option<u32>,
}

/// Build the SRv6 L2 Service TLV for an EVPN route when the instance's owner has
/// an SRv6 locator: End.DT2M for the IMET (BUM) route, End.DT2U for MAC/IP.
fn evpn_srv6_tlvs(evpn: &EvpnConfig, vni: u32, is_imet: bool) -> Option<Vec<Srv6ServiceTlv>> {
    let (loc, len) = evpn.srv6_locator?;
    let (disc, behavior) = if is_imet {
        (1u8, behavior::END_DT2M)
    } else {
        (0u8, behavior::END_DT2U)
    };
    let (sid, structure) = build_service_sid(loc, len, disc, vni);
    Some(vec![Srv6ServiceTlv {
        is_l2: true,
        sids: vec![Srv6ServiceSid {
            sid,
            behavior,
            flags: 0,
            structure,
        }],
    }])
}

/// Build the SRv6 **L3** Service TLV for a type-5 IP Prefix route (RFC 9252 §6):
/// End.DT4 or End.DT6 by the advertised prefix's address family, so the egress
/// decapsulates into the right table. The L2 counterpart above is a separate TLV
/// type, which is why this cannot just take another discriminator: a receiver
/// looking for an L3 service would skip an L2 TLV entirely.
///
/// The discriminator is 2 — distinct from the L2 unicast (0) and multicast (1)
/// values, because one SID value maps to exactly one behaviour on the egress and
/// an L3 VNI may coincide numerically with an L2 one.
fn ip_vrf_srv6_tlvs(
    evpn: &EvpnConfig,
    l3_vni: u32,
    prefix: &Prefix,
) -> Option<Vec<Srv6ServiceTlv>> {
    let (loc, len) = evpn.srv6_locator?;
    let behavior = if prefix.addr().is_ipv4() {
        behavior::END_DT4
    } else {
        behavior::END_DT6
    };
    let (sid, structure) = build_service_sid(loc, len, 2, l3_vni);
    Some(vec![Srv6ServiceTlv {
        is_l2: false,
        sids: vec![Srv6ServiceSid {
            sid,
            behavior,
            flags: 0,
            structure,
        }],
    }])
}

/// The unspecified gateway of `prefix`'s address family. RFC 9136 §3.1: "The GW IP
/// field MUST be all bytes zero if it is not used as an Overlay Index" — and in the
/// interface-less model we originate, §4.4.1 fixes "GW IP address = 0", the egress
/// being identified by the label and next hop instead.
fn unspecified_gw(prefix: &Prefix) -> IpAddr {
    if prefix.addr().is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    }
}

/// Everything this VTEP originates into EVPN, from its resolved configuration: one
/// type-3 IMET plus a type-2 per static MAC for each EVI (RFC 7432 §7), and a type-5
/// IP Prefix per advertised subnet for each tenant IP-VRF (RFC 9136). Every route
/// carries its owner's export Route Targets plus the VXLAN encapsulation community
/// (RFC 8365 §6), and the next hop is this VTEP throughout.
///
/// Extracted from the BGP task so the origination set can be asserted directly —
/// what goes on the wire here is what a remote PE programs its forwarding from, and
/// a wrong label or a missing ext-community blackholes traffic without failing
/// anything locally.
fn evpn_origination(evpn: &EvpnConfig) -> Vec<EvpnOriginRoute> {
    let nh = vtep_next_hop_octets(evpn.vtep_ip);
    let mut out = Vec::new();
    for inst in &evpn.instances {
        let mut ext = inst.rt_export.clone();
        ext.push(encap_ext_community(TUNNEL_TYPE_VXLAN));
        // Type-3 IMET: "I participate in this EVI"; BUM floods toward our VTEP.
        // A VXLAN VTEP says so with an Ingress Replication PMSI Tunnel attribute;
        // the SRv6 flavour names its End.DT2M SID in the Prefix-SID instead.
        let srv6 = evpn_srv6_tlvs(evpn, inst.vni, true);
        out.push(EvpnOriginRoute {
            nlri: EvpnNlri::Imet {
                rd: inst.rd,
                eth_tag: 0,
                orig_ip: evpn.vtep_ip,
            },
            ext_communities: ext.clone(),
            next_hop: nh.clone(),
            pmsi_vni: srv6.is_none().then_some(inst.vni),
            srv6,
        });
        // Type-2 MAC/IP for each static MAC.
        for (mac, ip) in &inst.macs {
            out.push(EvpnOriginRoute {
                nlri: EvpnNlri::MacIp {
                    rd: inst.rd,
                    esi: Esi::ZERO,
                    eth_tag: 0,
                    mac: *mac,
                    ip: *ip,
                    label1: inst.vni,
                    label2: None,
                },
                ext_communities: ext.clone(),
                next_hop: nh.clone(),
                srv6: evpn_srv6_tlvs(evpn, inst.vni, false),
                pmsi_vni: None,
            });
        }
    }
    for vrf in &evpn.ip_vrfs {
        if vrf.prefixes.is_empty() {
            continue;
        }
        let mut ext = vrf.rt_export.clone();
        ext.push(encap_ext_community(TUNNEL_TYPE_VXLAN));
        // RFC 9136 §4.4.1 requires this "if the route is associated with an Ethernet
        // NVO tunnel" — config resolution refuses a VXLAN IP-VRF without one, so a
        // `None` here means SRv6, where the SID's behaviour supplies the context.
        if let Some(mac) = vrf.router_mac {
            ext.push(build_router_mac(mac));
        }
        // Type-5 IP Prefix: "route to this tenant subnet through me." The
        // interface-less IP-VRF-to-IP-VRF model — ESI and GW IP both zero and a
        // non-zero label, so the remote PE forwards on our next hop and L3 VNI
        // alone and takes the inner destination MAC from the Router's MAC.
        for prefix in &vrf.prefixes {
            out.push(EvpnOriginRoute {
                nlri: EvpnNlri::IpPrefix {
                    rd: vrf.rd,
                    esi: Esi::ZERO,
                    eth_tag: 0,
                    prefix: *prefix,
                    gw: unspecified_gw(prefix),
                    label: vrf.l3_vni,
                },
                ext_communities: ext.clone(),
                next_hop: nh.clone(),
                srv6: ip_vrf_srv6_tlvs(evpn, vrf.l3_vni, prefix),
                pmsi_vni: None,
            });
        }
    }
    // Multihoming (RFC 7432 §8): per segment the type-4 route and the A-D routes.
    out.extend(evpn_mh::mh_origination(evpn));
    out
}

/// One learned EVPN best route the central task asks a session to re-advertise. Its
/// next hop, the advertising VTEP, is the path's, and reflection preserves it
/// (RFC 7432 §7.7).
#[derive(Clone)]
struct EvpnPropRoute {
    nlri: EvpnNlri,
    path: Path,
}

/// One learned Loc-RIB route the central task asks a session to propagate. The
/// session builds the per-peer UPDATE from the carried [`Path`] (its AS_PATH,
/// next hop, communities, and the peer it was learned from).
#[derive(Clone)]
struct PropRoute {
    /// The destination.
    prefix: Prefix,
    /// Its selected best path, as learned.
    path: Path,
}

/// One learned path advertised to an ADD-PATH (RFC 7911) peer under a Path
/// Identifier the central task assigned, so the peer can hold several paths for the
/// same destination at once.
#[derive(Clone)]
struct AddPathRoute {
    /// The destination.
    prefix: Prefix,
    /// The Path Identifier this path is advertised under (locally assigned, stable
    /// per source path so a later withdrawal references the same id).
    path_id: u32,
    /// The path to advertise (its attributes and the peer it was learned from).
    path: Path,
}

/// One peer's identity as a session task sees it.
#[derive(Clone, Copy)]
struct PeerInfo {
    addr: IpAddr,
    remote_as: u32,
    /// Whether this iBGP peer is a route-reflector client (RFC 4456).
    rr_client: bool,
    /// How this peer relates to us (RFC 5065): iBGP, confed-eBGP or true eBGP.
    peer_type: PeerType,
    /// GTSM (RFC 5082) max hop count for this peer, if enabled.
    ttl_security: Option<u8>,
    /// Whether RFC 8212 default-deny is enforced on this peer, already resolved from
    /// the global setting and the neighbour's own override.
    require_policy: bool,
    /// Whether ADD-PATH (RFC 7911) is configured for this peer (IPv4 unicast).
    add_path: bool,
    /// Whether Extended Next Hop Encoding (RFC 5549) is configured for this peer.
    ext_nexthop: bool,
    /// Whether the L2VPN/EVPN family (RFC 7432) is configured for this peer.
    evpn: bool,
    /// Whether the FlowSpec family (RFC 8955) is configured for this peer.
    flowspec: bool,
    /// Whether the SR Policy family (RFC 9256, SAFI 73) is configured for this peer.
    srpolicy: bool,
    /// Whether the BGP-LS family (RFC 7752, SAFI 71) is configured for this peer.
    link_state: bool,
    /// Whether the VPN-IPv4 family (RFC 4364, SAFI 128) is configured for this peer.
    vpnv4: bool,
    /// This local speaker's BGP Role toward this peer (RFC 9234 §4), if configured.
    role: Option<BgpRole>,
    /// Per-session AS override (`local-as`): the OPEN My-AS, the eBGP/iBGP classification
    /// and the eBGP AS_PATH prepend all use it in place of the global AS. `None` = global.
    local_as: Option<u32>,
    /// Bind the dialled connection to this source address (`update-source`). `None` lets
    /// the kernel pick. Ignored on an accepted (inbound) session.
    update_source: Option<IpAddr>,
    /// Multihop eBGP session TTL (`ebgp-multihop`), if set. `None` uses the default TTL.
    ebgp_multihop: Option<u8>,
    /// Per-session Hold Time override (`hold-time`) proposed in the OPEN. `None` = global.
    hold_time: Option<u16>,
}

/// A message from a per-peer session task to the central RIB task.
enum PeerMsg {
    /// The session reached Established, handing the central task the channel on
    /// which to push originated routes to advertise to this peer. Carries the
    /// peer's BGP Identifier and whether this connection was inbound (accepted) or
    /// outbound (dialled), for §6.8 connection-collision detection.
    Established {
        peer: IpAddr,
        peer_id: Ipv4Addr,
        inbound: bool,
        conn_id: u64,
        /// What the peer's Graceful Restart capability (RFC 4724) offers, if it
        /// advertised one: the central task retains the listed families' routes for
        /// the Restart Time when the session drops.
        gr: Option<PeerGr>,
        /// Whether ADD-PATH send (RFC 7911) was negotiated for IPv4 unicast — the
        /// central task then advertises every candidate path to this peer (not just
        /// the single best) and drives it with [`SessionCmd::AdvertiseAddPath`].
        add_path_send: bool,
        cmd_tx: mpsc::Sender<SessionCmd>,
        /// Our local transport address on the session — for the BMP Peer Up (§4.10).
        local_addr: IpAddr,
        /// Our local TCP port.
        local_port: u16,
        /// The peer's TCP port.
        remote_port: u16,
        /// The OPEN we sent (a full BGP PDU), for the BMP Peer Up.
        sent_open: Vec<u8>,
        /// The OPEN we received (a full BGP PDU), for the BMP Peer Up.
        received_open: Vec<u8>,
        /// The Hold Time negotiated for this session (the minimum of our proposed
        /// `hold-time` and the peer's OPEN, RFC 4271 §4.2) — shown in `show bgp
        /// neighbors` so a per-neighbour override is observable.
        neg_hold: u16,
    },
    /// The session left Established / went down — flush the peer's routes, but only
    /// if `conn_id` is still the current connection (a stale loser's Down is
    /// ignored, so it can't evict the surviving session).
    /// Without `retain`, a graceful-restart helper must not keep the peer's routes.
    Down {
        peer: IpAddr,
        conn_id: u64,
        retain: bool,
    },
    /// The peer sent a ROUTE-REFRESH (RFC 2918): re-advertise our Adj-RIB-Out to it.
    /// `conn_id` guards against a stale connection (like [`PeerMsg::Down`]).
    RefreshRequest { peer: IpAddr, conn_id: u64 },
    /// The peer sent an End-of-RIB marker (RFC 4724 §2): it has finished
    /// re-advertising after a graceful restart, so any of its routes we retained as
    /// stale but it did not re-advertise can now be flushed. `conn_id` guards
    /// against a stale connection.
    EndOfRib {
        peer: IpAddr,
        conn_id: u64,
        /// The family the marker closes (RFC 4724 §2).
        afi: u16,
        safi: u8,
    },
    /// The peer sent an UPDATE.
    Update {
        peer: IpAddr,
        peer_as: u32,
        peer_id: Ipv4Addr,
        from_ebgp: bool,
        /// Whether the sending peer is a confederation-internal (confed-eBGP) peer
        /// (RFC 5065): interior for the decision, externally propagated.
        from_confed: bool,
        /// Whether the sending peer is a route-reflector client (RFC 4456).
        from_client: bool,
        /// The local interface this session rides, for pinning a received IPv6
        /// link-local next hop to it (RFC 2545); `None` if it couldn't be resolved.
        ingress_iface: Option<String>,
        update: Update,
    },
}

/// A `show bgp …` query, answered by the BGP task itself out of the state it owns.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BgpQuery {
    /// The Loc-RIB best paths, with their path attributes.
    Routes,
    /// Every candidate path in the Adj-RIB-In (all paths per destination, with their
    /// received ADD-PATH Path Identifier) — `show bgp paths`.
    Paths,
    /// The configured RPKI ROA table (RFC 6811) — `show bgp roa`.
    Roa,
    /// The configured neighbours and their session state.
    Neighbors,
    /// Render the BGP task's Prometheus metrics (`show metrics`): per-neighbour
    /// session state, established/configured counts, ROUTE-REFRESH counters and the
    /// Loc-RIB best-path count.
    Metrics,
    /// Send a ROUTE-REFRESH to this peer (RFC 2918) — `bgp refresh <addr>`. Not a
    /// read-only query, but answered the same way (with a status line).
    Refresh(IpAddr),
    /// The EVPN Loc-RIB best paths (RFC 7432) — `show bgp evpn`.
    Evpn,
    /// The per-EVI MAC-VRF views (remote MACs and the VTEP flood set) — `show evpn`.
    EvpnVnis,
    /// The multihomed Ethernet Segments (RFC 7432 §8): local segments with their
    /// peers and DFs, and the A-D state of every segment — `show bgp evpn es`.
    EvpnEs,
    /// The FlowSpec Loc-RIB installed rules (RFC 8955) — `show bgp flowspec`.
    FlowSpec,
    /// The SR Policy Loc-RIB installed policies (RFC 9256, SAFI 73) — `show bgp
    /// sr-policy` / `show sr-policy`.
    SrPolicy,
    /// The BGP-LS Loc-RIB objects (RFC 7752, SAFI 71) — `show bgp link-state`.
    LinkState,
    /// The VPN-IPv4 table (RFC 4364): exported routes and the best received path per
    /// `(RD, prefix)` — `show bgp vpnv4`.
    Vpnv4,
    /// Each VPNv4 VRF's settings and the routes it imports — `show bgp vpnv4 vrf`.
    Vpnv4Vrfs,
    /// Dynamically originate (or withdraw) a type-2 EVPN MAC/IP route at runtime —
    /// `evpn advertise|withdraw <vni> <mac> [ip]`. The write-side counterpart to the
    /// `monitor evpn` read feed: the fabric datapath calls this when it learns (or
    /// ages out) a local MAC. Not a read-only query, but answered the same way (with a
    /// status line). Updates the persistent origination set so peers connecting later
    /// also receive it, and pushes to every currently-established EVPN session.
    EvpnAdvertise {
        /// The L2 VNI whose EVI the route belongs to (selects the RD / RTs).
        vni: u32,
        /// The MAC to advertise or withdraw.
        mac: [u8; 6],
        /// Optional host IP for remote ARP/ND suppression (type-2 MAC/IP).
        ip: Option<IpAddr>,
        /// The local interface the MAC was learned on. On an interface of a
        /// `[[bgp.evpn.segment]]` the route carries the segment's ESI.
        interface: Option<String>,
        /// `true` to withdraw the route, `false` to advertise it.
        withdraw: bool,
    },
}

/// A control-socket query plus the channel to answer it on.
pub type BgpQueryRequest = crate::query::QueryRequest<BgpQuery>;

/// One neighbour's tracked state in the BGP task.
struct NeighborState {
    remote_as: u32,
    established: bool,
    /// How many ROUTE-REFRESH requests this peer has sent us (RFC 2918) — a visible
    /// signal in `show bgp neighbors` that a refresh was honoured.
    refreshes_received: u64,
    /// How much reachability from this peer RFC 8212 default-deny discarded for want of
    /// an import policy, counted in NLRI — a prefix the peer sends twice counts twice,
    /// since this measures what was thrown away rather than the size of a RIB that was
    /// never built. A rising count is the answer to "the session is up, so why is the
    /// RIB empty?".
    policy_denied_in: u64,
    /// The operator's free-form label for this neighbour (`description`), if any.
    description: Option<String>,
    /// Whether this neighbour is administratively shut down (`shutdown`).
    shutdown: bool,
    /// The Hold Time negotiated with this peer on the current session (the minimum of
    /// our proposed `hold-time` and the peer's), shown in `show bgp neighbors`. `None`
    /// while the session is not Established.
    negotiated_hold: Option<u16>,
}

/// A neighbour summary handed to the (pure) renderer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NeighborSummary {
    /// The peer's address.
    pub addr: IpAddr,
    /// The peer's AS.
    pub remote_as: u32,
    /// Whether the session is currently Established.
    pub established: bool,
    /// How many ROUTE-REFRESH requests this peer has sent us (RFC 2918).
    pub refreshes_received: u64,
    /// How much received reachability (in NLRI) RFC 8212 default-deny discarded for
    /// want of an import policy on this peer.
    pub policy_denied_in: u64,
    /// The operator's free-form label for this neighbour (`description`), if any.
    pub description: Option<String>,
    /// Whether this neighbour is administratively shut down (`shutdown`).
    pub shutdown: bool,
    /// The Hold Time negotiated on the current session, if Established (`None` otherwise).
    pub negotiated_hold: Option<u16>,
}

/// One prefix in the central task's origination set, with the COMMUNITIES to
/// attach and whether it came from `[bgp] network` (configured — never withdrawn
/// by redistribution) or from redistribution (withdrawable when its source goes).
struct OriginEntry {
    communities: Vec<u32>,
    large_communities: Vec<(u32, u32, u32)>,
    ext_communities: Vec<[u8; 8]>,
    configured: bool,
}

/// Whether `aggregate` strictly covers `contributor`: same family, the contributor
/// falls inside the aggregate, and it is strictly more specific (a longer prefix).
/// An aggregate never contributes to itself.
fn covers(aggregate: &Prefix, contributor: &Prefix) -> bool {
    aggregate.is_ipv4() == contributor.is_ipv4()
        && contributor.len() > aggregate.len()
        && aggregate.contains(contributor.addr())
}

/// The effective set of routes to advertise, keyed by prefix: the origination set
/// (configured `network`s and redistributed prefixes) transformed by the configured
/// aggregates (RFC 4271 §9.2.2.2). An aggregate becomes active — added as an
/// ATOMIC_AGGREGATE/AGGREGATOR route — when at least one originated route is strictly
/// more specific and falls inside it; `summary_only` then suppresses those
/// contributors, leaving only the aggregate.
fn effective_origination(
    originated: &BTreeMap<Prefix, OriginEntry>,
    aggregates: &[Aggregate],
) -> BTreeMap<Prefix, OriginRoute> {
    let mut out: BTreeMap<Prefix, OriginRoute> = originated
        .iter()
        .map(|(prefix, e)| {
            (
                *prefix,
                OriginRoute {
                    prefix: *prefix,
                    communities: e.communities.clone(),
                    large_communities: e.large_communities.clone(),
                    ext_communities: e.ext_communities.clone(),
                    atomic_aggregate: false,
                },
            )
        })
        .collect();
    for agg in aggregates {
        let contributors: Vec<Prefix> = originated
            .keys()
            .copied()
            .filter(|c| covers(&agg.prefix, c))
            .collect();
        if contributors.is_empty() {
            continue; // no more-specific present: the aggregate is not advertised
        }
        if agg.summary_only {
            for c in &contributors {
                out.remove(c);
            }
        }
        // The aggregate itself: empty tag set, ATOMIC_AGGREGATE + AGGREGATOR. It
        // overrides any equal-prefix originated entry (not a contributor anyway).
        out.insert(
            agg.prefix,
            OriginRoute {
                prefix: agg.prefix,
                communities: vec![],
                large_communities: vec![],
                ext_communities: vec![],
                atomic_aggregate: true,
            },
        );
    }
    out
}

fn neighbor_summaries(neighbors: &BTreeMap<IpAddr, NeighborState>) -> Vec<NeighborSummary> {
    neighbors
        .iter()
        .map(|(addr, n)| NeighborSummary {
            addr: *addr,
            remote_as: n.remote_as,
            established: n.established,
            refreshes_received: n.refreshes_received,
            policy_denied_in: n.policy_denied_in,
            description: n.description.clone(),
            shutdown: n.shutdown,
            negotiated_hold: n.negotiated_hold,
        })
        .collect()
}

/// The origin AS of a route per RFC 6811 §2: the right-most AS of the AS_PATH (the last
/// element of its last segment). `None` for an empty AS_PATH (a locally-originated or
/// plain iBGP route with no path), in which case the caller falls back to the peer AS.
fn origin_as(as_path: &[AsPathSegment]) -> Option<u32> {
    as_path.iter().rev().find_map(|seg| match seg {
        // The origin segment's last AS is the origin (sequences keep order).
        AsPathSegment::Sequence(a) | AsPathSegment::ConfedSequence(a) => a.last().copied(),
        // An AS_SET origin is unordered; RFC 6811 leaves it to local policy — take a
        // member so a set-origined route is still validated rather than skipped.
        AsPathSegment::Set(a) | AsPathSegment::ConfedSet(a) => a.first().copied(),
    })
}

/// Render the RPKI ROA table (RFC 6811), one VRP per line — `show bgp roa`.
pub fn render_roa_table(roa: &RoaTable) -> String {
    if roa.is_empty() {
        return "no rpki roas configured\n".to_string();
    }
    let mut out = String::new();
    for r in roa.iter() {
        let _ = writeln!(
            out,
            "{} maxlen {} as {}",
            r.prefix, r.max_length, r.origin_as
        );
    }
    out
}

/// Render the BGP Loc-RIB best paths, one per line (à la `show ip bgp`). When the ROA
/// table is non-empty each route is tagged with its RPKI validity (RFC 6811).
pub fn render_bgp_routes(rib: &BgpRib, roa: &RoaTable) -> String {
    if rib.is_empty() {
        return "no bgp routes\n".to_string();
    }
    let mut out = String::new();
    for (prefix, path) in rib.iter_best() {
        let _ = write!(out, "{prefix} via {}", path.next_hop);
        let as_path = format_as_path(&path.as_path);
        if as_path.is_empty() {
            out.push_str(" as-path i"); // empty AS_PATH: locally/iBGP-originated
        } else {
            let _ = write!(out, " as-path {as_path}");
        }
        if !path.communities.is_empty() {
            let comms: Vec<String> = path
                .communities
                .iter()
                .map(|c| format_community(*c))
                .collect();
            let _ = write!(out, " communities {}", comms.join(" "));
        }
        if !path.large_communities.is_empty() {
            let comms: Vec<String> = path
                .large_communities
                .iter()
                .map(|c| format_large_community(*c))
                .collect();
            let _ = write!(out, " large-communities {}", comms.join(" "));
        }
        if !path.ext_communities.is_empty() {
            let comms: Vec<String> = path
                .ext_communities
                .iter()
                .map(|c| format_ext_community(*c))
                .collect();
            let _ = write!(out, " ext-communities {}", comms.join(" "));
        }
        let _ = write!(out, " localpref {}", path.local_pref);
        if path.med != 0 {
            let _ = write!(out, " med {}", path.med);
        }
        let _ = write!(out, " origin {}", origin_str(path.origin));
        // RPKI origin validity (RFC 6811), shown only when ROAs are configured.
        if !roa.is_empty() {
            let origin = origin_as(&path.as_path).unwrap_or(path.peer_as);
            let _ = write!(out, " rpki {}", roa.validate(prefix, origin).as_str());
        }
        out.push('\n');
    }
    out
}

/// Render the EVPN Loc-RIB best paths (RFC 7432), one per line — `show bgp evpn`.
pub fn render_bgp_evpn(rib: &EvpnRib) -> String {
    if rib.is_empty() {
        return "no evpn routes\n".to_string();
    }
    let mut out = String::new();
    for (nlri, path) in rib.iter_best() {
        let _ = writeln!(
            out,
            "{nlri}  via {}  from {}",
            path.next_hop, path.peer_addr
        );
    }
    out
}

/// Render the FlowSpec Loc-RIB installed rules (RFC 8955), one per line —
/// `show bgp flowspec`. Each line carries the match components, the
/// traffic-filtering action(s) recovered from the best path's ext-communities
/// (§7), and the advertising peer.
pub fn render_bgp_flowspec(rib: &FlowSpecRib) -> String {
    if rib.is_empty() {
        return "no flowspec rules\n".to_string();
    }
    let mut out = String::new();
    for (nlri, path) in rib.iter_best() {
        let actions = actions_of(path);
        let action = if actions.is_empty() {
            "no-action".to_string()
        } else {
            actions
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(out, "{nlri}  ->  {action}  from {}", path.peer_addr);
    }
    out
}

/// Render the selected SR Policies (RFC 9256 §2.9) — `show bgp sr-policy` /
/// `show sr-policy`. One line per active `(colour, endpoint)` policy, with the
/// winning candidate's preference, binding SID, name and segment list. The
/// wren-side deliverable stops at the RIB and its `show`; programming the SID list
/// into a forwarding datapath (the fabric eBPF steering) is done elsewhere.
pub fn render_bgp_srpolicy(rib: &SrPolicyRib) -> String {
    let installed = rib.installed();
    if installed.is_empty() {
        return "no sr policies\n".to_string();
    }
    let mut out = String::new();
    for p in installed {
        let enc = &p.encoding;
        let segs: Vec<String> = enc
            .segment_lists
            .iter()
            .flat_map(|sl| sl.segments.iter())
            .map(render_segment)
            .collect();
        let name = enc.policy_name.as_deref().unwrap_or("-");
        let bsid = render_binding_sid(&enc.binding_sid);
        let _ = writeln!(
            out,
            "color {} endpoint {} pref {} bsid {} name {} segments [{}]",
            p.color,
            p.endpoint,
            enc.effective_preference(),
            bsid,
            name,
            segs.join(", "),
        );
    }
    out
}

/// Render one SR Policy segment for `show`.
fn render_segment(seg: &wren_bgp::sr_policy::Segment) -> String {
    use wren_bgp::sr_policy::Segment;
    match seg {
        Segment::Srv6Sid { sid, .. } => std::net::Ipv6Addr::from(*sid).to_string(),
        Segment::MplsLabel(label) => format!("label:{label}"),
    }
}

/// Render an SR Policy binding SID for `show`.
fn render_binding_sid(bsid: &wren_bgp::sr_policy::BindingSid) -> String {
    use wren_bgp::sr_policy::BindingSid;
    match bsid {
        BindingSid::None => "-".to_string(),
        BindingSid::Srv6Sid(sid) => std::net::Ipv6Addr::from(*sid).to_string(),
        BindingSid::MplsLabel(label) => format!("label:{label}"),
    }
}

/// Render the BGP-LS Loc-RIB objects (RFC 7752) — `show bgp link-state`. One line per
/// Link-State object (node / link / prefix) with the identifying descriptors and the
/// key attributes (node name, IGP metric, admin group, SRLGs, SR presence). This is
/// the topology a controller consumes; wren does not export its own IGP into BGP-LS.
pub fn render_bgp_linkstate(rib: &LinkStateRib) -> String {
    use wren_bgp::link_state::{
        format_router_id, LsObjectKind, TLV_LOCAL_NODE_DESCRIPTORS, TLV_REMOTE_NODE_DESCRIPTORS,
    };
    if rib.is_empty() {
        return "no link-state objects\n".to_string();
    }
    let mut out = String::new();
    for (nlri, entry) in rib.iter_best() {
        let attr = &entry.attr;
        let local = nlri
            .igp_router_id(TLV_LOCAL_NODE_DESCRIPTORS)
            .map(|id| format_router_id(&id))
            .unwrap_or_else(|| "?".to_string());
        // The object-identifying middle field: the endpoint(s) or prefix.
        let ident = match nlri.kind {
            LsObjectKind::Node => local.clone(),
            LsObjectKind::Link => {
                let remote = nlri
                    .igp_router_id(TLV_REMOTE_NODE_DESCRIPTORS)
                    .map(|id| format_router_id(&id))
                    .unwrap_or_else(|| "?".to_string());
                format!("{local} -> {remote}")
            }
            LsObjectKind::Ipv4Prefix | LsObjectKind::Ipv6Prefix => nlri
                .prefix()
                .map(|p| format!("{local}: {p}"))
                .unwrap_or_else(|| local.clone()),
        };
        // The attribute detail relevant to the object kind.
        let mut detail = Vec::new();
        if let Some(name) = attr.node_name() {
            detail.push(format!("name {name}"));
        }
        if let Some(m) = attr.igp_metric() {
            detail.push(format!("metric {m}"));
        }
        if let Some(ag) = attr.admin_group() {
            detail.push(format!("admin-group 0x{ag:08x}"));
        }
        let srlgs = attr.srlgs();
        if !srlgs.is_empty() {
            let s: Vec<String> = srlgs.iter().map(|s| s.to_string()).collect();
            detail.push(format!("srlg [{}]", s.join(",")));
        }
        if attr.has_sr() {
            detail.push("sr".to_string());
        }
        let _ = writeln!(
            out,
            "{} {}  [{}]  from {}",
            nlri.kind,
            ident,
            detail.join(", "),
            entry.path.peer_addr
        );
    }
    out
}

/// Render the per-EVI MAC-VRF views (RFC 7432 §9) followed by the per-tenant
/// IP-VRF views (RFC 9136): each instance's remote-MAC table (type-2) and
/// remote-VTEP flood set (type-3), then each IP-VRF's remote prefixes (type-5) —
/// `show evpn`.
pub fn render_evpn_vnis(
    evis: &[(EvpnInstanceCfg, EviTable)],
    ip_vrfs: &[(IpVrfCfg, IpVrfTable)],
    mh: &MhTable,
) -> String {
    if evis.is_empty() && ip_vrfs.is_empty() {
        return "no evpn instances configured\n".to_string();
    }
    let mut out = String::new();
    for (inst, table) in evis {
        let _ = writeln!(out, "EVI {} vni {} rd {}", inst.evi, inst.vni, inst.rd);
        for ((eth_tag, mac), rm) in table.iter_macs() {
            // A MAC behind a segment shows where it is forwarded after aliasing and
            // mass withdrawal, and names its segment; a single-homed MAC reads as
            // it always has.
            let mh_mac = mh.mac(inst.vni, *eth_tag, *mac);
            let target = match mh_mac {
                Some((_, Some(t))) => (t.vtep, t.srv6_sid),
                _ => (rm.vtep, rm.srv6_sid),
            };
            let _ = write!(
                out,
                "  mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} -> vtep {}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], target.0
            );
            if let Some(ip) = rm.ip {
                let _ = write!(out, " ip {ip}");
            }
            if let Some(sid) = target.1 {
                let _ = write!(out, " srv6 {}", wren_bgp::srv6::sid_to_string(&sid));
            }
            if let Some((esi, t)) = mh_mac {
                let _ = write!(out, " esi {esi}");
                if t.is_none() {
                    out.push_str(" unreachable");
                }
            }
            out.push('\n');
        }
        for (vtep, srv6_sid) in table.iter_vteps() {
            let _ = write!(out, "  flood -> {vtep}");
            if let Some(sid) = srv6_sid {
                let _ = write!(out, " srv6 {}", wren_bgp::srv6::sid_to_string(sid));
            }
            out.push('\n');
        }
    }
    for (vrf, table) in ip_vrfs {
        let _ = writeln!(
            out,
            "IP-VRF {} l3vni {} rd {}",
            vrf.name, vrf.l3_vni, vrf.rd
        );
        for (prefix, rp) in table.iter_prefixes() {
            let _ = write!(out, "  prefix {prefix} -> vtep {}", rp.vtep);
            // The remote's L3 VNI is printed even though it usually equals ours:
            // RFC 9136 lets the two ends use different values, and a mismatch is
            // exactly the kind of thing an operator runs `show evpn` to find.
            if rp.vni != vrf.l3_vni {
                let _ = write!(out, " remote-l3vni {}", rp.vni);
            }
            if let Some(m) = rp.router_mac {
                let _ = write!(
                    out,
                    " router-mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    m[0], m[1], m[2], m[3], m[4], m[5]
                );
            }
            if let Some(gw) = rp.gw {
                let _ = write!(out, " gw {gw}");
            }
            if let Some(sid) = rp.srv6_sid {
                let _ = write!(out, " srv6 {}", wren_bgp::srv6::sid_to_string(&sid));
            }
            out.push('\n');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// EVPN monitor stream (`wren monitor evpn`) — the EVPN↔fabric bridge feed
// ---------------------------------------------------------------------------

/// How many live events may wait for one EVPN monitor subscriber — mirrors the
/// router's route-export bound so a slow `monitor evpn` client cannot make the BGP
/// task hold events without limit.
pub(crate) const EVPN_SUBSCRIBER_CAP: usize = 1024;

/// A change to the EVPN forwarding state, streamed to a monitor subscriber over
/// the control socket (`wren monitor evpn`). The stream mirrors the per-EVI
/// MAC-VRF views: first a snapshot of every current remote MAC and flood VTEP
/// (one [`MacUpdate`](EvpnEvent::MacUpdate)/[`FloodUpdate`](EvpnEvent::FloodUpdate)
/// each, terminated by [`EndOfDump`](EvpnEvent::EndOfDump)), then live
/// updates/withdrawals as EVPN routes change. This is the FPM-style feed the
/// Velstra fabric controller consumes to program its overlay maps (the EVPN↔
/// fabric bridge): the MAC-FDB, the ARP/ND suppression table and the BUM flood
/// set. Every event is keyed by the EVI's own (locally configured) L2 VNI — the
/// VNI the local datapath uses for that MAC-VRF.
#[derive(Debug, Clone)]
pub enum EvpnEvent {
    /// Learn/replace a remote MAC: tunnel frames for `mac` on `vni` to `vtep`,
    /// with `ip` bound to it (for ARP/ND suppression) when advertised.
    MacUpdate {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The remote MAC.
        mac: [u8; 6],
        /// The IP bound to the MAC, if the route advertised one.
        ip: Option<IpAddr>,
        /// The VTEP to tunnel to.
        vtep: IpAddr,
        /// The SRv6 service SID (RFC 9252) the route carried, if it uses SRv6
        /// (End.DT2U) rather than plain VXLAN.
        srv6_sid: Option<Srv6Sid>,
    },
    /// Forget a remote MAC on `vni`.
    MacWithdraw {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The MAC that is gone.
        mac: [u8; 6],
    },
    /// Add a remote VTEP to `vni`'s BUM flood set (from a type-3 IMET route).
    FloodUpdate {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The VTEP to flood BUM traffic toward.
        vtep: IpAddr,
        /// The advertised `End.DT2M` (flood) service SID when the route rides
        /// SRv6, else `None`.
        ///
        /// Deliberately a *different* SID from the `End.DT2U` one a
        /// [`Self::MacUpdate`] carries: RFC 9252 binds a SID to exactly one
        /// behaviour, so a BUM copy sent to the unicast SID is bridged to a single
        /// MAC on arrival rather than flooded — every other workload on the segment
        /// silently misses it.
        srv6_sid: Option<Srv6Sid>,
    },
    /// Remove a remote VTEP from `vni`'s BUM flood set.
    FloodWithdraw {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The VTEP that is gone.
        vtep: IpAddr,
    },
    /// Learn/replace a remote IP prefix (from a type-5 route): route traffic for
    /// `prefix` into `l3_vni` toward `vtep`. The L3 counterpart of [`Self::MacUpdate`].
    PrefixUpdate {
        /// The tenant's **L3** VNI to encapsulate with.
        l3_vni: u32,
        /// The destination subnet.
        prefix: Prefix,
        /// The PE to tunnel to.
        vtep: IpAddr,
        /// The egress PE's own MAC (RFC 9135), the inner MAC DA for symmetric IRB.
        router_mac: Option<[u8; 6]>,
        /// The overlay next hop inside the tenant VRF, when the route supplied one.
        gw: Option<IpAddr>,
        /// The SRv6 service SID (End.DT4/DT6), if the prefix rides SRv6.
        srv6_sid: Option<Srv6Sid>,
    },
    /// Forget a remote IP prefix in `l3_vni`.
    PrefixWithdraw {
        /// The tenant's L3 VNI.
        l3_vni: u32,
        /// The subnet that is gone.
        prefix: Prefix,
    },
    /// A local multihomed segment, from configuration (snapshot only).
    EsLocal {
        /// The segment's ESI.
        esi: Esi,
        /// Its configured name.
        name: String,
        /// Single-Active (`true`) or All-Active redundancy.
        single_active: bool,
        /// The VNIs it carries.
        vnis: Vec<u32>,
        /// The local interfaces attached to it.
        interfaces: Vec<String>,
    },
    /// A remote PE joined a local segment (its type-4 route was imported): BUM
    /// traffic from `pe` must not be sent back onto the segment (split horizon,
    /// RFC 8365 §8.3.1).
    EsPeerUpdate {
        /// The local segment.
        esi: Esi,
        /// The remote PE's originating IP.
        pe: IpAddr,
    },
    /// A remote PE left a local segment.
    EsPeerWithdraw {
        /// The local segment.
        esi: Esi,
        /// The PE that left.
        pe: IpAddr,
    },
    /// The Designated Forwarder of `(esi, vni)` (RFC 7432 §8.5, modulus).
    DfUpdate {
        /// The local segment.
        esi: Esi,
        /// The VNI elected for.
        vni: u32,
        /// The elected PE.
        df: IpAddr,
        /// Whether that is this router: only the DF sends BUM traffic onto the
        /// segment.
        local: bool,
    },
    /// A PE reaches segment `esi` (a per-ES A-D route).
    AdUpdate {
        /// The segment.
        esi: Esi,
        /// The advertising PE.
        pe: IpAddr,
        /// The Single-Active flag of its ESI Label community.
        single_active: bool,
        /// Its ESI label.
        label: u32,
    },
    /// A PE's last per-ES A-D route for `esi` was withdrawn (mass withdrawal).
    AdWithdraw {
        /// The segment.
        esi: Esi,
        /// The PE that no longer reaches it.
        pe: IpAddr,
    },
    /// MACs behind `esi` in `vni` are reachable through `vteps` (aliasing; with
    /// `single_active`, the MAC's own PE is primary and the others are backups).
    AliasUpdate {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The segment.
        esi: Esi,
        /// The PEs, ascending.
        vteps: Vec<IpAddr>,
        /// Whether the segment runs Single-Active.
        single_active: bool,
    },
    /// No PE reaches `esi` in `vni` any more.
    AliasWithdraw {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The segment.
        esi: Esi,
    },
    /// A remote MAC sits behind segment `esi`.
    MacEsUpdate {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The MAC.
        mac: [u8; 6],
        /// Its segment.
        esi: Esi,
    },
    /// A remote MAC is no longer bound to a segment (withdrawn, or now
    /// single-homed).
    MacEsWithdraw {
        /// The EVI's L2 VNI.
        vni: u32,
        /// The MAC.
        mac: [u8; 6],
    },
    /// Marks the end of the initial snapshot; subsequent events are live.
    EndOfDump,
}

/// A request to subscribe to the EVPN monitor stream, carrying the channel the
/// BGP task pushes [`EvpnEvent`]s down. The task replays the current MAC-VRF
/// views as updates followed by [`EvpnEvent::EndOfDump`], then delivers live
/// changes until the subscriber disconnects or falls behind (see
/// [`crate::monitor`]).
#[derive(Debug)]
pub struct EvpnSubscribe {
    /// Where to deliver the snapshot and live events. A subscriber that falls
    /// [`EVPN_SUBSCRIBER_CAP`] live events behind is sent [`Feed::FellBehind`] and
    /// dropped (it can reconnect and re-snapshot).
    pub events: mpsc::Sender<Feed<EvpnEvent>>,
}

/// Translate one per-EVI [`EviChange`] into the monitor [`EvpnEvent`] for `vni`
/// (the EVI's locally configured L2 VNI).
fn evpn_event_for(vni: u32, change: &EviChange) -> EvpnEvent {
    match change {
        EviChange::MacLearned { mac, entry, .. } => EvpnEvent::MacUpdate {
            vni,
            mac: *mac,
            ip: entry.ip,
            vtep: entry.vtep,
            srv6_sid: entry.srv6_sid,
        },
        EviChange::MacForgotten { mac, .. } => EvpnEvent::MacWithdraw { vni, mac: *mac },
        EviChange::VtepAdded { vtep, srv6_sid } => EvpnEvent::FloodUpdate {
            vni,
            vtep: *vtep,
            srv6_sid: *srv6_sid,
        },
        EviChange::VtepRemoved { vtep } => EvpnEvent::FloodWithdraw { vni, vtep: *vtep },
    }
}

/// Fold an EVPN change into an IP-VRF, unless it is a route to a destination that is
/// never routed (see [`crate::refuse`]).
fn import_into_ip_vrf(ev: &EvpnRibEvent, table: &mut IpVrfTable) -> Option<IpVrfChange> {
    if let EvpnRibEvent::Best {
        nlri: EvpnNlri::IpPrefix { prefix, .. },
        ..
    } = ev
    {
        if let Some(kind) = crate::refuse::special_use(prefix) {
            debug!(%prefix, "refused an EVPN route to a {kind} destination");
            return None;
        }
    }
    table.apply(ev)
}

/// The monitor event for one IP-VRF routing change, keyed by the tenant's L3 VNI.
fn ip_vrf_event_for(l3_vni: u32, change: &IpVrfChange) -> EvpnEvent {
    match change {
        IpVrfChange::PrefixLearned { prefix, entry } => EvpnEvent::PrefixUpdate {
            l3_vni,
            prefix: *prefix,
            vtep: entry.vtep,
            router_mac: entry.router_mac,
            gw: entry.gw,
            srv6_sid: entry.srv6_sid,
        },
        IpVrfChange::PrefixForgotten { prefix } => EvpnEvent::PrefixWithdraw {
            l3_vni,
            prefix: *prefix,
        },
    }
}

/// Register a new EVPN monitor subscriber: take every EVI's current remote-MAC
/// table and flood set, and every IP-VRF's remote prefixes, as [`EvpnEvent`]s — a
/// consistent snapshot, since the single-threaded BGP task processes no route
/// change while this runs — then a terminating [`EvpnEvent::EndOfDump`], and hand
/// it to the subscriber's own task, which delivers it before any live event. The
/// BGP task never waits for the client.
fn subscribe_evpn(
    evpn: Option<&EvpnConfig>,
    evis: &[(EvpnInstanceCfg, EviTable)],
    ip_vrfs: &[(IpVrfCfg, IpVrfTable)],
    mh: &MhTable,
    subscribers: &mut Vec<Subscriber<EvpnEvent>>,
    sub: EvpnSubscribe,
) {
    let mut snapshot = Vec::new();
    for (inst, table) in evis {
        // A MAC behind a segment is reported toward the PE it resolves to after
        // aliasing and mass withdrawal, and bound to its ESI.
        for ((eth_tag, mac), rm) in table.iter_macs() {
            snapshot.extend(evpn_mh::mac_snapshot(inst.vni, *eth_tag, *mac, rm, mh));
        }
        for (vtep, srv6_sid) in table.iter_vteps() {
            snapshot.push(EvpnEvent::FloodUpdate {
                vni: inst.vni,
                vtep: *vtep,
                srv6_sid: *srv6_sid,
            });
        }
    }
    // The L3 half of the snapshot. Without it a controller that (re)connects after
    // the type-5 routes were learned would program bridging but no routing, and see
    // nothing further until a remote prefix happened to change.
    for (vrf, table) in ip_vrfs {
        for (prefix, rp) in table.iter_prefixes() {
            snapshot.push(EvpnEvent::PrefixUpdate {
                l3_vni: vrf.l3_vni,
                prefix: *prefix,
                vtep: rp.vtep,
                router_mac: rp.router_mac,
                gw: rp.gw,
                srv6_sid: rp.srv6_sid,
            });
        }
    }
    // Multihoming: local segments, their peers and DFs, A-D state, alias sets.
    snapshot.extend(evpn_mh::mh_snapshot(evpn, mh));
    snapshot.push(EvpnEvent::EndOfDump);
    subscribers.push(Subscriber::spawn(snapshot, sub.events, EVPN_SUBSCRIBER_CAP));
}

/// Render every candidate path in the Adj-RIB-In (à la `show ip bgp` with all paths):
/// one line per path, grouped by destination, each marked `*` when it is the selected
/// best and tagged with its received ADD-PATH Path Identifier (RFC 7911). This is how
/// the multiple paths ADD-PATH keeps per destination become visible.
pub fn render_bgp_paths(rib: &BgpRib) -> String {
    let mut lines = 0;
    let mut out = String::new();
    for (prefix, peer, path_id, path) in rib.iter_paths() {
        lines += 1;
        let best = rib.best(prefix) == Some(path);
        let mark = if best { "*" } else { " " };
        let as_path = format_as_path(&path.as_path);
        let as_path = if as_path.is_empty() {
            "i".to_string()
        } else {
            as_path
        };
        let _ = writeln!(
            out,
            "{mark} {prefix} path-id {path_id} via {} from {peer} as-path {as_path} localpref {}",
            path.next_hop, path.local_pref,
        );
    }
    if lines == 0 {
        return "no bgp paths\n".to_string();
    }
    out
}

/// Render the configured neighbours and their session state.
pub fn render_bgp_neighbors(neighbors: &[NeighborSummary]) -> String {
    if neighbors.is_empty() {
        return "no bgp neighbors configured\n".to_string();
    }
    let mut out = String::new();
    for n in neighbors {
        // An administratively shut-down neighbour is reported as `admin-shutdown`
        // regardless of session state; otherwise it is Established or Idle.
        let state = if n.shutdown {
            "admin-shutdown"
        } else if n.established {
            "Established"
        } else {
            "Idle"
        };
        let _ = write!(out, "{} AS {} {}", n.addr, n.remote_as, state);
        // The Hold Time negotiated on the live session (RFC 4271 §4.2) — visible only
        // while Established, so an operator can confirm a per-neighbour `hold-time` took.
        if let Some(hold) = n.negotiated_hold {
            let _ = write!(out, " hold {hold}");
        }
        if n.refreshes_received > 0 {
            let _ = write!(out, " refreshes {}", n.refreshes_received);
        }
        // RFC 8212 default-deny discards: shown only once something has actually been
        // dropped, so the line stays quiet on a peer that has a policy — but names the
        // cause the moment an operator wonders where the routes went.
        if n.policy_denied_in > 0 {
            let _ = write!(out, " policy-denied {}", n.policy_denied_in);
        }
        if let Some(desc) = &n.description {
            let _ = write!(out, " \"{desc}\"");
        }
        out.push('\n');
    }
    out
}

/// Render the BGP task's Prometheus metrics: per-neighbour session state, the
/// established/configured neighbour counts, the ROUTE-REFRESH-received counters and
/// the Loc-RIB best-path count. Pure (snapshot in, text out) so it is unit-testable
/// like the other renderers.
pub fn render_bgp_metrics(neighbors: &[NeighborSummary], rib_routes: usize) -> String {
    let mut out = String::new();

    // Per-neighbour session up/down — the series an operator alerts on.
    crate::metrics::family(
        &mut out,
        "wren_bgp_neighbor_up",
        "Whether the BGP session to a neighbour is Established (1) or not (0).",
        "gauge",
    );
    for n in neighbors {
        let addr = n.addr.to_string();
        let asn = n.remote_as.to_string();
        crate::metrics::sample(
            &mut out,
            "wren_bgp_neighbor_up",
            &[("neighbor", &addr), ("asn", &asn)],
            u8::from(n.established),
        );
    }

    // Aggregate counts (always present, even with no neighbours, so a dashboard has
    // a stable series).
    let established = neighbors.iter().filter(|n| n.established).count();
    crate::metrics::family(
        &mut out,
        "wren_bgp_neighbors_configured",
        "Configured BGP neighbours.",
        "gauge",
    );
    crate::metrics::sample(
        &mut out,
        "wren_bgp_neighbors_configured",
        &[],
        neighbors.len(),
    );
    crate::metrics::family(
        &mut out,
        "wren_bgp_neighbors_established",
        "BGP neighbours whose session is currently Established.",
        "gauge",
    );
    crate::metrics::sample(&mut out, "wren_bgp_neighbors_established", &[], established);

    // ROUTE-REFRESH requests received, per neighbour (RFC 2918) — a counter.
    crate::metrics::family(
        &mut out,
        "wren_bgp_route_refresh_received_total",
        "ROUTE-REFRESH requests received from a neighbour (RFC 2918).",
        "counter",
    );
    for n in neighbors {
        let addr = n.addr.to_string();
        crate::metrics::sample(
            &mut out,
            "wren_bgp_route_refresh_received_total",
            &[("neighbor", &addr)],
            n.refreshes_received,
        );
    }

    // Prefixes dropped by RFC 8212 default-deny, per neighbour — a counter, so a
    // policy that has been quietly eating a peer's routes since it came up is visible
    // on a dashboard and not only to whoever runs `show bgp neighbors`.
    crate::metrics::family(
        &mut out,
        "wren_bgp_policy_denied_received_total",
        "Prefixes discarded on receipt because the eBGP peer has no import policy (RFC 8212).",
        "counter",
    );
    for n in neighbors {
        let addr = n.addr.to_string();
        crate::metrics::sample(
            &mut out,
            "wren_bgp_policy_denied_received_total",
            &[("neighbor", &addr)],
            n.policy_denied_in,
        );
    }

    // Loc-RIB best paths.
    crate::metrics::family(
        &mut out,
        "wren_bgp_rib_routes",
        "Best paths in the BGP Loc-RIB.",
        "gauge",
    );
    crate::metrics::sample(&mut out, "wren_bgp_rib_routes", &[], rib_routes);

    out
}

/// Format an AS_PATH as a space-separated list, sets in braces (à la BIRD/FRR).
fn format_as_path(segs: &[AsPathSegment]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for seg in segs {
        match seg {
            AsPathSegment::Sequence(asns) => {
                parts.extend(asns.iter().map(|a| a.to_string()));
            }
            AsPathSegment::Set(asns) => {
                let inner: Vec<String> = asns.iter().map(|a| a.to_string()).collect();
                parts.push(format!("{{{}}}", inner.join(" ")));
            }
            // Confederation segments (RFC 5065) — rendered in parentheses (à la
            // BIRD/FRR), a set inside additionally braced.
            AsPathSegment::ConfedSequence(asns) => {
                let inner: Vec<String> = asns.iter().map(|a| a.to_string()).collect();
                parts.push(format!("({})", inner.join(" ")));
            }
            AsPathSegment::ConfedSet(asns) => {
                let inner: Vec<String> = asns.iter().map(|a| a.to_string()).collect();
                parts.push(format!("({{{}}})", inner.join(" ")));
            }
        }
    }
    parts.join(" ")
}

fn origin_str(o: Origin) -> &'static str {
    match o {
        Origin::Igp => "igp",
        Origin::Egp => "egp",
        Origin::Incomplete => "incomplete",
    }
}

/// Run BGP until the daemon stops: bind the listener, dial the active peers, and
/// fold every session's events into the [`BgpRib`], announcing best-path changes.
///
/// The same task answers `show bgp …` queries off the [`BgpRib`] and the neighbour
/// table it owns, so operational state is read single-threaded with no locking —
/// the same design as the central router loop's `show routes`.
#[allow(clippy::too_many_arguments)] // engine entry point: config + every I/O channel, incl. the shutdown signal
pub async fn run(
    cfg: BgpConfig,
    updates: mpsc::Sender<RouteUpdate>,
    mut queries: mpsc::Receiver<BgpQueryRequest>,
    mut redist: mpsc::Receiver<Redistribution>,
    mut rtr_rx: mpsc::Receiver<Vec<Roa>>,
    bmp: Option<(crate::bmp_feed::BmpFeed, crate::bmp_feed::BmpLink)>,
    mut bfd: crate::bfd::BgpLink,
    mut evpn_subscribes: mpsc::Receiver<EvpnSubscribe>,
    mut flowspec_subscribes: mpsc::Receiver<FlowSpecSubscribe>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut reconfig: mpsc::Receiver<BgpReconfig>,
    mut vpn_io: VpnChannels,
) -> Result<()> {
    // The neighbour table: every configured peer, its AS and whether the session
    // is currently Established. Sorted for stable `show bgp neighbors` output.
    let mut neighbors: BTreeMap<IpAddr, NeighborState> = cfg
        .peers
        .iter()
        .map(|p| {
            (
                p.addr,
                NeighborState {
                    remote_as: p.remote_as,
                    established: false,
                    refreshes_received: 0,
                    policy_denied_in: 0,
                    description: p.description.clone(),
                    shutdown: p.shutdown,
                    negotiated_hold: None,
                },
            )
        })
        .collect();

    // BMP (RFC 7854): the feed to the monitoring-station client, which mirrors every
    // Established peer and its Adj-RIB-In so the station can always be resynchronised,
    // and the link that wakes this loop when a resynchronisation is due.
    let (mut bmp, mut bmp_link) = match bmp {
        Some((feed, link)) => (Some(feed), Some(link)),
        None => (None, None),
    };

    // The origination set: the configured `network`s up front (each carrying the
    // configured communities), plus redistributed prefixes added as they arrive.
    let mut originated: BTreeMap<Prefix, OriginEntry> = cfg
        .originate
        .iter()
        .map(|p| {
            (
                *p,
                OriginEntry {
                    communities: cfg.communities.clone(),
                    large_communities: cfg.large_communities.clone(),
                    ext_communities: cfg.ext_communities.clone(),
                    configured: true,
                },
            )
        })
        .collect();
    // Address aggregates (RFC 4271 §9.2.2.2) and the current effective advertised set
    // (the origination set transformed by the aggregates). `advertised` is the source
    // of truth for what we hand a session and the baseline incremental redistribution
    // changes are diffed against.
    let aggregates = cfg.aggregates.clone();
    let mut advertised = effective_origination(&originated, &aggregates);
    // RPKI origin validation (RFC 6811): the ROA table and whether to drop Invalid
    // routes. The table is the static `[[bgp.roa]]` set plus whatever an RTR cache
    // (RFC 8210) feeds in live; it is rebuilt on every RTR update.
    let static_roas = cfg.roas.clone();
    let mut roa = RoaTable::new(static_roas.clone());
    let rpki_reject = cfg.rpki_reject_invalid;
    // Established sessions we can push origination changes to, keyed by peer.
    let mut sessions: HashMap<IpAddr, mpsc::Sender<SessionCmd>> = HashMap::new();
    // Route fan-out to a peer must never block the central task. If a peer's command
    // queue is full it is `CMD_QUEUE` messages behind — genuinely stuck, not briefly
    // slow — so the fan-out (`fanout`) records the peer here instead of awaiting it.
    // The top of the select loop removes every recorded peer from `sessions`, which
    // closes its command channel; the session then tears itself down and reconnects,
    // resyncing cleanly. Without this a single slow peer stalls route distribution to
    // *every* other peer (a self-inflicted denial of service). A set, not a queue, so
    // it can neither overflow nor hold one peer twice.
    let teardown = PendingTeardown::default();
    // Whether each established session's connection was inbound, for §6.8 collision
    // detection (which of two racing connections to keep).
    let mut est_inbound: HashMap<IpAddr, bool> = HashMap::new();
    // The id of the current connection per peer, so a stale loser connection's Down
    // (e.g. after it was Ceased) can't evict the surviving session.
    let mut current_conn: HashMap<IpAddr, u64> = HashMap::new();
    // Graceful Restart (RFC 4724): peers that advertised GR for a unicast family,
    // mapped to what they advertised — when such a peer drops we retain the listed
    // families' routes for its Restart Time instead of withdrawing them.
    let mut gr_helper: HashMap<IpAddr, PeerGr> = HashMap::new();
    // The routes currently retained as stale per restarting peer, with the deadline
    // by which the peer must return (its Restart Timer).
    let mut stale: HashMap<IpAddr, StalePeer> = HashMap::new();
    // The link each directly connected peer is reached over, as long as we have its
    // session or hold on to its routes. If the link goes down, both end at once.
    let mut peer_links: HashMap<IpAddr, PeerLink> = HashMap::new();
    let mut scopes: HashMap<IpAddr, String> = HashMap::new();
    for p in &cfg.peers {
        scopes.extend(p.scope.clone().map(|scope| (p.addr, scope)));
    }
    let mut links = links::Changes::new();
    // Peers that exceeded their max-prefix limit (RFC 4486 §4): their session is torn
    // down and kept down — any reconnection is shut down again and their UPDATEs are
    // ignored — until the daemon is reconfigured (no auto-restart timer yet).
    let mut damped: HashSet<IpAddr> = HashSet::new();
    // Peers to which we advertise a default route (`0.0.0.0/0`) on Established. Mutable
    // so a live neighbour add/remove (SIGHUP) can adjust the set.
    let mut default_originate: HashSet<IpAddr> = cfg
        .peers
        .iter()
        .filter(|p| p.default_originate)
        .map(|p| p.addr)
        .collect();
    // Per-peer inbound import filters (RFC-style import route-maps), applied to every
    // route received from the peer before it enters the RIB. Mutable for the same reason.
    let mut imports: HashMap<IpAddr, Filter> = cfg
        .peers
        .iter()
        .filter_map(|p| p.import.clone().map(|f| (p.addr, f)))
        .collect();
    // ADD-PATH (RFC 7911): the established sessions for which send was negotiated (we
    // advertise every candidate path, not just the best), and the per-peer Adj-RIB-Out
    // state tracking which Path Identifiers we have advertised for each prefix.
    let mut addpath_send: HashSet<IpAddr> = HashSet::new();
    let mut addpath = AddPathState::default();

    let members = cfg.confederation_members.clone();
    let vrf_table = cfg.vrf_table;
    let fast_external_failover = cfg.fast_external_failover;
    // `local` is swapped for a fresh `Arc` on each live neighbour add/remove (SIGHUP),
    // so it is mutable; the initial connectors and the listener capture the startup one.
    let mut local = Arc::new(Local {
        local_as: cfg.local_as,
        router_id: cfg.router_id,
        hold_time: cfg.hold_time,
        next_hop6: cfg.next_hop6,
        cluster_id: cfg.cluster_id,
        confed_id: cfg.confederation_id,
        peers: cfg
            .peers
            .iter()
            .map(|p| {
                (
                    p.addr,
                    PeerProps {
                        remote_as: p.remote_as,
                        rr_client: p.rr_client,
                        // Classify against this peer's effective local AS (the `local-as`
                        // override if set, else the global one), so an override flips the
                        // eBGP/iBGP determination for the session (RFC 4271 §1.1).
                        peer_type: classify(
                            p.local_as.unwrap_or(cfg.local_as),
                            &members,
                            p.remote_as,
                        ),
                        ttl_security: p.ttl_security,
                        max_prefix: p.max_prefix,
                        require_policy: p.require_policy,
                        add_path: p.add_path,
                        ext_nexthop: p.ext_nexthop,
                        evpn: p.evpn,
                        flowspec: p.flowspec,
                        srpolicy: p.srpolicy,
                        link_state: p.link_state,
                        vpnv4: p.vpnv4,
                        role: p.role,
                        local_as: p.local_as,
                        ebgp_multihop: p.ebgp_multihop,
                        hold_time: p.hold_time,
                        shutdown: p.shutdown,
                    },
                )
            })
            .collect(),
        exports: cfg
            .peers
            .iter()
            .filter_map(|p| p.export.clone().map(|f| (p.addr, f)))
            .collect(),
        vrf_device: cfg.vrf_device.clone(),
        established: Arc::default(),
    });

    let (tx, mut rx) = mpsc::channel::<PeerMsg>(PEER_QUEUE);

    // A listener for inbound connections (passive peers, and the peer that wins a
    // simultaneous-open race). Port 179 needs CAP_NET_BIND_SERVICE. When any peer is
    // authenticated (TCP-MD5 or TCP-AO) we build the socket by hand to install each
    // peer's key before listening, so the kernel verifies their inbound SYNs;
    // otherwise the ordinary async bind is used unchanged.
    // Without authentication we bind a dual-stack IPv6 listener (`[::]:179`,
    // `IPV6_V6ONLY` off) so it accepts both IPv4 (as v4-mapped) and IPv6 (unnumbered,
    // RFC 5549) inbound connections. With any TCP-MD5/TCP-AO peer we use the
    // hand-built listener instead, which installs each peer's key before `listen` —
    // still dual-stack whenever any peer is IPv6, since both schemes carry the peer
    // address in a `sockaddr_storage` and work over either transport.
    let vrf_dev = cfg.vrf_device.as_deref();
    let bound = if cfg.peers.iter().any(|p| p.tcp_auth().is_enabled()) {
        bind_listener_authed(&cfg.peers, vrf_dev)
    } else {
        bind_listener_dualstack(vrf_dev)
    };
    match bound {
        Ok(listener) => {
            info!(port = PORT, "BGP listening");
            let local = local.clone();
            let tx = tx.clone();
            tokio::spawn(async move { accept_loop(listener, local, tx).await });
        }
        Err(e) => warn!(error = %e, "BGP could not bind listener; active-connect only"),
    }

    // A sender kept for the whole run so the live neighbour hot-reload (SIGHUP) can spawn
    // a connector for a newly-configured peer. It also keeps `rx` open even with no peers
    // configured; the daemon then idles on the select until shutdown (which the watch
    // channel drives), exactly as it did before.
    let conn_tx = tx.clone();
    // The cancel handle for each active connector, keyed by peer, so a de-configured
    // neighbour's connector can be stopped (flip to `true`) on a live reload.
    let mut connector_cancels: HashMap<IpAddr, tokio::sync::watch::Sender<bool>> = HashMap::new();
    // One active connector per non-passive peer. An administratively shut-down peer
    // (`shutdown`) is never dialled — and the accept loop refuses its inbound
    // connections — so it stays down until the operator clears the flag.
    for peer in &cfg.peers {
        if !should_initiate(peer.passive, peer.shutdown) {
            continue;
        }
        let cancel =
            spawn_bgp_connector(peer, cfg.local_as, &members, local.clone(), conn_tx.clone());
        connector_cancels.insert(peer.addr, cancel);
    }
    // Drop our original sender; `conn_tx`, the listener and the connectors keep theirs,
    // so `rx` stays open for the life of the daemon.
    drop(tx);

    // EVPN (RFC 7432): the local origination set (one IMET per instance plus each
    // static MAC), the EVPN Loc-RIB, the per-EVI MAC-VRFs, and which peer taught each
    // best route — the one peer that needs no re-advertisement of it.
    let mut evpn_rib = EvpnRib::new();
    let mut evis: Vec<(EvpnInstanceCfg, EviTable)> = Vec::new();
    // The L3 counterpart: one import view per tenant IP-VRF, fed the same table
    // events and folding the type-5 routes the MAC-VRFs ignore (RFC 9136).
    let mut ip_vrfs: Vec<(IpVrfCfg, IpVrfTable)> = Vec::new();
    let mut evpn_originated: Vec<EvpnOriginRoute> = Vec::new();
    let mut evpn_from: BTreeMap<EvpnKey, IpAddr> = BTreeMap::new();
    // Open EVPN monitor subscriptions (`wren monitor evpn`); each receives the
    // MAC-VRF snapshot then live changes. Closed ones are pruned on the next
    // fan-out. This is the feed the fabric controller consumes (EVPN↔fabric bridge).
    let mut evpn_subscribers: Vec<Subscriber<EvpnEvent>> = Vec::new();
    if let Some(evpn) = &cfg.evpn {
        for inst in &evpn.instances {
            evis.push((inst.clone(), EviTable::new(inst.rt_import.clone())));
        }
        for vrf in &evpn.ip_vrfs {
            ip_vrfs.push((vrf.clone(), IpVrfTable::new(vrf.rt_import.clone())));
        }
        evpn_originated = evpn_origination(evpn);
    }
    // The multihoming view (RFC 7432 §8): segment peers, DF election, A-D state and
    // alias sets. Empty, and ignoring every route, without `[bgp.evpn]`.
    let mut mh = evpn_mh::mh_table(cfg.evpn.as_ref());

    // FlowSpec (RFC 8955): the local rules to originate to FlowSpec-activated peers,
    // and the FlowSpec Loc-RIB holding the rules received from them. Unlike EVPN there
    // is no per-instance import view — a rule is stored as-is and its action is read
    // back from the best path's ext-communities. Installing the selected rules into a
    // forwarding datapath (the fabric eBPF flow classifier) is a separate, privileged
    // step and is not done here.
    let mut flowspec_rib = FlowSpecRib::new();
    // Live `monitor flowspec` clients — the datapaths that enforce what this
    // table selects.
    let mut flowspec_subscribers: Vec<Subscriber<FlowSpecEvent>> = Vec::new();
    let flowspec_originated: Vec<FlowSpecRuleCfg> = cfg
        .flowspec
        .as_ref()
        .map(|f| f.rules.clone())
        .unwrap_or_default();
    // The SR Policy RIB (RFC 9256, SAFI 73): received candidate paths with best
    // selection per (colour, endpoint). Like the FlowSpec RIB, the wren-side
    // deliverable stops here — programming the SID lists into the fabric eBPF
    // steering datapath is a separate, privileged step done elsewhere.
    let mut srpolicy_rib = SrPolicyRib::new();
    let srpolicy_originate = cfg.srpolicy_originate.clone();
    // The BGP-LS RIB (RFC 7752, SAFI 71): received Link-State objects a controller
    // consumes. Like the FlowSpec RIB, the wren-side deliverable stops here —
    // exporting the local IGP topology into BGP-LS is a separate, larger step.
    let mut link_state_rib = LinkStateRib::new();
    let link_state_originate = cfg.link_state_originate.clone();
    // BGP/MPLS L3VPN (RFC 4364): the VPN-IPv4 table, the VRFs' import views and the
    // routes the VRFs export. Imports reach the router as RIB-only VRF routes unless
    // a VRF installs them; the label is control-plane only (see `bgp_vpn`).
    let mut vpn = VpnState::new(cfg.vpn.clone());

    let mut rib = BgpRib::with_max_paths(cfg.max_paths);
    loop {
        // Evict every peer a fan-out found stuck since the last pass. Dropping its
        // Sender closes the session's command channel, so the session tears itself
        // down and reconnects to resync; the ensuing PeerMsg::Down does the remaining
        // cleanup. Leave `current_conn` intact so that Down is not mistaken for a
        // superseded one. Done before anything else is handled, so a teardown never
        // lands on a newer session for the same peer.
        for (addr, missed) in teardown.take() {
            if sessions.remove(&addr).is_none() {
                continue;
            }
            match missed {
                Missed::QueueFull => {
                    warn!(peer = %addr, "BGP peer command queue full; tearing the session down to resync");
                }
                Missed::SessionEnded => {
                    debug!(peer = %addr, "BGP session already ended; its Down is on the way");
                }
            }
        }
        // The nearest Restart Timer deadline across all restarting peers (RFC 4724);
        // the timer future fires when it elapses, or never if none are pending.
        let next_stale = stale.values().map(|s| s.deadline).min();
        let restart_timer = async move {
            match next_stale {
                Some(d) => sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(restart_timer);

        let msg = tokio::select! {
            // Graceful shutdown (M10): send every established peer a Cease
            // "Administrative Shutdown" so it tears the session down immediately
            // instead of waiting out the hold timer, give the per-peer session
            // tasks a brief moment to flush those NOTIFICATIONs, then exit.
            _ = shutdown.changed() => {
                info!("BGP shutting down; sending Cease (Administrative Shutdown) to peers");
                // Never wait on a stuck session: one whose queue is full sees its
                // channel close when we return and resets itself.
                for tx in sessions.values() {
                    let _ = tx.try_send(SessionCmd::CeaseAdmin);
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                return Ok(());
            }
            msg = rx.recv() => match msg {
                Some(msg) => msg,
                None => break, // all sessions gone — daemon shutting down
            },
            () = &mut restart_timer => {
                // A restarting peer did not return in time: flush its stale routes.
                let now = Instant::now();
                let expired: Vec<IpAddr> =
                    stale.iter().filter(|(_, s)| s.deadline <= now).map(|(p, _)| *p).collect();
                for p in expired {
                    if let Some(s) = stale.remove(&p) {
                        warn!(peer = %p, count = s.len(), "BGP graceful restart timer expired; flushing stale routes");
                        flush_stale(p, s.prefixes.iter().copied(), &mut rib, vrf_table, &updates, &sessions, &teardown).await;
                        propagate_addpath_all(
                            s.prefixes,
                            &rib,
                            &local,
                            &mut addpath,
                            &addpath_send,
                            &sessions,
                            &teardown,
                        )
                        .await;
                        flush_stale_vpn(p, s.vpn, &mut vpn, &updates).await;
                    }
                }
                continue;
            }
            wake = crate::bmp_feed::wake(&mut bmp_link, bmp.as_ref().is_some_and(|b| b.is_dirty())) => {
                // A BMP snapshot was requested or can now be queued; never awaits the client.
                if let Some(feed) = bmp.as_mut() {
                    feed.on_wake(wake);
                }
                continue;
            }
            Some(req) = queries.recv() => {
                let resp = match req.query {
                    BgpQuery::Routes => render_bgp_routes(&rib, &roa),
                    BgpQuery::Paths => render_bgp_paths(&rib),
                    BgpQuery::Roa => render_roa_table(&roa),
                    BgpQuery::Neighbors => render_bgp_neighbors(&neighbor_summaries(&neighbors)),
                    BgpQuery::Metrics => {
                        render_bgp_metrics(&neighbor_summaries(&neighbors), rib.iter_best().count())
                    }
                    BgpQuery::Refresh(addr) => match sessions.get(&addr) {
                        Some(cmd_tx) => {
                            if fanout(cmd_tx, addr, SessionCmd::SendRefresh, &teardown) {
                                format!("route refresh sent to {addr}\n")
                            } else {
                                format!("session to {addr} takes no commands; resetting it\n")
                            }
                        }
                        None => format!("no established session to {addr}\n"),
                    },
                    BgpQuery::Evpn => render_bgp_evpn(&evpn_rib),
                    BgpQuery::EvpnVnis => render_evpn_vnis(&evis, &ip_vrfs, &mh),
                    BgpQuery::EvpnEs => evpn_mh::render_evpn_es(cfg.evpn.as_ref(), &mh),
                    BgpQuery::FlowSpec => render_bgp_flowspec(&flowspec_rib),
                    BgpQuery::SrPolicy => render_bgp_srpolicy(&srpolicy_rib),
                    BgpQuery::LinkState => render_bgp_linkstate(&link_state_rib),
                    BgpQuery::Vpnv4 => vpn.render(),
                    BgpQuery::Vpnv4Vrfs => vpn.render_vrfs(),
                    // Dynamic type-2 origination/withdrawal (`evpn advertise|withdraw`).
                    // Update the persistent origination set (so peers that connect later
                    // still get it) then push to every established EVPN-activated session.
                    BgpQuery::EvpnAdvertise { vni, mac, ip, interface, withdraw } => {
                        match cfg.evpn.as_ref() {
                            None => "evpn not configured\n".to_string(),
                            Some(evpn) => match evis.iter().find(|(i, _)| i.vni == vni) {
                                None => format!("no evpn instance for vni {vni}\n"),
                                Some((inst, _)) => runtime_evpn_mac(
                                    evpn,
                                    inst,
                                    RuntimeMac { mac, ip, interface, withdraw },
                                    &mut evpn_originated,
                                    &local,
                                    &sessions,
                                    &teardown,
                                ),
                            },
                        }
                    }
                };
                let _ = req.respond.send(resp);
                continue;
            }
            Some(r) = redist.recv() => {
                apply_redistribution(
                    r,
                    &mut originated,
                    &aggregates,
                    &mut advertised,
                    &sessions,
                    &teardown,
                )
                    .await;
                continue;
            }
            // A VRF's best route changed in a table it exports to VPNv4 (RFC 4364):
            // advertise or withdraw the VPN route on every VPNv4-activated session.
            Some((table, r)) = vpn_io.redist.recv() => {
                if let Some(out) = vpn.local(table, r) {
                    for (addr, cmd_tx) in &sessions {
                        if local.peers.get(addr).is_some_and(|pp| pp.vpnv4) {
                            let cmd = match &out {
                                VpnOut::Advertise(a) => SessionCmd::AdvertiseVpn(vec![a.clone()]),
                                VpnOut::Withdraw(n) => SessionCmd::WithdrawVpn(vec![*n]),
                            };
                            fanout(cmd_tx, *addr, cmd, &teardown);
                        }
                    }
                }
                continue;
            }
            // A new `wren monitor vpnv4` client: replay the label bindings and the
            // imported routes, then retain it for live changes.
            Some(sub) = vpn_io.subscribes.recv() => {
                vpn.subscribe(sub);
                continue;
            }
            // An RTR cache (RFC 8210) pushed a fresh ROA set: rebuild the table as the
            // static ROAs plus the live feed. When rejecting Invalid routes, revalidate
            // the paths we hold and withdraw any that have just become Invalid (the
            // safety direction; a previously-rejected route was never stored, so it
            // returns only when the peer re-advertises it).
            Some(feed) = rtr_rx.recv() => {
                let mut all = static_roas.clone();
                all.extend(feed);
                roa = RoaTable::new(all);
                if rpki_reject && !roa.is_empty() {
                    let now_invalid = rpki_invalid_paths(&rib, &roa);
                    for &(pfx, peer, path_id) in &now_invalid {
                        debug!(%pfx, "RPKI: route became invalid after RTR update; withdrawing");
                        if let Some(ev) = rib.withdraw_with_id(peer, path_id, pfx) {
                            apply_event(ev, vrf_table, &updates, &sessions, &teardown).await;
                        }
                    }
                    propagate_addpath_all(
                        now_invalid.into_iter().map(|(pfx, ..)| pfx),
                        &rib,
                        &local,
                        &mut addpath,
                        &addpath_send,
                        &sessions,
                        &teardown,
                    )
                    .await;
                }
                continue;
            }
            // A BFD session (RFC 5880) to a peer went down: tear the BGP session to
            // it down at once instead of waiting for the Hold Timer. The connector
            // then reconnects as usual once the path (and BFD) recover. Harmless if
            // the peer is not currently established (no session to shut). A session
            // too far behind to take the command is evicted instead, which resets it
            // and reports Down just the same.
            Some(crate::bfd_path::Target { peer, .. }) = bfd.down.recv() => {
                if let Some(cmd_tx) = sessions.get(&peer) {
                    info!(%peer, "BFD session down; tearing down BGP session");
                    fanout(cmd_tx, peer, SessionCmd::BfdDown, &teardown);
                } else {
                    debug!(%peer, "BFD down for a peer with no established BGP session");
                }
                continue;
            }
            _ = links.changed() => {
                let lost: Vec<IpAddr> =
                    peer_links.iter().filter(|(_, l)| l.went_down()).map(|(p, _)| *p).collect();
                for peer in lost {
                    if let Some(cmd_tx) = sessions.get(&peer) {
                        info!(%peer, interface = %peer_links[&peer].ifname, "BGP peer's link went down; tearing down the session");
                        fanout(cmd_tx, peer, SessionCmd::LinkDown, &teardown);
                    } else if let Some(s) = stale.remove(&peer) {
                        // It restarts, but the path to it is gone.
                        info!(%peer, count = s.len(), "BGP graceful restart: the peer's link went down; flushing stale routes");
                        flush_stale(peer, s.prefixes, &mut rib, vrf_table, &updates, &sessions, &teardown).await;
                        flush_stale_vpn(peer, s.vpn, &mut vpn, &updates).await;
                    }
                }
                continue;
            }
            // A new `wren monitor evpn` client: replay the MAC-VRF snapshot, then
            // retain it for live changes (the EVPN↔fabric bridge feed).
            Some(sub) = evpn_subscribes.recv() => {
                subscribe_evpn(cfg.evpn.as_ref(), &evis, &ip_vrfs, &mh, &mut evpn_subscribers, sub);
                continue;
            }
            // A new `wren monitor flowspec` client: replay the installed rules,
            // then retain it for live changes (the mitigation feed).
            Some(sub) = flowspec_subscribes.recv() => {
                subscribe_flowspec(&flowspec_rib, &mut flowspec_subscribers, sub);
                continue;
            }
            // A live configuration reload (SIGHUP) added and/or removed neighbours. Bring
            // the added peers up and tear the removed ones down cleanly; unchanged peers
            // (named in neither list) keep their session and learned routes untouched.
            Some(rc) = reconfig.recv() => {
                // Remove first, so re-adding the same address in one reload frees its slot
                // before the add re-creates it.
                for addr in rc.remove {
                    // Stop the connector re-dialling this peer.
                    if let Some(cancel) = connector_cancels.remove(&addr) {
                        let _ = cancel.send(true);
                    }
                    // Cleanly Cease an Established session ("Peer De-configured", RFC 4486
                    // §4); the session does not report Down — we withdraw its routes here.
                    // If its queue is full, dropping the Sender closes it and the session
                    // resets itself (its Down is then ignored: `current_conn` is cleared).
                    if let Some(cmd_tx) = sessions.remove(&addr) {
                        let _ = cmd_tx.try_send(SessionCmd::CeaseDeconfigured);
                    }
                    info!(peer = %addr, "BGP neighbour de-configured; removing session");
                    // BMP Peer Down (RFC 7854 §4.9) for the removed peer, best-effort.
                    if let Some(feed) = bmp.as_mut() {
                        feed.peer_down(addr);
                    }
                    // Forget every scrap of this peer's state.
                    local.established.remove(addr);
                    neighbors.remove(&addr);
                    est_inbound.remove(&addr);
                    current_conn.remove(&addr);
                    peer_links.remove(&addr);
                    scopes.remove(&addr);
                    gr_helper.remove(&addr);
                    stale.remove(&addr);
                    damped.remove(&addr);
                    default_originate.remove(&addr);
                    imports.remove(&addr);
                    addpath_send.remove(&addr);
                    addpath.drop_peer(addr);
                    // Withdraw everything this peer taught us across every RIB (no
                    // graceful-restart retention for a de-configured peer).
                    let taught = rib.prefixes_from(addr);
                    for ev in rib.withdraw_peer(addr) {
                        apply_event(ev, vrf_table, &updates, &sessions, &teardown).await;
                    }
                    propagate_addpath_all(
                        taught,
                        &rib,
                        &local,
                        &mut addpath,
                        &addpath_send,
                        &sessions,
                        &teardown,
                    )
                    .await;
                    for ev in evpn_rib.withdraw_peer(addr) {
                        handle_evpn_event(
                            ev,
                            &mut evis,
                            &mut ip_vrfs,
                            &mut mh,
                            &mut evpn_from,
                            &mut evpn_subscribers,
                            &local,
                            &sessions,
                            &teardown,
                        )
                        .await;
                    }
                    for ev in flowspec_rib.withdraw_peer(addr) {
                        log_flowspec_event(&ev);
                        fanout_monitor(&mut flowspec_subscribers, flowspec_event_for(&ev));
                    }
                    for ev in srpolicy_rib.withdraw_peer(addr) {
                        log_srpolicy_event(&ev);
                    }
                    for ev in link_state_rib.withdraw_peer(addr) {
                        log_linkstate_event(&ev);
                    }
                    for u in vpn.peer_down(addr) {
                        let _ = updates.send(u).await;
                    }
                    // Drop the peer from the shared `Local` so later per-peer lookups in
                    // the central task no longer see it.
                    let mut peers = local.peers.clone();
                    let mut exports = local.exports.clone();
                    peers.remove(&addr);
                    exports.remove(&addr);
                    local = Arc::new(local_with_peers(&local, peers, exports));
                }
                // Bring up the newly-configured peers.
                for peer in rc.add {
                    let addr = peer.addr;
                    // A peer already present (e.g. only its attributes changed, which is
                    // out of scope) is left running untouched.
                    if neighbors.contains_key(&addr) {
                        debug!(peer = %addr, "BGP reconfig: neighbour already present; leaving it untouched");
                        continue;
                    }
                    scopes.extend(peer.scope.clone().map(|scope| (addr, scope)));
                    info!(peer = %addr, remote_as = peer.remote_as, "BGP neighbour configured; starting session");
                    neighbors.insert(
                        addr,
                        NeighborState {
                            remote_as: peer.remote_as,
                            established: false,
                            refreshes_received: 0,
                            policy_denied_in: 0,
                            description: peer.description.clone(),
                            shutdown: peer.shutdown,
                            negotiated_hold: None,
                        },
                    );
                    if peer.default_originate {
                        default_originate.insert(addr);
                    }
                    if let Some(f) = peer.import.clone() {
                        imports.insert(addr, f);
                    }
                    // Add the peer to the shared `Local` (its props + export filter) so the
                    // central task and the new connector see it.
                    let mut peers = local.peers.clone();
                    let mut exports = local.exports.clone();
                    peers.insert(
                        addr,
                        PeerProps {
                            remote_as: peer.remote_as,
                            rr_client: peer.rr_client,
                            peer_type: classify(
                                peer.local_as.unwrap_or(local.local_as),
                                &members,
                                peer.remote_as,
                            ),
                            ttl_security: peer.ttl_security,
                            max_prefix: peer.max_prefix,
                            require_policy: peer.require_policy,
                            add_path: peer.add_path,
                            ext_nexthop: peer.ext_nexthop,
                            evpn: peer.evpn,
                            flowspec: peer.flowspec,
                            srpolicy: peer.srpolicy,
                            link_state: peer.link_state,
                            vpnv4: peer.vpnv4,
                            role: peer.role,
                            local_as: peer.local_as,
                            ebgp_multihop: peer.ebgp_multihop,
                            hold_time: peer.hold_time,
                            shutdown: peer.shutdown,
                        },
                    );
                    if let Some(f) = peer.export.clone() {
                        exports.insert(addr, f);
                    }
                    local = Arc::new(local_with_peers(&local, peers, exports));
                    // Dial the peer (active). A passive added peer would rely on the accept
                    // loop, which holds the startup `Local` snapshot and does not know it —
                    // a documented limitation of live neighbour add. An admin-shutdown peer
                    // is added to state but never dialled.
                    if peer.shutdown {
                        info!(peer = %addr, "BGP reconfig: neighbour is admin-shutdown; not dialling");
                    } else if peer.passive {
                        warn!(peer = %addr, "BGP reconfig: adding a passive neighbour at runtime is unsupported; not dialling");
                    } else {
                        let cancel = spawn_bgp_connector(
                            &peer,
                            local.local_as,
                            &members,
                            local.clone(),
                            conn_tx.clone(),
                        );
                        connector_cancels.insert(addr, cancel);
                    }
                }
                continue;
            }
        };
        match msg {
            PeerMsg::Established {
                peer: p,
                peer_id,
                inbound,
                conn_id,
                gr,
                add_path_send: ap_send,
                cmd_tx,
                local_addr,
                local_port,
                remote_port,
                sent_open,
                received_open,
                neg_hold,
            } => {
                // A peer damped for exceeding its max-prefix limit is kept down: shut
                // any reconnection straight back down without advertising to it.
                if damped.contains(&p) {
                    debug!(peer = %p, "BGP peer is max-prefix damped; closing reconnection");
                    let _ = cmd_tx.try_send(SessionCmd::CeaseOverLimit);
                    continue;
                }
                // §6.8 connection-collision detection: if a session already exists
                // for this peer, two connections raced to Established. Keep the one
                // opened by the speaker with the higher BGP Identifier (RFC 4271
                // §6.8) and shut the other down with a Cease, so exactly one
                // survives — without churning the peer's state.
                if sessions.contains_key(&p) {
                    let keep_inbound = collision_keeps_inbound(local.router_id, peer_id);
                    let existing_inbound = est_inbound.get(&p).copied().unwrap_or(false);
                    let new_wins = inbound == keep_inbound && existing_inbound != keep_inbound;
                    if new_wins {
                        debug!(peer = %p, "BGP collision: new connection wins, dropping the old");
                        // A full queue cannot take the Shutdown; the old Sender is then
                        // dropped when the new session replaces it below, which closes
                        // the channel and resets the old session (its Down is ignored
                        // as superseded).
                        if let Some(old) = sessions.get(&p) {
                            let _ = old.try_send(SessionCmd::Shutdown);
                        }
                    } else {
                        debug!(peer = %p, "BGP collision: keeping the existing connection");
                        let _ = cmd_tx.try_send(SessionCmd::Shutdown);
                        continue;
                    }
                }
                info!(peer = %p, "BGP session established");
                bfd.local_address(p, cfg.vrf_table, local_addr);
                let props = local.peers.get(&p).filter(|_| fast_external_failover);
                let link = props.and_then(|props| {
                    PeerLink::of(props, local_addr, p, scopes.get(&p).map(String::as_str))
                });
                match link {
                    Some(link) => peer_links.insert(p, link),
                    None => peer_links.remove(&p),
                };
                // RFC 8212 default-deny, said out loud exactly once per session: a peer
                // that is up but exchanging nothing looks identical to a broken one, so
                // the reason is stated at the moment the session comes up rather than
                // left for the operator to infer from an empty RIB. Which directions are
                // silenced is spelled out, because a peer can easily have one policy and
                // not the other.
                if let Some(pp) = local.peers.get(&p) {
                    let deny_in = rfc8212_deny(
                        pp.require_policy,
                        pp.peer_type == PeerType::Ebgp,
                        imports.contains_key(&p),
                    );
                    let deny_out = rfc8212_deny(
                        pp.require_policy,
                        pp.peer_type == PeerType::Ebgp,
                        local.exports.contains_key(&p),
                    );
                    if let Some(directions) = deny_directions(deny_in, deny_out) {
                        warn!(
                            peer = %p,
                            directions,
                            "RFC 8212 default-deny: this eBGP peer has no policy in the named directions, so no routes are exchanged there — configure an import/export filter, or set `require-policy = false` on the neighbour to allow permit-all"
                        );
                    }
                }
                if let Some(n) = neighbors.get_mut(&p) {
                    n.established = true;
                    n.negotiated_hold = Some(neg_hold);
                }
                // BMP Peer Up (RFC 7854 §4.10): tell the monitoring station this
                // session is up, with both OPENs. Best-effort — never block routing.
                if let Some(feed) = bmp.as_mut() {
                    let asn = neighbors.get(&p).map(|n| n.remote_as).unwrap_or(0);
                    feed.peer_up(crate::bmp::PeerUp {
                        peer: p,
                        asn,
                        bgp_id: peer_id,
                        local_addr,
                        local_port,
                        remote_port,
                        sent_open,
                        received_open,
                    });
                }
                est_inbound.insert(p, inbound);
                current_conn.insert(p, conn_id);
                local.established.insert(p);
                // The peer is back from a restart we helped it through (RFC 4724
                // §4.2): the stale routes of a family its new OPEN does not list with
                // the forwarding state preserved are not in its forwarding plane any
                // more, so they go now. The rest is kept: the re-advertisement
                // refreshes it, and the peer's End-of-RIB (or the Restart Timer)
                // finalises it.
                if let Some(s) = stale.get_mut(&p) {
                    let gone = gr_unpreserved(gr.as_ref(), &mut s.prefixes);
                    let gone_vpn = if gr.and_then(|g| g.vpnv4) == Some(true) {
                        BTreeSet::new()
                    } else {
                        std::mem::take(&mut s.vpn)
                    };
                    if !gone.is_empty() || !gone_vpn.is_empty() {
                        info!(peer = %p, count = gone.len() + gone_vpn.len(), "BGP graceful restart: forwarding state not preserved; flushing stale routes");
                        flush_stale(
                            p,
                            gone.iter().copied(),
                            &mut rib,
                            vrf_table,
                            &updates,
                            &sessions,
                            &teardown,
                        )
                        .await;
                        propagate_addpath_all(
                            gone,
                            &rib,
                            &local,
                            &mut addpath,
                            &addpath_send,
                            &sessions,
                            &teardown,
                        )
                        .await;
                        flush_stale_vpn(p, gone_vpn, &mut vpn, &updates).await;
                    }
                }
                // Remember whether this peer can be helped through its next restart.
                match gr {
                    Some(g) if g.restart_time > 0 && g.lists_any() => {
                        gr_helper.insert(p, g);
                    }
                    _ => {
                        gr_helper.remove(&p);
                    }
                }
                // Push the current effective advertised set (origination transformed
                // by the configured aggregates) to the new session. Like every command
                // from here on this goes through `fanout`, so it never awaits the session.
                let snapshot: Vec<OriginRoute> = advertised.values().cloned().collect();
                if !snapshot.is_empty() {
                    fanout(&cmd_tx, p, SessionCmd::Advertise(snapshot), &teardown);
                }
                // Also push the current Loc-RIB best paths so the new peer learns
                // the routes we already have (the session applies the propagation
                // rules — it drops anything it taught us, and iBGP→iBGP routes).
                let prop: Vec<PropRoute> = rib
                    .iter_best()
                    .map(|(prefix, path)| PropRoute {
                        prefix: *prefix,
                        path: path.clone(),
                    })
                    .collect();
                if !prop.is_empty() {
                    fanout(&cmd_tx, p, SessionCmd::Propagate(prop), &teardown);
                }
                // default-originate: advertise 0.0.0.0/0 to this peer unconditionally
                // (next-hop-self), without installing it locally or sending it to any
                // other peer.
                if default_originate.contains(&p) {
                    if let Ok(default) = Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0) {
                        let route = OriginRoute {
                            prefix: default,
                            communities: vec![],
                            large_communities: vec![],
                            ext_communities: vec![],
                            atomic_aggregate: false,
                        };
                        fanout(&cmd_tx, p, SessionCmd::Advertise(vec![route]), &teardown);
                    }
                }
                // EVPN (RFC 7432): to an EVPN-activated peer, advertise our
                // locally-originated routes (IMET + static MACs) and re-advertise the
                // learned EVPN best paths (next hop preserved). The session gates the
                // propagation; the EVPN End-of-RIB rides in SendEndOfRib below.
                if local.peers.get(&p).map(|pp| pp.evpn) == Some(true) {
                    if !evpn_originated.is_empty() {
                        let cmd = SessionCmd::AdvertiseEvpn(evpn_originated.clone());
                        fanout(&cmd_tx, p, cmd, &teardown);
                    }
                    let prop_evpn: Vec<EvpnPropRoute> = evpn_rib
                        .iter_best()
                        .map(|(nlri, path)| EvpnPropRoute {
                            nlri: nlri.clone(),
                            path: path.clone(),
                        })
                        .collect();
                    if !prop_evpn.is_empty() {
                        fanout(&cmd_tx, p, SessionCmd::PropagateEvpn(prop_evpn), &teardown);
                    }
                }
                // FlowSpec (RFC 8955): to a FlowSpec-activated peer, advertise our
                // configured flow rules. (Received rules live in the FlowSpec RIB and
                // are not reflected onward here — origination is controller-driven.)
                if local.peers.get(&p).map(|pp| pp.flowspec) == Some(true)
                    && !flowspec_originated.is_empty()
                {
                    let cmd = SessionCmd::AdvertiseFlowSpec(flowspec_originated.clone());
                    fanout(&cmd_tx, p, cmd, &teardown);
                }
                // SR Policy (RFC 9256, SAFI 73): to an SR-Policy-activated peer,
                // advertise our configured policies. Received policies live in the SR
                // Policy RIB and are not reflected onward here — origination is
                // controller-driven.
                if local.peers.get(&p).map(|pp| pp.srpolicy) == Some(true)
                    && !srpolicy_originate.is_empty()
                {
                    let cmd = SessionCmd::AdvertiseSrPolicy(srpolicy_originate.clone());
                    fanout(&cmd_tx, p, cmd, &teardown);
                }
                // BGP-LS (RFC 7752, SAFI 71): to a BGP-LS-activated peer, advertise our
                // static Link-State objects. Received objects live in the BGP-LS RIB and
                // are not reflected onward here.
                if local.peers.get(&p).map(|pp| pp.link_state) == Some(true)
                    && !link_state_originate.is_empty()
                {
                    let cmd = SessionCmd::AdvertiseLinkState(link_state_originate.clone());
                    fanout(&cmd_tx, p, cmd, &teardown);
                }
                // VPN-IPv4 (RFC 4364): to a VPNv4-activated peer, advertise every route
                // the VRFs export. Received VPN routes are not reflected onward.
                if local.peers.get(&p).is_some_and(|pp| pp.vpnv4) {
                    let exported = vpn.exported();
                    if !exported.is_empty() {
                        fanout(&cmd_tx, p, SessionCmd::AdvertiseVpn(exported), &teardown);
                    }
                }
                // Initial advertisement done: send the End-of-RIB marker so a helper
                // on the peer's side knows our re-advertisement is complete (RFC 4724
                // §2). Queued after Advertise/Propagate, so it arrives last.
                fanout(&cmd_tx, p, SessionCmd::SendEndOfRib, &teardown);
                sessions.insert(p, cmd_tx);
                // ADD-PATH (RFC 7911): for an add-path-send peer, the single-best
                // Propagate above is ignored by the session — instead advertise every
                // candidate path for each known prefix under its Path Identifier.
                if ap_send {
                    addpath_send.insert(p);
                    let prefixes: Vec<Prefix> = rib.iter_best().map(|(pfx, _)| *pfx).collect();
                    for pfx in prefixes {
                        propagate_addpath(
                            pfx,
                            &rib,
                            &local,
                            &mut addpath,
                            &addpath_send,
                            &sessions,
                            &teardown,
                        )
                        .await;
                    }
                }
            }
            PeerMsg::Down {
                peer: p,
                conn_id,
                retain,
            } => {
                // Ignore a Down from a connection that is no longer the current one
                // (a loser of §6.8 collision resolution closing after a Cease) — it
                // must not evict the surviving session or withdraw its routes.
                if current_conn.get(&p) != Some(&conn_id) {
                    debug!(peer = %p, "ignoring Down from a superseded connection");
                    continue;
                }
                info!(peer = %p, "BGP session down");
                local.established.remove(p);
                if let Some(n) = neighbors.get_mut(&p) {
                    n.established = false;
                    n.negotiated_hold = None;
                }
                // BMP Peer Down (RFC 7854 §4.9), named with the id the peer reported
                // at Established. Best-effort.
                if let Some(feed) = bmp.as_mut() {
                    feed.peer_down(p);
                }
                sessions.remove(&p);
                est_inbound.remove(&p);
                current_conn.remove(&p);
                // Graceful Restart helper (RFC 4724 §4.2): the routes of every family
                // the peer listed in its GR capability are NOT withdrawn — they stay
                // in service (and in the kernel FIB) as stale and its Restart Timer
                // starts. The F flag is judged on the OPEN after the restart, not
                // here. Routes of any other family are withdrawn as usual.
                // If the link to the peer went down, its forwarding state is no use.
                let link_down = peer_links.get(&p).is_some_and(PeerLink::went_down);
                let helped = gr_helper.get(&p).filter(|_| retain && !link_down);
                let (keep, drop) = gr_retention(helped, rib.prefixes_from(p));
                let keep_vpn: BTreeSet<VpnKey> = if helped.is_some_and(|g| g.vpnv4.is_some()) {
                    vpn.keys_from(p).into_iter().collect()
                } else {
                    BTreeSet::new()
                };
                // What is retained per family decides how the rest goes below: the
                // unicast prefixes not kept one by one (or all at once), the VPN
                // routes all together unless kept.
                let retained_unicast = !keep.is_empty();
                let retained_vpn = !keep_vpn.is_empty();
                if retained_unicast || retained_vpn {
                    let secs = helped.map_or(1, |g| g.restart_time.max(1)) as u64;
                    let s = StalePeer {
                        prefixes: keep,
                        vpn: keep_vpn,
                        deadline: Instant::now() + Duration::from_secs(secs),
                    };
                    info!(peer = %p, count = s.len(), seconds = secs, "BGP graceful restart: retaining peer routes (helper)");
                    stale.insert(p, s);
                } else {
                    stale.remove(&p);
                }
                // ADD-PATH (RFC 7911): stop tracking what we advertised to this peer
                // (if it was an add-path-send peer), and remember its withdrawn
                // prefixes so we can withdraw its paths from the OTHER add-path-send
                // peers below.
                addpath_send.remove(&p);
                addpath.drop_peer(p);
                let addpath_affected: Vec<Prefix> = if addpath_send.is_empty() {
                    Vec::new()
                } else {
                    drop.iter().copied().filter(|x| x.is_ipv4()).collect()
                };
                if retained_unicast {
                    flush_stale(p, drop, &mut rib, vrf_table, &updates, &sessions, &teardown).await;
                } else {
                    for ev in rib.withdraw_peer(p) {
                        apply_event(ev, vrf_table, &updates, &sessions, &teardown).await;
                    }
                }
                // EVPN (RFC 7432): drop everything this peer taught us and re-propagate
                // the withdrawals to the other EVPN peers (no graceful-restart retention
                // for EVPN here).
                for ev in evpn_rib.withdraw_peer(p) {
                    handle_evpn_event(
                        ev,
                        &mut evis,
                        &mut ip_vrfs,
                        &mut mh,
                        &mut evpn_from,
                        &mut evpn_subscribers,
                        &local,
                        &sessions,
                        &teardown,
                    )
                    .await;
                }
                // FlowSpec (RFC 8955): drop every rule this peer taught us.
                for ev in flowspec_rib.withdraw_peer(p) {
                    log_flowspec_event(&ev);
                    fanout_monitor(&mut flowspec_subscribers, flowspec_event_for(&ev));
                }
                // SR Policy (RFC 9256): drop every candidate this peer taught us.
                for ev in srpolicy_rib.withdraw_peer(p) {
                    log_srpolicy_event(&ev);
                }
                // BGP-LS (RFC 7752): drop every Link-State object this peer taught us.
                for ev in link_state_rib.withdraw_peer(p) {
                    log_linkstate_event(&ev);
                }
                // VPN-IPv4 (RFC 4364): unless retained above as a graceful-restart
                // helper, drop every VPN route this peer taught us, from the VPN table
                // and from every VRF that imported it.
                if !retained_vpn {
                    for u in vpn.peer_down(p) {
                        let _ = updates.send(u).await;
                    }
                }
                propagate_addpath_all(
                    addpath_affected,
                    &rib,
                    &local,
                    &mut addpath,
                    &addpath_send,
                    &sessions,
                    &teardown,
                )
                .await;
            }
            PeerMsg::RefreshRequest { peer: p, conn_id } => {
                // Honour a peer's ROUTE-REFRESH (RFC 2918) by re-advertising our
                // Adj-RIB-Out to it — the origination snapshot plus the Loc-RIB best
                // paths (the session re-applies the propagation rules). Ignore a
                // request from a superseded connection, like a stale Down.
                if current_conn.get(&p) != Some(&conn_id) {
                    continue;
                }
                if let Some(n) = neighbors.get_mut(&p) {
                    n.refreshes_received += 1;
                }
                if let Some(cmd_tx) = sessions.get(&p) {
                    info!(peer = %p, "BGP ROUTE-REFRESH: re-advertising Adj-RIB-Out");
                    let snapshot: Vec<OriginRoute> = advertised.values().cloned().collect();
                    if !snapshot.is_empty() {
                        fanout(cmd_tx, p, SessionCmd::Advertise(snapshot), &teardown);
                    }
                    let prop: Vec<PropRoute> = rib
                        .iter_best()
                        .map(|(prefix, path)| PropRoute {
                            prefix: *prefix,
                            path: path.clone(),
                        })
                        .collect();
                    if !prop.is_empty() {
                        fanout(cmd_tx, p, SessionCmd::Propagate(prop), &teardown);
                    }
                }
            }
            PeerMsg::EndOfRib {
                peer: p,
                conn_id,
                afi,
                safi,
            } => {
                // The peer finished re-advertising one family after a graceful
                // restart (RFC 4724 §4.2): every route of that family it still has
                // has refreshed its stale entry by now, so whatever remains stale in
                // the family is genuinely gone and is flushed. The restart is complete
                // once every retained family is finalised.
                if current_conn.get(&p) != Some(&conn_id) {
                    continue;
                }
                if let Some(s) = stale.get_mut(&p) {
                    let (gone, gone_vpn) = s.take_family(afi, safi);
                    if !gone.is_empty() || !gone_vpn.is_empty() {
                        info!(peer = %p, afi, safi, count = gone.len() + gone_vpn.len(), "BGP graceful restart: End-of-RIB; flushing un-refreshed routes");
                    }
                    flush_stale(
                        p,
                        gone.iter().copied(),
                        &mut rib,
                        vrf_table,
                        &updates,
                        &sessions,
                        &teardown,
                    )
                    .await;
                    propagate_addpath_all(
                        gone,
                        &rib,
                        &local,
                        &mut addpath,
                        &addpath_send,
                        &sessions,
                        &teardown,
                    )
                    .await;
                    flush_stale_vpn(p, gone_vpn, &mut vpn, &updates).await;
                    // Nothing of any family left to wait for.
                    if s.is_empty() {
                        stale.remove(&p);
                        info!(peer = %p, "BGP graceful restart complete");
                    }
                }
            }
            PeerMsg::Update {
                peer,
                peer_as,
                peer_id,
                from_ebgp,
                from_confed,
                from_client,
                ingress_iface,
                update,
            } => {
                // A max-prefix-damped peer is kept out of the RIB entirely, so even a
                // reconnection that re-floods its routes installs nothing.
                if damped.contains(&peer) {
                    continue;
                }
                // BMP Route Monitoring (RFC 7854 §4.6): forward the UPDATE the peer
                // sent to the monitoring station, re-encoded as a full BGP PDU
                // (4-octet AS_PATH; the monitored copy does not reproduce ADD-PATH
                // Path Identifiers), and mirror it into the peer's monitored
                // Adj-RIB-In. Best-effort — never block routing.
                if let Some(feed) = bmp.as_mut() {
                    feed.route_monitor(peer, &update);
                }
                let facts = PeerFacts {
                    addr: peer,
                    as_: peer_as,
                    id: peer_id,
                    from_ebgp,
                    from_confed,
                    from_client,
                };
                // Reachability we must not use takes the peer's earlier version of the
                // same routes with it: an UPDATE replaces what the peer announced for a
                // prefix (RFC 4271 §3.1), so the old route is no longer on offer.
                let remote_role = local
                    .peers
                    .get(&peer)
                    .and_then(|pp| pp.role)
                    .map(BgpRole::complement);
                let (update, otc_add) = usable_update(update, &local, remote_role, facts.as_);
                // Graceful restart (RFC 4724 §4.2): a prefix the restarting peer
                // re-advertises is no longer stale, so drop it from the retained set
                // (the rib.update below refreshes its path in place).
                if let Some(s) = stale.get_mut(&peer) {
                    for prefix in reachable_unicast(&update) {
                        s.prefixes.remove(prefix);
                    }
                }
                // Withdrawals: base-NLRI IPv4 (the Withdrawn Routes field, carrying a
                // per-route ADD-PATH Path Identifier when negotiated) and MP_UNREACH_NLRI
                // (RFC 4760 §4, the same for IPv4).
                for (i, w) in update.withdrawn.iter().enumerate() {
                    let path_id = update.withdrawn_path_ids.get(i).copied().unwrap_or(0);
                    if let Some(ev) = rib.withdraw_with_id(peer, path_id, *w) {
                        apply_event(ev, vrf_table, &updates, &sessions, &teardown).await;
                    }
                }
                for (path_id, w) in mp_unreach_unicast(&update) {
                    if let Some(ev) = rib.withdraw_with_id(peer, path_id, *w) {
                        apply_event(ev, vrf_table, &updates, &sessions, &teardown).await;
                    }
                }
                // VPN-IPv4 withdrawals (MP_UNREACH_NLRI, AFI 1 / SAFI 128): keyed by
                // (RD, prefix); the RFC 8277 compatibility label is ignored. Taken out
                // of every VRF that imported the route. Only from a peer this side
                // activated VPNv4 for — the family is otherwise not ours to act on.
                let vpn_peer = local.peers.get(&peer).is_some_and(|pp| pp.vpnv4);
                if vpn_peer {
                    for n in mp_unreach_vpn(&update) {
                        for u in vpn.withdrawn(peer, n.key()) {
                            let _ = updates.send(u).await;
                        }
                    }
                }
                // Max-prefix enforcement (RFC 4486 §4), checked BEFORE installing this
                // update's reachability: if accepting it would push the peer over its
                // limit, withdraw whatever it already had, tear the session down with a
                // Cease, and damp it — without ever installing the over-limit routes
                // (installing then immediately deleting the same prefix races the kernel
                // and can leave the route behind).
                if let Some(limit) = local.peers.get(&peer).and_then(|pp| pp.max_prefix) {
                    let mut prospective: HashSet<Prefix> =
                        rib.prefixes_from(peer).into_iter().collect();
                    prospective.extend(reachable_unicast(&update).copied());
                    if prospective.len() as u32 > limit {
                        warn!(peer = %peer, count = prospective.len(), limit, "BGP peer exceeded max-prefix; tearing down");
                        let taught = rib.prefixes_from(peer);
                        for ev in rib.withdraw_peer(peer) {
                            apply_event(ev, vrf_table, &updates, &sessions, &teardown).await;
                        }
                        propagate_addpath_all(
                            taught,
                            &rib,
                            &local,
                            &mut addpath,
                            &addpath_send,
                            &sessions,
                            &teardown,
                        )
                        .await;
                        // Nothing is retained for it as a graceful-restart helper.
                        gr_helper.remove(&peer);
                        // Never awaited: a full queue is closed by dropping the Sender,
                        // which resets the session just the same.
                        if let Some(cmd_tx) = sessions.remove(&peer) {
                            let _ = cmd_tx.try_send(SessionCmd::CeaseOverLimit);
                        }
                        if let Some(n) = neighbors.get_mut(&peer) {
                            n.established = false;
                            n.negotiated_hold = None;
                        }
                        // Its routes in the other address families, and the rest of its
                        // state, go when the session reports Down.
                        damped.insert(peer);
                        continue;
                    }
                }
                let import = imports.get(&peer);
                // RFC 8212 §3: reachability from an eBGP peer with no import policy is
                // never eligible for the Decision Process, so it is discarded here — the
                // RFC asks for the routes to be dropped, not for the session to be reset,
                // so the peer keeps talking and its withdrawals above are still honoured.
                // What was dropped is counted per peer (`show bgp neighbors`), because a
                // policy that silently eats every route is as hard to diagnose as none.
                let peer_require_policy =
                    local.peers.get(&peer).is_some_and(|pp| pp.require_policy);
                let import_deny =
                    rfc8212_deny(peer_require_policy, facts.from_ebgp, import.is_some());
                if import_deny {
                    let dropped = reachable_unicast(&update).count();
                    if dropped > 0 {
                        if let Some(n) = neighbors.get_mut(&peer) {
                            n.policy_denied_in += dropped as u64;
                        }
                        debug!(
                            peer = %peer,
                            dropped,
                            "RFC 8212: no import policy on this eBGP peer; reachability discarded"
                        );
                    }
                }
                // IPv4 reachability: base NLRI with the IPv4 NEXT_HOP attribute.
                if !import_deny && !update.nlri.is_empty() {
                    match base_next_hop(&update) {
                        Some(nh) => {
                            let mut path = build_path(&update, IpAddr::V4(nh), None, facts);
                            path.otc = path.otc.or(otc_add);
                            for (i, p) in update.nlri.iter().enumerate() {
                                let path_id = update.nlri_path_ids.get(i).copied().unwrap_or(0);
                                import_and_install(
                                    import,
                                    peer,
                                    path_id,
                                    *p,
                                    &path,
                                    &roa,
                                    rpki_reject,
                                    &mut rib,
                                    vrf_table,
                                    &updates,
                                    &sessions,
                                    &teardown,
                                )
                                .await;
                            }
                        }
                        None => warn!(peer = %peer, "UPDATE with NLRI but no NEXT_HOP — ignored"),
                    }
                }
                // Unicast reachability in MP_REACH_NLRI, which carries its own next hop
                // (RFC 4760). A link-local one (RFC 2545) is pinned to the ingress
                // interface.
                for (next_hop, routes, is_link_local) in
                    mp_reach_unicast(&update).filter(|_| !import_deny)
                {
                    let iface = if is_link_local {
                        ingress_iface.clone()
                    } else {
                        None
                    };
                    let mut path = build_path(&update, next_hop, iface, facts);
                    path.otc = path.otc.or(otc_add);
                    for (path_id, p) in routes {
                        import_and_install(
                            import,
                            peer,
                            path_id,
                            *p,
                            &path,
                            &roa,
                            rpki_reject,
                            &mut rib,
                            vrf_table,
                            &updates,
                            &sessions,
                            &teardown,
                        )
                        .await;
                    }
                }
                // EVPN withdrawals (MP_UNREACH_NLRI, AFI 25 / SAFI 70, RFC 7432).
                for nlri in mp_unreach_evpn(&update).cloned() {
                    if let Some(ev) = evpn_rib.withdraw(peer, nlri) {
                        handle_evpn_event(
                            ev,
                            &mut evis,
                            &mut ip_vrfs,
                            &mut mh,
                            &mut evpn_from,
                            &mut evpn_subscribers,
                            &local,
                            &sessions,
                            &teardown,
                        )
                        .await;
                    }
                }
                // EVPN reachability (MP_REACH_NLRI): the next hop is raw octets (4 or
                // 16). Unknown route types are kept off the RIB (ignored per §7).
                if let Some((nh_octets, nlris)) = mp_reach_evpn(&update) {
                    match evpn_next_hop_ip(&nh_octets) {
                        Some(nh_ip) => {
                            let path = build_path(&update, nh_ip, None, facts);
                            for nlri in nlris.iter().cloned() {
                                if matches!(nlri, EvpnNlri::Unknown { .. }) {
                                    continue;
                                }
                                if let Some(ev) = evpn_rib.update(peer, nlri, path.clone()) {
                                    handle_evpn_event(
                                        ev,
                                        &mut evis,
                                        &mut ip_vrfs,
                                        &mut mh,
                                        &mut evpn_from,
                                        &mut evpn_subscribers,
                                        &local,
                                        &sessions,
                                        &teardown,
                                    )
                                    .await;
                                }
                            }
                        }
                        None => {
                            // What was announced under these keys before is replaced
                            // all the same.
                            for nlri in nlris.iter().cloned() {
                                if let Some(ev) = evpn_rib.withdraw(peer, nlri) {
                                    handle_evpn_event(
                                        ev,
                                        &mut evis,
                                        &mut ip_vrfs,
                                        &mut mh,
                                        &mut evpn_from,
                                        &mut evpn_subscribers,
                                        &local,
                                        &sessions,
                                        &teardown,
                                    )
                                    .await;
                                }
                            }
                            warn!(peer = %peer, len = nh_octets.len(), "EVPN MP_REACH next hop is neither 4 nor 16 octets; ignored")
                        }
                    }
                }
                // FlowSpec withdrawals (MP_UNREACH_NLRI, SAFI 133, RFC 8955).
                for nlri in mp_unreach_flowspec(&update) {
                    if let Some(ev) = flowspec_rib.withdraw(peer, nlri) {
                        log_flowspec_event(&ev);
                        fanout_monitor(&mut flowspec_subscribers, flowspec_event_for(&ev));
                    }
                }
                // FlowSpec reachability (MP_REACH_NLRI, SAFI 133): install each flow
                // rule into the FlowSpec RIB. The action rides in the path's
                // ext-communities (RFC 8955 §7), captured by `build_path`. FlowSpec has
                // no next hop, so the path's next hop is the advertising peer.
                if let Some((afi, nlris)) = mp_reach_flowspec(&update) {
                    let path = build_path(&update, peer, None, facts);
                    for spec in nlris {
                        let nlri = FlowSpecNlri { afi, spec };
                        if let Some(ev) = flowspec_rib.update(peer, nlri, path.clone()) {
                            log_flowspec_event(&ev);
                            fanout_monitor(&mut flowspec_subscribers, flowspec_event_for(&ev));
                        }
                    }
                }
                // SR Policy withdrawals (MP_UNREACH_NLRI, SAFI 73, RFC 9256).
                for nlri in mp_unreach_srpolicy(&update) {
                    if let Some(ev) = srpolicy_rib.withdraw(peer, nlri) {
                        log_srpolicy_event(&ev);
                    }
                }
                // SR Policy reachability (MP_REACH_NLRI, SAFI 73): install each
                // candidate into the SR Policy RIB. The candidate's contents ride in the
                // Tunnel Encapsulation attribute (type 23) on the same UPDATE. SR Policy
                // has no forwarding next hop, so the path's next hop is the peer.
                if let Some(nlris) = mp_reach_srpolicy(&update) {
                    let path = build_path(&update, peer, None, facts);
                    let encoding = srpolicy_from_update(&update).unwrap_or_default();
                    for nlri in nlris {
                        let entry = SrPolicyEntry {
                            path: path.clone(),
                            encoding: encoding.clone(),
                        };
                        if let Some(ev) = srpolicy_rib.update(peer, nlri, entry) {
                            log_srpolicy_event(&ev);
                        }
                    }
                }
                // BGP-LS withdrawals (MP_UNREACH_NLRI, SAFI 71, RFC 7752).
                for nlri in mp_unreach_linkstate(&update) {
                    if let Some(ev) = link_state_rib.withdraw(peer, nlri) {
                        log_linkstate_event(&ev);
                    }
                }
                // BGP-LS reachability (MP_REACH_NLRI, SAFI 71): install each Link-State
                // object into the BGP-LS RIB. Its attributes ride in the BGP-LS
                // Attribute (type 29) on the same UPDATE. BGP-LS has no forwarding next
                // hop, so the path's next hop is the advertising peer.
                if let Some(nlris) = mp_reach_linkstate(&update) {
                    let path = build_path(&update, peer, None, facts);
                    let attr = linkstate_attr_of(&update).unwrap_or_default();
                    for nlri in nlris {
                        let entry = LinkStateEntry {
                            path: path.clone(),
                            attr: attr.clone(),
                        };
                        if let Some(ev) = link_state_rib.update(peer, nlri, entry) {
                            log_linkstate_event(&ev);
                        }
                    }
                }
                // VPN-IPv4 reachability (MP_REACH_NLRI, AFI 1 / SAFI 128, RFC 4364):
                // each route enters the VPN table under its (RD, prefix) and is imported
                // into the VRFs whose import Route Targets it carries. The same RFC 8212
                // / OTC gate as unicast applies; per-neighbour import filters do not
                // (VRF membership is decided by Route Targets).
                if let Some((nh_octets, nlris)) =
                    mp_reach_vpn(&update).filter(|_| vpn_peer && !import_deny)
                {
                    match decode_vpn_next_hop(nh_octets) {
                        Some(nh @ IpAddr::V4(_)) => {
                            let mut path = build_path(&update, nh, None, facts);
                            path.otc = path.otc.or(otc_add);
                            for n in nlris {
                                // A re-advertised VPN route is no longer stale (RFC
                                // 4724 §4.2).
                                if let Some(s) = stale.get_mut(&peer) {
                                    s.vpn.remove(&n.key());
                                }
                                for u in vpn.received(peer, *n, path.clone()) {
                                    let _ = updates.send(u).await;
                                }
                            }
                        }
                        _ => {
                            for n in nlris {
                                for u in vpn.withdrawn(peer, n.key()) {
                                    let _ = updates.send(u).await;
                                }
                            }
                            warn!(peer = %peer, len = nh_octets.len(), "VPNv4 route with an IPv6 next hop is not supported; ignored")
                        }
                    }
                }
                // ADD-PATH (RFC 7911): for every IPv4 prefix this UPDATE touched,
                // recompute the full path set advertised to add-path-send peers. A
                // non-best path appearing or leaving does not move the Loc-RIB best,
                // so the single-best propagation above would not carry it.
                if !addpath_send.is_empty() {
                    let mut touched: Vec<Prefix> = reachable_unicast(&update)
                        .chain(&update.withdrawn)
                        .chain(mp_unreach_unicast(&update).map(|(_, p)| p))
                        .copied()
                        .filter(|p| p.is_ipv4())
                        .collect();
                    touched.sort();
                    touched.dedup();
                    for pfx in touched {
                        propagate_addpath(
                            pfx,
                            &rib,
                            &local,
                            &mut addpath,
                            &addpath_send,
                            &sessions,
                            &teardown,
                        )
                        .await;
                    }
                }
            }
        }
    }
    Ok(())
}

/// The peers whose command queue a fan-out found full (or closed), awaiting eviction
/// by the central select loop. A set rather than a bounded channel: a burst that
/// overflows one peer many times records it once, and no later peer's request can be
/// lost because the queue in front of it filled up — a lost request would leave that
/// peer Established with a stale Adj-RIB-Out. Bounded by the number of peers.
///
/// Only the central task touches it; the lock is there because the fan-out helpers
/// borrow it across `.await` points, and it is never held across one.
#[derive(Default)]
struct PendingTeardown {
    peers: Mutex<BTreeMap<IpAddr, Missed>>,
}

/// Why a session missed a command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Missed {
    /// It is [`CMD_QUEUE`] commands behind.
    QueueFull,
    /// It ended on its own (the peer closed, a read or write failed) and the central
    /// task has not handled its Down yet.
    SessionEnded,
}

impl PendingTeardown {
    /// Record that `addr` missed a command and must be torn down to resync. The first
    /// reason stands.
    fn request(&self, addr: IpAddr, missed: Missed) {
        self.peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(addr)
            .or_insert(missed);
    }

    /// Take every recorded peer, each once, leaving the set empty.
    fn take(&self) -> Vec<(IpAddr, Missed)> {
        let mut peers = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *peers).into_iter().collect()
    }
}

/// Hand one command to a single established session without ever blocking the
/// central BGP task, which serves every peer, the queries and the timers. `try_send`
/// never awaits: if the peer's command queue is full it is [`CMD_QUEUE`] messages
/// behind — genuinely stuck, not briefly slow — so the peer is recorded in `teardown`
/// for the select loop to evict rather than stalling everything else behind it. The
/// eviction resets the session (Cease and Down), which also covers what a refused
/// control command (refresh, BFD Down) asked for. A closed channel (the session
/// already went away) lands here too, as [`Missed::SessionEnded`]: there is nothing
/// left to reset. Returns whether the command was queued.
fn fanout(
    tx: &mpsc::Sender<SessionCmd>,
    addr: IpAddr,
    cmd: SessionCmd,
    teardown: &PendingTeardown,
) -> bool {
    let missed = match tx.try_send(cmd) {
        Ok(()) => return true,
        Err(mpsc::error::TrySendError::Full(_)) => Missed::QueueFull,
        Err(mpsc::error::TrySendError::Closed(_)) => Missed::SessionEnded,
    };
    teardown.request(addr, missed);
    false
}

/// Fold a redistribution change from the central router into the origination set,
/// recompute the effective advertised set (origination transformed by the configured
/// aggregates), and push the delta to every established session. BGP carries both
/// IPv4 and IPv6 unicast (the IPv6 prefixes ride MP_REACH_NLRI, RFC 4760); a prefix
/// originated by `[bgp] network` (configured) is never overridden or withdrawn by
/// redistribution.
async fn apply_redistribution(
    r: Redistribution,
    originated: &mut BTreeMap<Prefix, OriginEntry>,
    aggregates: &[Aggregate],
    advertised: &mut BTreeMap<Prefix, OriginRoute>,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    // Fold the change into the raw origination set; bail if nothing changed so an
    // idempotent re-announce produces no churn.
    let changed = match r {
        Redistribution::Announce(route) => {
            let prefix = route.prefix;
            // Communities set on the route by the export filter ride along.
            let communities = route.communities.clone();
            let large_communities = route.large_communities.clone();
            let ext_communities = route.ext_communities.clone();
            match originated.get(&prefix) {
                // A configured `network` is authoritative — never overridden.
                Some(e) if e.configured => false,
                // Already redistributed with the same tags: nothing new.
                Some(e)
                    if e.communities == communities
                        && e.large_communities == large_communities
                        && e.ext_communities == ext_communities =>
                {
                    false
                }
                _ => {
                    originated.insert(
                        prefix,
                        OriginEntry {
                            communities,
                            large_communities,
                            ext_communities,
                            configured: false,
                        },
                    );
                    debug!(%prefix, "redistributed into BGP");
                    true
                }
            }
        }
        Redistribution::Withdraw(prefix) => {
            // Only retract redistributed prefixes; configured networks stay.
            if matches!(originated.get(&prefix), Some(e) if !e.configured) {
                originated.remove(&prefix);
                debug!(%prefix, "redistribution withdrawn from BGP");
                true
            } else {
                false
            }
        }
    };
    if !changed {
        return;
    }
    // Recompute the effective advertised set and diff it against the previous one: a
    // single redistribution change can activate or retire an aggregate and (under
    // summary-only) suppress or restore its contributors, so push the whole delta —
    // not just the one prefix — to every established session.
    let next = effective_origination(originated, aggregates);
    let withdrawn: Vec<Prefix> = advertised
        .keys()
        .filter(|p| !next.contains_key(p))
        .copied()
        .collect();
    let adv: Vec<OriginRoute> = next
        .values()
        .filter(|r| advertised.get(&r.prefix) != Some(r))
        .cloned()
        .collect();
    *advertised = next;
    for (addr, tx) in sessions {
        if !adv.is_empty() {
            fanout(tx, *addr, SessionCmd::Advertise(adv.clone()), teardown);
        }
        if !withdrawn.is_empty() {
            fanout(tx, *addr, SessionCmd::Withdraw(withdrawn.clone()), teardown);
        }
    }
}

/// Apply a Loc-RIB change: propagate it to the other BGP peers (the Adj-RIB-Out)
/// and hand it to the central router (the kernel FIB).
async fn apply_event(
    ev: RibEvent,
    vrf_table: u32,
    updates: &mpsc::Sender<RouteUpdate>,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    propagate(&ev, sessions, teardown).await;
    emit(ev, vrf_table, updates).await;
}

/// A view of a received BGP path as a [`Route`] for the inbound import filter: the
/// prefix, the MED as the metric, the LOCAL_PREF as the (higher-wins) preference, and
/// the path's communities. This is the domain a `[[filter]]` route-map operates on.
fn path_to_route(prefix: Prefix, path: &Path) -> Route {
    let mut route = Route::new(prefix, Protocol::Bgp, vec![], path.med);
    route.preference = path.local_pref;
    route.communities = path.communities.clone();
    route.large_communities = path.large_communities.clone();
    route.ext_communities = path.ext_communities.clone();
    route
}

/// Run a path through a route filter (this peer's inbound import or outbound export
/// route-map). Returns the path to use — possibly with set-metric (→MED),
/// set-preference (→LOCAL_PREF) and set-community modifications folded back in — or
/// `None` if the filter rejected it. `None` filter is an unconditional pass-through.
fn filter_path(filter: Option<&Filter>, prefix: Prefix, path: &Path) -> Option<Path> {
    let Some(filter) = filter else {
        return Some(path.clone());
    };
    let modified = filter.apply(&path_to_route(prefix, path)).accepted()?;
    let mut out = path.clone();
    out.med = modified.metric;
    out.local_pref = modified.preference;
    out.communities = modified.communities;
    out.large_communities = modified.large_communities;
    out.ext_communities = modified.ext_communities;
    Some(out)
}

/// Run an originated/aggregate route through this peer's outbound export filter. An
/// [`OriginRoute`] carries no MED or LOCAL_PREF of its own (the per-peer AS_PATH /
/// LOCAL_PREF are added at advertise time), so only the prefix decision and the
/// community modifications apply. `None` filter is an unconditional pass-through.
fn filter_origin(filter: Option<&Filter>, r: &OriginRoute) -> Option<OriginRoute> {
    let Some(filter) = filter else {
        return Some(r.clone());
    };
    let mut route = Route::new(r.prefix, Protocol::Bgp, vec![], 0);
    route.communities = r.communities.clone();
    route.large_communities = r.large_communities.clone();
    route.ext_communities = r.ext_communities.clone();
    let modified = filter.apply(&route).accepted()?;
    Some(OriginRoute {
        prefix: r.prefix,
        communities: modified.communities,
        large_communities: modified.large_communities,
        ext_communities: modified.ext_communities,
        atomic_aggregate: r.atomic_aggregate,
    })
}

/// Install one received prefix into the RIB after the peer's inbound import filter: a
/// rejected prefix is instead withdrawn (so a route that was accepted before but is now
/// rejected on re-advertisement is removed). Shared by the IPv4 and IPv6 reachability
/// paths.
#[allow(clippy::too_many_arguments)] // a cohesive install helper: filter, RIB keying and fan-out
async fn import_and_install(
    import: Option<&Filter>,
    peer: IpAddr,
    path_id: u32,
    prefix: Prefix,
    path: &Path,
    roa: &RoaTable,
    reject_invalid: bool,
    rib: &mut BgpRib,
    vrf_table: u32,
    updates: &mpsc::Sender<RouteUpdate>,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    // RPKI origin validation (RFC 6811): when configured to reject Invalid routes, a
    // route whose (prefix, origin AS) validates as Invalid is dropped — withdrawing any
    // path previously accepted for it — before the import route-map runs. Valid and
    // NotFound routes fall through to the filter unchanged.
    if reject_invalid && !roa.is_empty() {
        let origin = origin_as(&path.as_path).unwrap_or(path.peer_as);
        if roa.validate(&prefix, origin) == Validity::Invalid {
            debug!(%prefix, origin, "RPKI invalid; rejecting route");
            if let Some(ev) = rib.withdraw_with_id(peer, path_id, prefix) {
                apply_event(ev, vrf_table, updates, sessions, teardown).await;
            }
            return;
        }
    }
    // ADD-PATH (RFC 7911): `path_id` distinguishes several paths the same peer
    // offers for one prefix (0 without ADD-PATH), so they coexist in the Adj-RIB-In.
    let ev = match filter_path(import, prefix, path) {
        Some(p) => rib.update_with_id(peer, path_id, prefix, p),
        None => rib.withdraw_with_id(peer, path_id, prefix),
    };
    if let Some(ev) = ev {
        apply_event(ev, vrf_table, updates, sessions, teardown).await;
    }
}

/// Re-advertise a Loc-RIB change to every established session (the Adj-RIB-Out
/// fan-out), IPv4 or IPv6. This broadcasts unconditionally; each session applies
/// the eBGP/iBGP propagation rules (and the IPv6 multiprotocol gating) itself, the
/// split horizon included, and withdraws an earlier version it may no longer send.
async fn propagate(
    ev: &RibEvent,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    match ev {
        RibEvent::Best { prefix, path, .. } => {
            let pr = PropRoute {
                prefix: *prefix,
                path: path.clone(),
            };
            for (addr, tx) in sessions {
                fanout(tx, *addr, SessionCmd::Propagate(vec![pr.clone()]), teardown);
            }
        }
        RibEvent::Withdrawn(prefix) => {
            for (addr, tx) in sessions {
                fanout(
                    tx,
                    *addr,
                    SessionCmd::WithdrawPropagated(vec![*prefix]),
                    teardown,
                );
            }
        }
    }
}

/// The central task's ADD-PATH (RFC 7911) send-side bookkeeping: a stable Path
/// Identifier per source path, and which ids we have advertised to each peer.
#[derive(Default)]
struct AddPathState {
    /// Source path `(learned-from peer, received path-id)` → the Path Identifier we
    /// advertise it under. Stable for the life of the speaker, so a later withdrawal
    /// names the same id. Ids start at 1; 0 is reserved for non-ADD-PATH NLRI.
    ids: HashMap<(IpAddr, u32), u32>,
    /// The last id handed out.
    next: u32,
    /// Per out-peer, the set of Path Identifiers currently advertised for each prefix
    /// (the ADD-PATH Adj-RIB-Out), used to compute incremental withdrawals.
    out: HashMap<IpAddr, HashMap<Prefix, std::collections::BTreeSet<u32>>>,
}

impl AddPathState {
    /// The stable send Path Identifier for a source path, assigning a fresh one
    /// (≥ 1) the first time that source is seen.
    fn id_for(&mut self, src: (IpAddr, u32)) -> u32 {
        if let Some(id) = self.ids.get(&src) {
            return *id;
        }
        self.next += 1;
        self.ids.insert(src, self.next);
        self.next
    }

    /// Forget everything tied to `peer` when its session goes down: both what we
    /// advertised *to* it (its Adj-RIB-Out) and the stable send Path Identifiers we
    /// assigned to paths learned *from* it. The latter would otherwise accumulate
    /// across peer flaps — every reconnect re-learns the same sources under fresh
    /// ids while the old ones are never referenced again (unbounded growth).
    fn drop_peer(&mut self, peer: IpAddr) {
        self.out.remove(&peer);
        self.ids.retain(|(src_peer, _), _| *src_peer != peer);
    }
}

/// Re-advertise `prefix` to every ADD-PATH-send peer (RFC 7911): compute the full set
/// of candidate paths to offer that peer (the Adj-RIB-In minus split-horizon and the
/// import/propagation rules, each through the peer's export filter), assign each a
/// stable Path Identifier, and send the peer the additions plus a withdrawal of any
/// id it held that is no longer offered. ADD-PATH is IPv4 unicast only here.
async fn propagate_addpath(
    prefix: Prefix,
    rib: &BgpRib,
    local: &Local,
    state: &mut AddPathState,
    addpath_send: &HashSet<IpAddr>,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    if !prefix.is_ipv4() {
        return;
    }
    for &peer in addpath_send {
        let Some(tx) = sessions.get(&peer) else {
            continue;
        };
        let Some(pp) = local.peers.get(&peer) else {
            continue;
        };
        let export = local.exports.get(&peer);
        // RFC 8212 default-deny: ADD-PATH builds its own Adj-RIB-Out here rather than
        // going through `Session::propagate_routes`, so the export gate has to be
        // repeated — otherwise a policy-less eBGP peer that negotiated ADD-PATH would
        // still be handed every path.
        if rfc8212_deny(
            pp.require_policy,
            pp.peer_type == PeerType::Ebgp,
            export.is_some(),
        ) {
            continue;
        }
        // The paths to offer this peer, each under its stable Path Identifier.
        let mut desired: std::collections::BTreeMap<u32, Path> = std::collections::BTreeMap::new();
        for (src, path) in rib.paths(&prefix) {
            // Split horizon: never advertise a path back to the peer it came from.
            if src.0 == peer {
                continue;
            }
            if !should_propagate(path, pp.peer_type, pp.rr_client, peer) {
                continue;
            }
            let Some(fpath) = filter_path(export, prefix, path) else {
                continue;
            };
            desired.insert(state.id_for(src), fpath);
        }
        // Diff against what this peer currently holds for the prefix.
        let advertised = state
            .out
            .entry(peer)
            .or_default()
            .entry(prefix)
            .or_default();
        let gone: Vec<u32> = advertised
            .iter()
            .filter(|id| !desired.contains_key(id))
            .copied()
            .collect();
        for id in &gone {
            advertised.remove(id);
        }
        for id in desired.keys() {
            advertised.insert(*id);
        }
        let empty = advertised.is_empty();
        if !gone.is_empty() {
            fanout(
                tx,
                peer,
                SessionCmd::WithdrawAddPath(prefix, gone),
                teardown,
            );
        }
        if !desired.is_empty() {
            let routes: Vec<AddPathRoute> = desired
                .into_iter()
                .map(|(path_id, path)| AddPathRoute {
                    prefix,
                    path_id,
                    path,
                })
                .collect();
            fanout(tx, peer, SessionCmd::AdvertiseAddPath(routes), teardown);
        }
        if empty {
            if let Some(m) = state.out.get_mut(&peer) {
                m.remove(&prefix);
            }
        }
    }
}

/// [`propagate_addpath`] for every one of `prefixes`: some path for each has come, gone
/// or changed. Needed wherever paths leave the RIB, next to the best-path propagation,
/// which ADD-PATH sessions ignore.
async fn propagate_addpath_all(
    prefixes: impl IntoIterator<Item = Prefix>,
    rib: &BgpRib,
    local: &Local,
    state: &mut AddPathState,
    addpath_send: &HashSet<IpAddr>,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    if addpath_send.is_empty() {
        return;
    }
    for prefix in prefixes {
        propagate_addpath(prefix, rib, local, state, addpath_send, sessions, teardown).await;
    }
}

/// Turn a Loc-RIB change into a router update, stamped with the BGP instance's VRF
/// table so its routes install into that VRF (the main table for the default VRF).
async fn emit(ev: RibEvent, vrf_table: u32, updates: &mpsc::Sender<RouteUpdate>) {
    let upd = match ev {
        RibEvent::Best { prefix, path, hops } => {
            RouteUpdate::Announce(path.to_route_multipath(prefix, hops).with_table(vrf_table))
        }
        RibEvent::Withdrawn(prefix) => RouteUpdate::Withdraw {
            table: vrf_table,
            prefix,
            protocol: Protocol::Bgp,
            source: 0,
        },
    };
    let _ = updates.send(upd).await;
}

/// What a peer's Graceful Restart capability (RFC 4724 §3) says about the families
/// wren carries, as far as a helper is concerned: the Restart Time, and per family
/// whether it is listed and with which Forwarding State (F) flag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PeerGr {
    restart_time: u16,
    /// IPv4 unicast: `None` when not listed, else `Some(F flag)`.
    ipv4: Option<bool>,
    /// IPv6 unicast: `None` when not listed, else `Some(F flag)`.
    ipv6: Option<bool>,
    /// VPN-IPv4 (AFI 1 / SAFI 128): `None` when not listed, else `Some(F flag)`.
    vpnv4: Option<bool>,
}

impl PeerGr {
    /// The GR facts of a peer's OPEN, or `None` if it advertised no GR capability.
    fn from_open(o: &Open) -> Option<PeerGr> {
        Some(PeerGr {
            restart_time: o.gr_restart_time()?,
            ipv4: o.gr_family(AFI_IPV4, SAFI_UNICAST),
            ipv6: o.gr_family(AFI_IPV6, SAFI_UNICAST),
            vpnv4: o.gr_family(AFI_IPV4, SAFI_MPLS_VPN),
        })
    }

    fn family(&self, prefix: &Prefix) -> Option<bool> {
        if prefix.is_ipv4() {
            self.ipv4
        } else {
            self.ipv6
        }
    }

    /// Whether any family wren carries is listed, i.e. there is something to help
    /// with.
    fn lists_any(&self) -> bool {
        self.ipv4.is_some() || self.ipv6.is_some() || self.vpnv4.is_some()
    }
}

/// Split a dropped peer's prefixes into those a helper retains as stale — every
/// family listed in the peer's GR capability, whatever its F flag (RFC 4724 §4.2)
/// — and those withdrawn at once.
fn gr_retention(gr: Option<&PeerGr>, prefixes: Vec<Prefix>) -> (HashSet<Prefix>, Vec<Prefix>) {
    let (keep, drop): (Vec<Prefix>, Vec<Prefix>) = prefixes
        .into_iter()
        .partition(|x| gr.is_some_and(|g| g.family(x).is_some()));
    (keep.into_iter().collect(), drop)
}

/// On the OPEN after a restart, take out of `stale` and return the prefixes whose
/// family the peer no longer lists with the forwarding state preserved (RFC 4724
/// §4.2: no GR capability, the family absent, or its F flag clear) — they must be
/// deleted immediately rather than wait for End-of-RIB.
fn gr_unpreserved(gr: Option<&PeerGr>, stale: &mut HashSet<Prefix>) -> Vec<Prefix> {
    let gone: Vec<Prefix> = stale
        .iter()
        .filter(|x| gr.and_then(|g| g.family(x)) != Some(true))
        .copied()
        .collect();
    for x in &gone {
        stale.remove(x);
    }
    gone
}

/// A graceful-restart helper's retained state for one peer (RFC 4724 §4.1): the
/// routes we kept in service (and in the kernel FIB) while the peer is away, and
/// the deadline by which it must return before we flush them.
struct StalePeer {
    /// The peer's unicast prefixes still awaiting re-advertisement — refreshed
    /// (removed) as the peer re-sends them, and the remainder of a family flushed
    /// at that family's End-of-RIB.
    prefixes: HashSet<Prefix>,
    /// The peer's VPN-IPv4 routes still awaiting re-advertisement, likewise.
    vpn: BTreeSet<VpnKey>,
    /// When the Restart Timer expires and any still-stale routes are flushed.
    deadline: Instant,
}

impl StalePeer {
    fn len(&self) -> usize {
        self.prefixes.len() + self.vpn.len()
    }

    fn is_empty(&self) -> bool {
        self.prefixes.is_empty() && self.vpn.is_empty()
    }

    /// Take out the still-stale routes of the family an End-of-RIB marker closes:
    /// IPv4 or IPv6 unicast prefixes, or VPN-IPv4 routes. Any other family holds
    /// nothing here.
    fn take_family(&mut self, afi: u16, safi: u8) -> (Vec<Prefix>, Vec<VpnKey>) {
        match (afi, safi) {
            (AFI_IPV4 | AFI_IPV6, SAFI_UNICAST) => {
                let v4 = afi == AFI_IPV4;
                let gone: Vec<Prefix> = self
                    .prefixes
                    .iter()
                    .filter(|x| x.is_ipv4() == v4)
                    .copied()
                    .collect();
                for x in &gone {
                    self.prefixes.remove(x);
                }
                (gone, Vec::new())
            }
            (AFI_IPV4, SAFI_MPLS_VPN) => (
                Vec::new(),
                std::mem::take(&mut self.vpn).into_iter().collect(),
            ),
            _ => (Vec::new(), Vec::new()),
        }
    }
}

/// The paths in the RIB that `roa` now validates as Invalid (RFC 6811), as `(prefix,
/// peer, received Path Identifier)`. Every path, not only the selected ones: a second
/// one would be selected next, and ADD-PATH peers have been told about it already.
fn rpki_invalid_paths(rib: &BgpRib, roa: &RoaTable) -> Vec<(Prefix, IpAddr, u32)> {
    rib.iter_paths()
        .filter(|(prefix, _, _, path)| {
            let origin = origin_as(&path.as_path).unwrap_or(path.peer_as);
            roa.validate(prefix, origin) == Validity::Invalid
        })
        .map(|(prefix, peer, path_id, _)| (*prefix, peer, path_id))
        .collect()
}

/// Flush a peer's still-stale routes from the RIB (a graceful restart did not
/// complete in time, or the peer's End-of-RIB showed they are gone): withdraw each,
/// under every Path Identifier, propagating and updating the kernel FIB.
async fn flush_stale(
    peer: IpAddr,
    prefixes: impl IntoIterator<Item = Prefix>,
    rib: &mut BgpRib,
    vrf_table: u32,
    updates: &mpsc::Sender<RouteUpdate>,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    for prefix in prefixes {
        if let Some(ev) = rib.withdraw_all_ids(peer, prefix) {
            apply_event(ev, vrf_table, updates, sessions, teardown).await;
        }
    }
}

/// Flush a peer's still-stale VPN-IPv4 routes: withdraw each from the VPN table
/// and from every VRF that imported it.
async fn flush_stale_vpn(
    peer: IpAddr,
    keys: impl IntoIterator<Item = VpnKey>,
    vpn: &mut VpnState,
    updates: &mpsc::Sender<RouteUpdate>,
) {
    for key in keys {
        for u in vpn.withdrawn(peer, key) {
            let _ = updates.send(u).await;
        }
    }
}

/// The session facts a received UPDATE is tagged with, threaded into every [`Path`]
/// built from it.
#[derive(Clone, Copy)]
struct PeerFacts {
    addr: IpAddr,
    as_: u32,
    id: Ipv4Addr,
    from_ebgp: bool,
    /// Whether the sending peer is a confederation-internal (confed-eBGP) peer.
    from_confed: bool,
    /// Whether the sending peer is a route-reflector client (RFC 4456).
    from_client: bool,
}

/// Build a [`Path`] from a received UPDATE's attributes with the given `next_hop`
/// (the base-NLRI IPv4 NEXT_HOP, or the IPv6 next hop pulled from MP_REACH_NLRI).
fn build_path(
    update: &Update,
    next_hop: IpAddr,
    next_hop_iface: Option<String>,
    peer: PeerFacts,
) -> Path {
    let mut origin = Origin::Incomplete;
    let mut as_path = Vec::new();
    let mut as4_path = None;
    let mut med = 0;
    let mut local_pref = DEFAULT_LOCAL_PREF;
    let mut communities = Vec::new();
    let mut large_communities = Vec::new();
    let mut ext_communities = Vec::new();
    let mut originator_id = None;
    let mut cluster_list = Vec::new();
    let mut srv6_sid = None;
    let mut otc = None;
    let mut pass_through = Vec::new();
    for a in &update.attributes {
        match a {
            PathAttribute::Origin(o) => origin = *o,
            PathAttribute::AsPath(segs) => as_path = segs.clone(),
            PathAttribute::As4Path(segs) => as4_path = Some(segs.clone()),
            PathAttribute::MultiExitDisc(m) => med = *m,
            PathAttribute::LocalPref(lp) => local_pref = *lp,
            PathAttribute::Communities(c) => communities = c.clone(),
            PathAttribute::LargeCommunities(c) => large_communities = c.clone(),
            PathAttribute::ExtendedCommunities(c) => ext_communities = c.clone(),
            PathAttribute::OriginatorId(id) => originator_id = Some(*id),
            PathAttribute::ClusterList(ids) => cluster_list = ids.clone(),
            PathAttribute::PrefixSid { srv6, .. } => {
                srv6_sid = srv6.first().and_then(|t| t.first_sid()).copied();
            }
            // Only-To-Customer (RFC 9234 §4.1): carried through so the egress
            // route-leak rules can inspect it on re-advertisement.
            PathAttribute::OnlyToCustomer(a) => otc = Some(*a),
            // Unrecognised optional-transitive attributes (RFC 7606 §8 / RFC 4271
            // §5): keep them verbatim to re-advertise onward with the Partial bit;
            // unrecognised non-transitive attributes are dropped.
            PathAttribute::Unknown { flags, .. }
                if flags & FLAG_OPTIONAL != 0 && flags & FLAG_TRANSITIVE != 0 =>
            {
                pass_through.push(a.clone());
            }
            _ => {}
        }
    }
    // If a legacy speaker carried the real 4-octet hops in AS4_PATH, merge them
    // back over the AS_TRANS placeholders in AS_PATH (RFC 6793 §4.2.3).
    if let Some(as4) = as4_path {
        as_path = reconstruct_as_path(&as_path, &as4);
    }
    // RFC 4271 §5.1.5: LOCAL_PREF must not cross a true-eBGP boundary. A value
    // received from a true-eBGP peer is ignored (reset to the default), so a
    // hostile or misconfigured neighbour cannot set our #1 best-path tiebreak and
    // steer traffic. iBGP and confed-eBGP peers keep it (RFC 5065 §4.2).
    if peer.from_ebgp {
        local_pref = DEFAULT_LOCAL_PREF;
    }
    Path {
        origin,
        as_path,
        next_hop,
        next_hop_iface,
        local_pref,
        med,
        from_ebgp: peer.from_ebgp,
        from_confed: peer.from_confed,
        peer_as: peer.as_,
        igp_metric: 0,
        peer_id: peer.id,
        peer_addr: peer.addr,
        from_client: peer.from_client,
        originator_id,
        cluster_list,
        communities,
        large_communities,
        ext_communities,
        srv6_sid,
        otc,
        pass_through,
    }
}

/// Append a path's unrecognised optional-transitive attributes to an outgoing
/// attribute set for re-advertisement, forcing the Partial bit on (RFC 7606 §8 /
/// RFC 4271 §5): a downstream speaker must see that some router along the path did
/// not fully process them. Non-`Unknown` entries (there should be none) are ignored.
fn reflag_pass_through(pass_through: &[PathAttribute], out: &mut Vec<PathAttribute>) {
    for a in pass_through {
        if let PathAttribute::Unknown {
            flags,
            type_code,
            value,
        } = a
        {
            out.push(PathAttribute::Unknown {
                flags: flags | FLAG_PARTIAL,
                type_code: *type_code,
                value: value.clone(),
            });
        }
    }
}

/// The Only-To-Customer (RFC 9234 §4.1) AS an UPDATE carries, if the OTC attribute is
/// present.
fn otc_from_update(update: &Update) -> Option<u32> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::OnlyToCustomer(v) => Some(*v),
        _ => None,
    })
}

/// RFC 8212 default-deny: whether routes must be dropped in one direction because the
/// session is a true-eBGP one with **no** configured policy on that direction and the
/// enforcement is armed for the peer. iBGP and confederation-eBGP (`from_ebgp` false)
/// are exempt — the RFC is explicitly about external sessions — as is any direction
/// that has a policy (`has_policy`). Shared by every enforcement point so the import
/// side, the transit export, the ADD-PATH export and the origination gate cannot drift
/// apart.
fn rfc8212_deny(require_policy: bool, from_ebgp: bool, has_policy: bool) -> bool {
    require_policy && from_ebgp && !has_policy
}

/// How to name the directions RFC 8212 has silenced on a session, for the log line at
/// establishment: `"import and export"`, or just the one that is missing a policy.
/// `None` when nothing is denied and there is nothing to say.
fn deny_directions(deny_in: bool, deny_out: bool) -> Option<&'static str> {
    match (deny_in, deny_out) {
        (true, true) => Some("import and export"),
        (true, false) => Some("import"),
        (false, true) => Some("export"),
        (false, false) => None,
    }
}

/// Whether RFC 8212 default-deny is armed for one neighbour, resolved from the two
/// places an operator can speak: the neighbour's own `require-policy` wins if set,
/// otherwise the global `[bgp] ebgp-require-policy`, and with neither set the RFC's
/// own default applies — enforced. Both knobs exist because the two legitimate
/// permit-all cases have different shapes: a whole lab is a global `false`, while one
/// route-server session among ordinary peers is a per-neighbour `false` that leaves
/// the rest of the router protected.
pub fn effective_require_policy(global: Option<bool>, per_neighbor: Option<bool>) -> bool {
    per_neighbor.or(global).unwrap_or(true)
}

/// RFC 9234 §5 ingress Only-To-Customer decision for reachability received from a peer
/// whose (remote) BGP Role is `remote_role`. `otc_in` is the OTC value the UPDATE
/// carries (if any) and `peer_as` the neighbouring AS. Returns `(reject, add)`: `reject`
/// is true when the reachability is a route leak that must be dropped; `add` is the OTC
/// value to stamp on the path when the RFC requires it be added on ingress.
///
///   * A route carrying OTC from a Customer or RS-Client is a leak (§5 ingress 1).
///   * A route carrying OTC from a Peer whose OTC value is not that peer's AS is a
///     leak (§5 ingress 2).
///   * A route with no OTC received from a Provider, Peer or RS gets OTC = the remote
///     AS (§5 ingress 3).
///
/// With no configured role the procedures do not apply (`(false, None)`).
fn otc_ingress(
    remote_role: Option<BgpRole>,
    otc_in: Option<u32>,
    peer_as: u32,
) -> (bool, Option<u32>) {
    let Some(role) = remote_role else {
        return (false, None);
    };
    match otc_in {
        Some(v) => {
            let leak = matches!(role, BgpRole::Customer | BgpRole::RouteServerClient)
                || (role == BgpRole::Peer && v != peer_as);
            (leak, None)
        }
        None => {
            let add = matches!(
                role,
                BgpRole::Provider | BgpRole::Peer | BgpRole::RouteServer
            )
            .then_some(peer_as);
            (false, add)
        }
    }
}

/// RFC 4271 §6.8: when two connections to a peer race to Established, keep the one
/// opened by the speaker with the higher BGP Identifier. From our side that means
/// keeping the **inbound** (peer-initiated) connection when our identifier is the
/// lower of the two; otherwise we keep our own **outbound** connection. Equal
/// identifiers are a misconfiguration; we then keep the outbound arbitrarily.
fn collision_keeps_inbound(local_id: Ipv4Addr, peer_id: Ipv4Addr) -> bool {
    u32::from(local_id) < u32::from(peer_id)
}

/// Whether a received UPDATE's reachability must be ignored for route-reflection
/// loop avoidance (RFC 4456 §8): its ORIGINATOR_ID is our own router id, or its
/// CLUSTER_LIST already contains our CLUSTER_ID.
fn is_reflection_loop(update: &Update, router_id: Ipv4Addr, cluster_id: Ipv4Addr) -> bool {
    for a in &update.attributes {
        match a {
            PathAttribute::OriginatorId(id) if *id == router_id => return true,
            PathAttribute::ClusterList(ids) if ids.contains(&cluster_id) => return true,
            _ => {}
        }
    }
    false
}

/// What of a received UPDATE may be used, and the OTC value to stamp on its routes
/// (RFC 9234 §5). Reachability that must not be used comes back as withdrawals of the
/// same routes, so the peer's earlier version of them goes too; the UPDATE's own
/// withdrawals stand in any case.
///
/// - An AS_PATH that names us (RFC 4271 §9.1.2), or our Member-AS (RFC 5065 §5.4), and
///   an ORIGINATOR_ID or CLUSTER_LIST that names us (RFC 4456 §8) is a loop. It rules
///   out every address family.
/// - A route leak by the Only-To-Customer rules rules out unicast and VPN routes.
fn usable_update(
    update: Update,
    local: &Local,
    remote_role: Option<BgpRole>,
    peer_as: u32,
) -> (Update, Option<u32>) {
    let is_loop = is_as_path_loop(&update, local.local_as)
        || is_confed_loop(&update, local.local_as)
        || is_reflection_loop(&update, local.router_id, local.cluster_id);
    if is_loop {
        debug!(
            peer_as,
            "BGP UPDATE failed a loop check; reachability not used"
        );
        return (reachability_to_withdrawals(update, |_| true), None);
    }
    let (leak, otc_add) = otc_ingress(remote_role, otc_from_update(&update), peer_as);
    if leak {
        debug!(peer_as, "RFC 9234 OTC route leak; reachability not used");
        let unicast_or_vpn = |a: &PathAttribute| {
            matches!(
                a,
                PathAttribute::MpReachNlri { .. } | PathAttribute::MpReachVpn { .. }
            )
        };
        return (reachability_to_withdrawals(update, unicast_or_vpn), None);
    }
    (update, otc_add)
}

/// Turn the IPv4 NLRI of `update`, and the routes of every MP_REACH_NLRI `affected`
/// selects, into withdrawals.
fn reachability_to_withdrawals(
    update: Update,
    affected: impl Fn(&PathAttribute) -> bool,
) -> Update {
    let Update {
        mut withdrawn,
        attributes,
        nlri,
        nlri_path_ids,
        mut withdrawn_path_ids,
        malformed,
    } = update;
    withdrawn_path_ids.resize(withdrawn.len(), 0);
    withdrawn_path_ids.extend(nlri_path_ids);
    withdrawn.extend(nlri);
    withdrawn_path_ids.resize(withdrawn.len(), 0);
    let attributes = attributes
        .into_iter()
        .map(|a| if affected(&a) { a.into_withdrawal() } else { a })
        .collect();
    Update {
        withdrawn,
        attributes,
        withdrawn_path_ids,
        malformed,
        ..Default::default()
    }
}

/// Every unicast prefix an UPDATE announces, in the IPv4 NLRI field and in
/// MP_REACH_NLRI.
fn reachable_unicast(update: &Update) -> impl Iterator<Item = &Prefix> {
    let mp = mp_reach_unicast(update).flat_map(|(_, routes, _)| routes.map(|(_, p)| p));
    update.nlri.iter().chain(mp)
}

/// Whether a received UPDATE's reachability must be ignored for confederation loop
/// avoidance (RFC 5065 §5.4): one of its AS_CONFED_SEQUENCE / AS_CONFED_SET segments
/// already contains our Member-AS, so the route has looped back into our sub-AS.
/// Whether an UPDATE's AS_PATH already names us (RFC 4271 §9.1.2).
///
/// A route that has been through this AS and come back describes a loop, and
/// installing it is how a router ends up forwarding its own traffic to the
/// neighbour that will send it straight back. The check belongs on *receipt*
/// and not only on advertisement: what a peer chooses to send back is the
/// peer's business, and a speaker that trusts it has no loop protection at all.
///
/// Confederation segments are excluded — they carry Member-AS numbers and are
/// judged by [`is_confed_loop`] against the Member-AS instead.
fn is_as_path_loop(update: &Update, local_as: u32) -> bool {
    update.attributes.iter().any(|a| match a {
        PathAttribute::AsPath(segs) => segs
            .iter()
            .any(|s| !s.is_confederation() && s.asns().contains(&local_as)),
        _ => false,
    })
}

fn is_confed_loop(update: &Update, member_as: u32) -> bool {
    update.attributes.iter().any(|a| match a {
        PathAttribute::AsPath(segs) => segs
            .iter()
            .any(|s| s.is_confederation() && s.asns().contains(&member_as)),
        _ => false,
    })
}

/// The base-NLRI IPv4 NEXT_HOP attribute of an UPDATE, if present.
fn base_next_hop(update: &Update) -> Option<Ipv4Addr> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::NextHop(nh) => Some(*nh),
        _ => None,
    })
}

/// Prefixes with their ADD-PATH Path Identifiers, 0 where there are none.
fn with_path_ids<'a>(
    prefixes: &'a [Prefix],
    ids: &'a [u32],
) -> impl Iterator<Item = (u32, &'a Prefix)> {
    let ids = ids.iter().copied().chain(std::iter::repeat(0));
    ids.zip(prefixes)
}

/// The unicast MP_REACH_NLRI of an UPDATE: the next hop to install, the reachable
/// prefixes with their Path Identifiers, and whether the next hop is a link-local. The prefixes are IPv6 or IPv4, and
/// IPv4 ones have an IPv4 next hop (RFC 4760 §3) or an IPv6 one (RFC 8950), which the
/// kernel installs with RTA_VIA.
///
/// A 32-octet next hop carries the speaker's link-local after the global one (RFC 2545
/// §3). We forward over the link-local (pinned to the ingress interface), which is what
/// the peer intended on the shared link.
fn mp_reach_unicast(
    update: &Update,
) -> impl Iterator<Item = (IpAddr, impl Iterator<Item = (u32, &Prefix)>, bool)> {
    update.attributes.iter().filter_map(|a| {
        let PathAttribute::MpReachNlri {
            next_hop,
            nlri,
            path_ids,
            ..
        } = a
        else {
            return None;
        };
        let routes = with_path_ids(nlri, path_ids);
        if let Ok(v4) = <[u8; 4]>::try_from(next_hop.as_slice()) {
            return Some((IpAddr::from(v4), routes, false));
        }
        let (global, link_local) = wren_bgp::decode_v6_next_hop(next_hop)?;
        let next_hop = IpAddr::V6(link_local.unwrap_or(global));
        Some((next_hop, routes, link_local.is_some()))
    })
}

/// The MP_UNREACH_NLRI unicast withdrawals of an UPDATE (RFC 4760 §4): IPv6, and IPv4
/// from a peer that announces it with an IPv6 next hop (RFC 8950), with their Path
/// Identifiers.
fn mp_unreach_unicast(update: &Update) -> impl Iterator<Item = (u32, &Prefix)> {
    update
        .attributes
        .iter()
        .filter_map(|a| match a {
            PathAttribute::MpUnreachNlri {
                afi,
                safi,
                withdrawn,
                path_ids,
            } if *afi == AFI_IPV6 || (*afi == AFI_IPV4 && *safi == SAFI_UNICAST) => {
                Some(with_path_ids(withdrawn, path_ids))
            }
            _ => None,
        })
        .flatten()
}

/// The MP_REACH_NLRI carrying EVPN routes (AFI 25 / SAFI 70, RFC 7432 §7): the raw
/// next-hop octets (the advertising VTEP, 4 or 16 bytes) and the EVPN NLRI.
fn mp_reach_evpn(update: &Update) -> Option<(Vec<u8>, &[EvpnNlri])> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::MpReachEvpn { next_hop, nlri } => Some((next_hop.clone(), nlri.as_slice())),
        _ => None,
    })
}

/// The MP_UNREACH_NLRI EVPN withdrawals of an UPDATE (AFI 25 / SAFI 70, RFC 7432).
fn mp_unreach_evpn(update: &Update) -> impl Iterator<Item = &EvpnNlri> {
    update
        .attributes
        .iter()
        .filter_map(|a| match a {
            PathAttribute::MpUnreachEvpn { withdrawn } => Some(withdrawn),
            _ => None,
        })
        .flatten()
}

/// The MP_REACH_NLRI carrying FlowSpec rules (SAFI 133, RFC 8955 §4): the AFI and
/// the flow specifications (owned, so the caller can install them while `update`
/// stays borrowed elsewhere). The next hop is ignored (§4).
fn mp_reach_flowspec(update: &Update) -> Option<(u16, Vec<FlowSpec>)> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::MpReachFlowSpec { afi, nlri, .. } => Some((*afi, nlri.clone())),
        _ => None,
    })
}

/// The MP_UNREACH_NLRI FlowSpec withdrawals of an UPDATE (SAFI 133, RFC 8955),
/// returned as owned NLRI keyed by their AFI.
fn mp_unreach_flowspec(update: &Update) -> Vec<FlowSpecNlri> {
    update
        .attributes
        .iter()
        .filter_map(|a| match a {
            PathAttribute::MpUnreachFlowSpec { afi, withdrawn } => Some(
                withdrawn
                    .iter()
                    .map(|spec| FlowSpecNlri {
                        afi: *afi,
                        spec: spec.clone(),
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        })
        .flatten()
        .collect()
}

/// The MP_REACH_NLRI carrying SR Policy candidate paths (SAFI 73, RFC 9256): the
/// candidate NLRI (owned, so the caller can install them while `update` stays
/// borrowed). The next hop is ignored for SR Policy.
fn mp_reach_srpolicy(update: &Update) -> Option<Vec<SrPolicyNlri>> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::MpReachSrPolicy { nlri, .. } => Some(nlri.clone()),
        _ => None,
    })
}

/// The MP_UNREACH_NLRI SR Policy withdrawals of an UPDATE (SAFI 73, RFC 9256).
fn mp_unreach_srpolicy(update: &Update) -> Vec<SrPolicyNlri> {
    update
        .attributes
        .iter()
        .filter_map(|a| match a {
            PathAttribute::MpUnreachSrPolicy { withdrawn, .. } => Some(withdrawn.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// The SR Policy contents carried in an UPDATE's Tunnel Encapsulation attribute
/// (type 23, RFC 9012) — the candidate's preference, binding SID and segment lists.
/// Split VPN-IPv4 NLRI into UPDATEs that each fit the 4096-octet message limit
/// (RFC 4271 §4). `build` makes the message around one chunk; its fixed size is
/// measured with an empty chunk, and each NLRI costs its length octet, one label,
/// the RD and the minimal prefix octets (RFC 4364 §4.3.4 / RFC 8277 §2).
fn split_vpn_updates(
    nlris: &[VpnNlri],
    four_octet: bool,
    build: impl Fn(Vec<VpnNlri>) -> Update,
) -> Vec<Message> {
    if nlris.is_empty() {
        return Vec::new();
    }
    let overhead = Message::Update(build(Vec::new()))
        .encode(four_octet, AddPath::NONE)
        .len();
    // The MP attribute's length field gains an octet once its value passes 255.
    const MARGIN: usize = 8;
    let budget = MAX_MESSAGE_LEN.saturating_sub(overhead + MARGIN);
    let cost = |n: &VpnNlri| 1 + 3 + 8 + n.prefix.len().div_ceil(8) as usize;
    let mut out = Vec::new();
    let mut chunk = Vec::new();
    let mut used = 0usize;
    for n in nlris {
        let c = cost(n);
        if !chunk.is_empty() && used + c > budget {
            out.push(Message::Update(build(std::mem::take(&mut chunk))));
            used = 0;
        }
        chunk.push(*n);
        used += c;
    }
    out.push(Message::Update(build(chunk)));
    out
}

/// The VPN-IPv4 reachability in an UPDATE: the raw next hop and the routes
/// (MP_REACH_NLRI, AFI 1 / SAFI 128).
fn mp_reach_vpn(update: &Update) -> Option<(&[u8], &[VpnNlri])> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::MpReachVpn { next_hop, nlri } => {
            Some((next_hop.as_slice(), nlri.as_slice()))
        }
        _ => None,
    })
}

/// The VPN-IPv4 routes an UPDATE withdraws (MP_UNREACH_NLRI, AFI 1 / SAFI 128).
fn mp_unreach_vpn(update: &Update) -> Vec<VpnNlri> {
    update
        .attributes
        .iter()
        .filter_map(|a| match a {
            PathAttribute::MpUnreachVpn { withdrawn } => Some(withdrawn.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn srpolicy_from_update(update: &Update) -> Option<SrPolicyEncoding> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::TunnelEncap(tlvs) => wren_bgp::sr_policy::sr_policy_of(tlvs).cloned(),
        _ => None,
    })
}

/// Log an SR Policy Loc-RIB change (RFC 9256). The wren-side deliverable stops at
/// the RIB and its `show`; programming the selected SID list into a forwarding
/// datapath (the fabric eBPF steering) is a separate, privileged step done
/// elsewhere.
fn log_srpolicy_event(ev: &SrPolicyRibEvent) {
    match ev {
        SrPolicyRibEvent::Best { nlri, entry } => {
            info!(
                color = nlri.color,
                endpoint = %nlri.endpoint,
                distinguisher = nlri.distinguisher,
                pref = entry.encoding.effective_preference(),
                from = %entry.path.peer_addr,
                "SR Policy candidate installed"
            );
        }
        SrPolicyRibEvent::Withdrawn(nlri) => {
            info!(color = nlri.color, endpoint = %nlri.endpoint, distinguisher = nlri.distinguisher, "SR Policy candidate withdrawn");
        }
    }
}

/// The MP_REACH_NLRI carrying BGP-LS objects (SAFI 71, RFC 7752): the Link-State
/// NLRI (owned). The next hop is not a forwarding hop for BGP-LS.
fn mp_reach_linkstate(update: &Update) -> Option<Vec<LinkStateNlri>> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::MpReachLinkState { nlri, .. } => Some(nlri.clone()),
        _ => None,
    })
}

/// The MP_UNREACH_NLRI BGP-LS withdrawals of an UPDATE (SAFI 71, RFC 7752).
fn mp_unreach_linkstate(update: &Update) -> Vec<LinkStateNlri> {
    update
        .attributes
        .iter()
        .filter_map(|a| match a {
            PathAttribute::MpUnreachLinkState { withdrawn } => Some(withdrawn.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// The BGP-LS Attribute (type 29, RFC 7752 §3.3) carried in an UPDATE — a Link-State
/// object's node/link/prefix attribute TLVs.
fn linkstate_attr_of(update: &Update) -> Option<BgpLsAttribute> {
    update.attributes.iter().find_map(|a| match a {
        PathAttribute::BgpLs(attr) => Some(attr.clone()),
        _ => None,
    })
}

/// Log a BGP-LS Loc-RIB change (RFC 7752). The wren-side deliverable stops at the RIB
/// and its `show`; a controller consumes the topology to compute paths.
fn log_linkstate_event(ev: &LinkStateRibEvent) {
    match ev {
        LinkStateRibEvent::Best { nlri, entry } => {
            info!(kind = %nlri.kind, from = %entry.path.peer_addr, "BGP-LS object installed");
        }
        LinkStateRibEvent::Withdrawn(nlri) => {
            info!(kind = %nlri.kind, "BGP-LS object withdrawn");
        }
    }
}

/// How many live events a `monitor flowspec` subscriber may fall behind before it
/// is dropped. Mirrors [`EVPN_SUBSCRIBER_CAP`]: bounded so one stalled client cannot
/// grow the BGP task's memory without limit.
pub(crate) const FLOWSPEC_SUBSCRIBER_CAP: usize = 1024;

/// One change on the FlowSpec monitor feed (`wren monitor flowspec`) — the
/// mitigation counterpart of [`EvpnEvent`]. A subscriber receives a snapshot of
/// the installed rules (one [`RuleUpdate`](FlowSpecEvent::RuleUpdate) each,
/// terminated by [`EndOfDump`](FlowSpecEvent::EndOfDump)), then live changes.
///
/// The consumer is a forwarding datapath: wren selects the rule, the datapath
/// enforces it. That split is why this is a stream and not a callback — the
/// enforcing side is a separate, privileged process.
#[derive(Debug, Clone, PartialEq)]
pub enum FlowSpecEvent {
    /// Install or replace a flow rule with its traffic-filtering actions.
    RuleUpdate {
        /// The flow specification (its match criteria).
        nlri: FlowSpecNlri,
        /// The actions the selected path carries (RFC 8955 §7). **May be empty**:
        /// a rule advertised without a recognised action community is still
        /// installed in the RIB, and a consumer must decide for itself what an
        /// action-less rule means rather than assume "discard".
        actions: Vec<FsAction>,
    },
    /// The rule has no path left and must stop being enforced.
    RuleWithdraw {
        /// The flow specification that is gone.
        nlri: FlowSpecNlri,
    },
    /// The initial snapshot is complete; everything after this is live.
    EndOfDump,
}

/// A request to subscribe to the FlowSpec monitor feed.
pub struct FlowSpecSubscribe {
    /// Where to deliver the snapshot and live events. A subscriber that falls
    /// [`FLOWSPEC_SUBSCRIBER_CAP`] live events behind is sent [`Feed::FellBehind`]
    /// and dropped (it can reconnect and re-snapshot).
    pub events: mpsc::Sender<Feed<FlowSpecEvent>>,
}

/// Register a new FlowSpec monitor subscriber: take the installed rules, then a
/// terminating [`FlowSpecEvent::EndOfDump`], and hand them to the subscriber's own
/// task, which delivers them before any live event. The BGP task never waits for
/// the client.
fn subscribe_flowspec(
    rib: &FlowSpecRib,
    subscribers: &mut Vec<Subscriber<FlowSpecEvent>>,
    sub: FlowSpecSubscribe,
) {
    let snapshot = rib
        .iter_best()
        .map(|(nlri, path)| FlowSpecEvent::RuleUpdate {
            nlri: nlri.clone(),
            actions: actions_of(path),
        })
        .chain([FlowSpecEvent::EndOfDump])
        .collect();
    subscribers.push(Subscriber::spawn(
        snapshot,
        sub.events,
        FLOWSPEC_SUBSCRIBER_CAP,
    ));
}

/// Translate a Loc-RIB change into its monitor event.
fn flowspec_event_for(ev: &FlowSpecRibEvent) -> FlowSpecEvent {
    match ev {
        FlowSpecRibEvent::Best { nlri, path } => FlowSpecEvent::RuleUpdate {
            nlri: nlri.clone(),
            actions: actions_of(path),
        },
        FlowSpecRibEvent::Withdrawn(nlri) => FlowSpecEvent::RuleWithdraw { nlri: nlri.clone() },
    }
}

/// Log a FlowSpec Loc-RIB change (RFC 8955). Enforcement lives in the forwarding
/// datapath that consumes `monitor flowspec`; this is the operator-facing trace.
fn log_flowspec_event(ev: &FlowSpecRibEvent) {
    match ev {
        FlowSpecRibEvent::Best { nlri, path } => {
            let actions: Vec<String> = actions_of(path).iter().map(|a| a.to_string()).collect();
            info!(rule = %nlri, action = %actions.join(","), from = %path.peer_addr, "FlowSpec rule installed");
        }
        FlowSpecRibEvent::Withdrawn(nlri) => {
            info!(rule = %nlri, "FlowSpec rule withdrawn");
        }
    }
}

/// Our VTEP address as the raw next-hop octets carried in an EVPN MP_REACH_NLRI
/// (4 octets for an IPv4 VTEP, 16 for an IPv6 one).
fn vtep_next_hop_octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// Parse an EVPN MP_REACH next hop (RFC 7432 §7): 4 octets is an IPv4 VTEP, 16 an
/// IPv6 one; any other length is malformed and skipped by the caller.
fn evpn_next_hop_ip(octets: &[u8]) -> Option<IpAddr> {
    match octets.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            octets[0], octets[1], octets[2], octets[3],
        ))),
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(octets);
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

/// A runtime `evpn advertise|withdraw` request for one MAC.
struct RuntimeMac {
    mac: [u8; 6],
    ip: Option<IpAddr>,
    interface: Option<String>,
    withdraw: bool,
}

/// Dynamically originate or withdraw a type-2 route in EVI `inst`
/// (`evpn advertise|withdraw`): update the persistent origination set, so peers
/// that connect later still get it, and push the change to every established
/// EVPN-activated session. A MAC learned on a segment interface carries the
/// segment's ESI. Any earlier origination of the same MAC and IP under another
/// ESI (it moved onto or off a segment) is withdrawn first, and a withdrawal
/// finds the route whatever its ESI. Returns the status line.
#[allow(clippy::too_many_arguments)] // the origination set plus the session fan-out
fn runtime_evpn_mac(
    evpn: &EvpnConfig,
    inst: &EvpnInstanceCfg,
    req: RuntimeMac,
    evpn_originated: &mut Vec<EvpnOriginRoute>,
    local: &Local,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) -> String {
    let RuntimeMac {
        mac,
        ip,
        interface,
        withdraw,
    } = req;
    let vni = inst.vni;
    let esi = match evpn_mh::segment_esi(evpn, interface.as_deref(), vni) {
        Ok(esi) => esi,
        Err(reply) => return reply,
    };
    let mac_str = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    let nlri = evpn_mh::runtime_mac_nlri(inst, mac, ip, esi);
    // Every current origination of this MAC/IP the request replaces: all of them
    // on a withdrawal, those under another ESI on an advertisement.
    let mut stale: Vec<EvpnNlri> = evpn_originated
        .iter()
        .map(|r| &r.nlri)
        .filter(|n| evpn_mh::same_mac_route(n, inst.rd, mac, ip) && (withdraw || **n != nlri))
        .cloned()
        .collect();
    if withdraw && stale.is_empty() {
        // Idempotent: nothing originated, but tell the peers anyway.
        stale.push(nlri.clone());
    }
    evpn_originated.retain(|r| !stale.contains(&r.nlri));
    let evpn_peers = || {
        sessions
            .iter()
            .filter(|(addr, _)| local.peers.get(addr).map(|pp| pp.evpn) == Some(true))
    };
    if !stale.is_empty() {
        for (addr, cmd_tx) in evpn_peers() {
            fanout(
                cmd_tx,
                *addr,
                SessionCmd::WithdrawEvpn(RouteSource::Originated, stale.clone()),
                teardown,
            );
        }
    }
    if withdraw {
        return format!("withdrawing evpn vni {vni} mac {mac_str}\n");
    }
    // Same RD / export RTs / VXLAN-encap community and VTEP next hop the static
    // origination stamps (§6, RFC 8365).
    let mut ext = inst.rt_export.clone();
    ext.push(encap_ext_community(TUNNEL_TYPE_VXLAN));
    let nh = vtep_next_hop_octets(evpn.vtep_ip);
    let route = EvpnOriginRoute {
        nlri: nlri.clone(),
        ext_communities: ext,
        next_hop: nh.clone(),
        srv6: evpn_srv6_tlvs(evpn, vni, false),
        pmsi_vni: None,
    };
    // Replace an existing origination with the same NLRI or append a fresh one.
    match evpn_originated.iter_mut().find(|r| r.nlri == nlri) {
        Some(existing) => *existing = route.clone(),
        None => evpn_originated.push(route.clone()),
    }
    for (addr, cmd_tx) in evpn_peers() {
        fanout(
            cmd_tx,
            *addr,
            SessionCmd::AdvertiseEvpn(vec![route.clone()]),
            teardown,
        );
    }
    if esi.is_zero() {
        format!("advertising evpn vni {vni} mac {mac_str}\n")
    } else {
        format!("advertising evpn vni {vni} mac {mac_str} esi {esi}\n")
    }
}

/// Apply one EVPN Loc-RIB change to every EVI's MAC-VRF view and re-advertise it to
/// every EVPN-activated session it concerns (the session-side propagation gate does
/// the iBGP/echo filtering and withdraws what no longer passes it). `evpn_from` keeps
/// which peer taught each current best route.
#[allow(clippy::too_many_arguments)] // one fold-and-fan-out step over all EVPN cross-cutting state
async fn handle_evpn_event(
    ev: EvpnRibEvent,
    evis: &mut [(EvpnInstanceCfg, EviTable)],
    ip_vrfs: &mut [(IpVrfCfg, IpVrfTable)],
    mh: &mut MhTable,
    evpn_from: &mut BTreeMap<EvpnKey, IpAddr>,
    evpn_subscribers: &mut Vec<Subscriber<EvpnEvent>>,
    local: &Local,
    sessions: &HashMap<IpAddr, mpsc::Sender<SessionCmd>>,
    teardown: &PendingTeardown,
) {
    // Fold the change into each per-EVI MAC-VRF view (RFC 7432 §9), and stream the
    // resulting forwarding delta to every `monitor evpn` subscriber (the EVPN↔
    // fabric bridge feed). A route may match several EVIs; each emits its own event
    // keyed by that EVI's VNI. A MAC behind a multihomed segment goes through the
    // multihoming view on the way.
    for (inst, table) in evis.iter_mut() {
        if let Some(change) = table.apply(&ev) {
            info!(evi = inst.evi, vni = inst.vni, "EVPN MAC-VRF view updated");
            for event in evpn_mh::evi_change_events(inst.vni, &change, mh) {
                fanout_monitor(evpn_subscribers, event);
            }
        }
    }
    // Multihoming (RFC 7432 §8): Ethernet Segment and A-D routes change segment
    // peers, DFs, alias sets, and where MACs behind a segment are forwarded.
    for change in mh.apply(&ev) {
        info!(?change, "EVPN multihoming state updated");
        for event in evpn_mh::mh_change_events(&change, mh.local_ip(), evis) {
            fanout_monitor(evpn_subscribers, event);
        }
    }
    // The same fold for the tenant IP-VRFs: type-5 routes the MAC-VRFs skipped land
    // here and stream out as routing (not bridging) deltas.
    for (vrf, table) in ip_vrfs.iter_mut() {
        if let Some(change) = import_into_ip_vrf(&ev, table) {
            info!(ip_vrf = %vrf.name, l3_vni = vrf.l3_vni, "EVPN IP-VRF view updated");
            fanout_monitor(evpn_subscribers, ip_vrf_event_for(vrf.l3_vni, &change));
        }
    }
    // Re-propagate to the EVPN peers, the ones that caused the change included: the
    // best route may have moved from one peer to another, and then the first is owed
    // the new route and the second a withdrawal of the old one.
    let (old, new, cmd) = match ev {
        EvpnRibEvent::Best { nlri, path } => {
            let new = path.peer_addr;
            let old = evpn_from.insert(nlri.key(), new);
            let route = EvpnPropRoute { nlri, path };
            (old, Some(new), SessionCmd::PropagateEvpn(vec![route]))
        }
        EvpnRibEvent::Withdrawn(nlri) => {
            let old = evpn_from.remove(&nlri.key());
            let cmd = SessionCmd::WithdrawEvpn(RouteSource::Learned, vec![nlri]);
            (old, None, cmd)
        }
    };
    for (addr, tx) in sessions {
        if local.peers.get(addr).is_some_and(|pp| pp.evpn) && best_move_concerns(*addr, old, new) {
            fanout(tx, *addr, cmd.clone(), teardown);
        }
    }
}

/// Whether the session to `peer` needs to hear that the best route for a destination,
/// taught by the peer `old`, is now the one taught by `new`. The only peer it does not
/// concern is the one that taught both: it held neither from us.
fn best_move_concerns(peer: IpAddr, old: Option<IpAddr>, new: Option<IpAddr>) -> bool {
    old.into_iter().chain(new).any(|teacher| teacher != peer)
}

/// Whether a learned `path` should be re-advertised to a peer (the Adj-RIB-Out
/// decision) that is `to_ebgp`, a route-reflector client `to_rr_client`, at address
/// `to_peer`. Never echo a route back to where it came from; honour the well-known
/// communities; and apply the propagation / route-reflection rules (RFC 4456 §3.2):
///
/// - a route learned from an **eBGP** peer goes to every peer;
/// - a route learned from a **client** is reflected to every iBGP and eBGP peer;
/// - a route learned from a **non-client iBGP** peer goes only to clients (and
///   eBGP peers) — the iBGP split-horizon rule, which route reflection relaxes
///   precisely for clients.
///
/// With no clients configured this collapses to plain iBGP split horizon. A
/// confed-eBGP peer counts as non-iBGP here (RFC 5065): an iBGP-learned route may
/// cross into another Member-AS, and a confed-learned route propagates freely.
fn should_propagate(path: &Path, to_type: PeerType, to_rr_client: bool, to_peer: IpAddr) -> bool {
    if path.peer_addr == to_peer {
        return false; // don't echo a route back to where we learned it
    }
    let reachable = if path.from_ebgp || path.from_confed || path.from_client {
        true
    } else {
        // iBGP non-client learned: only to clients or non-iBGP peers (eBGP / confed).
        to_rr_client || to_type != PeerType::Ibgp
    };
    if !reachable {
        return false;
    }
    should_advertise(&path.communities, to_type)
}

/// Prepend `asn` to the front of an AS_PATH (RFC 4271 §5.1.2): grow the leading
/// AS_SEQUENCE, or start a new one if the path is empty or begins with an AS_SET.
fn prepend_as(segs: &mut Vec<AsPathSegment>, asn: u32) {
    match segs.first_mut() {
        Some(AsPathSegment::Sequence(v)) => v.insert(0, asn),
        _ => segs.insert(0, AsPathSegment::Sequence(vec![asn])),
    }
}

/// Prepend a Member-AS to the front of an AS_PATH inside an AS_CONFED_SEQUENCE
/// (RFC 5065 §5.3): grow a leading AS_CONFED_SEQUENCE, or start a new one. Used when
/// a route crosses a confederation sub-AS (confed-eBGP) boundary.
fn prepend_confed(segs: &mut Vec<AsPathSegment>, asn: u32) {
    match segs.first_mut() {
        Some(AsPathSegment::ConfedSequence(v)) => v.insert(0, asn),
        _ => segs.insert(0, AsPathSegment::ConfedSequence(vec![asn])),
    }
}

/// Remove every confederation segment (AS_CONFED_SEQUENCE / AS_CONFED_SET) from an
/// AS_PATH (RFC 5065 §6), done before the route leaves the confederation to a true
/// external peer — the internal Member-AS hops must not be visible outside.
fn strip_confed_segments(segs: &mut Vec<AsPathSegment>) {
    segs.retain(|s| !s.is_confederation());
}

/// Whether a route carrying `communities` may be advertised to a peer of the given
/// class, honouring the RFC 1997 well-known communities with the RFC 5065
/// confederation refinement: `NO_ADVERTISE` blocks every peer; `NO_EXPORT` blocks
/// only true eBGP (the route may still cross confederation sub-AS boundaries); and
/// `NO_EXPORT_SUBCONFED` ("local-AS") blocks both confed-eBGP and true eBGP, keeping
/// the route within the Member-AS.
fn should_advertise(communities: &[u32], to_type: PeerType) -> bool {
    use wren_bgp::community::{NO_ADVERTISE, NO_EXPORT, NO_EXPORT_SUBCONFED};
    if communities.contains(&NO_ADVERTISE) {
        return false;
    }
    match to_type {
        PeerType::Ibgp => true,
        PeerType::Confed => !communities.contains(&NO_EXPORT_SUBCONFED),
        PeerType::Ebgp => {
            !communities.contains(&NO_EXPORT) && !communities.contains(&NO_EXPORT_SUBCONFED)
        }
    }
}

/// The link a directly connected peer is reached over.
struct PeerLink {
    ifname: String,
    ifindex: u32,
    /// When the session over it was established.
    since: std::time::Instant,
}

impl PeerLink {
    /// The link to `peer`, whose session has the local address `local`, if it depends on
    /// one: for a link-local address, that of the interface `scope`, and for an external
    /// peer that of the subnet it shares with us. Any other can be reached another way, also
    /// an external one further away: that works without `ebgp-multihop`.
    fn of(props: &PeerProps, local: IpAddr, peer: IpAddr, scope: Option<&str>) -> Option<Self> {
        let ifname = match scope {
            Some(scope) => scope.to_string(),
            None if one_hop_away(props.peer_type, props.ebgp_multihop, props.ttl_security) => {
                crate::connected::link_between(local, peer)?
            }
            None => return None,
        };
        Some(PeerLink {
            ifindex: wren_netlink::interface_index(&ifname).ok()??,
            ifname,
            since: std::time::Instant::now(),
        })
    }

    /// Whether the link went down, or the interface was deleted.
    fn went_down(&self) -> bool {
        let index = crate::waiting::index_or(&self.ifname, self.ifindex);
        index != self.ifindex || links::went_down(&self.ifname, self.since)
    }
}

/// Whether a peer is meant to be directly connected.
fn one_hop_away(peer_type: PeerType, multihop: Option<u8>, ttl_security: Option<u8>) -> bool {
    peer_type == PeerType::Ebgp
        && multihop.is_none_or(|ttl| ttl == 1)
        && ttl_security.is_none_or(|hops| hops == 1)
}

/// Wait before the next attempt to connect: [`CONNECT_RETRY`], or until a link changed,
/// but at least a second.
async fn retry_pause(links: &mut links::Changes) {
    tokio::select! {
        _ = sleep(CONNECT_RETRY) => {}
        _ = async {
            sleep(Duration::from_secs(1)).await;
            links.changed().await;
        } => {}
    }
}

/// Actively dial a peer, run the session, and retry on failure.
async fn connector(
    peer: PeerInfo,
    scope: Option<String>,
    auth: TcpAuth,
    local: Arc<Local>,
    tx: mpsc::Sender<PeerMsg>,
    mut cancel: tokio::sync::watch::Receiver<bool>,
) {
    let mut waiting_reported = false;
    let mut links = links::Changes::new();
    loop {
        // The neighbour was de-configured by a live reload (SIGHUP): stop dialling.
        if *cancel.borrow() {
            return;
        }
        // The peer already has an Established session — the one it opened to us. Do
        // not dial a second connection next to it; look again after the retry delay.
        if !may_dial(&local, peer.addr) {
            tokio::select! {
                _ = cancel.changed() => return,
                _ = sleep(CONNECT_RETRY) => {}
            }
            continue;
        }
        // The interface index of a link-local address, looked up for every attempt.
        let scope_id = scope.as_deref().map(crate::bfd_echo::name_to_index);
        if scope_id == Some(0) {
            if !waiting_reported {
                warn!(peer = %peer.addr, interface = scope.as_deref().unwrap_or_default(),
                    "BGP cannot use the interface yet; waiting for it");
                waiting_reported = true;
            }
            tokio::select! {
                _ = cancel.changed() => return,
                _ = sleep(INTERFACE_RETRY) => {}
            }
            continue;
        }
        waiting_reported = false;
        // An authenticated peer needs its key installed on the socket before the
        // handshake, so it gets a hand-built connect; an ordinary peer uses tokio's.
        // Bind every dial to the VRF (L3 master) device, if any, so the connection
        // uses the VRF's routing table to reach the peer.
        let vrf = local.vrf_device.as_deref();
        // Bind the dial to this neighbour's `update-source` address, if configured, so the
        // session's local endpoint is that address (e.g. a loopback).
        let source = peer.update_source;
        let dial = async {
            match peer.addr {
                // An authenticated (TCP-MD5/AO) peer — IPv4 or IPv6 — needs its key
                // installed on the socket before the SYN, so it gets a hand-built connect.
                _ if auth.is_enabled() => {
                    connect_authed(peer.addr, scope_id, &auth, vrf, source).await
                }
                // Everything else — plain IPv4, or an IPv6 (unnumbered) peer, whose
                // link-local address carries a scope id (interface) to dial it on.
                _ => connect_bound(peer.addr, scope_id, vrf, source).await,
            }
        };
        // Race the dial against cancellation: a de-configure while we are connecting (no
        // session yet) tears the connector down without waiting out the connect timeout.
        let dialed = tokio::select! {
            _ = cancel.changed() => return,
            res = timeout(CONNECT_TIMEOUT, dial) => res,
        };
        match dialed {
            // Do NOT race `cancel` against the live session here: a de-configure sends
            // the session a Cease (SessionCmd::CeaseDeconfigured) first and lets it close
            // gracefully; `drive_session` then returns and the top-of-loop check below
            // stops the re-dial.
            Ok(Ok(stream)) => {
                if let Err(e) = drive_session(stream, peer, &local, &tx, false).await {
                    debug!(peer = %peer.addr, error = %e, "BGP session ended");
                }
            }
            Ok(Err(e)) => debug!(peer = %peer.addr, error = %e, "BGP connect failed"),
            Err(_) => debug!(peer = %peer.addr, "BGP connect timed out"),
        }
        if *cancel.borrow() {
            return;
        }
        tokio::select! {
            _ = cancel.changed() => return,
            _ = retry_pause(&mut links) => {}
        }
    }
}

/// Whether the connector may open a connection to `peer`: not while the peer has an
/// Established session, whichever side opened it (see [`EstablishedPeers`]).
fn may_dial(local: &Local, peer: IpAddr) -> bool {
    !local.established.contains(peer)
}

/// Spawn an active connector for `peer` and return the [`watch::Sender`](tokio::sync::watch)
/// that cancels it — flip it to `true` (on a de-configure) to stop the connector
/// re-dialling. Mirrors the inline connector spawn in [`run`], factored out so the live
/// neighbour hot-reload path (SIGHUP) can start a new peer's session the same way.
fn spawn_bgp_connector(
    peer: &BgpPeerCfg,
    local_as: u32,
    members: &[u32],
    local: Arc<Local>,
    tx: mpsc::Sender<PeerMsg>,
) -> tokio::sync::watch::Sender<bool> {
    let info = PeerInfo {
        addr: peer.addr,
        remote_as: peer.remote_as,
        rr_client: peer.rr_client,
        // Classify against the effective local AS (the `local-as` override if set).
        peer_type: classify(peer.local_as.unwrap_or(local_as), members, peer.remote_as),
        ttl_security: peer.ttl_security,
        require_policy: peer.require_policy,
        add_path: peer.add_path,
        ext_nexthop: peer.ext_nexthop,
        evpn: peer.evpn,
        flowspec: peer.flowspec,
        srpolicy: peer.srpolicy,
        link_state: peer.link_state,
        vpnv4: peer.vpnv4,
        role: peer.role,
        local_as: peer.local_as,
        update_source: peer.update_source,
        ebgp_multihop: peer.ebgp_multihop,
        hold_time: peer.hold_time,
    };
    let auth = peer.tcp_auth();
    let scope = peer.scope.clone();
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move { connector(info, scope, auth, local, tx, cancel_rx).await });
    cancel_tx
}

/// Rebuild the shared [`Local`] with a replaced peer/export map — the central task
/// swaps in a fresh `Arc<Local>` on each live neighbour add/remove (SIGHUP) so its own
/// per-peer lookups (EVPN/FlowSpec/max-prefix gating) and any connector spawned
/// afterwards see the current peer set. Every other field is copied unchanged.
fn local_with_peers(
    base: &Local,
    peers: HashMap<IpAddr, PeerProps>,
    exports: HashMap<IpAddr, Filter>,
) -> Local {
    Local {
        local_as: base.local_as,
        router_id: base.router_id,
        hold_time: base.hold_time,
        next_hop6: base.next_hop6,
        cluster_id: base.cluster_id,
        confed_id: base.confed_id,
        peers,
        exports,
        vrf_device: base.vrf_device.clone(),
        established: base.established.clone(),
    }
}

/// The neighbour delta a live configuration reload (SIGHUP) hands the BGP engine: peers
/// to start a session for (`add`) and peers whose neighbour statement was removed
/// (`remove`, by transport address). Unchanged neighbours are left untouched — their
/// session and learned routes survive the reload. Per-neighbour attribute changes on an
/// existing peer (timers, filters, policy) are out of scope and handled as a restart of
/// that neighbour is not attempted here.
pub struct BgpReconfig {
    /// Newly-configured peers to dial and bring up.
    pub add: Vec<BgpPeerCfg>,
    /// Removed peers' transport addresses; their sessions are torn down with a Cease
    /// "Peer De-configured" and their learned routes withdrawn.
    pub remove: Vec<IpAddr>,
}

/// Accept inbound connections and run a session for each known peer.
async fn accept_loop(listener: TcpListener, local: Arc<Local>, tx: mpsc::Sender<PeerMsg>) {
    loop {
        match listener.accept().await {
            Ok((stream, addr)) => {
                // The dual-stack listener delivers IPv4 peers as v4-mapped IPv6
                // (`::ffff:a.b.c.d`); normalise back to a plain IPv4 address so it
                // matches the configured peer key. IPv6 (unnumbered) peers pass through.
                let ip = normalize_ip(addr.ip());
                let Some(props) = local.peers.get(&ip).copied() else {
                    debug!(peer = %ip, "inbound BGP from unconfigured peer; dropping");
                    continue;
                };
                // An administratively shut-down neighbour (`shutdown`) refuses inbound
                // connections just as it never initiates one; drop the socket.
                if props.shutdown {
                    debug!(peer = %ip, "inbound BGP from admin-shutdown peer; dropping");
                    continue;
                }
                let peer = PeerInfo {
                    addr: ip,
                    remote_as: props.remote_as,
                    rr_client: props.rr_client,
                    peer_type: props.peer_type,
                    ttl_security: props.ttl_security,
                    require_policy: props.require_policy,
                    add_path: props.add_path,
                    ext_nexthop: props.ext_nexthop,
                    evpn: props.evpn,
                    flowspec: props.flowspec,
                    srpolicy: props.srpolicy,
                    link_state: props.link_state,
                    vpnv4: props.vpnv4,
                    role: props.role,
                    local_as: props.local_as,
                    // The accepted connection is not one we dial, so `update-source` (a
                    // bind-before-connect knob) does not apply to it.
                    update_source: None,
                    ebgp_multihop: props.ebgp_multihop,
                    hold_time: props.hold_time,
                };
                let local = local.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    if let Err(e) = drive_session(stream, peer, &local, &tx, true).await {
                        debug!(peer = %ip, error = %e, "BGP inbound session ended");
                    }
                });
            }
            Err(e) => warn!(error = %e, "BGP accept error"),
        }
    }
}

/// Linux `struct tcp_md5sig` (the argument to the `TCP_MD5SIG` setsockopt). The libc
/// crate exposes the `TCP_MD5SIG` constant but not this struct on glibc, so we mirror
/// `<linux/tcp.h>` here. `tcpm_key` is `TCP_MD5SIG_MAXKEYLEN` (80) bytes; the field
/// after `tcpm_keylen` is zero padding when no flags are set.
#[repr(C)]
struct TcpMd5Sig {
    tcpm_addr: libc::sockaddr_storage,
    tcpm_flags: u8,
    tcpm_prefixlen: u8,
    tcpm_keylen: u16,
    tcpm_ifindex: u32,
    tcpm_key: [u8; 80],
}

/// A `sockaddr_in` for `addr:port` in network byte order.
fn sockaddr_in_v4(addr: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(addr).to_be(),
        },
        sin_zero: [0; 8],
    }
}

/// A `sockaddr_in6` for `addr:port` (network byte order), with an optional interface
/// `scope_id` (needed to dial a `fe80::/10` link-local peer).
fn sockaddr_in6_v6(addr: Ipv6Addr, port: u16, scope_id: u32) -> libc::sockaddr_in6 {
    libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: port.to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: addr.octets(),
        },
        sin6_scope_id: scope_id,
    }
}

/// Fill a `sockaddr_storage` with `peer` (port 0), the form the TCP-MD5/TCP-AO
/// setsockopt structs carry their peer address in. Returns the storage plus the byte
/// length of the family-specific sockaddr written into it.
fn peer_storage(peer: IpAddr) -> (libc::sockaddr_storage, usize) {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match peer {
        IpAddr::V4(v4) => {
            let sin = sockaddr_in_v4(v4, 0);
            // SAFETY: `sin` is a valid sockaddr_in that fits in a sockaddr_storage.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    std::ptr::addr_of!(sin) as *const u8,
                    std::ptr::addr_of_mut!(ss) as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in>()
        }
        IpAddr::V6(v6) => {
            let sin6 = sockaddr_in6_v6(v6, 0, 0);
            // SAFETY: `sin6` is a valid sockaddr_in6 that fits in a sockaddr_storage.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    std::ptr::addr_of!(sin6) as *const u8,
                    std::ptr::addr_of_mut!(ss) as *mut u8,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                );
            }
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (ss, len)
}

/// Install a TCP-MD5 signature key (RFC 2385) for `peer` on socket `fd`. Set before
/// the handshake, the kernel then signs every segment to that peer and rejects any
/// inbound segment from it whose signature does not match the shared `password`. The
/// key is at most `TCP_MD5SIG_MAXKEYLEN` (80) bytes. `peer` may be IPv4 or IPv6 — the
/// peer address is carried in a matching-family sockaddr inside `tcpm_addr`.
fn set_tcp_md5(fd: i32, peer: IpAddr, password: &str) -> std::io::Result<()> {
    let key = password.as_bytes();
    if key.len() > 80 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-MD5 password exceeds 80 bytes",
        ));
    }
    let mut sig: TcpMd5Sig = unsafe { std::mem::zeroed() };
    // The peer address goes into the sockaddr_storage `tcpm_addr` field;
    // `tcpm_flags == 0` means an exact (non-prefix) host match, so `tcpm_prefixlen`
    // stays zero for both families.
    sig.tcpm_addr = key_address(fd, peer)?;
    sig.tcpm_keylen = key.len() as u16;
    sig.tcpm_key[..key.len()].copy_from_slice(key);
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_MD5SIG,
            std::ptr::addr_of!(sig) as *const libc::c_void,
            std::mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The address of `peer` as the kernel wants it for a key on socket `fd`: an IPv6 socket
/// takes only IPv6 addresses, so that of an IPv4 peer has to be v4-mapped there.
fn key_address(fd: i32, peer: IpAddr) -> std::io::Result<libc::sockaddr_storage> {
    let mut domain: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `domain` and `len` live until the call returns, and `len` is the size of
    // `domain`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            std::ptr::addr_of_mut!(domain).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let address = match peer {
        IpAddr::V4(v4) if domain == libc::AF_INET6 => IpAddr::V6(v4.to_ipv6_mapped()),
        peer => peer,
    };
    Ok(peer_storage(address).0)
}

/// Linux `struct tcp_ao_add` (the argument to the `TCP_AO_ADD_KEY` setsockopt,
/// RFC 5925 / `<linux/tcp.h>`). libc does not expose it, so it is mirrored here.
/// `set_flags` packs the `set_current:1, set_rnext:1` bitfield (low two bits).
#[repr(C, align(8))]
struct TcpAoAdd {
    addr: libc::sockaddr_storage,
    alg_name: [u8; 64],
    ifindex: i32,
    set_flags: u32,
    reserved2: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    key: [u8; TCP_AO_MAXKEYLEN],
}

// The kernel reads the key where its own struct has it, and says nothing if ours has it
// elsewhere: it would take other bytes for the key.
const _: () = {
    assert!(std::mem::offset_of!(TcpAoAdd, key) == 208);
    assert!(std::mem::size_of::<TcpAoAdd>() == 288);
};

/// The `TCP_AO_ADD_KEY` setsockopt name (`<linux/tcp.h>`; not in libc).
const TCP_AO_ADD_KEY: libc::c_int = 38;
/// The maximum TCP-AO key length, and the HMAC-SHA-1-96 MAC length (RFC 5926).
const TCP_AO_MAXKEYLEN: usize = 80;
const TCP_AO_SHA1_MACLEN: u8 = 12;

/// Install a TCP-AO master key (RFC 5925) for `peer` on socket `fd`, using HMAC-SHA-1
/// (the RFC 5926 mandatory algorithm) with `key_id` as both the SendID and the RecvID.
/// Set before the handshake, the kernel then derives per-connection traffic keys and
/// authenticates every segment to/from that peer; the key becomes the current active
/// key immediately (`set_current` / `set_rnext`).
fn set_tcp_ao(fd: i32, peer: IpAddr, key: &str, key_id: u8) -> std::io::Result<()> {
    let kb = key.as_bytes();
    if kb.is_empty() || kb.len() > TCP_AO_MAXKEYLEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TCP-AO key must be 1..=80 bytes",
        ));
    }
    let mut ao: TcpAoAdd = unsafe { std::mem::zeroed() };
    ao.addr = key_address(fd, peer)?;
    let alg = b"hmac(sha1)";
    ao.alg_name[..alg.len()].copy_from_slice(alg);
    ao.set_flags = 0b11; // set_current | set_rnext: use this key right away
                         // A full host match for the peer address: /32 for IPv4, /128 for IPv6.
    ao.prefix = if peer.is_ipv6() { 128 } else { 32 };
    ao.sndid = key_id;
    ao.rcvid = key_id;
    ao.maclen = TCP_AO_SHA1_MACLEN;
    ao.keylen = kb.len() as u8;
    ao.key[..kb.len()].copy_from_slice(kb);
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_AO_ADD_KEY,
            std::ptr::addr_of!(ao) as *const libc::c_void,
            std::mem::size_of::<TcpAoAdd>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the authenticated listener must be dual-stack (`AF_INET6` with
/// `IPV6_V6ONLY` off) rather than `AF_INET`.
///
/// Takes **every** peer's address, and must keep doing so: there is one listener for
/// the whole speaker, while taking the authenticated path at all is decided by
/// whether *some* peer has a key. Narrowing this to the authenticated peers — which
/// it did until this was fixed — means a single `password` on an IPv4 peer silently
/// drops every unauthenticated IPv6 peer's inbound connection. The session then only
/// comes up when we happen to dial first, which looks like a flapping peer rather
/// than a configuration mistake.
fn listener_needs_dual_stack(mut addrs: impl Iterator<Item = IpAddr>) -> bool {
    addrs.any(|a| a.is_ipv6())
}

/// Put `fd` into non-blocking mode, so a connect can be driven by tokio's reactor.
fn set_nonblocking(fd: i32) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Connect to a peer that requires transport authentication (TCP-MD5 or TCP-AO).
/// tokio's `TcpStream::connect` hands back an already-connected socket — too late to
/// install the key, which must cover the SYN — so we build the socket by hand: install
/// the key, start a non-blocking connect, then drive it to completion through tokio.
/// Handles both IPv4 and IPv6 transport (an IPv6 link-local peer carries a scope id).
async fn connect_authed(
    peer: IpAddr,
    scope_id: Option<u32>,
    auth: &TcpAuth,
    vrf_device: Option<&str>,
    source: Option<IpAddr>,
) -> std::io::Result<TcpStream> {
    use std::os::fd::FromRawFd;
    let family = match peer {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Until the fd is handed to a std stream below, close it ourselves on any error.
    let prepared = (|| -> std::io::Result<()> {
        auth.install(fd, peer)?;
        bind_to_vrf(fd, vrf_device)?;
        bind_source(fd, source)?;
        set_nonblocking(fd)?;
        let rc = match peer {
            IpAddr::V4(v4) => {
                let sin = sockaddr_in_v4(v4, PORT);
                unsafe {
                    libc::connect(
                        fd,
                        std::ptr::addr_of!(sin) as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            IpAddr::V6(v6) => {
                let sin6 = sockaddr_in6_v6(v6, PORT, scope_id.unwrap_or(0));
                unsafe {
                    libc::connect(
                        fd,
                        std::ptr::addr_of!(sin6) as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            // A non-blocking connect reports "in progress"; anything else is fatal.
            if e.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(e);
            }
        }
        Ok(())
    })();
    if let Err(e) = prepared {
        unsafe { libc::close(fd) };
        return Err(e);
    }
    // From here the std stream owns the fd and closes it on drop.
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    let stream = TcpStream::from_std(std_stream)?;
    stream.writable().await?; // resolves when the connect completes (or fails)
    if let Some(e) = stream.take_error()? {
        return Err(e);
    }
    Ok(stream)
}

/// Bind a socket to a VRF (L3 master) device by name via `SO_BINDTODEVICE`, so it
/// uses that VRF's routing table. A no-op when `device` is `None` (the default VRF).
/// Must be set before `connect`/`bind`.
fn bind_to_vrf(fd: i32, device: Option<&str>) -> std::io::Result<()> {
    let Some(name) = device else { return Ok(()) };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            name.as_ptr() as *const libc::c_void,
            name.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Bind a socket to a local `source` address (port 0) before `connect`, so the session's
/// local endpoint is that address (`update-source`). A no-op when `source` is `None`. The
/// source family must match the peer's — validated at config resolution — so an IPv4
/// source binds an IPv4 socket and an IPv6 source an IPv6 one.
fn bind_source(fd: i32, source: Option<IpAddr>) -> std::io::Result<()> {
    let Some(src) = source else { return Ok(()) };
    let rc = match src {
        IpAddr::V4(v4) => {
            let sin = sockaddr_in_v4(v4, 0);
            unsafe {
                libc::bind(
                    fd,
                    std::ptr::addr_of!(sin) as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sin6 = sockaddr_in6_v6(v6, 0, 0);
            unsafe {
                libc::bind(
                    fd,
                    std::ptr::addr_of!(sin6) as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Dial a (non-authenticated) peer, optionally bound to a VRF device. With no VRF it
/// is just tokio's `TcpStream::connect`; with one the socket is hand-built so
/// `SO_BINDTODEVICE` can be set before the SYN (tokio's connect exposes no pre-connect
/// hook). Handles both IPv4 and IPv6 (an IPv6 link-local peer carries a scope id).
async fn connect_bound(
    addr: IpAddr,
    scope_id: Option<u32>,
    vrf_device: Option<&str>,
    source: Option<IpAddr>,
) -> std::io::Result<TcpStream> {
    // With neither a VRF nor an `update-source` there is nothing to set before the SYN,
    // so tokio's ordinary connect is used; either one needs the hand-built socket below.
    if vrf_device.is_none() && source.is_none() {
        return TcpStream::connect(peer_sockaddr(addr, scope_id)).await;
    }
    use std::os::fd::FromRawFd;
    let family = match addr {
        IpAddr::V4(_) => libc::AF_INET,
        IpAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let prepared = (|| -> std::io::Result<()> {
        bind_to_vrf(fd, vrf_device)?;
        bind_source(fd, source)?;
        set_nonblocking(fd)?;
        let rc = match addr {
            IpAddr::V4(v4) => {
                let sin = sockaddr_in_v4(v4, PORT);
                unsafe {
                    libc::connect(
                        fd,
                        std::ptr::addr_of!(sin) as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                }
            }
            IpAddr::V6(v6) => {
                let sin6 = sockaddr_in6_v6(v6, PORT, scope_id.unwrap_or(0));
                unsafe {
                    libc::connect(
                        fd,
                        std::ptr::addr_of!(sin6) as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                }
            }
        };
        if rc != 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(e);
            }
        }
        Ok(())
    })();
    if let Err(e) = prepared {
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    let stream = TcpStream::from_std(std_stream)?;
    stream.writable().await?;
    if let Some(e) = stream.take_error()? {
        return Err(e);
    }
    Ok(stream)
}

/// Bind the BGP listener by hand so each authenticated peer's key (TCP-MD5 or TCP-AO)
/// is installed before `listen`, letting the kernel verify that peer's inbound
/// connections. Port 179 on every address, with the keys added.
///
/// The socket family follows the authenticated peers: an all-IPv4 auth set keeps a
/// plain `AF_INET` listener, while any IPv6-transport authenticated peer promotes it to
/// an `AF_INET6` dual-stack socket (`IPV6_V6ONLY` off) so it accepts both IPv6 peers and
/// IPv4 peers (delivered v4-mapped). Each key is installed with the peer's address in
/// the family of the socket (see [`key_address`]).
fn bind_listener_authed(
    peers: &[BgpPeerCfg],
    vrf_device: Option<&str>,
) -> std::io::Result<TcpListener> {
    use std::os::fd::FromRawFd;
    let dual = listener_needs_dual_stack(peers.iter().map(|p| p.addr));
    let family = if dual { libc::AF_INET6 } else { libc::AF_INET };
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let prepared = (|| -> std::io::Result<()> {
        setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        if dual {
            // Clear IPV6_V6ONLY so the dual-stack socket also accepts IPv4 (v4-mapped).
            setsockopt_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
        }
        bind_to_vrf(fd, vrf_device)?;
        for p in peers {
            let auth = p.tcp_auth();
            if auth.is_enabled() {
                // On the dual-stack socket the kernel takes the key of an IPv4 peer
                // under its v4-mapped address, and finds it for the peer's connections.
                auth.install(fd, p.addr)?;
            }
        }
        let bound = if dual {
            let sin6 = sockaddr_in6_v6(Ipv6Addr::UNSPECIFIED, PORT, 0);
            unsafe {
                libc::bind(
                    fd,
                    std::ptr::addr_of!(sin6) as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        } else {
            let sin = sockaddr_in_v4(Ipv4Addr::UNSPECIFIED, PORT);
            unsafe {
                libc::bind(
                    fd,
                    std::ptr::addr_of!(sin) as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        };
        if bound < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::listen(fd, 1024) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        set_nonblocking(fd)?;
        Ok(())
    })();
    if let Err(e) = prepared {
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    TcpListener::from_std(std_listener)
}

/// Canonicalise an accepted/local socket address: an IPv4-mapped IPv6 address
/// (`::ffff:a.b.c.d`, how the dual-stack listener reports an IPv4 peer) folds back to
/// the plain IPv4 address, so it matches the configured peer key; everything else is
/// returned unchanged.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// The socket address to dial a peer on, at the BGP port. An IPv6 link-local peer
/// carries a `scope_id` (interface index) without which the kernel cannot route to
/// `fe80::/10`; a global IPv6 or any IPv4 address needs none.
fn peer_sockaddr(addr: IpAddr, scope_id: Option<u32>) -> std::net::SocketAddr {
    match addr {
        IpAddr::V4(v4) => std::net::SocketAddr::from((v4, PORT)),
        IpAddr::V6(v6) => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            v6,
            PORT,
            0,
            scope_id.unwrap_or(0),
        )),
    }
}

/// Set an integer socket option, returning an `io::Error` on failure (the
/// `bind_listener_*` helpers thread `std::io::Result`, unlike `rip::setsockopt_int`).
fn setsockopt_i32(fd: i32, level: i32, name: i32, value: i32) -> std::io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            std::ptr::addr_of!(value) as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Bind the BGP listener as a dual-stack IPv6 socket (`[::]:179`, `IPV6_V6ONLY` off)
/// so a single listener accepts both IPv4 (delivered as v4-mapped) and IPv6
/// (unnumbered, RFC 5549) inbound connections. Built by hand because `IPV6_V6ONLY`
/// must be cleared before `bind` and tokio's `TcpListener::bind` does not expose it.
fn bind_listener_dualstack(vrf_device: Option<&str>) -> std::io::Result<TcpListener> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let prepared = (|| -> std::io::Result<()> {
        setsockopt_i32(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        // Clear IPV6_V6ONLY so the socket also accepts IPv4 (as v4-mapped).
        setsockopt_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
        bind_to_vrf(fd, vrf_device)?;
        let sin6 = sockaddr_in6_v6(Ipv6Addr::UNSPECIFIED, PORT, 0); // [::]:179
        if unsafe {
            libc::bind(
                fd,
                std::ptr::addr_of!(sin6) as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::listen(fd, 1024) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        set_nonblocking(fd)?;
        Ok(())
    })();
    if let Err(e) = prepared {
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    TcpListener::from_std(std_listener)
}

/// Apply the Generalized TTL Security Mechanism (GTSM, RFC 5082) to a peer's TCP
/// socket: send with IP TTL 255 (`IP_TTL`) and have the kernel reject any received
/// packet whose TTL is below `255 − (hops − 1)` (`IP_MINTTL`). A directly-connected
/// eBGP neighbour uses `hops = 1`, so the minimum accepted TTL is 255 — a packet from
/// an off-path attacker more than one hop away arrives with a decremented TTL and is
/// dropped by the kernel before it ever reaches the session. Applied to both the
/// dialled and the accepted connection (via [`drive_session`]). IPv4 transport only
/// here; a failure is logged but not fatal — GTSM is defence in depth, and a session
/// without it still works.
fn apply_gtsm(stream: &TcpStream, hops: u8) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let min_ttl = 255 - (hops.max(1) as i32 - 1);
    if let Err(e) = setsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_TTL, 255) {
        debug!(error = %e, "GTSM: could not set IP_TTL 255");
    }
    if let Err(e) = setsockopt_i32(fd, libc::IPPROTO_IP, libc::IP_MINTTL, min_ttl) {
        debug!(error = %e, "GTSM: could not set IP_MINTTL {min_ttl}");
    }
}

/// How long a session write may wait for the peer to drain its socket: the hold time
/// (RFC 4271 §4.2), so a peer that has not read for as long as it may stay silent is
/// treated as gone, or [`WRITE_DEADLINE_NO_HOLD`] when the hold time is 0.
fn write_deadline(hold: u16) -> Duration {
    match hold {
        0 => WRITE_DEADLINE_NO_HOLD,
        secs => Duration::from_secs(secs.into()),
    }
}

/// Write `buf` in full, or fail once `deadline` passes without the peer draining
/// enough of its socket to take it. A timed-out write leaves a partial message on the
/// wire, so the caller must end the session.
async fn write_with_deadline<W: AsyncWrite + Unpin>(
    wr: &mut W,
    buf: &[u8],
    deadline: Duration,
) -> Result<()> {
    match timeout(deadline, wr.write_all(buf)).await {
        Ok(r) => r.context("writing BGP message"),
        Err(_) => anyhow::bail!("peer has not drained its socket for {deadline:?}"),
    }
}

/// Have the kernel abort the connection when sent data stays unacknowledged — or
/// stuck behind a zero receive window — for longer than [`write_deadline`]`(hold)`
/// (`TCP_USER_TIMEOUT`, RFC 5482). It backs the session's own write deadline at the
/// transport, including for data already handed to the kernel. A failure is logged
/// but not fatal: the write deadline still applies.
fn apply_user_timeout(stream: &TcpStream, hold: u16) {
    use std::os::fd::AsRawFd;
    let ms = i32::try_from(write_deadline(hold).as_millis()).unwrap_or(i32::MAX);
    let fd = stream.as_raw_fd();
    if let Err(e) = setsockopt_i32(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, ms) {
        debug!(error = %e, "could not set TCP_USER_TIMEOUT {ms} ms");
    }
}

/// Set the session send TTL for a multihop eBGP peer (`ebgp-multihop`): a
/// non-directly-connected eBGP neighbour is several hops away, so the default TTL
/// (which BGP normally leaves at the system default) would not reach it. Raises the
/// outgoing TTL (`IP_TTL` for IPv4, `IPV6_UNICAST_HOPS` for IPv6) to the configured
/// value. Mutually exclusive with GTSM (`ttl-security`), which is rejected together
/// with this at config resolution. A failure is logged but not fatal.
fn apply_multihop_ttl(stream: &TcpStream, ttl: u8) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let (level, name) = match stream.peer_addr().map(|a| a.ip()) {
        Ok(IpAddr::V6(_)) => (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS),
        _ => (libc::IPPROTO_IP, libc::IP_TTL),
    };
    if let Err(e) = setsockopt_i32(fd, level, name, ttl as i32) {
        debug!(error = %e, "ebgp-multihop: could not set send TTL {ttl}");
    }
}

/// The per-peer session: the TCP socket is already connected, so the FSM starts at
/// OpenSent and is driven to Established and back by received messages and timers.
async fn drive_session(
    stream: TcpStream,
    peer: PeerInfo,
    local: &Local,
    tx: &mpsc::Sender<PeerMsg>,
    inbound: bool,
) -> Result<()> {
    stream.set_nodelay(true).ok();
    // GTSM (RFC 5082): if configured for this peer, send with TTL 255 and reject
    // packets that arrive with a too-low TTL. Applied here so both the inbound
    // (accepted) and outbound (dialled) connection get it. Mutually exclusive with
    // `ebgp-multihop` (rejected at config resolution), which instead just raises the
    // session send TTL so a non-directly-connected eBGP peer is reachable.
    if let Some(hops) = peer.ttl_security {
        apply_gtsm(&stream, hops);
    } else if let Some(ttl) = peer.ebgp_multihop {
        apply_multihop_ttl(&stream, ttl);
    }
    let local_full = normalize_ip(stream.local_addr()?.ip());
    // Capture the transport addressing for the BMP Peer Up (RFC 7854 §4.10) before
    // the stream is split. `peer_addr()` may fail on an odd socket — default the port.
    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
    let remote_port = stream.peer_addr().map(|a| a.port()).unwrap_or(0);
    // The IPv4 next-hop-self for numbered v4 advertisements; for an unnumbered (IPv6)
    // session there is no local IPv4, so fall back to the router id (IPv4 routes ride
    // MP_REACH with an IPv6 next hop via Extended Next Hop, RFC 5549).
    let local_ip = match local_full {
        IpAddr::V4(a) => a,
        IpAddr::V6(_) => local.router_id,
    };
    // Resolve the interface facing this peer for RFC 2545 link-local next hops — from
    // the local IPv4 address for a numbered session, or the local IPv6 address for an
    // unnumbered (RFC 5549) one.
    let link = match local_full {
        IpAddr::V4(a) => crate::connected::resolve_link(a),
        IpAddr::V6(a) => crate::connected::resolve_link6(a),
    };
    // The Hold Time to propose in our OPEN: this neighbour's `hold-time` override if set,
    // else the global default.
    let local_hold = peer.hold_time.unwrap_or(local.hold_time);
    // Bound stuck transmissions by it until the OPEN exchange settles the real one.
    apply_user_timeout(&stream, local_hold);
    let (rd, wr) = stream.into_split();
    let mut rd = MessageReader::new(rd);

    // The central task pushes origination commands (advertise/withdraw) down this
    // channel once we report Established; we hand it the sender then — the only one,
    // so the central task dropping it (an eviction) closes the channel.
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<SessionCmd>(CMD_QUEUE);

    let mut fsm = BgpFsm::new();
    let mut sess = Session {
        wr,
        local,
        peer,
        export: local.exports.get(&peer.addr).cloned(),
        role: peer.role,
        tx,
        cmd_tx: Some(cmd_tx),
        peer_type: peer.peer_type,
        // "true eBGP": a confederation-internal (confed-eBGP) peer is treated as
        // interior for next-hop-self and LOCAL_PREF (RFC 5065 §5.3).
        from_ebgp: peer.peer_type == PeerType::Ebgp,
        local_ip,
        link,
        inbound,
        local_addr: local_full,
        local_port,
        remote_port,
        sent_open: Vec::new(),
        received_open: Vec::new(),
        conn_id: NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed),
        local_as_override: peer.local_as,
        // The Hold Time we propose in our OPEN: the per-neighbour `hold-time` override
        // if set, else the global default. `neg_hold` starts here and is lowered to the
        // negotiated minimum with the peer once its OPEN arrives (RFC 4271 §4.2).
        local_hold,
        neg_hold: local_hold,
        keepalive_int: (local_hold / 3).max(1),
        // A placeholder until the peer's OPEN supplies its real BGP Identifier.
        peer_id: Ipv4Addr::UNSPECIFIED,
        four_octet: false,
        mp_ipv4: false,
        mp_ipv6: false,
        evpn_cfg: peer.evpn,
        mp_evpn: false,
        flowspec_cfg: peer.flowspec,
        mp_flowspec: false,
        srpolicy_cfg: peer.srpolicy,
        mp_srpolicy: false,
        link_state_cfg: peer.link_state,
        mp_link_state: false,
        vpnv4_cfg: peer.vpnv4,
        mp_vpnv4: false,
        add_path_cfg: peer.add_path,
        add_path_send: false,
        add_path_recv: false,
        ext_nexthop_cfg: peer.ext_nexthop,
        ext_nexthop_send: false,
        peer_route_refresh: false,
        peer_gr: None,
        established: false,
        out_unicast: Announced::default(),
        out_evpn: Announced::default(),
        out_vpn: Announced::default(),
        hold_deadline: Instant::now() + FAR,
        ka_deadline: Instant::now() + FAR,
    };

    // The TCP connection is already up: ManualStart then TcpConnected take the FSM
    // straight to OpenSent (SendOpen, arm the Hold timer).
    let _ = fsm.handle(Event::ManualStart);
    let acts = fsm.handle(Event::TcpConnected);
    if sess.apply(&acts).await? {
        return Ok(());
    }

    let mut malformed_log = MalformedLog::new(sess.peer.addr);
    loop {
        if fsm.state() == State::Idle {
            break;
        }
        let hold = sleep_until(sess.hold_deadline);
        let ka = sleep_until(sess.ka_deadline);
        tokio::pin!(hold, ka);

        let four = sess.four_octet;
        let ap_recv = AddPath::ipv4(sess.add_path_recv);
        let step = tokio::select! {
            r = rd.next(four, ap_recv) => match r {
                Ok(msg) => match &msg {
                    Message::Open(o) => {
                        let peer_as = o.effective_as();
                        // RFC 9234 §4.2: when we advertise a Role and the peer also
                        // advertises one, they must be complementary — otherwise the
                        // session is refused with a Role Mismatch. A peer that omits the
                        // capability is accepted (non-strict), so roles can be rolled out
                        // one side at a time.
                        let role_mismatch = match (sess.role, o.role()) {
                            (Some(mine), Some(theirs)) => theirs != mine.complement(),
                            _ => false,
                        };
                        if peer_as != sess.peer.remote_as {
                            warn!(peer = %sess.peer.addr, expected = sess.peer.remote_as, got = peer_as, "BGP OPEN AS mismatch");
                            Step::Event(Event::OpenError)
                        } else if role_mismatch {
                            warn!(peer = %sess.peer.addr, mine = ?sess.role, theirs = ?o.role(), "BGP OPEN role mismatch (RFC 9234)");
                            Step::RoleMismatch
                        } else if o.hold_time == 1 || o.hold_time == 2 {
                            // RFC 4271 §6.2: a Hold Time of 1 or 2 seconds is
                            // unacceptable — it forces a 1-second keepalive and
                            // chronic Hold-Timer-Expired flaps on any scheduler
                            // hiccup. 0 is fine (keepalives disabled), and is
                            // handled by the negotiation below.
                            warn!(peer = %sess.peer.addr, hold = o.hold_time, "BGP OPEN unacceptable hold time");
                            Step::Event(Event::OpenError)
                        } else {
                            sess.peer_id = o.identifier;
                            // Keep the encoded OPEN for the BMP Peer Up (RFC 7854 §4.10).
                            sess.received_open = msg.encode(true, AddPath::ipv4(false));
                            // 4-octet AS_PATH only when both speakers advertised the
                            // capability (RFC 6793 §4); we always do.
                            sess.four_octet = o.supports_four_octet_as();
                            // Send IPv4 / IPv6 NLRI only if the peer can receive them
                            // (RFC 4760 §8).
                            sess.mp_ipv4 = o.supports_ipv4_unicast();
                            sess.mp_ipv6 = o.supports_multiprotocol(AFI_IPV6, SAFI_UNICAST);
                            // Send EVPN NLRI only if the peer negotiated the family AND
                            // it is configured here (RFC 7432 §4).
                            sess.mp_evpn =
                                sess.evpn_cfg && o.supports_multiprotocol(AFI_L2VPN, SAFI_EVPN);
                            // Send FlowSpec NLRI only if the peer negotiated SAFI 133
                            // (for either AFI) AND it is configured here (RFC 8955 §4).
                            sess.mp_flowspec = sess.flowspec_cfg
                                && (o.supports_multiprotocol(AFI_IPV4, SAFI_FLOWSPEC)
                                    || o.supports_multiprotocol(AFI_IPV6, SAFI_FLOWSPEC));
                            // Send SR Policy NLRI only if the peer negotiated SAFI 73
                            // (for either AFI) AND it is configured here (RFC 9256).
                            sess.mp_srpolicy = sess.srpolicy_cfg
                                && (o.supports_multiprotocol(AFI_IPV4, SAFI_SR_POLICY)
                                    || o.supports_multiprotocol(AFI_IPV6, SAFI_SR_POLICY));
                            // Send BGP-LS NLRI only if the peer negotiated AFI 16388 /
                            // SAFI 71 AND it is configured here (RFC 7752).
                            sess.mp_link_state = sess.link_state_cfg
                                && o.supports_multiprotocol(AFI_LINK_STATE, SAFI_LINK_STATE);
                            // Send VPN-IPv4 NLRI only if the peer negotiated AFI 1 /
                            // SAFI 128 AND it is configured here (RFC 4364 §4.3.4).
                            sess.mp_vpnv4 = sess.vpnv4_cfg
                                && o.supports_multiprotocol(AFI_IPV4, SAFI_MPLS_VPN);
                            // ADD-PATH (RFC 7911 §4): the directions in effect are the
                            // intersection of what we offered (Send+Receive when
                            // configured) and what the peer advertised. We may SEND when
                            // the peer can receive; we may RECEIVE when the peer can send.
                            let peer_sr = o.supports_add_path(AFI_IPV4, SAFI_UNICAST);
                            let peer_can_recv = matches!(peer_sr, Some(ADD_PATH_RECEIVE | ADD_PATH_BOTH));
                            let peer_can_send = matches!(peer_sr, Some(ADD_PATH_SEND | ADD_PATH_BOTH));
                            sess.add_path_send = sess.add_path_cfg && peer_can_recv;
                            sess.add_path_recv = sess.add_path_cfg && peer_can_send;
                            // Extended Next Hop (RFC 5549): we may send IPv4-over-IPv6
                            // only if we offered it and the peer can receive it. (We
                            // always accept a received IPv4-over-IPv6 UPDATE regardless,
                            // since the encoding is self-describing in MP_REACH_NLRI.)
                            sess.ext_nexthop_send = sess.ext_nexthop_cfg
                                && o.supports_extended_next_hop(AFI_IPV4, SAFI_UNICAST, AFI_IPV6);
                            // Send a ROUTE-REFRESH only if the peer can honour it (RFC 2918).
                            sess.peer_route_refresh = o.supports_route_refresh();
                            // Graceful Restart (RFC 4724): the families the peer can be
                            // helped through a restart with, their F flags, and the
                            // Restart Time that bounds the retention.
                            sess.peer_gr = PeerGr::from_open(o);
                            sess.neg_hold = sess.local_hold.min(o.hold_time);
                            sess.keepalive_int = (sess.neg_hold / 3).max(1);
                            apply_user_timeout(sess.wr.as_ref(), sess.neg_hold);
                            Step::Event(Event::OpenReceived)
                        }
                    }
                    Message::Keepalive => Step::Event(Event::KeepAliveReceived),
                    Message::Update(u) => {
                        if fsm.is_established() {
                            malformed_log.report(u, rd.last_message());
                            if let Some((afi, safi)) = u.end_of_rib() {
                                // An End-of-RIB marker (RFC 4724 §2): the peer has
                                // finished re-advertising one family. Signal the
                                // central task so it can finalise that family of a
                                // graceful restart, rather than feeding an empty
                                // UPDATE into the RIB.
                                let _ = sess.tx.send(PeerMsg::EndOfRib {
                                    peer: sess.peer.addr,
                                    conn_id: sess.conn_id,
                                    afi,
                                    safi,
                                }).await;
                            } else {
                                let _ = sess.tx.send(PeerMsg::Update {
                                    peer: sess.peer.addr,
                                    peer_as: sess.peer.remote_as,
                                    peer_id: sess.peer_id,
                                    from_ebgp: sess.from_ebgp,
                                    from_confed: sess.peer_type == PeerType::Confed,
                                    from_client: sess.peer.rr_client,
                                    ingress_iface: sess.link.as_ref().map(|(n, _)| n.clone()),
                                    update: u.clone(),
                                }).await;
                            }
                        }
                        Step::Event(Event::UpdateReceived)
                    }
                    Message::Notification(n) => {
                        debug!(peer = %sess.peer.addr, code = n.code, subcode = n.subcode, "BGP NOTIFICATION received");
                        Step::Event(Event::NotificationReceived)
                    }
                    // ROUTE-REFRESH (RFC 2918): the peer asks us to re-advertise our
                    // Adj-RIB-Out. Forward the request to the central task, which
                    // re-pushes the origination snapshot and Loc-RIB to this session.
                    // It is not an FSM event (the session stays Established).
                    Message::RouteRefresh { afi, safi } => {
                        if fsm.is_established() {
                            debug!(peer = %sess.peer.addr, afi, safi, "BGP ROUTE-REFRESH received");
                            let _ = sess.tx.send(PeerMsg::RefreshRequest {
                                peer: sess.peer.addr,
                                conn_id: sess.conn_id,
                            }).await;
                        }
                        Step::Handled
                    }
                },
                Err(e) => match e.downcast_ref().and_then(DecodeError::notification) {
                    Some(notification) => {
                        warn!(
                            peer = %sess.peer.addr,
                            error = %format!("{e:#}"),
                            update = %hex(rd.last_message()),
                            "resetting the BGP session: the routes in an UPDATE cannot be read"
                        );
                        Step::Unreadable(notification)
                    }
                    None => {
                        debug!(peer = %sess.peer.addr, error = %format!("{e:#}"), "BGP read error");
                        Step::ReadFailed
                    }
                },
            },
            () = &mut hold => Step::Event(Event::HoldTimerExpires),
            () = &mut ka => Step::Event(Event::KeepaliveTimerExpires),
            cmd = cmd_rx.recv() => match cmd {
                // The central task dropped its Sender (evicted us, or handed us a final
                // Cease) while commands were still queued.
                Some(c) if cmd_rx.is_closed() => closed_queue_step(c, &mut cmd_rx),
                Some(c) => Step::Cmd(c),
                None => Step::Evicted,
            },
        };

        match step {
            Step::Event(event) => {
                let acts = fsm.handle(event);
                if sess.apply(&acts).await? {
                    break;
                }
            }
            // Origination commands only matter once Established; before that the
            // central task has not yet been handed our channel anyway.
            Step::Cmd(SessionCmd::Advertise(routes)) => {
                if sess.established {
                    sess.advertise(&routes).await?;
                }
            }
            Step::Cmd(SessionCmd::Withdraw(prefixes)) => {
                if sess.established {
                    sess.retract(RouteSource::Originated, &prefixes).await?;
                }
            }
            Step::Cmd(SessionCmd::Propagate(routes)) => {
                // ADD-PATH (RFC 7911) sessions are driven by AdvertiseAddPath, not the
                // single-best propagation; ignore the best-path broadcast for them.
                if sess.established && !sess.add_path_send {
                    sess.propagate_routes(&routes).await?;
                }
            }
            Step::Cmd(SessionCmd::WithdrawPropagated(prefixes)) => {
                if sess.established && !sess.add_path_send {
                    sess.retract(RouteSource::Learned, &prefixes).await?;
                }
            }
            Step::Cmd(SessionCmd::AdvertiseAddPath(routes)) => {
                if sess.established {
                    sess.advertise_add_path(&routes).await?;
                }
            }
            Step::Cmd(SessionCmd::WithdrawAddPath(prefix, ids)) => {
                if sess.established {
                    sess.withdraw_add_path(prefix, &ids).await?;
                }
            }
            // EVPN (RFC 7432): only act once Established and the family is negotiated.
            Step::Cmd(SessionCmd::AdvertiseEvpn(routes)) => {
                if sess.established && sess.mp_evpn {
                    sess.advertise_evpn(&routes).await?;
                }
            }
            Step::Cmd(SessionCmd::PropagateEvpn(routes)) => {
                if sess.established && sess.mp_evpn {
                    sess.propagate_evpn(&routes).await?;
                }
            }
            Step::Cmd(SessionCmd::WithdrawEvpn(source, nlris)) => {
                if sess.established && sess.mp_evpn {
                    sess.retract_evpn(source, &nlris).await?;
                }
            }
            // FlowSpec (RFC 8955): only act once Established and the family negotiated.
            Step::Cmd(SessionCmd::AdvertiseFlowSpec(rules)) => {
                if sess.established && sess.mp_flowspec {
                    sess.advertise_flowspec(&rules).await?;
                }
            }
            // SR Policy (RFC 9256): only act once Established and the family negotiated.
            Step::Cmd(SessionCmd::AdvertiseSrPolicy(policies)) => {
                if sess.established && sess.mp_srpolicy {
                    sess.advertise_srpolicy(&policies).await?;
                }
            }
            // BGP-LS (RFC 7752): only act once Established and the family negotiated.
            Step::Cmd(SessionCmd::AdvertiseLinkState(objects)) => {
                if sess.established && sess.mp_link_state {
                    sess.advertise_link_state(&objects).await?;
                }
            }
            // VPN-IPv4 (RFC 4364): only act once Established and the family negotiated.
            Step::Cmd(SessionCmd::AdvertiseVpn(routes)) => {
                if sess.established && sess.mp_vpnv4 {
                    sess.advertise_vpn(&routes).await?;
                }
            }
            Step::Cmd(SessionCmd::WithdrawVpn(nlris)) => {
                if sess.established && sess.mp_vpnv4 {
                    sess.retract_vpn(&nlris).await?;
                }
            }
            Step::Handled => {}
            Step::RoleMismatch => {
                // RFC 9234 §4.2: refuse the session with an OPEN Message Error
                // "Role Mismatch" and close. We are not Established, so no Down.
                let _ = sess
                    .send(&Message::Notification(Notification {
                        code: CODE_OPEN_MESSAGE,
                        subcode: OPEN_ROLE_MISMATCH,
                        data: vec![],
                    }))
                    .await;
                break;
            }
            // The central task asks us to send a ROUTE-REFRESH to the peer (the
            // operator ran `bgp refresh <peer>`). Send it for each unicast family
            // that is negotiated (RFC 2918 §3).
            Step::Cmd(SessionCmd::SendRefresh) => {
                if sess.established && sess.peer_route_refresh {
                    if sess.mp_ipv4 {
                        let _ = sess
                            .send(&Message::RouteRefresh {
                                afi: AFI_IPV4,
                                safi: SAFI_UNICAST,
                            })
                            .await;
                    }
                    if sess.mp_ipv6 {
                        let _ = sess
                            .send(&Message::RouteRefresh {
                                afi: AFI_IPV6,
                                safi: SAFI_UNICAST,
                            })
                            .await;
                    }
                }
            }
            // Send the End-of-RIB marker(s) (RFC 4724 §2) now the initial
            // advertisement to this peer is complete, for each unicast family that
            // is negotiated.
            Step::Cmd(SessionCmd::SendEndOfRib) => {
                if sess.established {
                    if sess.mp_ipv4 {
                        let _ = sess
                            .send(&Message::Update(Update::end_of_rib_marker(
                                AFI_IPV4,
                                SAFI_UNICAST,
                            )))
                            .await;
                    }
                    if sess.mp_ipv6 {
                        let _ = sess
                            .send(&Message::Update(Update::end_of_rib_marker(
                                AFI_IPV6,
                                SAFI_UNICAST,
                            )))
                            .await;
                    }
                    // EVPN End-of-RIB (RFC 7432 / RFC 4724 §2): an empty EVPN
                    // MP_UNREACH_NLRI — the shape `Update::end_of_rib()` recognises.
                    if sess.mp_evpn {
                        let _ = sess
                            .send(&Message::Update(Update {
                                attributes: vec![PathAttribute::MpUnreachEvpn {
                                    withdrawn: vec![],
                                }],
                                ..Default::default()
                            }))
                            .await;
                    }
                    // FlowSpec End-of-RIB (RFC 8955 / RFC 4724 §2): an empty FlowSpec
                    // MP_UNREACH_NLRI for IPv4 (AFI 1 · SAFI 133).
                    if sess.mp_flowspec {
                        let _ = sess
                            .send(&Message::Update(Update {
                                attributes: vec![PathAttribute::MpUnreachFlowSpec {
                                    afi: AFI_IPV4,
                                    withdrawn: vec![],
                                }],
                                ..Default::default()
                            }))
                            .await;
                    }
                    // VPN-IPv4 End-of-RIB (RFC 4364 / RFC 4724 §2): an empty
                    // MP_UNREACH_NLRI for AFI 1 · SAFI 128.
                    if sess.mp_vpnv4 {
                        let _ = sess
                            .send(&Message::Update(Update {
                                attributes: vec![PathAttribute::MpUnreachVpn { withdrawn: vec![] }],
                                ..Default::default()
                            }))
                            .await;
                    }
                }
            }
            Step::Cmd(SessionCmd::Shutdown) => {
                // Lost §6.8 collision resolution: tell the peer with a Cease
                // (Connection Collision Resolution) and close, but do NOT report
                // Down — the winning connection owns this peer's slot in the
                // central task, and a Down would evict it.
                let _ = sess
                    .send(&Message::Notification(Notification {
                        code: CODE_CEASE,
                        subcode: CEASE_COLLISION,
                        data: vec![],
                    }))
                    .await;
                return Ok(());
            }
            Step::Cmd(SessionCmd::CeaseAdmin) => {
                // Graceful daemon shutdown (M10): tell the peer with a Cease
                // "Administrative Shutdown" and close. Like Shutdown we do NOT
                // report Down — the process is exiting, there is no slot to evict.
                let _ = sess
                    .send(&Message::Notification(Notification {
                        code: CODE_CEASE,
                        subcode: CEASE_ADMIN,
                        data: vec![],
                    }))
                    .await;
                return Ok(());
            }
            Step::Cmd(SessionCmd::CeaseDeconfigured) => {
                // The neighbour was removed by a live config reload (SIGHUP): tell the
                // peer with a Cease "Peer De-configured" and close. Like CeaseAdmin we
                // do NOT report Down — the central task already withdrew this peer's
                // routes and dropped its state, and cancelled its connector.
                let _ = sess
                    .send(&Message::Notification(Notification {
                        code: CODE_CEASE,
                        subcode: CEASE_DECONFIGURED,
                        data: vec![],
                    }))
                    .await;
                return Ok(());
            }
            Step::Cmd(SessionCmd::BfdDown | SessionCmd::LinkDown) => {
                // The forwarding path failed (BFD). Notify the peer with a Cease and
                // — unlike Shutdown — report Down so the central task withdraws this
                // peer's routes and the connector re-establishes when the path is
                // back. The Cease send may not reach the peer over the dead path;
                // that's fine, reporting Down is what matters.
                let _ = sess
                    .send(&Message::Notification(Notification {
                        code: CODE_CEASE,
                        subcode: 0,
                        data: vec![],
                    }))
                    .await;
                sess.report_down().await;
                return Ok(());
            }
            Step::Cmd(SessionCmd::CeaseOverLimit) => {
                // The peer blew its max-prefix limit: send a Cease "Maximum Number of
                // Prefixes Reached" and close. Report Down, so the central task drops
                // everything the peer taught us; it stays damped.
                let _ = sess
                    .send(&Message::Notification(Notification {
                        code: CODE_CEASE,
                        subcode: CEASE_MAXPREFIX,
                        data: vec![],
                    }))
                    .await;
                sess.report_down().await;
                return Ok(());
            }
            Step::Evicted => {
                // The central task evicted this session — its command queue overflowed,
                // so the routes we advertised are no longer in sync with the Loc-RIB.
                // Reset it: a Cease "Out of Resources" (RFC 4486 §4), then report Down
                // so the central task withdraws the peer's routes and the connector
                // re-establishes a clean, fully resynchronised session.
                warn!(peer = %sess.peer.addr, "BGP session evicted by the central task; resetting");
                let _ = sess
                    .send(&Message::Notification(Notification {
                        code: CODE_CEASE,
                        subcode: CEASE_OUT_OF_RESOURCES,
                        data: vec![],
                    }))
                    .await;
                sess.report_down().await;
                return Ok(());
            }
            Step::Unreadable(notification) => {
                // The routes that the UPDATE replaces or withdraws are not known, so none
                // of this peer's may stay, not even as a graceful-restart helper: that is
                // for sessions that end without a NOTIFICATION (RFC 4724 §4.2).
                let _ = sess.send(&Message::Notification(notification)).await;
                sess.report_down_with(false).await;
                return Ok(());
            }
            Step::ReadFailed => {
                let acts = fsm.handle(Event::TcpConnectionFails);
                let _ = sess.apply(&acts).await;
                break;
            }
        }
    }
    Ok(())
}

/// The step for a session whose command channel the central task has closed while
/// commands were still queued. The route commands among them are moot — the central
/// task no longer tracks this session — so only a terminal command (a Cease, a
/// collision Shutdown or a BFD Down, queued just before the Sender was dropped) is
/// honoured; without one the session was evicted for falling behind.
fn closed_queue_step(first: SessionCmd, cmd_rx: &mut mpsc::Receiver<SessionCmd>) -> Step {
    let mut next = Some(first);
    while let Some(cmd) = next {
        if matches!(
            cmd,
            SessionCmd::Shutdown
                | SessionCmd::CeaseAdmin
                | SessionCmd::CeaseDeconfigured
                | SessionCmd::CeaseOverLimit
                | SessionCmd::BfdDown
                | SessionCmd::LinkDown
        ) {
            return Step::Cmd(cmd);
        }
        next = cmd_rx.try_recv().ok();
    }
    Step::Evicted
}

/// What woke a session's select loop: an FSM event, an origination command from
/// the central task, or a fatal read/channel failure that tears the session down.
enum Step {
    Event(Event),
    Cmd(SessionCmd),
    /// A message was handled inline with no FSM transition (e.g. ROUTE-REFRESH).
    Handled,
    /// The peer's OPEN carried a BGP Role that is not the complement of ours
    /// (RFC 9234 §4.2): close with an OPEN Message Error "Role Mismatch".
    RoleMismatch,
    /// The central task evicted this session by dropping its command Sender (its
    /// queue overflowed): reset the session so it resynchronises.
    Evicted,
    /// An UPDATE whose routes cannot be read (RFC 7606 §3 j): send this and reset.
    Unreadable(Notification),
    ReadFailed,
}

/// The mutable per-session state plus the write half of the socket.
struct Session<'a> {
    wr: OwnedWriteHalf,
    local: &'a Local,
    peer: PeerInfo,
    /// This peer's outbound export filter (RFC-style export route-map), applied to
    /// every route advertised to it. `None` advertises everything unchanged.
    export: Option<Filter>,
    /// This local speaker's BGP Role toward this peer (RFC 9234 §4), if configured:
    /// advertised in our OPEN and driving the Only-To-Customer egress procedures.
    role: Option<BgpRole>,
    tx: &'a mpsc::Sender<PeerMsg>,
    /// Handed to the central task on Established so it can push origination
    /// commands (advertise/withdraw) back to this session. Moved out, not cloned: the
    /// session must hold no Sender of its own, or the central task dropping its one
    /// (to evict this session) would never close the channel.
    cmd_tx: Option<mpsc::Sender<SessionCmd>>,
    /// How this peer relates to us (RFC 5065): iBGP, confed-eBGP or true eBGP —
    /// drives the AS_PATH manipulation and the OPEN's My-AS.
    peer_type: PeerType,
    /// Whether this peer is a *true* external (eBGP) peer — confed-eBGP is interior
    /// here (next-hop-self, LOCAL_PREF drop, the received-path eBGP flag).
    from_ebgp: bool,
    local_ip: Ipv4Addr,
    /// The local interface this session rides and its IPv6 link-local, resolved
    /// from `local_ip` (RFC 2545): the link-local we advertise as the second
    /// next-hop address toward a directly-connected peer, and the interface we pin
    /// a received link-local next hop to. `None` if it couldn't be resolved.
    link: Option<(String, Ipv6Addr)>,
    /// Whether this connection was accepted (inbound) vs dialled (outbound), for
    /// §6.8 collision detection.
    inbound: bool,
    /// Our local transport address and TCP ports on this connection, captured at
    /// setup — reported in the BMP Peer Up (RFC 7854 §4.10).
    local_addr: IpAddr,
    /// Our local TCP port.
    local_port: u16,
    /// The peer's TCP port.
    remote_port: u16,
    /// The OPEN we sent and the OPEN we received, each a full BGP PDU, captured for
    /// the BMP Peer Up. Empty until each is exchanged.
    sent_open: Vec<u8>,
    /// The OPEN we received (a full BGP PDU), for the BMP Peer Up.
    received_open: Vec<u8>,
    /// This connection's unique id, so the central task can distinguish the
    /// surviving session's Established/Down from a stale loser's.
    conn_id: u64,
    /// The per-session AS override (`local-as`): when `Some`, it fully replaces this
    /// speaker's AS for this session — the OPEN My-AS and the eBGP AS_PATH prepend use
    /// it in place of the global (external) AS. `None` uses the global AS.
    local_as_override: Option<u32>,
    /// The Hold Time we propose in our OPEN (the per-neighbour `hold-time` override, or
    /// the global default) — distinct from `neg_hold`, which is the value negotiated with
    /// the peer once its OPEN arrives.
    local_hold: u16,
    neg_hold: u16,
    keepalive_int: u16,
    peer_id: Ipv4Addr,
    /// Whether the peer advertised the 4-octet AS capability (RFC 6793) — sets the
    /// AS_PATH wire width for UPDATEs we send and receive.
    four_octet: bool,
    /// Whether IPv4 unicast is negotiated with the peer (RFC 4760 §8): it named the
    /// family in a Multiprotocol capability, or advertised none at all. Every IPv4
    /// advertisement, withdrawal and End-of-RIB is gated on it.
    mp_ipv4: bool,
    /// Whether the peer advertised the IPv6-unicast Multiprotocol capability
    /// (RFC 4760) — only then do we send it IPv6 NLRI in MP_REACH_NLRI.
    mp_ipv6: bool,
    /// Whether this peer is EVPN-activated in our config (RFC 7432) — we then
    /// advertise the L2VPN/EVPN Multiprotocol capability in our OPEN.
    evpn_cfg: bool,
    /// Whether the peer advertised the L2VPN/EVPN Multiprotocol capability
    /// (RFC 7432) — only then do we send it EVPN NLRI.
    mp_evpn: bool,
    /// Whether this peer is FlowSpec-activated in our config (RFC 8955) — we then
    /// advertise the FlowSpec Multiprotocol capability (AFI 1 and 2 · SAFI 133) in
    /// our OPEN.
    flowspec_cfg: bool,
    /// Whether the peer advertised a FlowSpec Multiprotocol capability (SAFI 133,
    /// AFI 1 or 2) — only then do we send it FlowSpec NLRI.
    mp_flowspec: bool,
    /// Whether this peer is SR-Policy-activated in our config (RFC 9256) — we then
    /// advertise the SR Policy Multiprotocol capability (AFI 1 and 2 · SAFI 73) in
    /// our OPEN.
    srpolicy_cfg: bool,
    /// Whether the peer advertised an SR Policy Multiprotocol capability (SAFI 73,
    /// AFI 1 or 2) — only then do we send it SR Policy NLRI.
    mp_srpolicy: bool,
    /// Whether this peer is BGP-LS-activated in our config (RFC 7752) — we then
    /// advertise the BGP-LS Multiprotocol capability (AFI 16388 · SAFI 71) in our OPEN.
    link_state_cfg: bool,
    /// Whether the peer advertised the BGP-LS Multiprotocol capability (AFI 16388 ·
    /// SAFI 71) — only then do we send it Link-State NLRI.
    mp_link_state: bool,
    /// Whether this peer is VPNv4-activated in our config (RFC 4364) — we then
    /// advertise the VPN-IPv4 Multiprotocol capability (AFI 1 · SAFI 128).
    vpnv4_cfg: bool,
    /// Whether the peer advertised the VPN-IPv4 Multiprotocol capability — only then
    /// do we send it VPN-IPv4 NLRI.
    mp_vpnv4: bool,
    /// Whether ADD-PATH (RFC 7911) is configured for this peer — we then advertise
    /// the ADD-PATH capability (Send+Receive, IPv4 unicast) in our OPEN.
    add_path_cfg: bool,
    /// Whether Extended Next Hop Encoding (RFC 5549) is configured for this peer —
    /// we then advertise the capability in our OPEN.
    ext_nexthop_cfg: bool,
    /// Negotiated: we may advertise IPv4 routes to this peer with an IPv6 next hop
    /// (we offered the capability and the peer can receive it). Set on OPEN receipt.
    ext_nexthop_send: bool,
    /// Negotiated: we may SEND multiple paths to this peer (we offered it and the
    /// peer can receive). Every IPv4 NLRI we encode then carries a Path Identifier.
    add_path_send: bool,
    /// Negotiated: we may RECEIVE multiple paths from this peer (we offered it and
    /// the peer can send). Every IPv4 NLRI we decode then carries a Path Identifier.
    add_path_recv: bool,
    /// Whether the peer advertised the Route Refresh capability (RFC 2918) — only
    /// then do we send it a ROUTE-REFRESH (it would not honour one otherwise).
    peer_route_refresh: bool,
    /// The peer's Graceful Restart Restart Time (RFC 4724), if it advertised GR with
    /// the forwarding state preserved for IPv4 unicast — handed to the central task
    /// on Established so it retains this peer's routes through a restart.
    peer_gr: Option<PeerGr>,
    established: bool,
    /// The unicast routes this peer holds from us. The learned ones of an ADD-PATH
    /// session are tracked by the central task instead ([`AddPathState::out`]).
    out_unicast: Announced<Prefix>,
    /// The EVPN routes this peer holds from us.
    out_evpn: Announced<EvpnKey>,
    /// The VPN-IPv4 routes this peer holds from us (always originated by a VRF).
    out_vpn: Announced<VpnKey>,
    hold_deadline: Instant,
    ka_deadline: Instant,
}

impl Session<'_> {
    /// This session's effective local AS: the per-neighbour `local-as` override if set,
    /// else this speaker's (Member-)AS. Used as the OPEN My-AS toward an interior peer.
    fn eff_local_as(&self) -> u32 {
        self.local_as_override.unwrap_or(self.local.local_as)
    }

    /// The AS this session presents to a true external (eBGP) peer: the per-neighbour
    /// `local-as` override if set, else the externally visible AS (the Confederation
    /// Identifier when in a confederation, else this speaker's AS). Used as the OPEN
    /// My-AS and the eBGP AS_PATH prepend / AGGREGATOR / OTC AS toward an eBGP peer.
    fn eff_external_as(&self) -> u32 {
        self.local_as_override.unwrap_or(self.local.external_as())
    }

    /// Carry out the FSM's actions; returns `true` if the TCP connection must be
    /// torn down (the caller then ends the session).
    async fn apply(&mut self, acts: &[Action]) -> Result<bool> {
        let mut drop_tcp = false;
        for a in acts {
            match a {
                Action::SendOpen => {
                    // RFC 5065 §4.2: present the Confederation Identifier to a true
                    // external peer, but the Member-AS to a confederation peer (iBGP
                    // or confed-eBGP). Without a confederation both are `local_as`.
                    let my_as =
                        open_my_as(self.peer_type, self.eff_local_as(), self.eff_external_as());
                    let mut open = Open::new(VERSION, my_as, self.local_hold, self.local.router_id);
                    // ADD-PATH (RFC 7911): when configured for this peer, advertise the
                    // ability to both send and receive multiple IPv4-unicast paths.
                    if self.add_path_cfg {
                        open.capabilities.push(Capability::AddPath(vec![(
                            AFI_IPV4,
                            SAFI_UNICAST,
                            ADD_PATH_BOTH,
                        )]));
                    }
                    // BGP Role (RFC 9234 §4.1): advertise our role so the peer can
                    // verify the relationship and the OTC procedures engage.
                    if let Some(role) = self.role {
                        open.capabilities.push(Capability::BgpRole(role));
                    }
                    // Extended Next Hop Encoding (RFC 5549 / RFC 8950): when configured,
                    // advertise that we can receive IPv4 unicast with an IPv6 next hop.
                    if self.ext_nexthop_cfg {
                        open.capabilities.push(Capability::ExtendedNextHop(vec![(
                            AFI_IPV4,
                            SAFI_UNICAST as u16,
                            AFI_IPV6,
                        )]));
                    }
                    // L2VPN/EVPN (RFC 7432 §4 + RFC 4760): advertise the EVPN
                    // Multiprotocol capability when this peer is EVPN-activated.
                    if self.evpn_cfg {
                        open.capabilities.push(Capability::Multiprotocol {
                            afi: AFI_L2VPN,
                            safi: SAFI_EVPN,
                        });
                    }
                    // FlowSpec (RFC 8955 §4 + RFC 4760): advertise the FlowSpec
                    // Multiprotocol capability for both IPv4 (AFI 1) and IPv6 (AFI 2)
                    // when this peer is FlowSpec-activated.
                    if self.flowspec_cfg {
                        open.capabilities.push(Capability::Multiprotocol {
                            afi: AFI_IPV4,
                            safi: SAFI_FLOWSPEC,
                        });
                        open.capabilities.push(Capability::Multiprotocol {
                            afi: AFI_IPV6,
                            safi: SAFI_FLOWSPEC,
                        });
                    }
                    // SR Policy (RFC 9256 + RFC 4760): advertise the SR Policy
                    // Multiprotocol capability for both IPv4 (AFI 1) and IPv6 (AFI 2)
                    // endpoints when this peer is SR-Policy-activated.
                    if self.srpolicy_cfg {
                        open.capabilities.push(Capability::Multiprotocol {
                            afi: AFI_IPV4,
                            safi: SAFI_SR_POLICY,
                        });
                        open.capabilities.push(Capability::Multiprotocol {
                            afi: AFI_IPV6,
                            safi: SAFI_SR_POLICY,
                        });
                    }
                    // BGP-LS (RFC 7752 + RFC 4760): advertise the Link-State
                    // Multiprotocol capability when this peer is BGP-LS-activated.
                    if self.link_state_cfg {
                        open.capabilities.push(Capability::Multiprotocol {
                            afi: AFI_LINK_STATE,
                            safi: SAFI_LINK_STATE,
                        });
                    }
                    // VPN-IPv4 (RFC 4364 §4.3.4 + RFC 4760): advertise the VPN-IPv4
                    // Multiprotocol capability when this peer is VPNv4-activated.
                    if self.vpnv4_cfg {
                        open.capabilities.push(Capability::Multiprotocol {
                            afi: AFI_IPV4,
                            safi: SAFI_MPLS_VPN,
                        });
                    }
                    // Keep the encoded OPEN for the BMP Peer Up (RFC 7854 §4.10).
                    let open_msg = Message::Open(open);
                    self.sent_open = open_msg.encode(true, AddPath::ipv4(false));
                    self.send(&open_msg).await?;
                }
                Action::SendKeepalive => {
                    self.send(&Message::Keepalive).await?;
                    self.ka_deadline = self.next_keepalive();
                }
                Action::SendNotification { code, subcode } => {
                    self.send(&Message::Notification(Notification {
                        code: *code,
                        subcode: *subcode,
                        data: vec![],
                    }))
                    .await?;
                }
                Action::StartHoldTimer | Action::RestartHoldTimer => {
                    self.hold_deadline = self.next_hold();
                }
                Action::StartKeepaliveTimer => {
                    self.ka_deadline = self.next_keepalive();
                }
                Action::SessionEstablished => {
                    self.established = true;
                    // Hand the central task our command channel; it replies with the
                    // current origination snapshot, which we advertise on receipt.
                    let Some(cmd_tx) = self.cmd_tx.take() else {
                        continue;
                    };
                    let _ = self
                        .tx
                        .send(PeerMsg::Established {
                            peer: self.peer.addr,
                            peer_id: self.peer_id,
                            inbound: self.inbound,
                            conn_id: self.conn_id,
                            gr: self.peer_gr,
                            add_path_send: self.add_path_send,
                            cmd_tx,
                            local_addr: self.local_addr,
                            local_port: self.local_port,
                            remote_port: self.remote_port,
                            sent_open: self.sent_open.clone(),
                            received_open: self.received_open.clone(),
                            neg_hold: self.neg_hold,
                        })
                        .await;
                }
                Action::SessionDown => self.report_down().await,
                Action::DropTcp => drop_tcp = true,
                // The connector owns connection retries; nothing to do here.
                Action::ConnectTcp
                | Action::StartConnectRetryTimer
                | Action::StopConnectRetryTimer => {}
            }
        }
        Ok(drop_tcp)
    }

    /// The next Hold-timer deadline (disabled when the negotiated Hold Time is 0).
    fn next_hold(&self) -> Instant {
        if self.neg_hold == 0 {
            Instant::now() + FAR
        } else {
            Instant::now() + Duration::from_secs(self.neg_hold as u64)
        }
    }

    /// The next Keepalive-timer deadline (disabled when Hold Time is 0).
    fn next_keepalive(&self) -> Instant {
        if self.neg_hold == 0 {
            Instant::now() + FAR
        } else {
            Instant::now() + Duration::from_secs(self.keepalive_int as u64)
        }
    }

    /// Build the MP_REACH next-hop field for an IPv6 advertisement with global next
    /// hop `global`. When we set next-hop-self (`next_hop_self`) on a directly
    /// connected link — we resolved a link-local for the egress interface — we
    /// append it, a 32-octet next hop per RFC 2545 §3, so a peer on the shared
    /// subnet forwards over our link-local. Otherwise just the 16-octet global.
    fn v6_next_hop_field(&self, global: Ipv6Addr, next_hop_self: bool) -> Vec<u8> {
        let link_local = if next_hop_self {
            self.link.as_ref().map(|(_, ll)| *ll)
        } else {
            None
        };
        wren_bgp::encode_v6_next_hop(global, link_local)
    }

    /// This peer's (remote) BGP Role (RFC 9234): the complement of our configured role
    /// toward it. `None` when no role is configured (roles/OTC disabled for this peer).
    fn remote_role(&self) -> Option<BgpRole> {
        self.role.map(BgpRole::complement)
    }

    /// RFC 9234 §5 egress rule 1: whether a route advertised to this peer must carry the
    /// OTC attribute — true toward a Customer, Peer or RS-Client. Combined with
    /// [`Session::otc_egress_block`], a locally-originated route is tagged OTC and a
    /// transit route keeps its existing OTC.
    fn otc_egress_add(&self) -> bool {
        matches!(
            self.remote_role(),
            Some(BgpRole::Customer | BgpRole::Peer | BgpRole::RouteServerClient)
        )
    }

    /// RFC 9234 §5 egress rule 2: whether a route that already carries OTC must NOT be
    /// advertised to this peer — true toward a Provider, Peer or RS.
    fn otc_egress_block(&self) -> bool {
        matches!(
            self.remote_role(),
            Some(BgpRole::Provider | BgpRole::Peer | BgpRole::RouteServer)
        )
    }

    /// RFC 8212 default-deny on the export side: nothing at all is added to a true-eBGP
    /// peer's Adj-RIB-Out while it has no export filter. The RFC draws no line between
    /// transit and locally-originated routes — "Routes SHALL NOT be added to an
    /// Adj-RIB-Out associated with an EBGP peer if no explicit Export Policy has been
    /// applied" — so this gates the `network`/redistribute/aggregate origination and
    /// `default-originate` as well, not only re-advertised transit. Gating one and not
    /// the other is the failure mode the RFC exists to stop: a speaker that stays quiet
    /// about what it learned but still leaks what it originates.
    fn export_deny_all(&self) -> bool {
        rfc8212_deny(
            self.peer.require_policy,
            self.from_ebgp,
            self.export.is_some(),
        )
    }

    /// Advertise originated routes to this peer, building the per-peer attributes
    /// (AS_PATH, next-hop-self, COMMUNITIES, LARGE_COMMUNITY). Routes are grouped by
    /// their full tag set so each UPDATE carries a single COMMUNITIES /
    /// LARGE_COMMUNITY attribute. A route the export filter rejects or whose
    /// well-known communities forbid this peer (RFC 1997) is not announced, and
    /// withdrawn if the peer holds an earlier version of it.
    async fn advertise(&mut self, routes: &[OriginRoute]) -> Result<()> {
        // RFC 8212 default-deny: a true-eBGP peer with no export policy is told nothing,
        // and that includes the routes this speaker originates itself. `default-originate`
        // reaches the session through here too, so an operator who asked for a default
        // route toward a policy-less eBGP peer does not get one — deliberately: the
        // establishment log below names the peer so the silence is explained, not
        // mysterious.
        if self.export_deny_all() {
            return Ok(());
        }
        // Per-neighbour outbound export policy: drop or re-tag originated routes before
        // they are grouped into UPDATEs. The well-known communities count as the route has
        // them; one that the policy sets is an instruction to the peer (as for a learned
        // route, see `should_propagate`).
        let mut allowed: Vec<OriginRoute> = Vec::with_capacity(routes.len());
        let mut refused: Vec<Prefix> = Vec::new();
        for r in routes {
            let allowed_here = should_advertise(&r.communities, self.peer_type);
            match filter_origin(self.export.as_ref(), r).filter(|_| allowed_here) {
                Some(r) => allowed.push(r),
                None => refused.push(r.prefix),
            }
        }
        self.retract(RouteSource::Originated, &refused).await?;
        let routes = &allowed[..];
        type TagKey = (Vec<u32>, Vec<(u32, u32, u32)>, Vec<[u8; 8]>);
        let mut groups: BTreeMap<TagKey, Vec<Prefix>> = BTreeMap::new();
        for r in routes {
            // Aggregates carry extra attributes (ATOMIC_AGGREGATE/AGGREGATOR) and are
            // sent individually below, not folded into a tag group.
            if r.atomic_aggregate {
                continue;
            }
            groups
                .entry((
                    r.communities.clone(),
                    r.large_communities.clone(),
                    r.ext_communities.clone(),
                ))
                .or_default()
                .push(r.prefix);
        }
        for ((communities, large_communities, ext_communities), nlri) in groups {
            // The attributes shared by every NLRI in this tag group (everything but
            // the family-specific next hop). For an IPv6 group the next hop rides in
            // MP_REACH_NLRI instead of the base NEXT_HOP attribute.
            let mut base = self.base_path_attrs();
            if !communities.is_empty() {
                base.push(PathAttribute::Communities(communities));
            }
            if !large_communities.is_empty() {
                base.push(PathAttribute::LargeCommunities(large_communities));
            }
            if !ext_communities.is_empty() {
                base.push(PathAttribute::ExtendedCommunities(ext_communities));
            }

            let (v4, v6): (Vec<Prefix>, Vec<Prefix>) = nlri.into_iter().partition(|p| p.is_ipv4());
            self.send_originated_update(base, v4, v6).await?;
        }

        // Address aggregates (RFC 4271 §9.2.2.2): each carries ATOMIC_AGGREGATE and
        // AGGREGATOR (and AS4_AGGREGATOR toward a legacy 2-octet peer, RFC 6793 §3)
        // and is sent in its own UPDATE.
        for r in routes.iter().filter(|r| r.atomic_aggregate) {
            let mut base = self.base_path_attrs();
            base.push(PathAttribute::AtomicAggregate);
            let agg_as = self.eff_external_as();
            if !self.four_octet && agg_as > u16::MAX as u32 {
                base.push(PathAttribute::Aggregator {
                    asn: AS_TRANS as u32,
                    id: self.local.router_id,
                });
                base.push(PathAttribute::As4Aggregator {
                    asn: agg_as,
                    id: self.local.router_id,
                });
            } else {
                base.push(PathAttribute::Aggregator {
                    asn: agg_as,
                    id: self.local.router_id,
                });
            }
            if !r.communities.is_empty() {
                base.push(PathAttribute::Communities(r.communities.clone()));
            }
            if !r.large_communities.is_empty() {
                base.push(PathAttribute::LargeCommunities(r.large_communities.clone()));
            }
            if !r.ext_communities.is_empty() {
                base.push(PathAttribute::ExtendedCommunities(
                    r.ext_communities.clone(),
                ));
            }
            let (v4, v6) = if r.prefix.is_ipv4() {
                (vec![r.prefix], vec![])
            } else {
                (vec![], vec![r.prefix])
            };
            self.send_originated_update(base, v4, v6).await?;
        }
        for r in routes {
            if self.can_originate(&r.prefix) {
                self.out_unicast.insert(r.prefix, RouteSource::Originated);
            }
        }
        Ok(())
    }

    /// Whether [`Self::send_originated_update`] can announce `prefix` to this peer: its
    /// family is negotiated and, for IPv6, there is a next hop to announce.
    fn can_originate(&self, prefix: &Prefix) -> bool {
        if prefix.is_ipv4() {
            self.mp_ipv4
        } else {
            self.mp_ipv6 && self.local.next_hop6.is_some()
        }
    }

    /// Withdraw the routes of `source` for `prefixes` from this peer, as far as it
    /// holds them.
    async fn retract(&mut self, source: RouteSource, prefixes: &[Prefix]) -> Result<()> {
        let held: Vec<Prefix> = prefixes
            .iter()
            .filter(|p| self.out_unicast.remove(p, source))
            .copied()
            .collect();
        self.withdraw(&held).await
    }

    /// The path attributes shared by every originated UPDATE to this peer (everything
    /// but the family-specific next hop and any per-route COMMUNITIES): ORIGIN plus
    /// the peer-type AS_PATH / LOCAL_PREF (RFC 4271 + RFC 5065), and AS4_PATH toward a
    /// legacy 2-octet peer (RFC 6793).
    fn base_path_attrs(&self) -> Vec<PathAttribute> {
        let mut base = vec![PathAttribute::Origin(Origin::Igp)];
        match self.peer_type {
            PeerType::Ebgp => {
                // True eBGP: prepend the externally visible AS (the per-neighbour
                // `local-as` override if set, else the Confederation Identifier when in a
                // confederation, else our AS).
                let ext = self.eff_external_as();
                base.push(PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![
                    ext,
                ])]));
                // Toward a legacy 2-octet peer our AS would collapse to AS_TRANS on the
                // wire; carry the real 4-octet AS in AS4_PATH (RFC 6793).
                if !self.four_octet && ext > u16::MAX as u32 {
                    base.push(PathAttribute::As4Path(vec![AsPathSegment::Sequence(vec![
                        ext,
                    ])]));
                }
            }
            PeerType::Confed => {
                // Confed-eBGP (RFC 5065 §5.3): prepend our Member-AS to an
                // AS_CONFED_SEQUENCE — internal to the confederation — and carry
                // LOCAL_PREF, which is honoured across member-AS boundaries.
                base.push(PathAttribute::AsPath(vec![AsPathSegment::ConfedSequence(
                    vec![self.local.local_as],
                )]));
                base.push(PathAttribute::LocalPref(DEFAULT_LOCAL_PREF));
            }
            PeerType::Ibgp => {
                // iBGP: empty AS_PATH, carry LOCAL_PREF.
                base.push(PathAttribute::AsPath(vec![]));
                base.push(PathAttribute::LocalPref(DEFAULT_LOCAL_PREF));
            }
        }
        // RFC 9234 §5 egress rule 1: a locally-originated route advertised to a
        // Customer, Peer or RS-Client is tagged with OTC = our (externally visible) AS.
        if self.otc_egress_add() {
            base.push(PathAttribute::OnlyToCustomer(self.eff_external_as()));
        }
        base
    }

    /// Send an originated UPDATE carrying `base` attributes: IPv4 NLRI with the IPv4
    /// NEXT_HOP (next-hop-self), and/or IPv6 NLRI via MP_REACH_NLRI (RFC 4760) — the
    /// latter only if the peer negotiated IPv6 and a next-hop6 is configured.
    async fn send_originated_update(
        &mut self,
        base: Vec<PathAttribute>,
        v4: Vec<Prefix>,
        v6: Vec<Prefix>,
    ) -> Result<()> {
        // IPv4 unicast, if the peer negotiated it. Normally base NLRI with the IPv4
        // NEXT_HOP (next-hop-self). With Extended Next Hop (RFC 5549) negotiated and a
        // next-hop6 configured, advertise the IPv4 prefixes in MP_REACH_NLRI (AFI
        // IPv4) with our IPv6 next-hop-self instead, so the peer installs them via
        // that IPv6 gateway.
        if !v4.is_empty() && !self.mp_ipv4 {
            debug!(peer = %self.peer.addr, "IPv4 unicast not negotiated; not advertising IPv4 NLRI");
        } else if !v4.is_empty() {
            match (self.ext_nexthop_send, self.local.next_hop6) {
                (true, Some(nh6)) => {
                    // MP_REACH (AFI IPv4): the prefixes live inside the attribute,
                    // like IPv6 below, and carry ADD-PATH ids like the base NLRI.
                    let next_hop = self.v6_next_hop_field(nh6, true);
                    let base = &base;
                    let add_path = self.add_path_send;
                    for msg in Self::split_updates(&v4, add_path, self.four_octet, |nlri| Update {
                        withdrawn: vec![],
                        attributes: {
                            let mut a = base.clone();
                            a.push(PathAttribute::MpReachNlri {
                                afi: AFI_IPV4,
                                safi: SAFI_UNICAST,
                                next_hop: next_hop.clone(),
                                nlri,
                                path_ids: vec![],
                            });
                            a
                        },
                        nlri: vec![],
                        ..Default::default()
                    }) {
                        self.send(&msg).await?;
                    }
                }
                _ => {
                    // Base IPv4 NLRI, which does carry ADD-PATH ids when the
                    // session negotiated sending them.
                    let local_ip = self.local_ip;
                    let base = &base;
                    for msg in
                        Self::split_updates(&v4, self.add_path_send, self.four_octet, |nlri| {
                            Update {
                                withdrawn: vec![],
                                attributes: {
                                    let mut a = base.clone();
                                    a.push(PathAttribute::NextHop(local_ip));
                                    a
                                },
                                nlri,
                                ..Default::default()
                            }
                        })
                    {
                        self.send(&msg).await?;
                    }
                }
            }
        }

        // IPv6 unicast: MP_REACH_NLRI, only if the peer negotiated it and we have a
        // next-hop-self to advertise.
        if !v6.is_empty() {
            match (self.mp_ipv6, self.local.next_hop6) {
                (true, Some(nh6)) => {
                    let next_hop = self.v6_next_hop_field(nh6, true);
                    let base = &base;
                    for msg in Self::split_updates(&v6, false, self.four_octet, |nlri| Update {
                        withdrawn: vec![],
                        attributes: {
                            let mut a = base.clone();
                            a.push(PathAttribute::MpReachNlri {
                                afi: AFI_IPV6,
                                safi: SAFI_UNICAST,
                                next_hop: next_hop.clone(),
                                nlri,
                                path_ids: vec![],
                            });
                            a
                        },
                        nlri: vec![],
                        ..Default::default()
                    }) {
                        self.send(&msg).await?;
                    }
                }
                (false, _) => {
                    debug!(peer = %self.peer.addr, "peer has no IPv6 capability; not advertising IPv6 NLRI")
                }
                (true, None) => {
                    warn!(peer = %self.peer.addr, "IPv6 routes to advertise but no `[bgp] next-hop6` configured")
                }
            }
        }
        Ok(())
    }

    /// Split `prefixes` into as few UPDATEs as RFC 4271's 4096-octet ceiling
    /// allows, all carrying the attributes `build` puts on them.
    ///
    /// wren put every configured `network` prefix into ONE update. Enough of
    /// them — roughly 815 IPv4 /32s, and far fewer /128s — overflow 4096 octets,
    /// and a conformant peer answers a message that long with a NOTIFICATION and
    /// resets the session: the routes never propagate and the session flaps. The
    /// fix is not to cap the config but to send what BGP has always sent for a
    /// large route set — the same attributes across several UPDATEs, each within
    /// the limit. RFC 4271 §5 makes that identical in meaning: the path
    /// attributes describe every NLRI in the message equally, so which message a
    /// prefix rides in is not observable to the peer.
    ///
    /// `add_path` must match what the caller passes to `encode` for this family
    /// (only IPv4 base NLRI carries ADD-PATH ids here); it feeds both the
    /// overhead measurement and the per-prefix cost so the two cannot disagree.
    fn split_updates(
        prefixes: &[Prefix],
        add_path: bool,
        four_octet: bool,
        build: impl Fn(Vec<Prefix>) -> Update,
    ) -> Vec<Message> {
        if prefixes.is_empty() {
            return Vec::new();
        }
        // The fixed cost of a message with all its attributes and no NLRI,
        // measured rather than computed so a change to the attribute set can
        // never leave this stale. For base IPv4 NLRI this is exact for the whole
        // message; for an MP_REACH family it is the empty-NLRI attribute, whose
        // length field gains one octet once its content passes 255 — the margin
        // below covers that, keeping the estimate a strict upper bound.
        let overhead = Message::Update(build(Vec::new()))
            .encode(four_octet, AddPath::ipv4(add_path))
            .len();
        const MARGIN: usize = 8;
        let budget = MAX_MESSAGE_LEN.saturating_sub(overhead + MARGIN);

        // A prefix on the wire is one length octet plus the minimal whole octets
        // of the address, `ceil(len/8)` (RFC 4271 §4.3), and four more for an
        // ADD-PATH Path Identifier where the family carries one. Pinned to the
        // encoder by `split_matches_the_encoders_prefix_cost`.
        let cost = |p: &Prefix| (if add_path { 4 } else { 0 }) + 1 + p.len().div_ceil(8) as usize;

        let mut out = Vec::new();
        let mut chunk: Vec<Prefix> = Vec::new();
        let mut used = 0usize;
        for p in prefixes {
            let c = cost(p);
            if !chunk.is_empty() && used + c > budget {
                out.push(Message::Update(build(std::mem::take(&mut chunk))));
                used = 0;
            }
            chunk.push(*p);
            used += c;
        }
        if !chunk.is_empty() {
            out.push(Message::Update(build(chunk)));
        }
        out
    }

    /// Send the withdrawal of `prefixes`: IPv4 in the base Withdrawn Routes field, IPv6
    /// in MP_UNREACH_NLRI (RFC 4760 §4), in as many UPDATEs as the message size needs.
    async fn withdraw(&mut self, prefixes: &[Prefix]) -> Result<()> {
        let (v4, v6): (Vec<Prefix>, Vec<Prefix>) =
            prefixes.iter().copied().partition(|p| p.is_ipv4());
        let mut messages = Vec::new();
        if self.mp_ipv4 {
            messages.extend(Self::split_updates(
                &v4,
                self.add_path_send,
                self.four_octet,
                |withdrawn| Update {
                    withdrawn,
                    ..Default::default()
                },
            ));
        }
        if self.mp_ipv6 {
            messages.extend(Self::split_updates(
                &v6,
                false,
                self.four_octet,
                |withdrawn| Update {
                    attributes: vec![PathAttribute::MpUnreachNlri {
                        afi: AFI_IPV6,
                        safi: SAFI_UNICAST,
                        withdrawn,
                        path_ids: vec![],
                    }],
                    ..Default::default()
                },
            ));
        }
        for msg in messages {
            self.send(&msg).await?;
        }
        Ok(())
    }

    /// Re-advertise learned Loc-RIB routes to this peer (the Adj-RIB-Out). A route the
    /// peer must not get ([`Self::propagated_update`]) is withdrawn if it holds an
    /// earlier version of it: RFC 4271 §9.1.3 has the Adj-RIB-Out follow the Loc-RIB,
    /// so what stops being exportable leaves it.
    async fn propagate_routes(&mut self, routes: &[PropRoute]) -> Result<()> {
        // RFC 8212 strict default-deny: a true-eBGP peer with no export policy
        // re-advertises no transit routes at all.
        if self.export_deny_all() {
            return Ok(());
        }
        let mut refused: Vec<Prefix> = Vec::new();
        for r in routes {
            match self.propagated_update(r) {
                Some(update) => {
                    self.send(&Message::Update(update)).await?;
                    self.out_unicast.insert(r.prefix, RouteSource::Learned);
                }
                None => refused.push(r.prefix),
            }
        }
        self.retract(RouteSource::Learned, &refused).await
    }

    /// The UPDATE that re-advertises the learned route `r` to this peer, or `None` if
    /// it must not get it: never echo a route back to the peer it came from, never pass
    /// an iBGP-learned route to another iBGP peer (split horizon, absent route
    /// reflection), honour the NO_EXPORT / NO_ADVERTISE communities, the peer's role
    /// (RFC 9234) and its export policy, and only with a next hop it can be given.
    fn propagated_update(&self, r: &PropRoute) -> Option<Update> {
        if !should_propagate(&r.path, self.peer_type, self.peer.rr_client, self.peer.addr) {
            return None;
        }
        // Per-neighbour outbound export policy: drop or re-tag the transit route.
        let path = filter_path(self.export.as_ref(), r.prefix, &r.path)?;
        let mut attributes = self.propagated_attrs(&path)?;
        if r.prefix.is_ipv4() {
            // IPv4, if the peer negotiated it: base NLRI with the IPv4 NEXT_HOP.
            if !self.mp_ipv4 {
                return None;
            }
            attributes.push(PathAttribute::NextHop(self.propagated_next_hop4(&path)?));
            return Some(Update {
                attributes,
                nlri: vec![r.prefix],
                ..Default::default()
            });
        }
        // IPv6: MP_REACH_NLRI, only if the peer negotiated it. The next hop is
        // preserved for iBGP, or our next-hop-self6 for eBGP.
        if !self.mp_ipv6 {
            return None;
        }
        let nh6 = if self.from_ebgp {
            let Some(nh6) = self.local.next_hop6 else {
                warn!(peer = %self.peer.addr, "IPv6 route to propagate but no `[bgp] next-hop6` configured");
                return None;
            };
            nh6
        } else {
            match path.next_hop {
                IpAddr::V6(nh6) => nh6,
                IpAddr::V4(_) => return None,
            }
        };
        attributes.push(PathAttribute::MpReachNlri {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
            // Toward eBGP we set next-hop-self (so append our link-local on a shared
            // link); toward iBGP the global next hop is preserved.
            next_hop: self.v6_next_hop_field(nh6, self.from_ebgp),
            nlri: vec![r.prefix],
            path_ids: vec![],
        });
        Some(Update {
            attributes,
            ..Default::default()
        })
    }

    /// The attributes of a learned unicast `path` toward this peer, apart from the next
    /// hop, with the Only-To-Customer rules of RFC 9234 §5 applied; `None` if they
    /// forbid the announcement (egress rule 2: a route that carries OTC never goes to a
    /// Provider, Peer or RS).
    fn propagated_attrs(&self, path: &Path) -> Option<Vec<PathAttribute>> {
        if self.otc_egress_block() && path.otc.is_some() {
            return None;
        }
        let mut attributes = self.propagated_base_attrs(path);
        // Keep any OTC the route already carries; toward a Customer, Peer or RS-Client
        // add OTC = our AS when it has none (egress rule 1).
        if let Some(otc) = path
            .otc
            .or_else(|| self.otc_egress_add().then_some(self.eff_external_as()))
        {
            attributes.push(PathAttribute::OnlyToCustomer(otc));
        }
        Some(attributes)
    }

    /// The IPv4 NEXT_HOP a learned `path` is re-advertised with: ourselves toward eBGP,
    /// unchanged toward iBGP — `None` there for a path with an IPv6 next hop (RFC 8950),
    /// which the NEXT_HOP attribute cannot carry.
    fn propagated_next_hop4(&self, path: &Path) -> Option<Ipv4Addr> {
        if self.from_ebgp {
            return Some(self.local_ip);
        }
        match path.next_hop {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// ADD-PATH (RFC 7911) advertise: send each learned path under its assigned Path
    /// Identifier, one single-prefix IPv4 UPDATE per path, so the peer holds several
    /// paths for one destination. The central task has already applied the
    /// propagation rules and the export filter; we only build the attributes and the
    /// next hop here. A path that gets none is withdrawn instead, because the central
    /// task counts it as announced and the peer may hold an earlier version under the
    /// same Path Identifier.
    async fn advertise_add_path(&mut self, routes: &[AddPathRoute]) -> Result<()> {
        for r in routes {
            if !r.prefix.is_ipv4() {
                continue; // ADD-PATH is negotiated for IPv4 unicast only
            }
            let (Some(mut attributes), Some(nh)) = (
                self.propagated_attrs(&r.path),
                self.propagated_next_hop4(&r.path),
            ) else {
                self.withdraw_add_path(r.prefix, &[r.path_id]).await?;
                continue;
            };
            attributes.push(PathAttribute::NextHop(nh));
            self.send(&Message::Update(Update {
                withdrawn: vec![],
                attributes,
                nlri: vec![r.prefix],
                nlri_path_ids: vec![r.path_id],
                ..Default::default()
            }))
            .await?;
        }
        Ok(())
    }

    /// ADD-PATH withdraw: remove the given Path Identifiers for `prefix` from this
    /// peer — one Withdrawn Route per id, each carrying its Path Identifier (RFC 7911).
    async fn withdraw_add_path(&mut self, prefix: Prefix, ids: &[u32]) -> Result<()> {
        if ids.is_empty() || !prefix.is_ipv4() {
            return Ok(());
        }
        self.send(&Message::Update(Update {
            withdrawn: vec![prefix; ids.len()],
            withdrawn_path_ids: ids.to_vec(),
            ..Default::default()
        }))
        .await?;
        Ok(())
    }

    /// Advertise locally-originated EVPN routes (IMET + static MAC/IP, RFC 7432 §7)
    /// to this EVPN-activated peer. Routes are grouped by their ext-community set and
    /// next hop — one MP_REACH_NLRI UPDATE per group, next hop = our VTEP.
    async fn advertise_evpn(&mut self, routes: &[EvpnOriginRoute]) -> Result<()> {
        // The PMSI Tunnel attribute is per IMET route (its VNI and endpoint), so an
        // IMET never shares an UPDATE with a route of another VNI or another type.
        type Key = (
            Vec<[u8; 8]>,
            Vec<u8>,
            Option<Vec<Srv6ServiceTlv>>,
            Option<(u32, IpAddr)>,
        );
        let mut groups: BTreeMap<Key, Vec<EvpnNlri>> = BTreeMap::new();
        for r in routes {
            let pmsi = match (&r.nlri, r.pmsi_vni) {
                (EvpnNlri::Imet { orig_ip, .. }, Some(vni)) => Some((vni, *orig_ip)),
                _ => None,
            };
            groups
                .entry((
                    r.ext_communities.clone(),
                    r.next_hop.clone(),
                    r.srv6.clone(),
                    pmsi,
                ))
                .or_default()
                .push(r.nlri.clone());
        }
        for ((ext_communities, next_hop, srv6, pmsi), nlri) in groups {
            let mut attributes = self.base_path_attrs();
            if !ext_communities.is_empty() {
                attributes.push(PathAttribute::ExtendedCommunities(ext_communities));
            }
            if let Some(tlvs) = srv6 {
                attributes.push(PathAttribute::PrefixSid {
                    srv6: tlvs,
                    other: vec![],
                });
            }
            if let Some((vni, endpoint)) = pmsi {
                attributes.push(pmsi_ingress_replication(vni, endpoint));
            }
            attributes.push(PathAttribute::MpReachEvpn { next_hop, nlri });
            self.send(&Message::Update(Update {
                attributes,
                ..Default::default()
            }))
            .await?;
        }
        for r in routes {
            self.out_evpn.insert(r.nlri.key(), RouteSource::Originated);
        }
        Ok(())
    }

    /// Re-advertise learned EVPN best routes to this peer (the Adj-RIB-Out). Applies
    /// the propagation gate (never echo back to the peer it came from; iBGP split
    /// horizon unless this peer is an RR client), withdrawing what no longer passes it
    /// if the peer holds an earlier version, and preserves the next hop unchanged
    /// (RFC 7432 §7.7 — a route reflector does not rewrite the EVPN next hop). The
    /// Route Targets ride in the path's ext-communities, re-added by
    /// [`Self::propagated_base_attrs`].
    async fn propagate_evpn(&mut self, routes: &[EvpnPropRoute]) -> Result<()> {
        let mut refused: Vec<EvpnNlri> = Vec::new();
        for r in routes {
            if !should_propagate(&r.path, self.peer_type, self.peer.rr_client, self.peer.addr) {
                refused.push(r.nlri.clone());
                continue;
            }
            let mut attributes = self.propagated_base_attrs(&r.path);
            // Re-attach the SRv6 service SID unchanged (RFC 9252): a route reflector
            // must not rewrite it, just as it preserves the EVPN next hop.
            if let Some(sid) = r.path.srv6_sid {
                attributes.push(PathAttribute::PrefixSid {
                    srv6: vec![Srv6ServiceTlv {
                        is_l2: true,
                        sids: vec![sid],
                    }],
                    other: vec![],
                });
            }
            attributes.push(PathAttribute::MpReachEvpn {
                next_hop: vtep_next_hop_octets(r.path.next_hop),
                nlri: vec![r.nlri.clone()],
            });
            self.send(&Message::Update(Update {
                attributes,
                ..Default::default()
            }))
            .await?;
            self.out_evpn.insert(r.nlri.key(), RouteSource::Learned);
        }
        self.retract_evpn(RouteSource::Learned, &refused).await
    }

    /// Advertise VPN-IPv4 routes exported from local VRFs (RFC 4364 §4.3.4) to this
    /// VPNv4-activated peer: grouped by their communities, each group in as many
    /// MP_REACH_NLRI UPDATEs as the message size needs, with next-hop-self in the
    /// VPN form (zero RD + our IPv4 address, §4.3.2). RFC 8212 default-deny toward a
    /// policy-less eBGP peer applies, as for every other originated route. A route whose
    /// communities have come to forbid this peer is withdrawn if it holds it.
    async fn advertise_vpn(&mut self, routes: &[VpnAdvert]) -> Result<()> {
        if self.export_deny_all() {
            return Ok(());
        }
        type TagKey = (Vec<u32>, Vec<(u32, u32, u32)>, Vec<[u8; 8]>);
        let mut groups: BTreeMap<TagKey, Vec<VpnNlri>> = BTreeMap::new();
        let mut refused: Vec<VpnNlri> = Vec::new();
        for r in routes {
            if !should_advertise(&r.communities, self.peer_type) {
                refused.push(r.nlri);
                continue;
            }
            self.out_vpn.insert(r.nlri.key(), RouteSource::Originated);
            groups
                .entry((
                    r.communities.clone(),
                    r.large_communities.clone(),
                    r.ext_communities.clone(),
                ))
                .or_default()
                .push(r.nlri);
        }
        self.retract_vpn(&refused).await?;
        let next_hop = encode_vpn_next_hop(self.local_ip);
        for ((communities, large_communities, ext_communities), nlri) in groups {
            let mut base = self.base_path_attrs();
            if !communities.is_empty() {
                base.push(PathAttribute::Communities(communities));
            }
            if !large_communities.is_empty() {
                base.push(PathAttribute::LargeCommunities(large_communities));
            }
            if !ext_communities.is_empty() {
                base.push(PathAttribute::ExtendedCommunities(ext_communities));
            }
            let messages = split_vpn_updates(&nlri, self.four_octet, |chunk| {
                let mut attributes = base.clone();
                attributes.push(PathAttribute::MpReachVpn {
                    next_hop: next_hop.clone(),
                    nlri: chunk,
                });
                Update {
                    attributes,
                    ..Default::default()
                }
            });
            for msg in messages {
                self.send(&msg).await?;
            }
        }
        Ok(())
    }

    /// Withdraw VPN-IPv4 routes from this peer (MP_UNREACH_NLRI, AFI 1 / SAFI 128,
    /// with the RFC 8277 §2.4 compatibility label), as far as it holds them, split to
    /// the message size.
    async fn retract_vpn(&mut self, nlris: &[VpnNlri]) -> Result<()> {
        let held: Vec<VpnNlri> = nlris
            .iter()
            .filter(|n| self.out_vpn.remove(&n.key(), RouteSource::Originated))
            .copied()
            .collect();
        let messages = split_vpn_updates(&held, self.four_octet, |chunk| Update {
            attributes: vec![PathAttribute::MpUnreachVpn { withdrawn: chunk }],
            ..Default::default()
        });
        for msg in messages {
            self.send(&msg).await?;
        }
        Ok(())
    }

    /// Withdraw the EVPN routes of `source` from this peer (MP_UNREACH_NLRI, AFI 25 /
    /// SAFI 70), as far as it holds them.
    async fn retract_evpn(&mut self, source: RouteSource, nlris: &[EvpnNlri]) -> Result<()> {
        let withdrawn: Vec<EvpnNlri> = nlris
            .iter()
            .filter(|n| self.out_evpn.remove(&n.key(), source))
            .cloned()
            .collect();
        if withdrawn.is_empty() {
            return Ok(());
        }
        self.send(&Message::Update(Update {
            attributes: vec![PathAttribute::MpUnreachEvpn { withdrawn }],
            ..Default::default()
        }))
        .await?;
        Ok(())
    }

    /// Advertise locally-originated FlowSpec rules (RFC 8955 §4) to this
    /// FlowSpec-activated peer. Rules are grouped by `(AFI, action)` — one
    /// MP_REACH_NLRI UPDATE per group, carrying the action as a traffic-filtering
    /// extended community (§7) shared by every NLRI in the group. FlowSpec has no
    /// next hop (§4), so the MP_REACH next-hop field is sent empty.
    async fn advertise_flowspec(&mut self, rules: &[FlowSpecRuleCfg]) -> Result<()> {
        let mut groups: BTreeMap<(u16, [u8; 8]), Vec<FlowSpec>> = BTreeMap::new();
        for r in rules {
            groups
                .entry((r.nlri.afi, r.action.encode()))
                .or_default()
                .push(r.nlri.spec.clone());
        }
        for ((afi, action_ec), nlri) in groups {
            let mut attributes = self.base_path_attrs();
            attributes.push(PathAttribute::ExtendedCommunities(vec![action_ec]));
            attributes.push(PathAttribute::MpReachFlowSpec {
                afi,
                next_hop: vec![],
                nlri,
            });
            self.send(&Message::Update(Update {
                attributes,
                ..Default::default()
            }))
            .await?;
        }
        Ok(())
    }

    /// Advertise locally-originated SR Policies (RFC 9256, SAFI 73) to this peer.
    /// Each candidate is one UPDATE: an MP_REACH_NLRI (SAFI 73) with the candidate's
    /// NLRI, plus a Tunnel Encapsulation attribute (type 23) carrying its contents.
    async fn advertise_srpolicy(
        &mut self,
        policies: &[(SrPolicyNlri, SrPolicyEncoding)],
    ) -> Result<()> {
        for (nlri, encoding) in policies {
            // The endpoint's family fixes the AFI (RFC 9256 §2.1).
            let afi = if nlri.endpoint.is_ipv6() {
                AFI_IPV6
            } else {
                AFI_IPV4
            };
            let mut attributes = self.base_path_attrs();
            attributes.push(PathAttribute::TunnelEncap(vec![TunnelTlv::SrPolicy(
                encoding.clone(),
            )]));
            attributes.push(PathAttribute::MpReachSrPolicy {
                afi,
                next_hop: self.local_ip.octets().to_vec(),
                nlri: vec![*nlri],
            });
            self.send(&Message::Update(Update {
                attributes,
                ..Default::default()
            }))
            .await?;
        }
        Ok(())
    }

    /// Advertise static BGP-LS objects (RFC 7752, SAFI 71) to this peer. Each object
    /// is one UPDATE: an MP_REACH_NLRI (AFI 16388 / SAFI 71) with the Link-State NLRI,
    /// plus a BGP-LS Attribute (type 29) carrying its attribute TLVs. BGP-LS has no
    /// forwarding next hop, so the MP_REACH next-hop field carries our router-id.
    async fn advertise_link_state(
        &mut self,
        objects: &[(LinkStateNlri, BgpLsAttribute)],
    ) -> Result<()> {
        for (nlri, attr) in objects {
            let mut attributes = self.base_path_attrs();
            if !attr.tlvs.is_empty() {
                attributes.push(PathAttribute::BgpLs(attr.clone()));
            }
            attributes.push(PathAttribute::MpReachLinkState {
                next_hop: self.local_ip.octets().to_vec(),
                nlri: vec![nlri.clone()],
            });
            self.send(&Message::Update(Update {
                attributes,
                ..Default::default()
            }))
            .await?;
        }
        Ok(())
    }

    /// Build the family-agnostic path attributes for re-advertising a learned
    /// `path` to this peer — everything but the family-specific next hop (the IPv4
    /// NEXT_HOP or the IPv6 MP_REACH_NLRI), which the caller appends.
    fn propagated_base_attrs(&self, path: &Path) -> Vec<PathAttribute> {
        let mut attrs = vec![PathAttribute::Origin(path.origin)];
        let mut as_path = path.as_path.clone();
        match self.peer_type {
            PeerType::Ebgp => {
                // True eBGP egress (RFC 5065 §6): the route leaves the confederation,
                // so strip the internal AS_CONFED_SEQUENCE / AS_CONFED_SET segments
                // and prepend the externally visible AS (the Confederation Identifier
                // when in a confederation, else our AS).
                strip_confed_segments(&mut as_path);
                prepend_as(&mut as_path, self.eff_external_as());
                attrs.push(PathAttribute::AsPath(as_path));
            }
            PeerType::Confed => {
                // Confed-eBGP (RFC 5065 §5.3): prepend our Member-AS to the
                // AS_CONFED_SEQUENCE — the confed segments stay internal — and carry
                // LOCAL_PREF / MED across the sub-AS boundary.
                prepend_confed(&mut as_path, self.local.local_as);
                attrs.push(PathAttribute::AsPath(as_path));
                attrs.push(PathAttribute::LocalPref(path.local_pref));
                if path.med != 0 {
                    attrs.push(PathAttribute::MultiExitDisc(path.med));
                }
            }
            PeerType::Ibgp => {
                // iBGP: AS_PATH unchanged, carry LOCAL_PREF / MED.
                attrs.push(PathAttribute::AsPath(as_path));
                attrs.push(PathAttribute::LocalPref(path.local_pref));
                if path.med != 0 {
                    attrs.push(PathAttribute::MultiExitDisc(path.med));
                }
                // Route reflection (RFC 4456 §8): when reflecting an iBGP-learned
                // route to an iBGP peer, stamp ORIGINATOR_ID (the router that
                // introduced it, preserved if already present) and prepend our
                // CLUSTER_ID to the CLUSTER_LIST so a later reflector detects a loop.
                // A route entering this Member-AS from eBGP or confed-eBGP is a fresh
                // introduction, not a reflection, so it gets no reflection attributes.
                if !path.from_ebgp && !path.from_confed {
                    let originator = path.originator_id.unwrap_or(path.peer_id);
                    attrs.push(PathAttribute::OriginatorId(originator));
                    let mut cl = path.cluster_list.clone();
                    cl.insert(0, self.local.cluster_id);
                    attrs.push(PathAttribute::ClusterList(cl));
                }
            }
        }
        if !path.communities.is_empty() {
            attrs.push(PathAttribute::Communities(path.communities.clone()));
        }
        if !path.large_communities.is_empty() {
            attrs.push(PathAttribute::LargeCommunities(
                path.large_communities.clone(),
            ));
        }
        if !path.ext_communities.is_empty() {
            attrs.push(PathAttribute::ExtendedCommunities(
                path.ext_communities.clone(),
            ));
        }
        // Re-advertise unrecognised optional-transitive attributes with the Partial
        // bit set (RFC 7606 §8 / RFC 4271 §5), so a downstream speaker learns that
        // some router along the path did not fully process them.
        reflag_pass_through(&path.pass_through, &mut attrs);
        attrs
    }

    /// Tell the central task an Established session is gone, once: it withdraws the
    /// peer's routes and the connector re-dials. A no-op before Established or after
    /// Down was already reported.
    async fn report_down(&mut self) {
        self.report_down_with(true).await;
    }

    /// `retain`: see [`PeerMsg::Down`].
    async fn report_down_with(&mut self, retain: bool) {
        if self.established {
            let _ = self
                .tx
                .send(PeerMsg::Down {
                    peer: self.peer.addr,
                    conn_id: self.conn_id,
                    retain,
                })
                .await;
            self.established = false;
        }
    }

    /// Frame and write one BGP message at the session's negotiated AS width, within the
    /// hold-time [`write_deadline`]. A peer that stops reading must not wedge the
    /// session (and with it its hold timer and command queue) in a write forever. A
    /// write that times out or fails ends the session, so it reports Down first —
    /// otherwise the session task would exit with the peer's routes still installed.
    async fn send(&mut self, msg: &Message) -> Result<()> {
        let buf = msg.encode(self.four_octet, AddPath::ipv4(self.add_path_send));
        let r = write_with_deadline(&mut self.wr, &buf, write_deadline(self.neg_hold)).await;
        if let Err(e) = r {
            warn!(peer = %self.peer.addr, error = %e, "BGP write failed; session down");
            self.report_down().await;
            return Err(e);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    mod keys;
    // Every way a route stops being exportable.
    mod withdraw;

    use super::*;
    use wren_bgp::community::{NO_ADVERTISE, NO_EXPORT};
    use wren_bgp::decision::Path;
    use wren_core::Prefix;

    /// A transport peer address (IPv4, typed as `IpAddr` for the RIB / session keys).
    fn ip(o: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(o))
    }
    /// A 32-bit BGP identifier (router id) — stays `Ipv4Addr` even for IPv6 sessions.
    fn id(o: [u8; 4]) -> Ipv4Addr {
        Ipv4Addr::from(o)
    }

    #[test]
    fn render_routes_shows_attributes_and_communities() {
        let mut rib = BgpRib::new();
        let path = Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![65001, 196_618])],
            next_hop: ip([192, 0, 2, 1]),
            next_hop_iface: None,
            local_pref: 100,
            med: 0,
            from_ebgp: true,
            from_confed: false,
            peer_as: 65001,
            igp_metric: 0,
            peer_id: id([10, 0, 0, 1]),
            peer_addr: ip([10, 0, 0, 1]),
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![0xFDE9_0064, NO_EXPORT],
            large_communities: vec![(65001, 1, 2)],
            ext_communities: vec![[0x00, 0x02, 0xFD, 0xE9, 0x00, 0x00, 0x00, 0x64]], // rt:65001:100
            srv6_sid: None,
            otc: None,
            pass_through: vec![],
        };
        rib.update(
            ip([10, 0, 0, 1]),
            "10.0.0.0/8".parse::<Prefix>().unwrap(),
            path,
        );
        let out = render_bgp_routes(&rib, &RoaTable::default());
        assert!(out.contains("10.0.0.0/8 via 192.0.2.1"));
        assert!(out.contains("large-communities 65001:1:2"));
        assert!(out.contains("ext-communities rt:65001:100"));
        assert!(out.contains("as-path 65001 196618"));
        assert!(out.contains("communities 65001:100 no-export"));
        assert!(out.contains("localpref 100"));
        assert!(out.contains("origin igp"));
    }

    #[test]
    fn render_routes_empty_rib() {
        assert_eq!(
            render_bgp_routes(&BgpRib::new(), &RoaTable::default()),
            "no bgp routes\n"
        );
    }

    // A8-rest: the transport-auth (TCP-MD5/TCP-AO) peer address is carried in a
    // `sockaddr_storage` whose family follows the peer — a sockaddr_in for IPv4, a
    // sockaddr_in6 for IPv6. These pure builders back both the connect and the listen
    // side, so getting the family/address bytes right is what makes IPv6 auth work.
    /// The authenticated listener is shared by every peer, so its family must follow
    /// *any* IPv6 peer. Scoping it to the authenticated ones made one `password` on
    /// an IPv4 peer silently kill inbound IPv6 for the unauthenticated ones.
    #[test]
    fn dual_stack_follows_any_ipv6_peer_authenticated_or_not() {
        let v4: IpAddr = "10.0.0.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();

        assert!(!listener_needs_dual_stack([v4].into_iter()));
        assert!(listener_needs_dual_stack([v6].into_iter()));
        // The regression: a v4 peer (the authenticated one, in practice) beside an
        // unauthenticated v6 peer still needs the dual-stack listener.
        assert!(listener_needs_dual_stack([v4, v6].into_iter()));
        assert!(!listener_needs_dual_stack(std::iter::empty()));
    }

    #[test]
    fn peer_storage_encodes_v4_and_v6_with_the_right_family() {
        // IPv4 → AF_INET sockaddr_in, address in network byte order.
        let v4 = Ipv4Addr::new(192, 0, 2, 5);
        let (ss, len) = peer_storage(IpAddr::V4(v4));
        assert_eq!(len, std::mem::size_of::<libc::sockaddr_in>());
        assert_eq!(ss.ss_family, libc::AF_INET as libc::sa_family_t);
        // SAFETY: the family is AF_INET, so the storage holds a sockaddr_in.
        let sin = unsafe { &*(std::ptr::addr_of!(ss) as *const libc::sockaddr_in) };
        assert_eq!(sin.sin_addr.s_addr, u32::from(v4).to_be());

        // IPv6 → AF_INET6 sockaddr_in6, the 16-byte address verbatim.
        let v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let (ss6, len6) = peer_storage(IpAddr::V6(v6));
        assert_eq!(len6, std::mem::size_of::<libc::sockaddr_in6>());
        assert_eq!(ss6.ss_family, libc::AF_INET6 as libc::sa_family_t);
        // SAFETY: the family is AF_INET6, so the storage holds a sockaddr_in6.
        let sin6 = unsafe { &*(std::ptr::addr_of!(ss6) as *const libc::sockaddr_in6) };
        assert_eq!(sin6.sin6_addr.s6_addr, v6.octets());
    }

    #[test]
    fn sockaddr_in6_sets_family_port_addr_and_scope() {
        let v6: Ipv6Addr = "fe80::1".parse().unwrap();
        let sa = sockaddr_in6_v6(v6, PORT, 7);
        assert_eq!(sa.sin6_family, libc::AF_INET6 as libc::sa_family_t);
        assert_eq!(sa.sin6_port, PORT.to_be());
        assert_eq!(sa.sin6_addr.s6_addr, v6.octets());
        assert_eq!(sa.sin6_scope_id, 7); // the interface scope a link-local dial needs
    }

    #[test]
    fn origin_as_takes_the_rightmost_as() {
        // The origin is the last AS of the AS_PATH (the right-most segment's last AS).
        let path = vec![AsPathSegment::Sequence(vec![65001, 65002, 65003])];
        assert_eq!(origin_as(&path), Some(65003));
        // A trailing confed sequence still yields its last AS.
        let confed = vec![
            AsPathSegment::Sequence(vec![65001]),
            AsPathSegment::ConfedSequence(vec![65010, 65011]),
        ];
        assert_eq!(origin_as(&confed), Some(65011));
        // An empty AS_PATH has no origin (caller falls back to the peer AS).
        assert_eq!(origin_as(&[]), None);
    }

    #[test]
    fn render_routes_tags_rpki_validity() {
        use wren_bgp::rpki::Roa;
        let mut rib = BgpRib::new();
        // A route 10.1.2.0/24 originated by AS 65002 (the AS_PATH origin).
        let path = Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![65001, 65002])],
            next_hop: ip([192, 0, 2, 1]),
            next_hop_iface: None,
            local_pref: 100,
            med: 0,
            from_ebgp: true,
            from_confed: false,
            peer_as: 65001,
            igp_metric: 0,
            peer_id: id([10, 0, 0, 1]),
            peer_addr: ip([10, 0, 0, 1]),
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![],
            large_communities: vec![],
            ext_communities: vec![],
            srv6_sid: None,
            otc: None,
            pass_through: vec![],
        };
        rib.update(
            ip([10, 0, 0, 1]),
            "10.1.2.0/24".parse::<Prefix>().unwrap(),
            path,
        );

        // A ROA authorising AS 65002 for 10.0.0.0/8 up to /24 → Valid.
        let valid = RoaTable::new(vec![Roa {
            prefix: "10.0.0.0/8".parse().unwrap(),
            max_length: 24,
            origin_as: 65002,
        }]);
        assert!(render_bgp_routes(&rib, &valid).contains("rpki valid"));
        // A ROA for the wrong origin AS → Invalid.
        let invalid = RoaTable::new(vec![Roa {
            prefix: "10.0.0.0/8".parse().unwrap(),
            max_length: 24,
            origin_as: 65009,
        }]);
        assert!(render_bgp_routes(&rib, &invalid).contains("rpki invalid"));
        // No ROAs configured → no rpki tag at all.
        assert!(!render_bgp_routes(&rib, &RoaTable::default()).contains("rpki"));
    }

    #[test]
    fn render_neighbors_lists_state() {
        let n = vec![
            NeighborSummary {
                addr: ip([10, 0, 0, 2]),
                remote_as: 65002,
                established: true,
                refreshes_received: 2,
                policy_denied_in: 7,
                description: Some("transit uplink".to_string()),
                shutdown: false,
                negotiated_hold: Some(90),
            },
            NeighborSummary {
                addr: ip([10, 0, 0, 3]),
                remote_as: 4_200_000_000,
                established: false,
                refreshes_received: 0,
                policy_denied_in: 0,
                description: None,
                shutdown: false,
                negotiated_hold: None,
            },
            // An admin-shutdown peer is reported as `admin-shutdown` even if a stale
            // `established` flag were set — shutdown wins.
            NeighborSummary {
                addr: ip([10, 0, 0, 4]),
                remote_as: 65004,
                established: false,
                refreshes_received: 0,
                policy_denied_in: 0,
                description: None,
                shutdown: true,
                negotiated_hold: None,
            },
        ];
        let out = render_bgp_neighbors(&n);
        // The RFC 8212 discard count rides on the neighbour line, so an operator
        // looking at an Established-but-empty peer sees why in the same place.
        assert!(out.contains(
            "10.0.0.2 AS 65002 Established hold 90 refreshes 2 policy-denied 7 \"transit uplink\""
        ));
        assert!(out.contains("10.0.0.3 AS 4200000000 Idle"));
        assert!(out.contains("10.0.0.4 AS 65004 admin-shutdown"));
        // A peer with no refreshes and nothing denied shows neither counter.
        let idle = out.lines().find(|l| l.contains("10.0.0.3")).unwrap();
        assert!(!idle.contains("refreshes"));
        assert!(!idle.contains("policy-denied"));
        assert_eq!(render_bgp_neighbors(&[]), "no bgp neighbors configured\n");
    }

    #[test]
    fn render_metrics_emits_prometheus_families() {
        let n = vec![
            NeighborSummary {
                addr: ip([10, 0, 0, 2]),
                remote_as: 65002,
                established: true,
                refreshes_received: 3,
                policy_denied_in: 12,
                description: None,
                shutdown: false,
                negotiated_hold: Some(90),
            },
            NeighborSummary {
                addr: ip([10, 0, 0, 3]),
                remote_as: 65003,
                established: false,
                refreshes_received: 0,
                policy_denied_in: 0,
                description: None,
                shutdown: false,
                negotiated_hold: None,
            },
        ];
        let out = render_bgp_metrics(&n, 4);
        // Per-neighbour up/down gauge with neighbor + asn labels.
        assert!(out.contains("# TYPE wren_bgp_neighbor_up gauge"));
        assert!(out.contains("wren_bgp_neighbor_up{neighbor=\"10.0.0.2\",asn=\"65002\"} 1"));
        assert!(out.contains("wren_bgp_neighbor_up{neighbor=\"10.0.0.3\",asn=\"65003\"} 0"));
        // Aggregate counts.
        assert!(out.contains("wren_bgp_neighbors_configured 2"));
        assert!(out.contains("wren_bgp_neighbors_established 1"));
        // ROUTE-REFRESH counter (RFC 2918).
        assert!(out.contains("# TYPE wren_bgp_route_refresh_received_total counter"));
        assert!(out.contains("wren_bgp_route_refresh_received_total{neighbor=\"10.0.0.2\"} 3"));
        // RFC 8212 discard counter, per neighbour — including the zero series, so a
        // dashboard can alert on the rate rising from nothing.
        assert!(out.contains("# TYPE wren_bgp_policy_denied_received_total counter"));
        assert!(out.contains("wren_bgp_policy_denied_received_total{neighbor=\"10.0.0.2\"} 12"));
        assert!(out.contains("wren_bgp_policy_denied_received_total{neighbor=\"10.0.0.3\"} 0"));
        // Loc-RIB best-path count.
        assert!(out.contains("wren_bgp_rib_routes 4"));
    }

    #[test]
    fn render_metrics_with_no_neighbours_keeps_aggregate_series() {
        let out = render_bgp_metrics(&[], 0);
        // The aggregate gauges are always present even with nothing to show.
        assert!(out.contains("wren_bgp_neighbors_configured 0"));
        assert!(out.contains("wren_bgp_neighbors_established 0"));
        assert!(out.contains("wren_bgp_rib_routes 0"));
    }

    #[test]
    fn local_as_override_flips_classification() {
        // With a `local-as` of 65099, a peer whose remote-as is 65099 is iBGP, and one
        // whose remote-as equals the *global* AS (65001) becomes eBGP — a full
        // per-session replacement of the speaker's AS.
        let members: &[u32] = &[];
        assert_eq!(classify(65099, members, 65099), PeerType::Ibgp);
        assert_eq!(classify(65099, members, 65001), PeerType::Ebgp);
        // Without an override the global AS classifies normally.
        assert_eq!(classify(65001, members, 65001), PeerType::Ibgp);
        assert_eq!(classify(65001, members, 65002), PeerType::Ebgp);
    }

    /// The daemon's per-session "override or global default" resolution (`local-as`,
    /// `hold-time`), as a generic so a test exercises it on an opaque value.
    fn or_default<T: Copy>(over: Option<T>, global: T) -> T {
        over.unwrap_or(global)
    }

    #[test]
    fn open_carries_local_as_override_and_hold_time() {
        // The effective external/local AS fold in the `local-as` override; the OPEN
        // My-AS is that AS, and the proposed Hold Time is the per-neighbour override.
        let global_as = 65001u32;
        let override_as: Option<u32> = Some(65099);
        let eff_local = or_default(override_as, global_as);
        let eff_external = or_default(override_as, global_as);

        // Toward an eBGP peer, the OPEN advertises the overridden AS as My-AS.
        let ebgp_my_as = open_my_as(PeerType::Ebgp, eff_local, eff_external);
        assert_eq!(ebgp_my_as, 65099);
        // Toward an iBGP peer likewise (the peer shares the overridden AS).
        assert_eq!(open_my_as(PeerType::Ibgp, eff_local, eff_external), 65099);

        // Build the actual OPEN the daemon sends: My-AS = override, Hold Time = the
        // per-neighbour `hold-time` override (30s here), so both ride the wire.
        let per_neighbor_hold = or_default(Some(30u16), wren_bgp::DEFAULT_HOLD_TIME);
        let open = Open::new(
            VERSION,
            ebgp_my_as,
            per_neighbor_hold,
            Ipv4Addr::new(10, 0, 0, 1),
        );
        assert_eq!(open.effective_as(), 65099);
        assert_eq!(open.hold_time, 30);
    }

    #[test]
    fn open_without_override_uses_global_as_and_default_hold() {
        let global_as = 65001u32;
        let eff = or_default(None::<u32>, global_as);
        assert_eq!(open_my_as(PeerType::Ebgp, eff, eff), 65001);
        // No `hold-time` override → the global default is proposed.
        let hold = or_default(None::<u16>, wren_bgp::DEFAULT_HOLD_TIME);
        let open = Open::new(
            VERSION,
            open_my_as(PeerType::Ebgp, eff, eff),
            hold,
            Ipv4Addr::new(10, 0, 0, 1),
        );
        assert_eq!(open.effective_as(), 65001);
        assert_eq!(open.hold_time, wren_bgp::DEFAULT_HOLD_TIME);
    }

    #[test]
    fn shutdown_prevents_session_initiation() {
        // An admin-shutdown neighbour is never dialled (nor is a passive one); a plain
        // neighbour is. This gates the connector-spawn loop.
        assert!(should_initiate(false, false)); // ordinary peer: dial it
        assert!(!should_initiate(false, true)); // shutdown: never initiate
        assert!(!should_initiate(true, false)); // passive: wait for it
        assert!(!should_initiate(true, true)); // shutdown wins over passive too
    }

    fn learned_path(from_ebgp: bool, from_peer: [u8; 4]) -> Path {
        Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![65001])],
            next_hop: ip(from_peer),
            next_hop_iface: None,
            local_pref: 100,
            med: 0,
            from_ebgp,
            from_confed: false,
            peer_as: 65001,
            igp_metric: 0,
            peer_id: id(from_peer),
            peer_addr: ip(from_peer),
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![],
            large_communities: vec![],
            ext_communities: vec![],
            srv6_sid: None,
            otc: None,
            pass_through: vec![],
        }
    }

    #[test]
    fn otc_ingress_tags_routes_from_upstream() {
        // No configured role: the OTC procedures do not engage.
        assert_eq!(otc_ingress(None, None, 65001), (false, None));
        assert_eq!(otc_ingress(None, Some(65001), 65001), (false, None));

        // From a Provider/Peer/RS with no OTC: stamp OTC = the remote AS (§5 ingress 3).
        assert_eq!(
            otc_ingress(Some(BgpRole::Provider), None, 65001),
            (false, Some(65001))
        );
        assert_eq!(
            otc_ingress(Some(BgpRole::Peer), None, 65001),
            (false, Some(65001))
        );
        assert_eq!(
            otc_ingress(Some(BgpRole::RouteServer), None, 65001),
            (false, Some(65001))
        );

        // From a Customer/RS-Client with no OTC: nothing added.
        assert_eq!(
            otc_ingress(Some(BgpRole::Customer), None, 65001),
            (false, None)
        );
        assert_eq!(
            otc_ingress(Some(BgpRole::RouteServerClient), None, 65001),
            (false, None)
        );
    }

    #[test]
    fn otc_ingress_rejects_leaked_routes() {
        // A route carrying OTC from a Customer or RS-Client is a leak (§5 ingress 1).
        assert_eq!(
            otc_ingress(Some(BgpRole::Customer), Some(65009), 65001),
            (true, None)
        );
        assert_eq!(
            otc_ingress(Some(BgpRole::RouteServerClient), Some(65009), 65001),
            (true, None)
        );

        // From a Peer: a leak only when the OTC value is not that peer's AS (§5 ingress 2).
        assert_eq!(
            otc_ingress(Some(BgpRole::Peer), Some(65009), 65001),
            (true, None)
        );
        assert_eq!(
            otc_ingress(Some(BgpRole::Peer), Some(65001), 65001),
            (false, None)
        );

        // From a Provider/RS, a route with OTC already set is legitimate (kept).
        assert_eq!(
            otc_ingress(Some(BgpRole::Provider), Some(65009), 65001),
            (false, None)
        );
    }

    #[test]
    fn otc_from_update_reads_the_attribute() {
        let mut u = Update::default();
        assert_eq!(otc_from_update(&u), None);
        u.attributes.push(PathAttribute::OnlyToCustomer(65042));
        assert_eq!(otc_from_update(&u), Some(65042));
    }

    #[test]
    fn rfc8212_deny_only_a_policyless_true_ebgp_peer() {
        // The one case that denies: enforcement armed, true eBGP, no policy.
        assert!(rfc8212_deny(true, true, false));

        // Every exemption the smoke does not exercise:
        //   enforcement turned off for this peer -> deliberate permit-all.
        assert!(!rfc8212_deny(false, true, false));
        //   iBGP / confed-eBGP (from_ebgp == false) -> exempt.
        assert!(!rfc8212_deny(true, false, false));
        //   a policy is configured for this direction -> that policy governs.
        assert!(!rfc8212_deny(true, true, true));
        //   none of the conditions -> allow.
        assert!(!rfc8212_deny(false, false, true));
    }

    #[test]
    fn require_policy_defaults_to_enforced_and_the_neighbour_has_the_last_word() {
        // RFC 8212 is the behaviour of an unconfigured router: with neither knob set
        // the enforcement is on. This is the assertion that would catch the default
        // silently regressing to the old permit-all.
        assert!(effective_require_policy(None, None));

        // The global turns it off for every eBGP neighbour at once (a lab), and on
        // again explicitly.
        assert!(!effective_require_policy(Some(false), None));
        assert!(effective_require_policy(Some(true), None));

        // A neighbour overrides the global in both directions: one route-server
        // session opts out while the rest of the router stays protected ...
        assert!(!effective_require_policy(None, Some(false)));
        assert!(!effective_require_policy(Some(true), Some(false)));
        // ... and one neighbour can stay protected inside an otherwise permissive
        // router.
        assert!(effective_require_policy(Some(false), Some(true)));
    }

    #[test]
    fn deny_directions_names_only_the_silenced_directions() {
        // What the establishment log says. A peer with one policy and not the other is
        // the case worth naming precisely — "no policy" would be wrong there.
        assert_eq!(deny_directions(true, true), Some("import and export"));
        assert_eq!(deny_directions(true, false), Some("import"));
        assert_eq!(deny_directions(false, true), Some("export"));
        // Nothing denied: the session says nothing at all.
        assert_eq!(deny_directions(false, false), None);
    }

    #[test]
    fn build_path_extracts_otc() {
        let facts = PeerFacts {
            addr: ip([10, 0, 0, 2]),
            as_: 65001,
            id: id([10, 0, 0, 2]),
            from_ebgp: true,
            from_confed: false,
            from_client: false,
        };
        let mut u = Update::default();
        u.attributes.push(PathAttribute::Origin(Origin::Igp));
        u.attributes.push(PathAttribute::OnlyToCustomer(65001));
        let path = build_path(&u, ip([10, 0, 0, 2]), None, facts);
        assert_eq!(path.otc, Some(65001));
    }

    #[test]
    fn build_path_keeps_unknown_transitive_drops_nontransitive_rfc7606() {
        // RFC 7606 §8 / RFC 4271 §5: an unrecognised optional-transitive attribute is
        // carried through for re-advertisement; an unrecognised non-transitive one is
        // dropped.
        let facts = PeerFacts {
            addr: ip([10, 0, 0, 2]),
            as_: 65001,
            id: id([10, 0, 0, 2]),
            from_ebgp: true,
            from_confed: false,
            from_client: false,
        };
        let mut u = Update::default();
        u.attributes.push(PathAttribute::Origin(Origin::Igp));
        u.attributes.push(PathAttribute::Unknown {
            flags: FLAG_OPTIONAL | FLAG_TRANSITIVE,
            type_code: 99,
            value: vec![1, 2, 3],
        });
        u.attributes.push(PathAttribute::Unknown {
            flags: FLAG_OPTIONAL,
            type_code: 98,
            value: vec![4, 5],
        });
        let path = build_path(&u, ip([10, 0, 0, 2]), None, facts);
        assert_eq!(path.pass_through.len(), 1);
        assert!(matches!(
            path.pass_through[0],
            PathAttribute::Unknown { type_code: 99, .. }
        ));
    }

    #[test]
    fn reflag_pass_through_sets_the_partial_bit_rfc7606() {
        // Re-advertised unknown transitives must carry the Partial bit (RFC 7606 §8).
        let pass = vec![PathAttribute::Unknown {
            flags: FLAG_OPTIONAL | FLAG_TRANSITIVE,
            type_code: 99,
            value: vec![7],
        }];
        let mut out = Vec::new();
        reflag_pass_through(&pass, &mut out);
        assert_eq!(out.len(), 1);
        match &out[0] {
            PathAttribute::Unknown { flags, .. } => {
                assert_ne!(flags & FLAG_PARTIAL, 0, "Partial bit must be set");
                assert_ne!(flags & FLAG_OPTIONAL, 0);
                assert_ne!(flags & FLAG_TRANSITIVE, 0);
            }
            _ => panic!("expected Unknown"),
        }
    }

    #[test]
    fn import_filter_rejects_passes_and_modifies() {
        use wren_filter::{Action, Filter, Match, Modify, PrefixList, PrefixPattern, Rule};
        let prefix: Prefix = "10.50.0.0/16".parse().unwrap();
        let path = learned_path(true, [10, 0, 0, 2]);

        // No filter: the path passes through untouched.
        let out = filter_path(None, prefix, &path).expect("no filter accepts");
        assert_eq!(out.local_pref, 100);
        assert!(out.communities.is_empty());

        // reject-all drops the route.
        assert!(filter_path(Some(&Filter::reject_all()), prefix, &path).is_none());

        // A rule that matches the prefix, sets the preference (→LOCAL_PREF) and tags a
        // community; the modifications are folded back into the path.
        let filter = Filter {
            rules: vec![Rule {
                matcher: Match::prefix(PrefixList(vec![PrefixPattern::orlonger(
                    "10.50.0.0/16".parse().unwrap(),
                )])),
                modify: Modify {
                    set_preference: Some(250),
                    add_communities: vec![0xFFFF_FF01],
                    ..Modify::default()
                },
                action: Action::Accept,
            }],
            default: Action::Reject,
        };
        let out = filter_path(Some(&filter), prefix, &path).expect("rule accepts");
        assert_eq!(out.local_pref, 250);
        assert_eq!(out.communities, vec![0xFFFF_FF01]);

        // A prefix the rule does not match falls to the default (reject).
        let other: Prefix = "192.168.0.0/24".parse().unwrap();
        assert!(filter_path(Some(&filter), other, &path).is_none());
    }

    #[test]
    fn export_filter_on_originated_routes() {
        use wren_filter::{Action, Filter, Match, Modify, PrefixList, PrefixPattern, Rule};
        let origin = |net: &str| OriginRoute {
            prefix: net.parse().unwrap(),
            communities: vec![],
            large_communities: vec![],
            ext_communities: vec![],
            atomic_aggregate: false,
        };

        // No filter: pass-through.
        let r = origin("10.50.1.0/24");
        assert_eq!(filter_origin(None, &r), Some(r.clone()));

        // A filter that rejects one prefix and tags another with a community.
        let filter = Filter {
            rules: vec![
                Rule {
                    matcher: Match::prefix(PrefixList(vec![PrefixPattern::exact(
                        "10.50.2.0/24".parse().unwrap(),
                    )])),
                    modify: Modify::default(),
                    action: Action::Reject,
                },
                Rule {
                    matcher: Match::prefix(PrefixList(vec![PrefixPattern::exact(
                        "10.50.1.0/24".parse().unwrap(),
                    )])),
                    modify: Modify {
                        add_communities: vec![0x0001_0002],
                        ..Modify::default()
                    },
                    action: Action::Accept,
                },
            ],
            default: Action::Reject,
        };
        assert!(filter_origin(Some(&filter), &origin("10.50.2.0/24")).is_none());
        let tagged = filter_origin(Some(&filter), &origin("10.50.1.0/24")).expect("accepted");
        assert_eq!(tagged.communities, vec![0x0001_0002]);
        // A prefix neither rule matches falls to the default (reject).
        assert!(filter_origin(Some(&filter), &origin("10.99.0.0/24")).is_none());
    }

    #[test]
    fn collision_keeps_the_higher_identifier_connection() {
        // We have the lower id -> keep the inbound (peer-initiated) connection.
        assert!(collision_keeps_inbound(
            id([10, 0, 0, 1]),
            id([10, 0, 0, 2])
        ));
        // We have the higher id -> keep our own outbound connection.
        assert!(!collision_keeps_inbound(
            id([10, 0, 0, 2]),
            id([10, 0, 0, 1])
        ));
        // Equal ids (a misconfiguration) -> keep the outbound.
        assert!(!collision_keeps_inbound(
            id([10, 0, 0, 1]),
            id([10, 0, 0, 1])
        ));
    }

    #[test]
    fn a_graceful_restart_helper_retains_every_listed_family() {
        // Found against FRR and BIRD (scripts/interop). wren helped a peer only if its
        // OPEN marked IPv4 unicast forwarding as preserved: an IPv6-only session was
        // never helped, and BIRD — which clears F except in the OPEN after a restart,
        // as RFC 4724 allows — was never helped at all. §4.2 retains every family
        // listed in the capability; the F flag is judged on the next OPEN.
        let v4: Prefix = "10.22.0.1/32".parse().unwrap();
        let v6: Prefix = "2001:db8:22::1/128".parse().unwrap();
        let bird = PeerGr {
            restart_time: 120,
            ipv4: Some(false),
            ipv6: None,
            vpnv4: None,
        };
        let (keep, drop) = gr_retention(Some(&bird), vec![v4, v6]);
        assert_eq!(keep, HashSet::from([v4]));
        assert_eq!(drop, vec![v6]);
        let v6_only = PeerGr {
            restart_time: 120,
            ipv4: None,
            ipv6: Some(true),
            vpnv4: None,
        };
        let (keep, _) = gr_retention(Some(&v6_only), vec![v6]);
        assert_eq!(keep, HashSet::from([v6]));
        // No GR capability: nothing retained.
        let (keep, drop) = gr_retention(None, vec![v4, v6]);
        assert!(keep.is_empty());
        assert_eq!(drop.len(), 2);
    }

    #[test]
    fn stale_routes_go_when_the_restarted_peer_did_not_preserve_forwarding() {
        let v4: Prefix = "10.22.0.1/32".parse().unwrap();
        let v6: Prefix = "2001:db8:22::1/128".parse().unwrap();
        // The restarted OPEN: IPv4 preserved, IPv6 listed with F clear.
        let back = PeerGr {
            restart_time: 120,
            ipv4: Some(true),
            ipv6: Some(false),
            vpnv4: None,
        };
        let mut stale = HashSet::from([v4, v6]);
        assert_eq!(gr_unpreserved(Some(&back), &mut stale), vec![v6]);
        assert_eq!(stale, HashSet::from([v4]));
        // Back without a GR capability at all: everything stale goes now.
        let mut stale = HashSet::from([v4, v6]);
        assert_eq!(gr_unpreserved(None, &mut stale).len(), 2);
        assert!(stale.is_empty());
    }

    #[test]
    fn peer_gr_reads_the_families_and_their_forwarding_flags() {
        let mut open = Open::new(VERSION, 65002, 90, Ipv4Addr::new(10, 0, 0, 2));
        open.capabilities
            .retain(|c| !matches!(c, Capability::GracefulRestart { .. }));
        assert_eq!(PeerGr::from_open(&open), None);
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            restart_time: 120,
            families: vec![(AFI_IPV4, SAFI_UNICAST, false)],
        });
        let gr = PeerGr::from_open(&open).unwrap();
        assert_eq!(
            (gr.restart_time, gr.ipv4, gr.ipv6),
            (120, Some(false), None)
        );
        assert!(gr.lists_any());
    }

    #[test]
    fn vpnv4_listed_in_graceful_restart_is_helped_and_finalised_by_its_own_marker() {
        // A PE lists VPN-IPv4 in its GR capability: its VPN routes are retained like
        // unicast ones, and each family is finalised by its own End-of-RIB — a
        // unicast marker does not flush VPN routes the peer has yet to re-send.
        let mut open = Open::new(VERSION, 65002, 90, Ipv4Addr::new(10, 0, 0, 2));
        open.capabilities
            .retain(|c| !matches!(c, Capability::GracefulRestart { .. }));
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            restart_time: 120,
            families: vec![(AFI_IPV4, SAFI_MPLS_VPN, true)],
        });
        let gr = PeerGr::from_open(&open).unwrap();
        assert_eq!((gr.ipv4, gr.ipv6, gr.vpnv4), (None, None, Some(true)));
        assert!(gr.lists_any());

        let v4: Prefix = "10.22.0.1/32".parse().unwrap();
        let v6: Prefix = "2001:db8:22::1/128".parse().unwrap();
        let key = VpnKey {
            rd: Rd::from_ip(Ipv4Addr::new(10, 0, 0, 2), 1),
            prefix: "10.99.0.0/24".parse().unwrap(),
        };
        let mut s = StalePeer {
            prefixes: HashSet::from([v4, v6]),
            vpn: BTreeSet::from([key]),
            deadline: Instant::now(),
        };
        assert_eq!(s.take_family(AFI_IPV4, SAFI_UNICAST), (vec![v4], vec![]));
        assert_eq!(s.vpn.len(), 1, "VPN routes wait for their own marker");
        assert_eq!(s.take_family(AFI_IPV4, SAFI_MPLS_VPN), (vec![], vec![key]));
        assert!(!s.is_empty());
        assert_eq!(s.take_family(AFI_IPV6, SAFI_UNICAST), (vec![v6], vec![]));
        assert!(s.is_empty());
    }

    #[test]
    fn a_prefix_announced_with_an_ipv6_next_hop_counts_as_announced() {
        // An unnumbered session carries its IPv4 routes in MP_REACH_NLRI (RFC 8950).
        // Missing them here left every one of them stale after a graceful restart, and
        // the End-of-RIB marker then flushed routes the peer had just sent again.
        let v4: Prefix = "10.22.0.0/24".parse().unwrap();
        let v4_over_v6: Prefix = "10.91.0.0/16".parse().unwrap();
        let v6: Prefix = "2001:db8:22::/48".parse().unwrap();
        let next_hop = "fe80::2".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        let mp_reach = |afi, prefix| PathAttribute::MpReachNlri {
            afi,
            safi: SAFI_UNICAST,
            next_hop: next_hop.clone(),
            nlri: vec![prefix],
            path_ids: vec![],
        };
        let announced = |nlri, attributes| {
            let update = Update {
                attributes,
                nlri,
                ..Default::default()
            };
            reachable_unicast(&update).copied().collect::<Vec<_>>()
        };
        assert_eq!(announced(vec![v4], vec![]), [v4]);
        assert_eq!(
            announced(vec![], vec![mp_reach(AFI_IPV4, v4_over_v6)]),
            [v4_over_v6]
        );
        assert_eq!(announced(vec![v4], vec![mp_reach(AFI_IPV6, v6)]), [v4, v6]);
    }

    #[test]
    fn evpn_listed_in_graceful_restart_is_not_retained() {
        // wren helps only the unicast and VPN-IPv4 families. EVPN routes of every type
        // (MAC/IP, IMET, IP prefix and the multihoming A-D and ES routes) are withdrawn
        // when the session drops, whatever the peer lists, so a remote leaf runs mass
        // withdrawal at once instead of keeping a gone PE in its alias sets.
        let mut open = Open::new(VERSION, 65002, 90, Ipv4Addr::new(10, 0, 0, 2));
        open.capabilities
            .retain(|c| !matches!(c, Capability::GracefulRestart { .. }));
        open.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            restart_time: 120,
            families: vec![(AFI_L2VPN, SAFI_EVPN, true)],
        });
        let gr = PeerGr::from_open(&open).unwrap();
        assert_eq!((gr.ipv4, gr.ipv6, gr.vpnv4), (None, None, None));
        assert!(!gr.lists_any(), "an EVPN-only GR capability helps nothing");
    }

    #[test]
    fn a_connector_does_not_dial_a_peer_that_is_already_established() {
        // Found against FRR (scripts/interop): FRR dialled first, its connection became
        // the session, and our connector went on dialling every CONNECT_RETRY. FRR takes
        // a new connection from an Established peer as that peer having restarted, so it
        // dropped the working session every five seconds.
        let local = test_local();
        let p = ip([10, 0, 0, 2]);
        assert!(may_dial(&local, p));
        local.established.insert(p);
        assert!(!may_dial(&local, p));
        // A live reload rebuilds `Local`; connectors holding either one see the same set.
        let reloaded = local_with_peers(&local, HashMap::new(), HashMap::new());
        assert!(!may_dial(&reloaded, p));
        assert!(may_dial(&reloaded, ip([10, 0, 0, 3])));
        reloaded.established.remove(p);
        assert!(may_dial(&local, p));
    }

    #[test]
    fn prepend_as_grows_or_starts_a_sequence() {
        // Grows an existing leading sequence.
        let mut p = vec![AsPathSegment::Sequence(vec![65001, 65002])];
        prepend_as(&mut p, 65000);
        assert_eq!(p, vec![AsPathSegment::Sequence(vec![65000, 65001, 65002])]);

        // Empty path → a fresh sequence.
        let mut p = vec![];
        prepend_as(&mut p, 65000);
        assert_eq!(p, vec![AsPathSegment::Sequence(vec![65000])]);

        // Leading set → a new sequence is inserted in front of it.
        let mut p = vec![AsPathSegment::Set(vec![10, 11])];
        prepend_as(&mut p, 65000);
        assert_eq!(
            p,
            vec![
                AsPathSegment::Sequence(vec![65000]),
                AsPathSegment::Set(vec![10, 11])
            ]
        );
    }

    #[test]
    fn propagation_never_echoes_to_the_origin_peer() {
        let path = learned_path(true, [10, 0, 0, 1]);
        // To the very peer it came from: suppressed.
        assert!(!should_propagate(
            &path,
            PeerType::Ebgp,
            false,
            ip([10, 0, 0, 1])
        ));
        // To a different eBGP peer: propagated.
        assert!(should_propagate(
            &path,
            PeerType::Ebgp,
            false,
            ip([10, 0, 0, 2])
        ));
    }

    #[test]
    fn propagation_applies_ibgp_split_horizon() {
        // A route learned from a non-client iBGP peer is not passed to another
        // non-client iBGP peer …
        let ibgp = learned_path(false, [10, 0, 0, 1]);
        assert!(!should_propagate(
            &ibgp,
            PeerType::Ibgp,
            false,
            ip([10, 0, 0, 2])
        ));
        // … but is passed on to an eBGP peer.
        assert!(should_propagate(
            &ibgp,
            PeerType::Ebgp,
            false,
            ip([10, 0, 0, 2])
        ));
        // A route learned from eBGP goes to both iBGP and eBGP peers.
        let ebgp = learned_path(true, [10, 0, 0, 1]);
        assert!(should_propagate(
            &ebgp,
            PeerType::Ibgp,
            false,
            ip([10, 0, 0, 2])
        ));
        assert!(should_propagate(
            &ebgp,
            PeerType::Ebgp,
            false,
            ip([10, 0, 0, 2])
        ));
    }

    #[test]
    fn confederation_relaxes_the_split_horizon_for_confed_peers() {
        // An iBGP-learned route crosses into another Member-AS (confed-eBGP), like
        // it would to a true eBGP peer — the iBGP split horizon does not apply.
        let ibgp = learned_path(false, [10, 0, 0, 1]);
        assert!(should_propagate(
            &ibgp,
            PeerType::Confed,
            false,
            ip([10, 0, 0, 2])
        ));

        // A confed-learned route (interior for the decision) still propagates freely
        // to iBGP, other confed and eBGP peers.
        let mut confed = learned_path(false, [10, 0, 0, 1]);
        confed.from_confed = true;
        assert!(should_propagate(
            &confed,
            PeerType::Ibgp,
            false,
            ip([10, 0, 0, 2])
        ));
        assert!(should_propagate(
            &confed,
            PeerType::Confed,
            false,
            ip([10, 0, 0, 3])
        ));
        assert!(should_propagate(
            &confed,
            PeerType::Ebgp,
            false,
            ip([10, 0, 0, 4])
        ));
    }

    #[test]
    fn route_reflection_relaxes_the_split_horizon_for_clients() {
        // A route learned from a non-client iBGP peer IS reflected to a client.
        let from_nonclient = learned_path(false, [10, 0, 0, 1]);
        assert!(should_propagate(
            &from_nonclient,
            PeerType::Ibgp,
            true,
            ip([10, 0, 0, 2])
        ));

        // A route learned from a client is reflected to every iBGP peer (client or
        // not) and to eBGP peers.
        let mut from_client = learned_path(false, [10, 0, 0, 1]);
        from_client.from_client = true;
        assert!(should_propagate(
            &from_client,
            PeerType::Ibgp,
            false,
            ip([10, 0, 0, 2])
        )); // non-client iBGP
        assert!(should_propagate(
            &from_client,
            PeerType::Ibgp,
            true,
            ip([10, 0, 0, 3])
        )); // client
        assert!(should_propagate(
            &from_client,
            PeerType::Ebgp,
            false,
            ip([10, 0, 0, 4])
        )); // eBGP
    }

    #[test]
    fn reflection_loop_check_drops_own_originator_or_cluster() {
        let upd = |attrs: Vec<PathAttribute>| Update {
            withdrawn: vec![],
            attributes: attrs,
            nlri: vec![],
            ..Default::default()
        };
        let rid = id([10, 0, 0, 1]);
        let cid = id([1, 1, 1, 1]);
        // Our own ORIGINATOR_ID → loop.
        assert!(is_reflection_loop(
            &upd(vec![PathAttribute::OriginatorId(rid)]),
            rid,
            cid
        ));
        // Our CLUSTER_ID in the CLUSTER_LIST → loop.
        assert!(is_reflection_loop(
            &upd(vec![PathAttribute::ClusterList(vec![
                id([9, 9, 9, 9]),
                cid
            ])]),
            rid,
            cid
        ));
        // Neither → fine.
        assert!(!is_reflection_loop(
            &upd(vec![PathAttribute::OriginatorId(id([7, 7, 7, 7]))]),
            rid,
            cid
        ));
    }

    #[test]
    fn propagation_honours_no_advertise() {
        let mut path = learned_path(true, [10, 0, 0, 1]);
        path.communities = vec![NO_ADVERTISE];
        assert!(!should_propagate(
            &path,
            PeerType::Ebgp,
            false,
            ip([10, 0, 0, 2])
        ));
    }

    #[test]
    fn no_advertise_blocks_every_peer() {
        assert!(!should_advertise(&[NO_ADVERTISE], PeerType::Ebgp));
        assert!(!should_advertise(&[NO_ADVERTISE], PeerType::Confed));
        assert!(!should_advertise(&[NO_ADVERTISE], PeerType::Ibgp));
    }

    #[test]
    fn no_export_keeps_a_route_inside_the_confederation() {
        use wren_bgp::community::NO_EXPORT_SUBCONFED;
        // NO_EXPORT blocks a true eBGP peer but still crosses confederation
        // (confed-eBGP) and iBGP boundaries (RFC 1997 + RFC 5065).
        assert!(!should_advertise(&[NO_EXPORT], PeerType::Ebgp));
        assert!(should_advertise(&[NO_EXPORT], PeerType::Confed));
        assert!(should_advertise(&[NO_EXPORT], PeerType::Ibgp));
        // NO_EXPORT_SUBCONFED ("local-AS") keeps it within the Member-AS: confed and
        // eBGP both blocked, iBGP still sent.
        assert!(!should_advertise(&[NO_EXPORT_SUBCONFED], PeerType::Ebgp));
        assert!(!should_advertise(&[NO_EXPORT_SUBCONFED], PeerType::Confed));
        assert!(should_advertise(&[NO_EXPORT_SUBCONFED], PeerType::Ibgp));
    }

    #[test]
    fn ordinary_or_absent_communities_advertise_freely() {
        assert!(should_advertise(&[], PeerType::Ebgp));
        assert!(should_advertise(&[0xFDE9_0064], PeerType::Ebgp)); // 65001:100
    }

    #[test]
    fn only_a_directly_connected_ebgp_peer_depends_on_its_link() {
        assert!(one_hop_away(PeerType::Ebgp, None, None));
        assert!(one_hop_away(PeerType::Ebgp, None, Some(1)));
        assert!(!one_hop_away(PeerType::Ebgp, Some(2), None));
        assert!(!one_hop_away(PeerType::Ebgp, None, Some(3)));
        // Between loopbacks, as a rule.
        assert!(!one_hop_away(PeerType::Ibgp, None, None));
        assert!(!one_hop_away(PeerType::Confed, None, None));
    }

    #[test]
    fn classify_distinguishes_ibgp_confed_and_ebgp() {
        // Same AS → iBGP; a configured member → confed-eBGP; anything else → eBGP.
        let members = [65002, 65003];
        assert_eq!(classify(65001, &members, 65001), PeerType::Ibgp);
        assert_eq!(classify(65001, &members, 65002), PeerType::Confed);
        assert_eq!(classify(65001, &members, 64500), PeerType::Ebgp);
        // With no members configured, any differing AS is a true external peer.
        assert_eq!(classify(65001, &[], 65002), PeerType::Ebgp);
    }

    #[test]
    fn as_path_loop_check_drops_a_route_that_has_been_through_us() {
        let upd = |attrs: Vec<PathAttribute>| Update {
            withdrawn: vec![],
            attributes: attrs,
            nlri: vec![],
            ..Default::default()
        };
        // A route we originated, handed back by a neighbour with its own AS in
        // front. Installing it points our traffic at the neighbour that will
        // send it straight back.
        let looped = upd(vec![PathAttribute::AsPath(vec![AsPathSegment::Sequence(
            vec![65005, 65047],
        )])]);
        assert!(is_as_path_loop(&looped, 65047));
        // An AS_SET counts too: it is still a record of where the route has been.
        let in_set = upd(vec![PathAttribute::AsPath(vec![
            AsPathSegment::Sequence(vec![65005]),
            AsPathSegment::Set(vec![64500, 65047]),
        ])]);
        assert!(is_as_path_loop(&in_set, 65047));
        // Somebody else's AS is not our loop.
        let clean = upd(vec![PathAttribute::AsPath(vec![AsPathSegment::Sequence(
            vec![65005, 64500],
        )])]);
        assert!(!is_as_path_loop(&clean, 65047));
        // A Member-AS inside a confederation segment is the confederation
        // check's business, not this one — judging it here would drop every
        // route inside a confederation.
        let confed = upd(vec![PathAttribute::AsPath(vec![
            AsPathSegment::ConfedSequence(vec![65047]),
        ])]);
        assert!(!is_as_path_loop(&confed, 65047));
    }

    #[test]
    fn confed_loop_check_drops_our_member_as() {
        let upd = |attrs: Vec<PathAttribute>| Update {
            withdrawn: vec![],
            attributes: attrs,
            nlri: vec![],
            ..Default::default()
        };
        // Our Member-AS inside an AS_CONFED_SEQUENCE → a confederation loop.
        let looped = upd(vec![PathAttribute::AsPath(vec![
            AsPathSegment::ConfedSequence(vec![65002, 65001]),
            AsPathSegment::Sequence(vec![64500]),
        ])]);
        assert!(is_confed_loop(&looped, 65001));
        // Our AS only in the *regular* sequence is not a confed loop (it is the
        // ordinary AS-path loop case, handled separately).
        let clean = upd(vec![PathAttribute::AsPath(vec![
            AsPathSegment::ConfedSequence(vec![65002]),
            AsPathSegment::Sequence(vec![65001]),
        ])]);
        assert!(!is_confed_loop(&clean, 65001));
    }

    #[test]
    fn prepend_confed_and_strip_confed_segments_round_trip() {
        // prepend_confed grows a leading AS_CONFED_SEQUENCE …
        let mut segs = vec![AsPathSegment::ConfedSequence(vec![65002])];
        prepend_confed(&mut segs, 65001);
        assert_eq!(
            segs,
            vec![AsPathSegment::ConfedSequence(vec![65001, 65002])]
        );
        // … or starts one in front of a regular sequence.
        let mut segs = vec![AsPathSegment::Sequence(vec![64500])];
        prepend_confed(&mut segs, 65001);
        assert_eq!(
            segs,
            vec![
                AsPathSegment::ConfedSequence(vec![65001]),
                AsPathSegment::Sequence(vec![64500]),
            ]
        );
        // strip_confed_segments removes every confederation segment, keeping the
        // real-AS sequence — the egress-to-true-eBGP transform.
        let mut segs = vec![
            AsPathSegment::ConfedSequence(vec![65001, 65002]),
            AsPathSegment::ConfedSet(vec![65003]),
            AsPathSegment::Sequence(vec![64500]),
        ];
        strip_confed_segments(&mut segs);
        assert_eq!(segs, vec![AsPathSegment::Sequence(vec![64500])]);
    }

    fn static_route(prefix: &str) -> wren_core::Route {
        wren_core::Route::new(prefix.parse().unwrap(), Protocol::Static, vec![], 0)
    }

    #[tokio::test]
    async fn redistribution_adds_then_withdraws_a_prefix() {
        let mut originated: BTreeMap<Prefix, OriginEntry> = BTreeMap::new();
        let (tx, mut rx) = mpsc::channel::<SessionCmd>(16);
        let mut sessions = HashMap::new();
        sessions.insert(ip([10, 0, 0, 2]), tx);
        let teardown = PendingTeardown::default();
        let p: Prefix = "10.5.0.0/16".parse().unwrap();
        let mut advertised: BTreeMap<Prefix, OriginRoute> = BTreeMap::new();

        apply_redistribution(
            Redistribution::Announce(static_route("10.5.0.0/16")),
            &mut originated,
            &[],
            &mut advertised,
            &sessions,
            &teardown,
        )
        .await;
        assert!(originated.contains_key(&p));
        match rx.try_recv().unwrap() {
            SessionCmd::Advertise(routes) => assert_eq!(routes[0].prefix, p),
            _ => panic!("expected advertise"),
        }

        // Re-announcing the same prefix is idempotent: no second advertise.
        apply_redistribution(
            Redistribution::Announce(static_route("10.5.0.0/16")),
            &mut originated,
            &[],
            &mut advertised,
            &sessions,
            &teardown,
        )
        .await;
        assert!(rx.try_recv().is_err());

        apply_redistribution(
            Redistribution::Withdraw(p),
            &mut originated,
            &[],
            &mut advertised,
            &sessions,
            &teardown,
        )
        .await;
        assert!(!originated.contains_key(&p));
        assert!(matches!(rx.try_recv().unwrap(), SessionCmd::Withdraw(_)));
    }

    #[tokio::test]
    async fn a_full_peer_queue_triggers_teardown_instead_of_blocking() {
        // Backpressure guard: a peer whose command queue is full is genuinely stuck
        // (`CMD_QUEUE` messages behind). Route fan-out must never await it — that would
        // stall distribution to every other peer — so `fanout` records it in the
        // pending-teardown set for the central loop to evict and resync.
        let mut originated: BTreeMap<Prefix, OriginEntry> = BTreeMap::new();
        // A capacity-1 channel we then fill, so the fan-out's `try_send` cannot enqueue.
        // `_rx` is bound (not `_`) so the receiver stays alive and the send fails with
        // Full, not Closed — the stuck-peer case, not a gone-peer one.
        let (tx, _rx) = mpsc::channel::<SessionCmd>(1);
        tx.try_send(SessionCmd::Withdraw(vec![])).unwrap(); // occupy the single slot
        let stuck = ip([10, 0, 0, 9]);
        let mut sessions = HashMap::new();
        sessions.insert(stuck, tx);
        let teardown = PendingTeardown::default();
        let mut advertised: BTreeMap<Prefix, OriginRoute> = BTreeMap::new();

        // The new advertisement fans out to the stuck peer; the send fails and the peer
        // is scheduled for teardown rather than blocking the central task.
        apply_redistribution(
            Redistribution::Announce(static_route("10.9.0.0/16")),
            &mut originated,
            &[],
            &mut advertised,
            &sessions,
            &teardown,
        )
        .await;
        assert_eq!(teardown.take(), vec![(stuck, Missed::QueueFull)]);
    }

    #[tokio::test]
    async fn a_saturated_teardown_path_still_evicts_every_overflowing_peer_once() {
        // Issue #31: one stuck peer misses many route commands in a burst, then a
        // second peer overflows too. Both must be torn down — each exactly once — and
        // a healthy peer keeps receiving every update.
        let (slow_tx, _slow_rx) = mpsc::channel::<SessionCmd>(1);
        slow_tx.try_send(SessionCmd::Withdraw(vec![])).unwrap();
        let (late_tx, _late_rx) = mpsc::channel::<SessionCmd>(1);
        late_tx.try_send(SessionCmd::Withdraw(vec![])).unwrap();
        let (ok_tx, mut ok_rx) = mpsc::channel::<SessionCmd>(4 * CMD_QUEUE);
        let (slow, late, ok) = (ip([10, 0, 0, 7]), ip([10, 0, 0, 8]), ip([10, 0, 0, 2]));
        let teardown = PendingTeardown::default();

        for _ in 0..2 * CMD_QUEUE {
            fanout(&slow_tx, slow, SessionCmd::Withdraw(vec![]), &teardown);
            fanout(&ok_tx, ok, SessionCmd::Withdraw(vec![]), &teardown);
        }
        fanout(&late_tx, late, SessionCmd::Withdraw(vec![]), &teardown);

        assert_eq!(
            teardown.take(),
            vec![(slow, Missed::QueueFull), (late, Missed::QueueFull)]
        );
        assert!(teardown.take().is_empty(), "each peer is evicted once");
        let mut delivered = 0;
        while ok_rx.try_recv().is_ok() {
            delivered += 1;
        }
        assert_eq!(delivered, 2 * CMD_QUEUE);
    }

    #[test]
    fn a_session_that_ended_is_not_mistaken_for_a_full_queue() {
        // The peer closed and the session task is gone, but its Down is still queued
        // behind other events: the operator must not read "queue full" for that.
        let (tx, rx) = mpsc::channel::<SessionCmd>(CMD_QUEUE);
        drop(rx);
        let gone = ip([10, 0, 0, 7]);
        let teardown = PendingTeardown::default();
        assert!(!fanout(&tx, gone, SessionCmd::Withdraw(vec![]), &teardown));
        assert_eq!(teardown.take(), vec![(gone, Missed::SessionEnded)]);
    }

    #[test]
    fn a_closed_queue_honours_a_final_cease_and_otherwise_evicts() {
        // Route commands queued before the central task let go are moot; a terminal
        // command among them is what it meant to say last.
        let (tx, mut rx) = mpsc::channel::<SessionCmd>(8);
        tx.try_send(SessionCmd::Withdraw(vec![])).unwrap();
        tx.try_send(SessionCmd::CeaseDeconfigured).unwrap();
        drop(tx);
        let first = rx.try_recv().unwrap();
        assert!(matches!(
            closed_queue_step(first, &mut rx),
            Step::Cmd(SessionCmd::CeaseDeconfigured)
        ));

        let (tx, mut rx) = mpsc::channel::<SessionCmd>(8);
        tx.try_send(SessionCmd::Withdraw(vec![])).unwrap();
        tx.try_send(SessionCmd::SendEndOfRib).unwrap();
        drop(tx);
        let first = rx.try_recv().unwrap();
        assert!(matches!(closed_queue_step(first, &mut rx), Step::Evicted));
    }

    /// The facts a test session needs: AS 65001, router id 192.0.2.1, hold time 3.
    fn test_local() -> Local {
        Local {
            local_as: 65001,
            router_id: Ipv4Addr::new(192, 0, 2, 1),
            hold_time: 3,
            next_hop6: None,
            cluster_id: Ipv4Addr::new(192, 0, 2, 1),
            confed_id: None,
            peers: HashMap::new(),
            exports: HashMap::new(),
            vrf_device: None,
            established: Arc::default(),
        }
    }

    /// An iBGP neighbour on `addr` with no policy requirement.
    fn test_peer(addr: IpAddr) -> PeerInfo {
        PeerInfo {
            addr,
            remote_as: 65001,
            rr_client: false,
            peer_type: PeerType::Ibgp,
            ttl_security: None,
            require_policy: false,
            add_path: false,
            ext_nexthop: false,
            evpn: false,
            flowspec: false,
            srpolicy: false,
            link_state: false,
            vpnv4: false,
            role: None,
            local_as: None,
            update_source: None,
            ebgp_multihop: None,
            hold_time: None,
        }
    }

    /// The test peer's read half.
    type PeerReader = MessageReader<tokio::net::tcp::OwnedReadHalf>;

    /// Write one BGP message from the test peer's side of the connection.
    async fn peer_send(wr: &mut OwnedWriteHalf, msg: &Message) {
        wr.write_all(&msg.encode(true, AddPath::ipv4(false)))
            .await
            .unwrap();
    }

    /// Run `drive_session` against a loopback peer the test plays, through OPEN and
    /// KEEPALIVE to Established. The peer then keeps sending a KEEPALIVE every second,
    /// so the session's 3 s hold timer never expires on its own. Returns the peer's
    /// read half, the session's event channel, its command Sender and connection id.
    async fn established_session() -> (
        PeerReader,
        mpsc::Receiver<PeerMsg>,
        mpsc::Sender<SessionCmd>,
        u64,
    ) {
        let (rd, rx, cmd_tx, conn_id, _) = established_session_with(
            test_local(),
            test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            test_peer_open(vec![]),
        )
        .await;
        (rd, rx, cmd_tx, conn_id)
    }

    /// The test peer's OPEN (AS 65001, hold time 3, id 192.0.2.2) with `caps` added
    /// to what [`Open::new`] advertises.
    fn test_peer_open(caps: Vec<Capability>) -> Open {
        let mut open = Open::new(VERSION, 65001, 3, Ipv4Addr::new(192, 0, 2, 2));
        open.capabilities.extend(caps);
        open
    }

    /// [`established_session`] for the speaker `local` and its view `peer` of the
    /// test peer, which answers with `peer_open`; also returns the OPEN our side sent.
    async fn established_session_with(
        local: Local,
        peer: PeerInfo,
        peer_open: Open,
    ) -> (
        PeerReader,
        mpsc::Receiver<PeerMsg>,
        mpsc::Sender<SessionCmd>,
        u64,
        Open,
    ) {
        let (rd, mut wr, rx, cmd_tx, conn_id, our_open) =
            quiet_established_session(local, peer, peer_open).await;
        tokio::spawn(async move {
            loop {
                sleep(Duration::from_secs(1)).await;
                let ka = Message::Keepalive.encode(true, AddPath::ipv4(false));
                if wr.write_all(&ka).await.is_err() {
                    return;
                }
            }
        });
        (rd, rx, cmd_tx, conn_id, our_open)
    }

    /// [`established_session_with`] a test peer that sends nothing on its own: also
    /// returns its write half. The session's hold timer runs out after 3 s of silence.
    async fn quiet_established_session(
        local: Local,
        peer: PeerInfo,
        peer_open: Open,
    ) -> (
        PeerReader,
        OwnedWriteHalf,
        mpsc::Receiver<PeerMsg>,
        mpsc::Sender<SessionCmd>,
        u64,
        Open,
    ) {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        // Small socket buffers (the accepted socket inherits the listener's), so a peer
        // that stops reading backs our writes up after a few kilobytes, not megabytes.
        let small = |fd, name| setsockopt_i32(fd, libc::SOL_SOCKET, name, 4096).unwrap();
        small(listener.as_raw_fd(), libc::SO_RCVBUF);
        let ours = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        small(ours.as_raw_fd(), libc::SO_SNDBUF);
        let (theirs, _) = listener.accept().await.unwrap();
        let (tx, mut rx) = mpsc::channel::<PeerMsg>(PEER_QUEUE);
        tokio::spawn(async move {
            let _ = drive_session(ours, peer, &local, &tx, false).await;
        });
        let (rd, mut wr) = theirs.into_split();
        let mut rd = MessageReader::new(rd);
        let Message::Open(our_open) = rd.next(true, AddPath::ipv4(false)).await.unwrap() else {
            panic!("expected our OPEN first");
        };
        peer_send(&mut wr, &Message::Open(peer_open)).await;
        peer_send(&mut wr, &Message::Keepalive).await;
        let deadline = Duration::from_secs(5);
        let Some(PeerMsg::Established {
            cmd_tx, conn_id, ..
        }) = timeout(deadline, rx.recv()).await.unwrap()
        else {
            panic!("expected Established");
        };
        (rd, wr, rx, cmd_tx, conn_id, our_open)
    }

    #[tokio::test]
    async fn a_command_in_the_middle_of_a_received_message_costs_no_bytes() {
        // While a large UPDATE is still arriving, the central task keeps handing the
        // session commands. Each one used to drop the part already read, so the rest
        // of the message was taken for a header and the session reset itself.
        let (_rd, mut wr, mut rx, cmd_tx, _, _) = quiet_established_session(
            test_local(),
            test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            test_peer_open(vec![]),
        )
        .await;
        for k in 0..20u8 {
            let withdrawn = vec![Prefix::new(ip([10, k, 0, 0]), 16).unwrap()];
            let update = Message::Update(Update {
                withdrawn: withdrawn.clone(),
                ..Default::default()
            });
            let wire = update.encode(true, AddPath::ipv4(false));
            for part in wire.chunks(10) {
                wr.write_all(part).await.unwrap();
                sleep(Duration::from_millis(2)).await;
                cmd_tx.try_send(SessionCmd::Withdraw(vec![])).unwrap();
                sleep(Duration::from_millis(2)).await;
            }
            match timeout(Duration::from_secs(2), rx.recv()).await.unwrap() {
                Some(PeerMsg::Update { update, .. }) => assert_eq!(update.withdrawn, withdrawn),
                Some(PeerMsg::Down { .. }) => panic!("the session reset itself"),
                _ => panic!("expected the UPDATE"),
            }
        }
    }

    /// The next UPDATE the session sends (skipping KEEPALIVEs), or the first other
    /// non-KEEPALIVE message as `Err`.
    async fn next_update(rd: &mut PeerReader) -> std::result::Result<Update, Box<Message>> {
        loop {
            let msg = timeout(Duration::from_secs(5), rd.next(true, AddPath::ipv4(false)))
                .await
                .expect("a message arrives")
                .unwrap();
            match msg {
                Message::Keepalive => continue,
                Message::Update(u) => return Ok(u),
                other => return Err(Box::new(other)),
            }
        }
    }

    fn vpn_advert() -> VpnAdvert {
        VpnAdvert {
            nlri: VpnNlri {
                rd: wren_core::RouteDistinguisher::parse("65001:1")
                    .unwrap()
                    .into(),
                prefix: "10.1.0.0/24".parse().unwrap(),
                label: 16,
            },
            communities: vec![],
            large_communities: vec![],
            ext_communities: vec![wren_bgp::ext_community::parse_route_target("65000:100").unwrap()],
        }
    }

    const VPNV4_CAP: Capability = Capability::Multiprotocol {
        afi: AFI_IPV4,
        safi: SAFI_MPLS_VPN,
    };

    #[tokio::test]
    async fn vpnv4_is_negotiated_and_exports_carry_rd_route_target_and_label() {
        let mut peer = test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
        peer.vpnv4 = true;
        let (mut rd, _rx, cmd_tx, _, our_open) =
            established_session_with(test_local(), peer, test_peer_open(vec![VPNV4_CAP])).await;
        // A VPNv4-activated neighbour is offered AFI 1 / SAFI 128 (RFC 4760).
        assert!(our_open.supports_multiprotocol(AFI_IPV4, SAFI_MPLS_VPN));

        let advert = vpn_advert();
        cmd_tx
            .send(SessionCmd::AdvertiseVpn(vec![advert.clone()]))
            .await
            .unwrap();
        let update = next_update(&mut rd).await.expect("an UPDATE");
        let reach = update
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachVpn { next_hop, nlri } => {
                    Some((next_hop.clone(), nlri.clone()))
                }
                _ => None,
            })
            .expect("an MP_REACH_NLRI for VPN-IPv4");
        // Next-hop-self in the VPN form: a zero RD, then our IPv4 address.
        assert_eq!(reach.0.len(), 12);
        assert_eq!(&reach.0[..8], &[0u8; 8]);
        assert_eq!(&reach.0[8..], &Ipv4Addr::LOCALHOST.octets());
        // The RD and label ride in the NLRI, the export Route Target alongside.
        assert_eq!(reach.1, vec![advert.nlri]);
        assert!(update.attributes.iter().any(|a| matches!(
            a,
            PathAttribute::ExtendedCommunities(c) if c == &advert.ext_communities
        )));

        cmd_tx
            .send(SessionCmd::WithdrawVpn(vec![advert.nlri]))
            .await
            .unwrap();
        let update = next_update(&mut rd).await.expect("an UPDATE");
        assert!(matches!(
            &update.attributes[..],
            [PathAttribute::MpUnreachVpn { withdrawn }] if withdrawn[0].key() == advert.nlri.key()
        ));

        // End-of-RIB goes out for VPN-IPv4 too, after the unicast families.
        cmd_tx.send(SessionCmd::SendEndOfRib).await.unwrap();
        let mut markers = Vec::new();
        while markers.last() != Some(&(AFI_IPV4, SAFI_MPLS_VPN)) {
            let update = next_update(&mut rd).await.unwrap();
            markers.push(update.end_of_rib().expect("only End-of-RIB markers"));
        }
        assert_eq!(markers[0], (AFI_IPV4, SAFI_UNICAST));
    }

    #[tokio::test]
    async fn vpn_routes_are_not_sent_unless_both_sides_negotiated_the_family() {
        // Configured here, but the peer's OPEN does not carry AFI 1 / SAFI 128.
        let mut peer = test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
        peer.vpnv4 = true;
        let (mut rd, _rx, cmd_tx, _, _) =
            established_session_with(test_local(), peer, test_peer_open(vec![])).await;
        cmd_tx
            .send(SessionCmd::AdvertiseVpn(vec![vpn_advert()]))
            .await
            .unwrap();
        cmd_tx.send(SessionCmd::SendEndOfRib).await.unwrap();
        cmd_tx.send(SessionCmd::SendRefresh).await.unwrap();
        // Everything up to the ROUTE-REFRESH: unicast End-of-RIB markers only —
        // neither the route nor a VPN-IPv4 marker.
        let mut markers = Vec::new();
        loop {
            match next_update(&mut rd).await {
                Ok(update) => markers.push(update.end_of_rib().expect("only End-of-RIB markers")),
                Err(m) if matches!(*m, Message::RouteRefresh { .. }) => break,
                Err(other) => panic!("unexpected {other:?}"),
            }
        }
        assert!(markers.contains(&(AFI_IPV4, SAFI_UNICAST)));
        assert!(!markers.contains(&(AFI_IPV4, SAFI_MPLS_VPN)));

        // Not configured here: the capability is not even offered.
        let (_, _, _, _, our_open) = established_session_with(
            test_local(),
            test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            test_peer_open(vec![VPNV4_CAP]),
        )
        .await;
        assert!(!our_open.supports_multiprotocol(AFI_IPV4, SAFI_MPLS_VPN));
    }

    #[test]
    fn vpn_updates_split_to_the_message_size() {
        let nlris: Vec<VpnNlri> = (0..1000u32)
            .map(|i| VpnNlri {
                rd: wren_core::RouteDistinguisher::parse("65001:1")
                    .unwrap()
                    .into(),
                prefix: Prefix::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (i << 8))), 24)
                    .unwrap(),
                label: 16,
            })
            .collect();
        let msgs = split_vpn_updates(&nlris, true, |chunk| Update {
            attributes: vec![
                PathAttribute::MpReachVpn {
                    next_hop: encode_vpn_next_hop(Ipv4Addr::LOCALHOST),
                    nlri: chunk,
                },
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(vec![]),
            ],
            ..Default::default()
        });
        assert!(msgs.len() > 1);
        let mut seen = 0;
        for m in &msgs {
            let wire = m.encode(true, AddPath::NONE);
            assert!(wire.len() <= MAX_MESSAGE_LEN, "{} octets", wire.len());
            let Message::Update(u) = Message::decode(&wire, true, AddPath::NONE).unwrap() else {
                panic!("not an UPDATE");
            };
            let PathAttribute::MpReachVpn { nlri, .. } = &u.attributes[0] else {
                panic!("not VPN");
            };
            seen += nlri.len();
        }
        assert_eq!(seen, nlris.len());
    }

    #[tokio::test]
    async fn a_vpnv4_only_peer_gets_vpn_routes_and_markers_but_no_ipv4_unicast() {
        // A VPNv4-only session (a PE that activated only AFI 1 / SAFI 128 for this
        // neighbour) names VPN-IPv4 and not IPv4 unicast in its OPEN: VPN-IPv4 is
        // gated by its own negotiation, IPv4 unicast by `mp_ipv4`, and neither one
        // by the other.
        let mut peer = test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
        peer.vpnv4 = true;
        let mut open = test_peer_open(vec![VPNV4_CAP]);
        open.capabilities.retain(
            |c| !matches!(c, Capability::Multiprotocol { safi, .. } if *safi == SAFI_UNICAST),
        );
        let (mut rd, _rx, cmd_tx, _, _) = established_session_with(test_local(), peer, open).await;
        let unicast = OriginRoute {
            prefix: "10.11.0.0/24".parse().unwrap(),
            communities: vec![],
            large_communities: vec![],
            ext_communities: vec![],
            atomic_aggregate: false,
        };
        cmd_tx
            .try_send(SessionCmd::Advertise(vec![unicast]))
            .unwrap();
        cmd_tx
            .try_send(SessionCmd::AdvertiseVpn(vec![vpn_advert()]))
            .unwrap();
        cmd_tx.try_send(SessionCmd::SendEndOfRib).unwrap();
        let mut saw_vpn_route = false;
        loop {
            let u = next_update(&mut rd).await.expect("only UPDATEs");
            assert!(u.nlri.is_empty(), "IPv4 unicast NLRI sent: {:?}", u.nlri);
            let eor = u.end_of_rib();
            assert_ne!(eor, Some((AFI_IPV4, SAFI_UNICAST)), "IPv4 End-of-RIB sent");
            assert_ne!(eor, Some((AFI_IPV6, SAFI_UNICAST)), "IPv6 End-of-RIB sent");
            if u.attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::MpReachVpn { .. }))
            {
                saw_vpn_route = true;
            }
            if eor == Some((AFI_IPV4, SAFI_MPLS_VPN)) {
                break;
            }
        }
        assert!(saw_vpn_route, "the VPN-IPv4 route is still advertised");
    }

    #[tokio::test]
    async fn an_ipv6_only_peer_is_sent_no_ipv4_unicast() {
        // Found against FRR (scripts/interop): on a session where the peer negotiated
        // IPv6 unicast only, wren sent IPv4 NLRI (with its router id as NEXT_HOP) and
        // an IPv4 End-of-RIB, which FRR logs as "UPDATE for non-enabled AFI/SAFI".
        let mut open = Open::new(VERSION, 65001, 3, Ipv4Addr::new(192, 0, 2, 2));
        open.capabilities.retain(|c| {
            !matches!(c, Capability::Multiprotocol { afi, safi }
                if *afi == AFI_IPV4 && *safi == SAFI_UNICAST)
        });
        // An IPv6 next-hop-self, so the IPv6 route has a next hop on this IPv4 session.
        let local = Local {
            next_hop6: Some("2001:db8::1".parse().unwrap()),
            ..test_local()
        };
        let peer = test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (mut rd, _rx, cmd_tx, _, _) = established_session_with(local, peer, open).await;
        let route = |p: &str| OriginRoute {
            prefix: p.parse().unwrap(),
            communities: vec![],
            large_communities: vec![],
            ext_communities: vec![],
            atomic_aggregate: false,
        };
        let routes = vec![route("10.11.0.0/24"), route("2001:db8:11::/48")];
        cmd_tx.try_send(SessionCmd::Advertise(routes)).unwrap();
        cmd_tx.try_send(SessionCmd::SendEndOfRib).unwrap();

        // Everything up to the IPv6 End-of-RIB — the last thing queued — is IPv6.
        let mut saw_v6_route = false;
        loop {
            let msg = timeout(Duration::from_secs(5), rd.next(true, AddPath::ipv4(false)))
                .await
                .expect("the session sends the queued UPDATEs")
                .unwrap();
            let Message::Update(u) = msg else { continue };
            assert!(u.nlri.is_empty(), "IPv4 NLRI sent: {:?}", u.nlri);
            assert!(
                u.end_of_rib() != Some((AFI_IPV4, SAFI_UNICAST)),
                "IPv4 End-of-RIB sent"
            );
            assert!(
                !u.attributes
                    .iter()
                    .any(|a| matches!(a, PathAttribute::NextHop(_))),
                "IPv4 NEXT_HOP sent"
            );
            if mp_reach_unicast(&u).next().is_some() {
                saw_v6_route = true;
            }
            if u.end_of_rib() == Some((AFI_IPV6, SAFI_UNICAST)) {
                break;
            }
        }
        assert!(saw_v6_route, "the IPv6 route is still advertised");
    }

    #[tokio::test]
    async fn an_evicted_session_resets_the_peer_and_reports_down() {
        // Issue #31: evicting a session is the central task dropping its command
        // Sender. The session must notice — it used to keep a Sender of its own, so
        // the channel never closed and an "evicted" peer stayed Established with a
        // stale Adj-RIB-Out — tell the peer with a Cease and report Down.
        let (mut rd, mut rx, cmd_tx, conn_id) = established_session().await;
        drop(cmd_tx);

        // Well inside the 3 s hold time, which the peer's KEEPALIVEs keep refreshing.
        let deadline = Duration::from_secs(2);
        let down = timeout(deadline, rx.recv())
            .await
            .expect("the session reports Down");
        assert!(matches!(down, Some(PeerMsg::Down { conn_id: c, .. }) if c == conn_id));
        loop {
            match rd.next(true, AddPath::ipv4(false)).await.unwrap() {
                Message::Notification(n) => {
                    assert_eq!((n.code, n.subcode), (CODE_CEASE, CEASE_OUT_OF_RESOURCES));
                    break;
                }
                _ => continue, // KEEPALIVEs sent before the eviction
            }
        }
    }

    #[tokio::test]
    async fn an_update_whose_routes_cannot_be_read_resets_the_session() {
        // RFC 7606 §7.11: with a next hop of 5 octets nobody knows where the routes
        // begin. The peer is told why, and gets no graceful-restart retention.
        let (mut rd, mut wr, mut rx, _cmd_tx, conn_id, _) = quiet_established_session(
            test_local(),
            test_peer(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            test_peer_open(vec![]),
        )
        .await;
        let mp_reach = [0x80, 14, 12, 0, 1, 1, 5, 192, 0, 2, 7, 0, 0, 8, 10];
        let mut wire = Message::Keepalive.encode(true, AddPath::ipv4(false));
        wire.extend([0, 0, 0, mp_reach.len() as u8]);
        wire.extend(mp_reach);
        wire[17] = wire.len() as u8;
        wire[18] = 2; // UPDATE
        wr.write_all(&wire).await.unwrap();

        let deadline = Duration::from_secs(2);
        let down = timeout(deadline, rx.recv()).await.unwrap();
        assert!(matches!(
            down,
            Some(PeerMsg::Down { conn_id: c, retain: false, .. }) if c == conn_id
        ));
        let sent = loop {
            match rd.next(true, AddPath::ipv4(false)).await.unwrap() {
                Message::Notification(n) => break n,
                _ => continue,
            }
        };
        // UPDATE Message Error, Optional Attribute Error (RFC 4760 §7).
        assert_eq!((sent.code, sent.subcode), (3, 9));
        assert_eq!(sent.data, mp_reach);
    }

    #[tokio::test]
    async fn a_peer_that_never_drains_its_socket_is_reset_within_the_hold_time() {
        // Issue #32: the peer completes setup, keeps sending KEEPALIVEs, but never
        // reads again, while route commands keep coming. The session's writes back up;
        // it must not block on them forever but reset the peer once it has not drained
        // for the negotiated hold time (3 s) and report Down.
        let (_rd, mut rx, cmd_tx, conn_id) = established_session().await;
        let routes: Vec<OriginRoute> = (0..64 * 1024u32)
            .map(|k| OriginRoute {
                prefix: Prefix::new(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | k)), 32).unwrap(),
                communities: vec![],
                large_communities: vec![],
                ext_communities: vec![],
                atomic_aggregate: false,
            })
            .collect();
        let start = Instant::now();
        for chunk in routes.chunks(1024) {
            let _ = cmd_tx.try_send(SessionCmd::Advertise(chunk.to_vec()));
        }

        let down = timeout(Duration::from_secs(8), rx.recv())
            .await
            .expect("a session blocked on a peer that never reads reports Down");
        assert!(matches!(down, Some(PeerMsg::Down { conn_id: c, .. }) if c == conn_id));
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "reset within the hold time"
        );
    }

    #[tokio::test]
    async fn control_commands_never_wait_on_a_stuck_peer() {
        // Issue #32: the central task used to `await` a refresh or BFD Down into the
        // peer's bounded queue, stalling every other peer, query and timer while that
        // one session was stuck. Control commands now go through `fanout` like routes:
        // a stuck peer is evicted (reset with Cease + Down) and the rest are served.
        let (stuck_tx, _stuck_rx) = mpsc::channel::<SessionCmd>(1);
        stuck_tx.try_send(SessionCmd::Withdraw(vec![])).unwrap();
        let (ok_tx, mut ok_rx) = mpsc::channel::<SessionCmd>(8);
        let (stuck, ok) = (ip([10, 0, 0, 7]), ip([10, 0, 0, 2]));
        let teardown = PendingTeardown::default();

        for cmd in [SessionCmd::SendRefresh, SessionCmd::BfdDown] {
            assert!(!fanout(&stuck_tx, stuck, cmd, &teardown));
        }
        for cmd in [SessionCmd::SendRefresh, SessionCmd::BfdDown] {
            assert!(fanout(&ok_tx, ok, cmd, &teardown));
        }

        assert_eq!(teardown.take(), vec![(stuck, Missed::QueueFull)]);
        assert!(matches!(ok_rx.try_recv(), Ok(SessionCmd::SendRefresh)));
        assert!(matches!(ok_rx.try_recv(), Ok(SessionCmd::BfdDown)));
    }

    #[test]
    fn the_write_deadline_is_the_hold_time() {
        assert_eq!(write_deadline(90), Duration::from_secs(90));
        assert_eq!(write_deadline(3), Duration::from_secs(3));
        // Hold time 0 disables keepalives, not the bound on a stuck write.
        assert_eq!(write_deadline(0), WRITE_DEADLINE_NO_HOLD);
    }

    #[tokio::test]
    async fn a_write_the_peer_never_drains_fails_at_the_deadline() {
        // The far end of a 64-byte pipe never reads: a 4 KiB message cannot complete.
        let (mut ours, _theirs) = tokio::io::duplex(64);
        let deadline = Duration::from_millis(200);
        let start = Instant::now();
        let r = write_with_deadline(&mut ours, &[0u8; 4096], deadline).await;
        assert!(r.is_err());
        assert!(start.elapsed() >= deadline);
        assert!(start.elapsed() < Duration::from_secs(2));

        // A write the peer can take is unaffected.
        let (mut ours, _theirs) = tokio::io::duplex(8192);
        write_with_deadline(&mut ours, &[0u8; 4096], deadline)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn bgp_sockets_get_a_tcp_user_timeout_of_the_hold_time() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let user_timeout = |stream: &TcpStream| {
            let mut v: i32 = 0;
            let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
            // SAFETY: `v`/`len` are a valid i32 out-buffer and its length.
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    std::ptr::addr_of_mut!(v) as *mut libc::c_void,
                    &mut len,
                )
            };
            assert_eq!(rc, 0);
            v
        };
        apply_user_timeout(&stream, 3);
        assert_eq!(user_timeout(&stream), 3_000);
        apply_user_timeout(&stream, 0);
        assert_eq!(user_timeout(&stream), 240_000);
    }

    #[tokio::test]
    async fn redistribution_never_withdraws_a_configured_network() {
        let p: Prefix = "10.10.0.0/24".parse().unwrap();
        let mut originated: BTreeMap<Prefix, OriginEntry> = BTreeMap::new();
        originated.insert(
            p,
            OriginEntry {
                communities: vec![],
                large_communities: vec![],
                ext_communities: vec![],
                configured: true,
            },
        );
        let (tx, mut rx) = mpsc::channel::<SessionCmd>(16);
        let mut sessions = HashMap::new();
        sessions.insert(ip([10, 0, 0, 2]), tx);
        let teardown = PendingTeardown::default();
        let mut advertised: BTreeMap<Prefix, OriginRoute> = BTreeMap::new();

        apply_redistribution(
            Redistribution::Withdraw(p),
            &mut originated,
            &[],
            &mut advertised,
            &sessions,
            &teardown,
        )
        .await;
        assert!(originated.contains_key(&p)); // configured: kept
        assert!(rx.try_recv().is_err()); // nothing pushed
    }

    #[tokio::test]
    async fn ipv6_prefixes_are_redistributed_into_bgp() {
        // MP-BGP (RFC 4760): IPv6 prefixes are now carried, so redistribution
        // accepts them and pushes an advertise to every session.
        let mut originated: BTreeMap<Prefix, OriginEntry> = BTreeMap::new();
        let (tx, mut rx) = mpsc::channel::<SessionCmd>(16);
        let mut sessions = HashMap::new();
        sessions.insert(ip([10, 0, 0, 2]), tx);
        let teardown = PendingTeardown::default();
        let p: Prefix = "2001:db8:99::/64".parse().unwrap();
        let mut advertised: BTreeMap<Prefix, OriginRoute> = BTreeMap::new();

        apply_redistribution(
            Redistribution::Announce(static_route("2001:db8:99::/64")),
            &mut originated,
            &[],
            &mut advertised,
            &sessions,
            &teardown,
        )
        .await;
        assert!(originated.contains_key(&p));
        match rx.try_recv().unwrap() {
            SessionCmd::Advertise(routes) => assert_eq!(routes[0].prefix, p),
            _ => panic!("expected advertise"),
        }
    }

    #[test]
    fn advertise_partitions_v4_and_v6_next_hops() {
        // A path with an IPv6 next hop renders with the v6 address (MP_REACH path).
        let mut rib = BgpRib::new();
        let mut path = Path {
            origin: Origin::Igp,
            as_path: vec![AsPathSegment::Sequence(vec![65002])],
            next_hop: IpAddr::V6("2001:db8::2".parse().unwrap()),
            next_hop_iface: None,
            local_pref: 100,
            med: 0,
            from_ebgp: true,
            from_confed: false,
            peer_as: 65002,
            igp_metric: 0,
            peer_id: id([10, 0, 0, 2]),
            peer_addr: ip([10, 0, 0, 2]),
            from_client: false,
            originator_id: None,
            cluster_list: vec![],
            communities: vec![],
            large_communities: vec![],
            ext_communities: vec![],
            srv6_sid: None,
            otc: None,
            pass_through: vec![],
        };
        rib.update(
            ip([10, 0, 0, 2]),
            "2001:db8:99::/64".parse::<Prefix>().unwrap(),
            path.clone(),
        );
        let out = render_bgp_routes(&rib, &RoaTable::default());
        assert!(out.contains("2001:db8:99::/64 via 2001:db8::2"));
        // And to_route carries the v6 next hop into the kernel route.
        path.next_hop = IpAddr::V6("2001:db8::2".parse().unwrap());
        let route = path.to_route("2001:db8:99::/64".parse().unwrap());
        assert_eq!(route.nexthops[0], wren_core::NextHop::via(path.next_hop));
    }

    /// A tenant IP-VRF with one advertised subnet, as config resolution produces it.
    fn test_ip_vrf(prefixes: &[&str], router_mac: Option<[u8; 6]>) -> IpVrfCfg {
        IpVrfCfg {
            name: "tenant-a".into(),
            l3_vni: 50100,
            rd: Rd::from_ip(id([10, 0, 0, 1]), 50100u32 as u16),
            rt_import: vec![wren_bgp::evpn_rib::auto_route_target(65001, 50100)],
            rt_export: vec![wren_bgp::evpn_rib::auto_route_target(65001, 50100)],
            prefixes: prefixes.iter().map(|p| p.parse().unwrap()).collect(),
            router_mac,
        }
    }

    fn evpn_cfg(ip_vrfs: Vec<IpVrfCfg>, srv6_locator: Option<(Ipv6Addr, u8)>) -> EvpnConfig {
        EvpnConfig {
            vtep_ip: ip([10, 0, 0, 1]),
            srv6_locator,
            instances: vec![],
            ip_vrfs,
            segments: vec![],
            es_rd: Rd::from_ip(id([10, 0, 0, 1]), 0),
        }
    }

    #[test]
    fn a_vxlan_imet_announces_ingress_replication_to_its_vtep() {
        // Found against FRR (scripts/interop): our IMET carried no PMSI Tunnel
        // attribute (mandatory, RFC 7432 §11.2), so FRR listed our VTEP with
        // "flood: -" and installed no flood entry toward it. The IMET of a VXLAN
        // instance names its VNI; MAC/IP routes and the SRv6 IMET carry none.
        let inst = EvpnInstanceCfg {
            evi: 100,
            vni: 10100,
            rd: Rd::from_ip(id([10, 0, 0, 1]), 100),
            rt_import: vec![],
            rt_export: vec![wren_bgp::evpn_rib::auto_route_target(65001, 10100)],
            macs: vec![([0x02, 0, 0x5e, 0, 1, 1], None)],
        };
        let mut cfg = evpn_cfg(vec![], None);
        cfg.instances = vec![inst];
        let routes = evpn_origination(&cfg);
        let imet = routes
            .iter()
            .find(|r| matches!(r.nlri, EvpnNlri::Imet { .. }))
            .unwrap();
        assert_eq!(imet.pmsi_vni, Some(10100));
        let mac = routes
            .iter()
            .find(|r| matches!(r.nlri, EvpnNlri::MacIp { .. }))
            .unwrap();
        assert_eq!(mac.pmsi_vni, None);

        cfg.srv6_locator = Some(("2001:db8:ff::".parse().unwrap(), 48));
        assert!(evpn_origination(&cfg).iter().all(|r| r.pmsi_vni.is_none()));
    }

    /// The type-5 route we put on the wire is the interface-less IP-VRF-to-IP-VRF
    /// model of RFC 9136 §4.4.1: zero ESI, zero gateway, the L3 VNI as the label,
    /// and the Router's MAC carried so the receiver can address the inner frame.
    /// Each of those is what a remote PE forwards on, so each is pinned literally.
    #[test]
    fn ip_vrf_originates_interface_less_type5() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let cfg = evpn_cfg(vec![test_ip_vrf(&["10.20.0.0/24"], Some(mac))], None);
        let routes = evpn_origination(&cfg);
        assert_eq!(routes.len(), 1);
        let r = &routes[0];
        match &r.nlri {
            EvpnNlri::IpPrefix {
                esi,
                eth_tag,
                prefix,
                gw,
                label,
                ..
            } => {
                assert_eq!(*esi, Esi::ZERO);
                assert_eq!(*eth_tag, 0);
                assert_eq!(*prefix, "10.20.0.0/24".parse::<Prefix>().unwrap());
                // "GW IP address = 0" — a non-zero gateway would send the receiver
                // looking for an overlay index that does not exist.
                assert_eq!(*gw, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                // The L3 VNI, not any instance's L2 VNI: this is the routed context.
                assert_eq!(*label, 50100);
            }
            other => panic!("expected a type-5 IP Prefix route, got {other:?}"),
        }
        // Export RT, the VXLAN encapsulation community, and the Router's MAC.
        assert!(r
            .ext_communities
            .contains(&wren_bgp::evpn_rib::auto_route_target(65001, 50100)));
        assert!(r
            .ext_communities
            .contains(&encap_ext_community(TUNNEL_TYPE_VXLAN)));
        assert!(r.ext_communities.contains(&build_router_mac(mac)));
        // Next hop is our VTEP — that is what the remote tunnels toward.
        assert_eq!(r.next_hop, vtep_next_hop_octets(ip([10, 0, 0, 1])));
        assert!(r.srv6.is_none(), "a VXLAN IP-VRF carries no Prefix-SID");
    }

    /// An IP-VRF with no advertised subnet is an import-only tenant: it still holds
    /// a table for remote prefixes but must put nothing on the wire, or every PE
    /// would claim a route to networks it does not have.
    #[test]
    fn ip_vrf_without_prefixes_originates_nothing() {
        let cfg = evpn_cfg(vec![test_ip_vrf(&[], None)], None);
        assert!(evpn_origination(&cfg).is_empty());
    }

    /// Under SRv6 the type-5 route carries an **L3** Service TLV with End.DT4 or
    /// End.DT6 by address family (RFC 9252 §6). An L2 TLV, or one behaviour for both
    /// families, would decapsulate into the wrong table on the egress.
    #[test]
    fn ip_vrf_srv6_uses_l3_service_tlv_per_family() {
        let cfg = evpn_cfg(
            vec![test_ip_vrf(&["10.20.0.0/24", "2001:db8:20::/64"], None)],
            Some(("fc00:0:1::".parse().unwrap(), 48)),
        );
        let routes = evpn_origination(&cfg);
        assert_eq!(routes.len(), 2);
        let behaviors: Vec<u16> = routes
            .iter()
            .map(|r| {
                let tlv = &r.srv6.as_ref().expect("srv6 locator set")[0];
                assert!(!tlv.is_l2, "a type-5 route needs the L3 Service TLV");
                tlv.sids[0].behavior
            })
            .collect();
        assert_eq!(
            behaviors,
            vec![
                wren_bgp::srv6::behavior::END_DT4,
                wren_bgp::srv6::behavior::END_DT6
            ]
        );
        // No Router's MAC: an End.DT4/DT6 egress does an IP lookup, so there is no
        // inner Ethernet header for one to address.
        assert!(!routes[0]
            .ext_communities
            .iter()
            .any(|ec| ec[0] == 0x06 && ec[1] == 0x03));
    }

    /// `show evpn` must render the L3 view too — an operator debugging inter-subnet
    /// reachability needs the remote prefix, its VTEP and the MAC traffic is sent to.
    #[test]
    fn render_evpn_vnis_shows_ip_vrf_prefixes() {
        let vrf = test_ip_vrf(&[], None);
        let mut table = IpVrfTable::new(vrf.rt_import.clone());
        let mut path = learned_path(true, [10, 0, 0, 9]);
        path.ext_communities = vec![
            wren_bgp::evpn_rib::auto_route_target(65001, 50100),
            build_router_mac([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
        ];
        let nlri = EvpnNlri::IpPrefix {
            rd: vrf.rd,
            esi: Esi::ZERO,
            eth_tag: 0,
            prefix: "10.30.0.0/24".parse().unwrap(),
            gw: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label: 50100,
        };
        let mut rib = EvpnRib::new();
        let ev = rib
            .update(ip([10, 0, 0, 9]), nlri, path)
            .expect("a new best path");
        table
            .apply(&ev)
            .expect("the route imports into this IP-VRF");
        let out = render_evpn_vnis(&[], &[(vrf, table)], &evpn_mh::mh_table(None));
        assert!(out.contains("IP-VRF tenant-a l3vni 50100"), "{out}");
        assert!(
            out.contains("prefix 10.30.0.0/24 -> vtep 10.0.0.9 router-mac 02:aa:bb:cc:dd:ee"),
            "{out}"
        );
        // The gateway was unspecified on the wire and must not be rendered as a
        // usable next hop.
        assert!(!out.contains("gw 0.0.0.0"), "{out}");
    }

    /// A type-5 route bypasses the RIB and its check, so the IP-VRF has one of its own.
    #[test]
    fn an_ip_vrf_does_not_import_a_prefix_that_is_never_routed() {
        let vrf = test_ip_vrf(&[], None);
        let mut table = IpVrfTable::new(vrf.rt_import.clone());
        let mut rib = EvpnRib::new();
        for (prefix, imported) in [
            ("127.0.0.1/32", false),
            ("::ffff:127.0.0.1/128", false),
            ("169.254.7.0/30", true),
            ("0.0.0.0/0", true),
        ] {
            let mut path = learned_path(true, [10, 0, 0, 9]);
            path.ext_communities = vec![wren_bgp::evpn_rib::auto_route_target(65001, 50100)];
            let prefix = prefix.parse().unwrap();
            let nlri = EvpnNlri::IpPrefix {
                rd: vrf.rd,
                esi: Esi::ZERO,
                eth_tag: 0,
                prefix,
                gw: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                label: 50100,
            };
            let from = ip([10, 0, 0, 9]);
            let best = rib.update(from, nlri.clone(), path).expect("a best path");
            assert_eq!(import_into_ip_vrf(&best, &mut table).is_some(), imported);
            assert_eq!(table.lookup(&prefix).is_some(), imported, "{prefix}");
            let gone = rib.withdraw(from, nlri).expect("it was the best path");
            assert_eq!(import_into_ip_vrf(&gone, &mut table).is_some(), imported);
        }
    }

    /// A tenant IP-VRF that has imported `count` remote type-5 prefixes.
    fn ip_vrf_with_prefixes(count: u8) -> (IpVrfCfg, IpVrfTable) {
        let vrf = test_ip_vrf(&[], None);
        let mut table = IpVrfTable::new(vrf.rt_import.clone());
        let mut rib = EvpnRib::new();
        for i in 0..count {
            let mut path = learned_path(true, [10, 0, 0, 9]);
            path.ext_communities = vec![
                wren_bgp::evpn_rib::auto_route_target(65001, 50100),
                build_router_mac([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            ];
            let nlri = EvpnNlri::IpPrefix {
                rd: vrf.rd,
                esi: Esi::ZERO,
                eth_tag: 0,
                prefix: format!("10.30.{i}.0/24").parse().unwrap(),
                gw: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                label: 50100,
            };
            let ev = rib
                .update(ip([10, 0, 0, 9]), nlri, path)
                .expect("a new best path");
            table.apply(&ev).expect("the route imports");
        }
        (vrf, table)
    }

    /// A FlowSpec Loc-RIB holding `count` rules learned from one peer.
    fn flowspec_rib_with_rules(count: u8) -> FlowSpecRib {
        let mut rib = FlowSpecRib::new();
        for i in 0..count {
            let nlri = FlowSpecNlri::v4(FlowSpec {
                components: vec![wren_bgp::flowspec::Component::DestPrefix(
                    format!("10.40.{i}.0/24").parse().unwrap(),
                )],
            });
            rib.update(ip([10, 0, 0, 9]), nlri, learned_path(true, [10, 0, 0, 9]))
                .expect("a new best rule");
        }
        rib
    }

    /// Every item a monitor client receives until its stream ends.
    async fn drain<E>(stream: &mut mpsc::Receiver<Feed<E>>) -> Vec<Feed<E>> {
        let mut items = Vec::new();
        while let Some(item) = timeout(Duration::from_secs(1), stream.recv())
            .await
            .expect("the stream ends")
        {
            items.push(item);
        }
        items
    }

    /// The next item a monitor client receives.
    async fn next_item<E>(stream: &mut mpsc::Receiver<Feed<E>>) -> Feed<E> {
        timeout(Duration::from_secs(1), stream.recv())
            .await
            .expect("an item arrives")
            .expect("the stream is open")
    }

    #[tokio::test]
    async fn an_evpn_monitor_that_never_reads_never_stalls_the_coordinator() {
        let ip_vrfs = vec![ip_vrf_with_prefixes(3)];
        let mut subscribers = Vec::new();
        // A `wren monitor evpn` client that connects and never reads: its queue
        // holds less than the snapshot.
        let (stuck, _never_read) = mpsc::channel(1);
        let mh = evpn_mh::mh_table(None);
        subscribe_evpn(
            None,
            &[],
            &ip_vrfs,
            &mh,
            &mut subscribers,
            EvpnSubscribe { events: stuck },
        );
        // The coordinator goes on: the next client gets the whole snapshot, then a
        // live change.
        let (healthy, mut stream) = mpsc::channel(1);
        subscribe_evpn(
            None,
            &[],
            &ip_vrfs,
            &mh,
            &mut subscribers,
            EvpnSubscribe { events: healthy },
        );
        let withdraw = EvpnEvent::PrefixWithdraw {
            l3_vni: 50100,
            prefix: "10.30.0.0/24".parse().unwrap(),
        };
        fanout_monitor(&mut subscribers, withdraw);
        for _ in 0..3 {
            assert!(matches!(
                next_item(&mut stream).await,
                Feed::Event(EvpnEvent::PrefixUpdate { l3_vni: 50100, .. })
            ));
        }
        assert!(matches!(
            next_item(&mut stream).await,
            Feed::Event(EvpnEvent::EndOfDump)
        ));
        assert!(matches!(
            next_item(&mut stream).await,
            Feed::Event(EvpnEvent::PrefixWithdraw { l3_vni: 50100, .. })
        ));
        assert_eq!(subscribers.len(), 2, "neither client has fallen behind yet");
    }

    #[tokio::test]
    async fn a_flowspec_monitor_that_never_reads_never_stalls_the_coordinator() {
        let rib = flowspec_rib_with_rules(3);
        let mut subscribers = Vec::new();
        let (stuck, _never_read) = mpsc::channel(1);
        subscribe_flowspec(&rib, &mut subscribers, FlowSpecSubscribe { events: stuck });
        let (healthy, mut stream) = mpsc::channel(1);
        subscribe_flowspec(
            &rib,
            &mut subscribers,
            FlowSpecSubscribe { events: healthy },
        );
        let (nlri, _) = rib.iter_best().next().unwrap();
        let withdraw = FlowSpecEvent::RuleWithdraw { nlri: nlri.clone() };
        fanout_monitor(&mut subscribers, withdraw.clone());
        for (nlri, _) in rib.iter_best() {
            assert!(matches!(
                next_item(&mut stream).await,
                Feed::Event(FlowSpecEvent::RuleUpdate { nlri: got, .. }) if got == *nlri
            ));
        }
        assert_eq!(
            next_item(&mut stream).await,
            Feed::Event(FlowSpecEvent::EndOfDump)
        );
        assert_eq!(next_item(&mut stream).await, Feed::Event(withdraw));
        assert_eq!(subscribers.len(), 2, "neither client has fallen behind yet");
    }

    #[tokio::test]
    async fn a_flowspec_monitor_that_falls_behind_is_disconnected_with_the_reason() {
        let rib = flowspec_rib_with_rules(1);
        let mut subscribers = Vec::new();
        let (slow, mut stream) = mpsc::channel(1);
        subscribe_flowspec(&rib, &mut subscribers, FlowSpecSubscribe { events: slow });
        let (nlri, _) = rib.iter_best().next().unwrap();
        let withdraw = FlowSpecEvent::RuleWithdraw { nlri: nlri.clone() };
        // More live changes than may wait for the client.
        for _ in 0..=FLOWSPEC_SUBSCRIBER_CAP {
            fanout_monitor(&mut subscribers, withdraw.clone());
        }
        assert!(subscribers.is_empty(), "the slow client was dropped");
        let items = drain(&mut stream).await;
        assert_eq!(items.last(), Some(&Feed::FellBehind));
        assert!(matches!(
            items[0],
            Feed::Event(FlowSpecEvent::RuleUpdate { .. })
        ));
        assert_eq!(items[1], Feed::Event(FlowSpecEvent::EndOfDump));
        assert!(items[2..items.len() - 1]
            .iter()
            .all(|item| *item == Feed::Event(withdraw.clone())));
    }

    #[tokio::test]
    async fn an_evpn_monitor_that_falls_behind_is_disconnected_with_the_reason() {
        let mut subscribers = Vec::new();
        let (slow, mut stream) = mpsc::channel(1);
        let mh = evpn_mh::mh_table(None);
        subscribe_evpn(
            None,
            &[],
            &[],
            &mh,
            &mut subscribers,
            EvpnSubscribe { events: slow },
        );
        for _ in 0..=EVPN_SUBSCRIBER_CAP {
            let withdraw = EvpnEvent::PrefixWithdraw {
                l3_vni: 50100,
                prefix: "10.30.0.0/24".parse().unwrap(),
            };
            fanout_monitor(&mut subscribers, withdraw);
        }
        assert!(subscribers.is_empty(), "the slow client was dropped");
        let items = drain(&mut stream).await;
        assert!(matches!(items.last(), Some(Feed::FellBehind)));
        assert!(matches!(items[0], Feed::Event(EvpnEvent::EndOfDump)));
    }
}

#[cfg(test)]
mod split_updates_tests {
    use super::*;
    use std::net::Ipv6Addr;
    use wren_core::Prefix;

    /// The base path attributes an originated UPDATE carries, sized like a real
    /// one so the overhead the splitter measures is representative.
    fn base_attrs() -> Vec<PathAttribute> {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001, 65002, 65003])]),
        ]
    }

    /// Build an IPv4 base-NLRI UPDATE for a chunk, exactly as `send_originated_update`
    /// does in its plain-IPv4 arm.
    fn v4_update(nlri: Vec<Prefix>) -> Update {
        let mut a = base_attrs();
        a.push(PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)));
        Update {
            withdrawn: vec![],
            attributes: a,
            nlri,
            ..Default::default()
        }
    }

    /// Build an IPv6 MP_REACH UPDATE for a chunk, as the IPv6 arm does.
    fn v6_update(nlri: Vec<Prefix>) -> Update {
        let mut a = base_attrs();
        a.push(PathAttribute::MpReachNlri {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
            next_hop: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)
                .octets()
                .to_vec(),
            nlri,
            path_ids: vec![],
        });
        Update {
            withdrawn: vec![],
            attributes: a,
            nlri: vec![],
            ..Default::default()
        }
    }

    fn v4(n: u32, len: u8) -> Prefix {
        Prefix::new(IpAddr::V4(Ipv4Addr::from(n)), len).unwrap()
    }
    fn v6(n: u128, len: u8) -> Prefix {
        Prefix::new(IpAddr::V6(Ipv6Addr::from(n)), len).unwrap()
    }

    /// The defect this exists for: no matter how many prefixes are configured,
    /// every UPDATE wren emits is within RFC 4271's 4096-octet limit, and the
    /// prefixes are neither lost nor duplicated across the split.
    #[test]
    fn every_split_update_is_within_the_limit_and_carries_each_prefix_once() {
        // Far more than the ~815 that overflow a single message, at a worst-case
        // /32 (five octets each on the wire), and distinct so duplicates show.
        let prefixes: Vec<Prefix> = (0..4000u32).map(|i| v4(0x0a00_0000 + i, 32)).collect();

        let msgs = Session::split_updates(&prefixes, false, true, v4_update);
        assert!(msgs.len() > 1, "4000 /32s must not fit one message");

        let mut seen = Vec::new();
        for msg in &msgs {
            let bytes = msg.encode(true, AddPath::ipv4(false));
            assert!(
                bytes.len() <= MAX_MESSAGE_LEN,
                "an emitted UPDATE is {} octets, over the {MAX_MESSAGE_LEN} limit",
                bytes.len()
            );
            // Decode it back and collect the NLRI, so "carries each prefix once"
            // is asserted against what actually went on the wire.
            let Message::Update(u) = Message::decode(&bytes, true, AddPath::ipv4(false)).unwrap()
            else {
                panic!("split produced a non-UPDATE");
            };
            seen.extend(u.nlri);
        }
        seen.sort_by_key(|p| (p.addr().to_string(), p.len()));
        let mut expected = prefixes.clone();
        expected.sort_by_key(|p| (p.addr().to_string(), p.len()));
        assert_eq!(seen, expected, "the split lost or duplicated a prefix");
    }

    /// The same for IPv6, where each prefix is far larger (up to 17 octets) so a
    /// message holds fewer and the split kicks in sooner — and where the NLRI
    /// lives inside the MP_REACH attribute, the case the length-field margin is
    /// for.
    #[test]
    fn ipv6_mp_reach_splits_within_the_limit() {
        let base = 0x2001_0db8_0000_0000_0000_0000_0000_0000u128;
        let prefixes: Vec<Prefix> = (0..2000u128).map(|i| v6(base + (i << 64), 128)).collect();
        let msgs = Session::split_updates(&prefixes, false, true, v6_update);
        assert!(msgs.len() > 1, "2000 /128s must not fit one message");

        let mut count = 0;
        for msg in &msgs {
            let bytes = msg.encode(true, AddPath::NONE);
            assert!(
                bytes.len() <= MAX_MESSAGE_LEN,
                "an emitted IPv6 UPDATE is {} octets, over the limit",
                bytes.len()
            );
            let Message::Update(u) = Message::decode(&bytes, true, AddPath::NONE).unwrap() else {
                panic!("non-UPDATE");
            };
            // IPv6 NLRI comes back inside the MP_REACH attribute.
            for a in &u.attributes {
                if let PathAttribute::MpReachNlri { nlri, .. } = a {
                    count += nlri.len();
                }
            }
        }
        assert_eq!(
            count,
            prefixes.len(),
            "the IPv6 split lost or duplicated a prefix"
        );
    }

    /// A set that fits in one message is still one message — the split must not
    /// fragment gratuitously.
    #[test]
    fn a_small_set_is_a_single_update() {
        let prefixes = vec![v4(0x0a00_0001, 32), v4(0x0a00_0002, 32)];
        let msgs = Session::split_updates(&prefixes, false, true, v4_update);
        assert_eq!(msgs.len(), 1);
    }

    /// The per-prefix cost the splitter budgets with is exactly what the encoder
    /// writes. If the encoder's NLRI format ever changes, this breaks here rather
    /// than silently letting a chunk cross 4096 in production.
    #[test]
    fn split_matches_the_encoders_prefix_cost() {
        let overhead = Message::Update(v4_update(vec![]))
            .encode(true, AddPath::ipv4(false))
            .len();
        // A /32 (5 octets: 1 length + 4 address) and a /8 (2 octets: 1 + 1).
        for (p, want) in [(v4(0x0a00_0001, 32), 5usize), (v4(0x0a00_0000, 8), 2usize)] {
            let with_one = Message::Update(v4_update(vec![p]))
                .encode(true, AddPath::ipv4(false))
                .len();
            assert_eq!(
                with_one - overhead,
                want,
                "the encoder's per-prefix cost drifted from the splitter's estimate"
            );
        }
    }
}
