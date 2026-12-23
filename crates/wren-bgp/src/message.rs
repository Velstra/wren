//! BGP messages (RFC 4271 §4): the 19-byte common header and the four message
//! types OPEN, UPDATE, NOTIFICATION and KEEPALIVE.
//!
//! Every message is `marker(16) · length(2) · type(1) · body`. [`Message::encode`]
//! frames the body with the header (filling the all-ones marker and the length);
//! [`Message::decode`] validates the marker, length and type before parsing the
//! body. The session runner reads a 19-byte header first to learn the length,
//! then the remaining bytes — but [`Message::decode`] also accepts a whole
//! message buffer, which is what the tests use.

use std::net::Ipv4Addr;

use wren_core::Prefix;

use crate::attr::{decode_mp_prefixes, encode_mp_prefixes, AttrOutcome, PathAttribute};
use crate::capability::{encode_optional_parameters, parse_optional_parameters, Capability};
use crate::fsm::CODE_UPDATE_MESSAGE;
use crate::{
    as_trans_fit, MessageType, AFI_IPV4, HEADER_LEN, MARKER, MAX_MESSAGE_LEN, SAFI_UNICAST, VERSION,
};

/// An OPEN message body (§4.2): the parameters two speakers agree on to start a
/// session.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Open {
    /// The protocol version (always [`VERSION`]).
    pub version: u8,
    /// The sender's AS in the 2-octet `My Autonomous System` field. For a 4-octet
    /// AS this is [`crate::AS_TRANS`] and the real AS rides in a
    /// [`Capability::FourOctetAs`] (RFC 6793 §4); use [`Open::effective_as`].
    pub my_as: u16,
    /// The proposed Hold Time, in seconds.
    pub hold_time: u16,
    /// The sender's BGP Identifier (a 32-bit id, written as an IPv4 address).
    pub identifier: Ipv4Addr,
    /// The advertised capabilities (RFC 5492), parsed from the Optional Parameters.
    pub capabilities: Vec<Capability>,
}

impl Open {
    /// Build an OPEN advertising `local_as` as a 4-octet AS (RFC 6793): the
    /// 2-octet `my_as` field carries the AS directly when it fits or
    /// [`crate::AS_TRANS`] otherwise, and the real AS is advertised in the
    /// 4-octet AS capability.
    pub fn new(version: u8, local_as: u32, hold_time: u16, identifier: Ipv4Addr) -> Open {
        Open {
            version,
            my_as: as_trans_fit(local_as),
            hold_time,
            identifier,
            // Always offer the 4-octet AS capability, and the Multiprotocol
            // capability for **both** unicast families (RFC 4760).
            //
            // IPv4 unicast has to be named explicitly even though RFC 4760 §8
            // says a speaker advertising no MP capability at all is assumed to
            // support it. That default only applies when the OPEN carries no MP
            // capability whatsoever — and this one always carries the IPv6 entry.
            // A peer then computes the negotiated families as the intersection of
            // what was advertised, finds no IPv4 in it, and refuses the family:
            // FRR answers such an OPEN with "Configured AFI/SAFIs do not overlap
            // with received MP capabilities" and, once IPv6 is activated to get
            // the session up, reports IPv4 unicast as never negotiated. Omitting
            // it therefore made every IPv4 prefix unadvertisable to a third-party
            // speaker while wren-to-wren kept working, because both ends shared
            // the same assumption.
            capabilities: vec![
                Capability::FourOctetAs(local_as),
                Capability::Multiprotocol {
                    afi: crate::AFI_IPV4,
                    safi: crate::SAFI_UNICAST,
                },
                Capability::Multiprotocol {
                    afi: crate::AFI_IPV6,
                    safi: crate::SAFI_UNICAST,
                },
                // We honour a received ROUTE-REFRESH by re-advertising (RFC 2918).
                Capability::RouteRefresh,
                // Graceful Restart (RFC 4724): a fresh OPEN (not mid-restart, R=0).
                // wren preserves forwarding across a restart — the kernel FIB
                // outlives the process — so the F flag is set for both unicast
                // families, and we ask helpers to wait DEFAULT_RESTART_TIME.
                Capability::GracefulRestart {
                    restart_state: false,
                    restart_time: crate::DEFAULT_RESTART_TIME,
                    families: vec![
                        (crate::AFI_IPV4, crate::SAFI_UNICAST, true),
                        (crate::AFI_IPV6, crate::SAFI_UNICAST, true),
                    ],
                },
            ],
        }
    }

    /// The peer's real 4-octet AS: the value of its 4-octet AS capability if
    /// present, else the 2-octet `my_as` field (RFC 6793 §4).
    pub fn effective_as(&self) -> u32 {
        self.four_octet_as().unwrap_or(self.my_as as u32)
    }

    /// The advertised 4-octet AS, if the capability is present.
    pub fn four_octet_as(&self) -> Option<u32> {
        self.capabilities.iter().find_map(|c| match c {
            Capability::FourOctetAs(asn) => Some(*asn),
            _ => None,
        })
    }

    /// Whether this OPEN advertised the 4-octet AS Number capability.
    pub fn supports_four_octet_as(&self) -> bool {
        self.four_octet_as().is_some()
    }

    /// Whether this OPEN advertised the Multiprotocol capability for the given
    /// `(AFI, SAFI)` address family (RFC 4760 §8).
    pub fn supports_multiprotocol(&self, afi: u16, safi: u8) -> bool {
        self.capabilities.iter().any(|c| {
            matches!(c, Capability::Multiprotocol { afi: a, safi: s } if *a == afi && *s == safi)
        })
    }

    /// Whether IPv4 unicast is negotiated with the speaker that sent this OPEN. RFC
    /// 4760 §8 assumes IPv4 unicast only of a speaker that advertises no
    /// Multiprotocol capability at all; one that advertises any must name IPv4
    /// unicast for the family to be carried. An IPv6-only session — FRR's usual
    /// dual-stack layout, `no neighbor X activate` under `address-family ipv4` —
    /// does not, and FRR logs every IPv4 UPDATE sent on it as one "for non-enabled
    /// AFI/SAFI".
    pub fn supports_ipv4_unicast(&self) -> bool {
        let any_mp = self
            .capabilities
            .iter()
            .any(|c| matches!(c, Capability::Multiprotocol { .. }));
        !any_mp || self.supports_multiprotocol(crate::AFI_IPV4, crate::SAFI_UNICAST)
    }

    /// Whether this OPEN advertised the Route Refresh capability (RFC 2918 §3) —
    /// i.e. the peer will honour a ROUTE-REFRESH we send by re-advertising.
    pub fn supports_route_refresh(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| matches!(c, Capability::RouteRefresh))
    }

    /// The peer's ADD-PATH Send/Receive flags for the given `(AFI, SAFI)` family
    /// (RFC 7911 §4), if it advertised ADD-PATH for it — [`ADD_PATH_RECEIVE`],
    /// [`ADD_PATH_SEND`] or [`ADD_PATH_BOTH`] (from [`crate::capability`]). `None`
    /// means the peer offered no ADD-PATH for that family.
    pub fn supports_add_path(&self, afi: u16, safi: u8) -> Option<u8> {
        self.capabilities.iter().find_map(|c| match c {
            Capability::AddPath(families) => families
                .iter()
                .find(|(a, s, _)| *a == afi && *s == safi)
                .map(|(_, _, sr)| *sr),
            _ => None,
        })
    }

    /// Whether this OPEN advertised the Extended Next Hop Encoding capability
    /// (RFC 5549 / RFC 8950 §3) for the given `(NLRI AFI, NLRI SAFI, Nexthop AFI)` —
    /// i.e. the peer can receive that NLRI family with the named next-hop family
    /// (e.g. IPv4 unicast reachable through an IPv6 next hop).
    pub fn supports_extended_next_hop(&self, afi: u16, safi: u8, nh_afi: u16) -> bool {
        self.capabilities.iter().any(|c| {
            matches!(c, Capability::ExtendedNextHop(ts)
                if ts.iter().any(|(a, s, n)| *a == afi && *s == safi as u16 && *n == nh_afi))
        })
    }

    /// Whether this OPEN advertised the Graceful Restart capability (RFC 4724 §3).
    pub fn supports_graceful_restart(&self) -> bool {
        self.gr_restart_time().is_some()
    }

    /// The Restart Time the peer asks helpers to wait (RFC 4724 §3), if it
    /// advertised Graceful Restart — how long to retain its routes after the
    /// session drops.
    pub fn gr_restart_time(&self) -> Option<u16> {
        self.capabilities.iter().find_map(|c| match c {
            Capability::GracefulRestart { restart_time, .. } => Some(*restart_time),
            _ => None,
        })
    }

    /// Whether the peer's Graceful Restart capability marks the `(AFI, SAFI)`
    /// family's forwarding state as preserved across its restart (the F flag,
    /// RFC 4724 §3) — only then may a helper retain that family's routes.
    pub fn gr_forwarding_preserved(&self, afi: u16, safi: u8) -> bool {
        self.capabilities.iter().any(|c| {
            matches!(c, Capability::GracefulRestart { families, .. }
                if families.iter().any(|(a, s, f)| *a == afi && *s == safi && *f))
        })
    }

    /// Whether the peer's Graceful Restart capability lists the `(AFI, SAFI)` family
    /// (RFC 4724 §3) and, if so, with which Forwarding State (F) flag: `None` when
    /// the family is not listed (or there is no GR capability), `Some(f)` otherwise.
    /// A listed family is one a helper retains across the peer's restart (§4.2);
    /// the F flag of the OPEN that follows the restart says whether to keep it.
    pub fn gr_family(&self, afi: u16, safi: u8) -> Option<bool> {
        self.capabilities.iter().find_map(|c| match c {
            Capability::GracefulRestart { families, .. } => families
                .iter()
                .find(|(a, s, _)| *a == afi && *s == safi)
                .map(|(_, _, f)| *f),
            _ => None,
        })
    }

    /// The BGP Role the peer advertised (RFC 9234 §4.1), if any — its own role in
    /// the relationship, which must be the complement of ours.
    pub fn role(&self) -> Option<crate::capability::BgpRole> {
        self.capabilities.iter().find_map(|c| match c {
            Capability::BgpRole(r) => Some(*r),
            _ => None,
        })
    }
}

/// Which address families have ADD-PATH (RFC 7911) in effect on a session, in the
/// direction a message is being encoded or decoded. When a family's flag is set,
/// every NLRI/withdrawn entry of that family on the wire is preceded by a 4-octet
/// Path Identifier. ADD-PATH presence is **not** self-describing on the wire — it
/// must be supplied from the negotiated session state, which is why the codec takes
/// this alongside `four_octet`.
///
/// Only IPv4 unicast is modelled here, wherever its routes are: in the base fields or,
/// with an IPv6 next hop (RFC 8950), in MP_REACH_NLRI and MP_UNREACH_NLRI. ADD-PATH for
/// the other families is a future extension and is simply never negotiated.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AddPath {
    /// ADD-PATH is in effect for IPv4 unicast in this direction.
    pub ipv4_unicast: bool,
}

impl AddPath {
    /// No family has ADD-PATH — the classic single-path encoding.
    pub const NONE: AddPath = AddPath {
        ipv4_unicast: false,
    };

    /// ADD-PATH for IPv4 unicast only.
    pub const fn ipv4(on: bool) -> AddPath {
        AddPath { ipv4_unicast: on }
    }

    /// Whether the routes of this family carry Path Identifiers.
    pub(crate) fn covers(self, afi: u16, safi: u8) -> bool {
        self.ipv4_unicast && afi == AFI_IPV4 && safi == SAFI_UNICAST
    }
}

/// An UPDATE message body (§4.3): withdrawn routes, path attributes and the NLRI
/// they describe.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Update {
    /// Routes being withdrawn from service.
    pub withdrawn: Vec<Prefix>,
    /// The path attributes describing the advertised routes.
    pub attributes: Vec<PathAttribute>,
    /// The destinations (NLRI) the attributes apply to.
    pub nlri: Vec<Prefix>,
    /// RFC 7911 ADD-PATH Path Identifiers parallel to [`Update::nlri`]: either empty
    /// (ADD-PATH off for IPv4 unicast on the session) or aligned 1:1 with `nlri`.
    /// The codec writes/reads these only when [`AddPath::ipv4_unicast`] is set; all
    /// existing consumers that read `nlri` as bare prefixes stay correct.
    pub nlri_path_ids: Vec<u32>,
    /// RFC 7911 ADD-PATH Path Identifiers parallel to [`Update::withdrawn`] — same
    /// alignment rule as [`Update::nlri_path_ids`].
    pub withdrawn_path_ids: Vec<u32>,
    /// Set by the decoder when it left out a part of the message (RFC 7606), with what
    /// was wrong: the UPDATE as sent held more than this value shows. Never encoded.
    pub malformed: Option<String>,
}

impl Update {
    /// Build the End-of-RIB marker for an address family (RFC 4724 §2): for IPv4
    /// unicast a completely empty UPDATE; for any other family an UPDATE whose only
    /// content is an empty MP_UNREACH_NLRI naming that family. Sent once the initial
    /// routing update toward a peer is complete, so a graceful-restart helper knows
    /// the re-advertisement has finished.
    pub fn end_of_rib_marker(afi: u16, safi: u8) -> Update {
        if afi == AFI_IPV4 && safi == SAFI_UNICAST {
            Update::default()
        } else {
            Update {
                withdrawn: vec![],
                attributes: vec![PathAttribute::MpUnreachNlri {
                    afi,
                    safi,
                    withdrawn: vec![],
                    path_ids: vec![],
                }],
                nlri: vec![],
                ..Default::default()
            }
        }
    }

    /// Whether this UPDATE is an End-of-RIB marker (RFC 4724 §2), and for which
    /// `(AFI, SAFI)`: a completely empty UPDATE marks IPv4 unicast; an UPDATE whose
    /// sole attribute is an empty MP_UNREACH_NLRI marks that attribute's family. What is
    /// left of a malformed UPDATE never is a marker, however little that may be.
    pub fn end_of_rib(&self) -> Option<(u16, u8)> {
        if self.malformed.is_some() || !self.withdrawn.is_empty() || !self.nlri.is_empty() {
            return None;
        }
        match self.attributes.as_slice() {
            [] => Some((AFI_IPV4, SAFI_UNICAST)),
            [PathAttribute::MpUnreachNlri {
                afi,
                safi,
                withdrawn,
                ..
            }] if withdrawn.is_empty() => Some((*afi, *safi)),
            // An empty EVPN MP_UNREACH decodes into the EVPN-specific variant.
            [PathAttribute::MpUnreachEvpn { withdrawn }] if withdrawn.is_empty() => {
                Some((crate::AFI_L2VPN, crate::SAFI_EVPN))
            }
            // Likewise an empty FlowSpec MP_UNREACH marks that AFI's FlowSpec family.
            [PathAttribute::MpUnreachFlowSpec { afi, withdrawn }] if withdrawn.is_empty() => {
                Some((*afi, crate::SAFI_FLOWSPEC))
            }
            // And an empty VPN-IPv4 MP_UNREACH marks AFI 1 / SAFI 128.
            [PathAttribute::MpUnreachVpn { withdrawn }] if withdrawn.is_empty() => {
                Some((crate::AFI_IPV4, crate::SAFI_MPLS_VPN))
            }
            _ => None,
        }
    }
}

/// A NOTIFICATION message body (§4.5): an error that closes the session.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Notification {
    /// The error code.
    pub code: u8,
    /// The error subcode.
    pub subcode: u8,
    /// Diagnostic data.
    pub data: Vec<u8>,
}

/// A decoded BGP message.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Message {
    /// An OPEN message (§4.2).
    Open(Open),
    /// An UPDATE message (§4.3).
    Update(Update),
    /// A NOTIFICATION message (§4.5).
    Notification(Notification),
    /// A KEEPALIVE message (§4.4) — header only.
    Keepalive,
    /// A ROUTE-REFRESH message (RFC 2918): ask the peer to re-advertise its
    /// Adj-RIB-Out for one `(AFI, SAFI)` address family.
    RouteRefresh {
        /// The Address Family Identifier (e.g. [`crate::AFI_IPV4`]).
        afi: u16,
        /// The Subsequent Address Family Identifier (e.g. [`crate::SAFI_UNICAST`]).
        safi: u8,
    },
}

/// Why a BGP message could not be decoded.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DecodeError {
    /// Fewer bytes than the header (or a body) requires.
    TooShort,
    /// The 16-byte marker was not all ones.
    BadMarker,
    /// The length field disagreed with the buffer, or is out of range.
    BadLength { stated: u16, actual: usize },
    /// The Type field held a value outside 1–5.
    BadType(u8),
    /// The OPEN version was not [`VERSION`].
    BadVersion(u8),
    /// A body field was malformed (bad prefix, attribute, or length).
    Malformed,
    /// An UPDATE that cannot be treated as a withdrawal, because the routes in it cannot
    /// be read, so the session has to end (RFC 7606 §3).
    Update {
        /// The error subcode for the NOTIFICATION (RFC 4271 §6.3).
        subcode: u8,
        /// The data for the NOTIFICATION: the attribute at fault, if it is one.
        data: Vec<u8>,
        /// What is wrong, for the log.
        reason: String,
    },
}

/// UPDATE Message Error subcodes (RFC 4271 §6.3).
const MALFORMED_ATTRIBUTE_LIST: u8 = 1;
const OPTIONAL_ATTRIBUTE_ERROR: u8 = 9;
const INVALID_NETWORK_FIELD: u8 = 10;

impl DecodeError {
    fn update(subcode: u8, reason: impl Into<String>) -> DecodeError {
        DecodeError::Update {
            subcode,
            data: Vec::new(),
            reason: reason.into(),
        }
    }

    /// The NOTIFICATION that tells the peer about this error before the session ends, if
    /// there is one for it.
    pub fn notification(&self) -> Option<Notification> {
        match self {
            DecodeError::Update { subcode, data, .. } => Some(Notification {
                code: CODE_UPDATE_MESSAGE,
                subcode: *subcode,
                data: data.clone(),
            }),
            _ => None,
        }
    }
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::TooShort => write!(f, "message shorter than required"),
            DecodeError::BadMarker => write!(f, "bad marker (not all ones)"),
            DecodeError::BadLength { stated, actual } => {
                write!(f, "stated length {stated} != actual {actual}")
            }
            DecodeError::BadType(t) => write!(f, "unknown message type {t}"),
            DecodeError::BadVersion(v) => write!(f, "unsupported BGP version {v}"),
            DecodeError::Malformed => write!(f, "malformed message body"),
            DecodeError::Update { reason, .. } => write!(f, "unreadable UPDATE: {reason}"),
        }
    }
}

impl std::error::Error for DecodeError {}

impl Message {
    /// The type of this message.
    pub fn message_type(&self) -> MessageType {
        match self {
            Message::Open(_) => MessageType::Open,
            Message::Update(_) => MessageType::Update,
            Message::Notification(_) => MessageType::Notification,
            Message::Keepalive => MessageType::Keepalive,
            Message::RouteRefresh { .. } => MessageType::RouteRefresh,
        }
    }

    /// Serialise the message, framed with the 19-byte header. `four_octet` chooses
    /// the AS_PATH / AGGREGATOR width in an UPDATE (RFC 6793); other messages
    /// ignore it.
    pub fn encode(&self, four_octet: bool, add_path: AddPath) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + 32);
        out.extend_from_slice(&MARKER);
        out.extend_from_slice(&[0, 0]); // length, patched below
        out.push(self.message_type().as_u8());
        match self {
            Message::Open(o) => encode_open(o, &mut out),
            Message::Update(u) => encode_update(u, &mut out, four_octet, add_path),
            Message::Notification(n) => encode_notification(n, &mut out),
            Message::Keepalive => {}
            // ROUTE-REFRESH body: AFI(2) · Reserved(1) · SAFI(1) (RFC 2918 §3).
            Message::RouteRefresh { afi, safi } => {
                out.extend_from_slice(&afi.to_be_bytes());
                out.push(0);
                out.push(*safi);
            }
        }
        let len = out.len() as u16;
        out[16..18].copy_from_slice(&len.to_be_bytes());
        out
    }

    /// Parse and validate a whole BGP message from `buf`. `four_octet` chooses the
    /// AS_PATH / AGGREGATOR width when the message is an UPDATE (RFC 6793);
    /// `add_path` says which families carry RFC 7911 Path Identifiers in their NLRI.
    pub fn decode(buf: &[u8], four_octet: bool, add_path: AddPath) -> Result<Message, DecodeError> {
        if buf.len() < HEADER_LEN {
            return Err(DecodeError::TooShort);
        }
        if buf[..16] != MARKER {
            return Err(DecodeError::BadMarker);
        }
        let stated = u16::from_be_bytes([buf[16], buf[17]]);
        // RFC 4271 §4.1 fixes the message length between 19 and 4096 octets.
        // The lower bound was here; the upper was not, so this primitive would
        // decode a 60000-octet "BGP message" that no conformant speaker may
        // send. `wren-daemon` bounds it while framing, which is why nothing has
        // gone wrong in the daemon — but this is a public library entry point,
        // it is what the fuzz target drives, and a second caller would not
        // inherit the daemon's check.
        //
        // No RFC 8654 extended-message support exists in this crate (no
        // capability, no negotiation), so 4096 is the whole of the contract and
        // not merely the un-negotiated default.
        if stated as usize != buf.len()
            || (stated as usize) < HEADER_LEN
            || stated as usize > MAX_MESSAGE_LEN
        {
            return Err(DecodeError::BadLength {
                stated,
                actual: buf.len(),
            });
        }
        let mtype = MessageType::from_u8(buf[18]).ok_or(DecodeError::BadType(buf[18]))?;
        let body = &buf[HEADER_LEN..];
        Ok(match mtype {
            MessageType::Open => Message::Open(decode_open(body)?),
            MessageType::Update => Message::Update(decode_update(body, four_octet, add_path)?),
            MessageType::Notification => Message::Notification(decode_notification(body)?),
            MessageType::Keepalive => {
                if !body.is_empty() {
                    return Err(DecodeError::Malformed);
                }
                Message::Keepalive
            }
            MessageType::RouteRefresh => {
                if body.len() != 4 {
                    return Err(DecodeError::Malformed);
                }
                Message::RouteRefresh {
                    afi: u16::from_be_bytes([body[0], body[1]]),
                    // body[2] is Reserved.
                    safi: body[3],
                }
            }
        })
    }
}

// --- OPEN ------------------------------------------------------------------

fn encode_open(o: &Open, out: &mut Vec<u8>) {
    out.push(o.version);
    out.extend_from_slice(&o.my_as.to_be_bytes());
    out.extend_from_slice(&o.hold_time.to_be_bytes());
    out.extend_from_slice(&o.identifier.octets());
    let opt = encode_optional_parameters(&o.capabilities);
    out.push(opt.len() as u8);
    out.extend_from_slice(&opt);
}

fn decode_open(body: &[u8]) -> Result<Open, DecodeError> {
    if body.len() < 10 {
        return Err(DecodeError::TooShort);
    }
    let version = body[0];
    if version != VERSION {
        return Err(DecodeError::BadVersion(version));
    }
    let opt_len = body[9] as usize;
    if body.len() < 10 + opt_len {
        return Err(DecodeError::TooShort);
    }
    let my_as = u16::from_be_bytes([body[1], body[2]]);
    // RFC 7607 §2: AS 0 is reserved, and an OPEN carrying it in My Autonomous
    // System must be refused. A peer that got in with AS 0 would then be
    // compared against, and matched by, every AS-0 test in the decision
    // process — and `decode_as_segments` already refuses AS 0 inside an
    // AS_PATH, so accepting it in the OPEN was the one door left open.
    //
    // AS_TRANS (23456) is *not* this case: a four-octet speaker puts it here on
    // purpose and carries its real ASN in a capability (RFC 6793 §4.1).
    if my_as == 0 {
        return Err(DecodeError::Malformed);
    }
    let identifier = Ipv4Addr::new(body[5], body[6], body[7], body[8]);
    // RFC 6286 §2.2: "a BGP Identifier is valid if and only if it is a non-zero
    // four-octet unsigned integer" — it relaxed RFC 4271's "must be an IP
    // address of this speaker" to exactly this, so zero is the whole test and
    // nothing here may reject an address merely for looking unusual.
    //
    // It matters beyond tidiness: the identifier is a tie-breaker in the
    // decision process and one half of the collision-detection comparison, so a
    // peer offering zero wins or loses those by a value the RFC says cannot
    // occur.
    if identifier.is_unspecified() {
        return Err(DecodeError::Malformed);
    }
    Ok(Open {
        version,
        my_as,
        hold_time: u16::from_be_bytes([body[3], body[4]]),
        identifier,
        capabilities: parse_optional_parameters(&body[10..10 + opt_len]),
    })
}

// --- UPDATE ----------------------------------------------------------------

fn encode_update(u: &Update, out: &mut Vec<u8>, four_octet: bool, add_path: AddPath) {
    let ap = add_path.ipv4_unicast;

    // Withdrawn Routes, length-prefixed. With ADD-PATH each route is preceded by
    // its 4-octet Path Identifier (RFC 7911 §3).
    let mut withdrawn = Vec::new();
    encode_mp_prefixes(&mut withdrawn, &u.withdrawn, &u.withdrawn_path_ids, ap);
    out.extend_from_slice(&(withdrawn.len() as u16).to_be_bytes());
    out.extend_from_slice(&withdrawn);

    // Path attributes, length-prefixed.
    let mut attrs = Vec::new();
    for a in &u.attributes {
        a.encode_for(&mut attrs, four_octet, add_path);
    }
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&attrs);

    // NLRI fills the rest (no length prefix), each preceded by its Path Identifier
    // under ADD-PATH.
    encode_mp_prefixes(out, &u.nlri, &u.nlri_path_ids, ap);
}

fn decode_update(body: &[u8], four_octet: bool, add_path: AddPath) -> Result<Update, DecodeError> {
    if body.len() < 4 {
        return Err(DecodeError::TooShort);
    }
    // Where a length overruns the message, nothing after it can be located (RFC 7606
    // §3 b), and a prefix that does not parse hides the ones behind it (§5.3).
    let too_long = |what| DecodeError::update(MALFORMED_ATTRIBUTE_LIST, what);
    let prefixes = |field: &[u8], what| {
        decode_mp_prefixes(field, AFI_IPV4, add_path.ipv4_unicast)
            .ok_or_else(|| DecodeError::update(INVALID_NETWORK_FIELD, what))
    };
    let wlen = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let (field, rest) = body[2..]
        .split_at_checked(wlen)
        .ok_or_else(|| too_long("the withdrawn routes overrun the message"))?;
    let (mut withdrawn, mut withdrawn_path_ids) = prefixes(field, "a withdrawn route")?;
    let (alen, rest) = rest.split_first_chunk().ok_or(DecodeError::TooShort)?;
    let (attributes, field) = rest
        .split_at_checked(usize::from(u16::from_be_bytes(*alen)))
        .ok_or_else(|| too_long("the path attributes overrun the message"))?;
    let (nlri, nlri_path_ids) = prefixes(field, "an announced route")?;

    let DecodedAttributes {
        attributes,
        fault,
        ignored,
    } = decode_attributes(attributes, four_octet, add_path)?;
    let fault = fault.or_else(|| missing_attribute(&attributes, !nlri.is_empty()));
    let Some(fault) = fault else {
        return Ok(Update {
            withdrawn,
            attributes,
            nlri,
            nlri_path_ids,
            withdrawn_path_ids,
            malformed: ignored.map(|what| format!("{what}: ignored")),
        });
    };
    // RFC 7606 §2 "treat-as-withdraw": a fault in an attribute costs the routes it is
    // about and not the session. Without any, they may be lost behind the fault, and the
    // ones announced before would stay (§5.2).
    if nlri.is_empty() && attributes.iter().all(|a| a.announced() == 0) {
        let reason = format!("{fault}, and no route it is about");
        return Err(DecodeError::update(MALFORMED_ATTRIBUTE_LIST, reason));
    }
    withdrawn.extend(nlri);
    withdrawn_path_ids.extend(nlri_path_ids);
    let routes = attributes
        .into_iter()
        .filter(|a| PathAttribute::is_multiprotocol(a.type_code()));
    Ok(Update {
        withdrawn,
        attributes: routes.map(PathAttribute::into_withdrawal).collect(),
        withdrawn_path_ids,
        malformed: Some(format!("{fault}: routes withdrawn")),
        ..Default::default()
    })
}

/// Whether an UPDATE carries any MP_REACH_NLRI — that is, whether it advertises
/// anything through the multiprotocol attribute rather than the IPv4 NLRI field.
fn advertises_multiprotocol(attrs: &[PathAttribute]) -> bool {
    attrs.iter().any(|a| {
        matches!(
            a,
            PathAttribute::MpReachNlri { .. }
                | PathAttribute::MpReachEvpn { .. }
                | PathAttribute::MpReachFlowSpec { .. }
                | PathAttribute::MpReachSrPolicy { .. }
                | PathAttribute::MpReachLinkState { .. }
                | PathAttribute::MpReachVpn { .. }
        )
    })
}

/// Which of the well-known mandatory attributes this UPDATE needs is absent, for the log.
/// That triggers RFC 7606 treat-as-withdraw rather than a session reset.
///
/// Two advertising shapes, and they require different sets:
///
/// * **IPv4 NLRI** (RFC 4271 §5) — ORIGIN, AS_PATH *and* NEXT_HOP.
/// * **MP_REACH_NLRI** (RFC 4760 §3) — ORIGIN and AS_PATH. Not NEXT_HOP: the
///   next hop for those routes is carried *inside* MP_REACH, and §3 says such an
///   UPDATE "should not" carry the NEXT_HOP attribute at all, so requiring it
///   would reject every conformant IPv6 advertisement in existence.
///
/// The MP case was not checked. The test was `nlri.is_empty()`, and an MP-only
/// UPDATE has an empty IPv4 NLRI field — so the whole check was skipped and a
/// peer could advertise IPv6, EVPN, FlowSpec, SR-Policy or Link-State routes
/// with no ORIGIN and no AS_PATH at all. An AS_PATH nobody sent is an AS_PATH
/// with no loop to detect and no length to compare.
///
/// LOCAL_PREF is deliberately not checked here even though §3 requires it on an
/// IBGP MP UPDATE: whether a session is internal is not something the wire
/// format knows, and this function has only the bytes.
fn missing_attribute(attrs: &[PathAttribute], has_ipv4_nlri: bool) -> Option<String> {
    if !has_ipv4_nlri && !advertises_multiprotocol(attrs) {
        // Advertises nothing: a pure withdraw, or an End-of-RIB marker. There is
        // no route for an attribute to describe.
        return None;
    }
    let has = |wanted: fn(&PathAttribute) -> bool| attrs.iter().any(wanted);
    let name = if !has(|a| matches!(a, PathAttribute::Origin(_))) {
        "ORIGIN"
    } else if !has(|a| matches!(a, PathAttribute::AsPath(_))) {
        "AS_PATH"
    } else if has_ipv4_nlri && !has(|a| matches!(a, PathAttribute::NextHop(_))) {
        "NEXT_HOP"
    } else {
        return None;
    };
    Some(format!("no {name}"))
}

/// The path attributes of an UPDATE that can be used.
#[derive(Default)]
struct DecodedAttributes {
    attributes: Vec<PathAttribute>,
    /// The first error for which RFC 7606 asks to treat the UPDATE as a withdrawal.
    fault: Option<String>,
    /// The first attribute that was left out without harm to the others.
    ignored: Option<String>,
}

/// Read the path attributes in `block`. It goes on after an error, since a later one may
/// be worse and the strongest reaction counts (RFC 7606 §3 h).
fn decode_attributes(
    block: &[u8],
    four_octet: bool,
    add_path: AddPath,
) -> Result<DecodedAttributes, DecodeError> {
    let mut decoded = DecodedAttributes::default();
    let ignore = |decoded: &mut DecodedAttributes, what| {
        decoded.ignored.get_or_insert(what);
    };
    let mut seen = [false; 256];
    let mut rest = block;
    while !rest.is_empty() {
        let Some((type_code, value, used)) = PathAttribute::split_first(rest) else {
            // The NLRI field is found by the total length all the same (§4).
            let what = "an attribute overruns the path attributes".to_owned();
            decoded.fault.get_or_insert(what);
            break;
        };
        let (attribute, behind) = rest.split_at(used);
        rest = behind;
        let is_repeated = std::mem::replace(&mut seen[usize::from(type_code)], true);
        if PathAttribute::is_multiprotocol(type_code) {
            if is_repeated {
                let reason = format!("attribute {type_code} twice"); // §3 g
                return Err(DecodeError::update(MALFORMED_ATTRIBUTE_LIST, reason));
            }
            let flags = attribute[0];
            match PathAttribute::decode_multiprotocol(flags, type_code, value, add_path) {
                Ok(Some(a)) => {
                    // Not the End-of-RIB marker, although nothing is left of it.
                    if a.is_empty_withdrawal() && value.len() > 3 {
                        ignore(&mut decoded, "routes of an unknown type".into());
                    }
                    decoded.attributes.push(a);
                }
                Ok(None) => ignore(&mut decoded, "routes of an unknown address family".into()),
                Err(reason) => {
                    return Err(DecodeError::Update {
                        subcode: OPTIONAL_ATTRIBUTE_ERROR,
                        data: attribute.to_vec(),
                        reason: format!("attribute {type_code}: {reason}"),
                    })
                }
            }
            continue;
        }
        if is_repeated {
            // The first one counts, whatever the others say (§3 g).
            ignore(&mut decoded, format!("attribute {type_code} twice"));
            continue;
        }
        match PathAttribute::decode_for(attribute, four_octet, add_path) {
            Some((AttrOutcome::Keep(a), _)) => decoded.attributes.push(a),
            Some((AttrOutcome::Discard, _)) => {
                ignore(&mut decoded, format!("malformed attribute {type_code}"));
            }
            None => {
                let what = format!("malformed attribute {type_code}");
                decoded.fault.get_or_insert(what);
            }
        }
    }
    Ok(decoded)
}

// --- NOTIFICATION ----------------------------------------------------------

fn encode_notification(n: &Notification, out: &mut Vec<u8>) {
    out.push(n.code);
    out.push(n.subcode);
    out.extend_from_slice(&n.data);
}

fn decode_notification(body: &[u8]) -> Result<Notification, DecodeError> {
    if body.len() < 2 {
        return Err(DecodeError::TooShort);
    }
    Ok(Notification {
        code: body[0],
        subcode: body[1],
        data: body[2..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attr::{AsPathSegment, Origin, PathAttribute};
    use crate::evpn::{EvpnNlri, Rd};
    use crate::link_state::{AFI_LINK_STATE, SAFI_LINK_STATE};
    use crate::sr_policy::SAFI_SR_POLICY;
    use crate::vpn::VpnNlri;
    use crate::vpn::SAFI_MPLS_VPN;
    use crate::{AFI_IPV6, DEFAULT_HOLD_TIME};
    use crate::{AFI_L2VPN, SAFI_EVPN};

    #[test]
    fn of_a_repeated_attribute_the_first_one_counts_rfc7606() {
        // RFC 7606 §3 g: "all the occurrences of the attribute other than the first one
        // SHALL be discarded", also when the first is discarded for an error of its own.
        let decode = |attrs: &[u8]| decode_attributes(attrs, false, AddPath::NONE).unwrap();
        let once = decode(&[0x40, 1, 1, 0]);
        assert_eq!(once.ignored, None);
        let twice = decode(&[0x40, 1, 1, 0, 0x40, 1, 1, 2]);
        assert_eq!(twice.attributes, vec![PathAttribute::Origin(Origin::Igp)]);
        assert_eq!(twice.fault, None);
        assert_eq!(twice.ignored.as_deref(), Some("attribute 1 twice"));
        let discarded = decode(&[0x40, 6, 1, 0, 0x40, 6, 0]);
        assert_eq!(discarded.attributes, vec![]);
    }

    fn ip(o: [u8; 4]) -> Ipv4Addr {
        Ipv4Addr::from(o)
    }
    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn roundtrip(msg: Message) {
        // Default to the 4-octet wire width; messages without AS_PATH are width-
        // agnostic anyway.
        roundtrip_w(msg, true);
    }

    fn roundtrip_w(msg: Message, four_octet: bool) {
        let bytes = msg.encode(four_octet, AddPath::NONE);
        assert_eq!(&bytes[..16], &MARKER);
        assert_eq!(
            u16::from_be_bytes([bytes[16], bytes[17]]) as usize,
            bytes.len()
        );
        assert_eq!(
            Message::decode(&bytes, four_octet, AddPath::NONE).expect("decodes"),
            msg
        );
    }

    #[test]
    fn keepalive_is_header_only() {
        let bytes = Message::Keepalive.encode(true, AddPath::NONE);
        assert_eq!(bytes.len(), HEADER_LEN);
        roundtrip(Message::Keepalive);
    }

    /// Frame an UPDATE `body` (everything after the message type octet) into a full
    /// BGP message: marker + total-length + type(2) + body.
    fn frame_update(body: &[u8]) -> Vec<u8> {
        let mut m = Vec::with_capacity(HEADER_LEN + body.len());
        m.extend_from_slice(&MARKER);
        m.extend_from_slice(&((HEADER_LEN + body.len()) as u16).to_be_bytes());
        m.push(2); // UPDATE
        m.extend_from_slice(body);
        m
    }

    /// Assemble an UPDATE body from an attribute block and one IPv4 NLRI prefix
    /// (10.0.0.0/24), with no withdrawn routes.
    fn update_body(attrs: &[u8]) -> Vec<u8> {
        let mut body = vec![0, 0]; // Withdrawn Routes Length = 0
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend_from_slice(attrs);
        body.extend_from_slice(&[24, 10, 0, 0]); // NLRI 10.0.0.0/24
        body
    }

    #[test]
    fn malformed_optional_attribute_treats_update_as_withdraw() {
        // A syntactically-valid path (ORIGIN, AS_PATH, NEXT_HOP) plus a *malformed*
        // optional MED (length 3, but MED must be 4 octets). RFC 7606: this must not
        // reset the session — the UPDATE's NLRI is withdrawn instead.
        let mut attrs = Vec::new();
        PathAttribute::Origin(Origin::Igp).encode(&mut attrs, true);
        PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]).encode(&mut attrs, true);
        PathAttribute::NextHop(ip([10, 0, 0, 1])).encode(&mut attrs, true);
        attrs.extend_from_slice(&[0x80, 4, 3, 0, 0, 0]); // MED: optional, type 4, len 3

        let msg = frame_update(&update_body(&attrs));
        let decoded = Message::decode(&msg, true, AddPath::NONE).expect("decodes, not a reset");
        let Message::Update(u) = decoded else {
            panic!("expected UPDATE")
        };
        assert_eq!(
            u.withdrawn,
            vec![p("10.0.0.0/24")],
            "NLRI must be withdrawn"
        );
        assert!(u.nlri.is_empty(), "no NLRI is advertised");
        assert!(
            u.attributes.is_empty(),
            "attributes are dropped on treat-as-withdraw"
        );
    }

    #[test]
    fn missing_mandatory_attribute_treats_update_as_withdraw() {
        // ORIGIN + NEXT_HOP present but AS_PATH missing, with NLRI: a well-known
        // mandatory attribute is absent, so RFC 7606 treat-as-withdraw applies rather
        // than a NOTIFICATION/reset.
        let mut attrs = Vec::new();
        PathAttribute::Origin(Origin::Igp).encode(&mut attrs, true);
        PathAttribute::NextHop(ip([10, 0, 0, 1])).encode(&mut attrs, true);

        let msg = frame_update(&update_body(&attrs));
        let decoded = Message::decode(&msg, true, AddPath::NONE).expect("decodes, not a reset");
        let Message::Update(u) = decoded else {
            panic!("expected UPDATE")
        };
        assert_eq!(
            u.withdrawn,
            vec![p("10.0.0.0/24")],
            "NLRI must be withdrawn"
        );
        assert!(u.nlri.is_empty());
        assert!(u.attributes.is_empty());
    }

    /// An UPDATE body carrying only an attribute block — no IPv4 NLRI at all,
    /// which is the shape every IPv6/EVPN/FlowSpec advertisement has.
    fn mp_only_body(attrs: &[u8]) -> Vec<u8> {
        let mut body = vec![0, 0]; // Withdrawn Routes Length = 0
        body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        body.extend_from_slice(attrs);
        body
    }

    /// A well-formed MP_REACH for one IPv6 unicast prefix, as raw attribute
    /// bytes: flags · type 14 · len · AFI(2) · SAFI · NHLen · NextHop · Reserved
    /// · NLRI.
    fn mp_reach_ipv6(nh: &[u8]) -> Vec<u8> {
        let mut value = vec![0, 2, 1, nh.len() as u8];
        value.extend_from_slice(nh);
        value.push(0); // Reserved
        value.extend_from_slice(&[64, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]); // 2001:db8::/64
        let mut out = vec![0x80, 14, value.len() as u8];
        out.extend_from_slice(&value);
        out
    }

    #[test]
    fn an_mp_only_update_still_needs_origin_and_as_path_rfc4760() {
        // The hole: the mandatory-attribute check was gated on the *IPv4* NLRI
        // field being non-empty, and an MP-only UPDATE leaves that field empty —
        // so the check never ran and a peer could advertise IPv6 (or EVPN, or
        // FlowSpec) with no ORIGIN and no AS_PATH whatsoever. An AS_PATH nobody
        // sent is an AS_PATH with no loop to detect and no length to compare.
        //
        // RFC 4760 §3 requires both on any UPDATE carrying MP_REACH_NLRI.
        let bare = mp_reach_ipv6(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let decoded = Message::decode(&frame_update(&mp_only_body(&bare)), true, AddPath::NONE)
            .expect("treat-as-withdraw, not a session reset");
        let Message::Update(u) = decoded else {
            panic!("expected UPDATE")
        };
        assert_eq!(
            u.attributes,
            [PathAttribute::MpUnreachNlri {
                afi: AFI_IPV6,
                safi: SAFI_UNICAST,
                withdrawn: vec![p("2001:db8::/64")],
                path_ids: vec![],
            }],
            "an MP_REACH with no ORIGIN or AS_PATH withdraws its routes"
        );

        // And with them present it is accepted, so the check is about the
        // attributes and not about MP_REACH itself.
        let mut ok = Vec::new();
        PathAttribute::Origin(Origin::Igp).encode(&mut ok, true);
        PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]).encode(&mut ok, true);
        ok.extend_from_slice(&bare);
        let decoded = Message::decode(&frame_update(&mp_only_body(&ok)), true, AddPath::NONE)
            .expect("decodes");
        let Message::Update(u) = decoded else {
            panic!("expected UPDATE")
        };
        assert!(
            u.attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::MpReachNlri { .. })),
            "a complete MP UPDATE was rejected: {:?}",
            u.attributes
        );
    }

    #[test]
    fn an_mp_only_update_does_not_need_a_next_hop_attribute_rfc4760() {
        // The other half of RFC 4760 §3, and the reason the mandatory set had to
        // be split rather than simply applied: the next hop for MP routes is
        // carried *inside* MP_REACH, and §3 says such an UPDATE "should not"
        // carry the NEXT_HOP attribute at all. Requiring it would reject every
        // conformant IPv6 advertisement in existence.
        let mut attrs = Vec::new();
        PathAttribute::Origin(Origin::Igp).encode(&mut attrs, true);
        PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]).encode(&mut attrs, true);
        attrs.extend_from_slice(&mp_reach_ipv6(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        let decoded = Message::decode(&frame_update(&mp_only_body(&attrs)), true, AddPath::NONE)
            .expect("decodes");
        let Message::Update(u) = decoded else {
            panic!("expected UPDATE")
        };
        assert!(
            u.attributes
                .iter()
                .any(|a| matches!(a, PathAttribute::MpReachNlri { .. })),
            "an MP UPDATE was rejected for lacking a NEXT_HOP it must not carry"
        );
    }

    #[test]
    fn a_message_longer_than_the_contract_allows_is_refused_rfc4271() {
        // RFC 4271 §4.1 bounds a BGP message at 4096 octets, and this crate
        // negotiates no RFC 8654 extended-message capability, so 4096 is the
        // whole of it. The lower bound was checked here and the upper was not;
        // `wren-daemon` bounds it while framing, so the daemon was never
        // exposed — but this is the public entry point and what the fuzz target
        // drives.
        let body = vec![0u8; MAX_MESSAGE_LEN + 1 - HEADER_LEN];
        let mut m = Vec::new();
        m.extend_from_slice(&MARKER);
        m.extend_from_slice(&((HEADER_LEN + body.len()) as u16).to_be_bytes());
        m.push(4); // KEEPALIVE, so only the length can be what is wrong
        m.extend_from_slice(&body);
        assert_eq!(m.len(), MAX_MESSAGE_LEN + 1);
        assert!(
            matches!(
                Message::decode(&m, true, AddPath::NONE),
                Err(DecodeError::BadLength { .. })
            ),
            "a {}-octet message was accepted",
            m.len()
        );

        // Exactly 4096 is still legal — the bound is inclusive.
        let body = vec![0u8; MAX_MESSAGE_LEN - HEADER_LEN];
        let mut m = Vec::new();
        m.extend_from_slice(&MARKER);
        m.extend_from_slice(&(MAX_MESSAGE_LEN as u16).to_be_bytes());
        m.push(2); // UPDATE — a KEEPALIVE must have an empty body
        m.extend_from_slice(&body);
        assert!(
            !matches!(
                Message::decode(&m, true, AddPath::NONE),
                Err(DecodeError::BadLength { .. })
            ),
            "the largest legal message was refused for its length"
        );
    }

    #[test]
    fn an_open_with_a_reserved_as_or_a_zero_identifier_is_refused() {
        // RFC 7607 §2: AS 0 is reserved and an OPEN carrying it must be refused.
        // RFC 6286 §2.2: a BGP Identifier is valid iff it is a non-zero 4-octet
        // integer. Neither was checked, and both feed comparisons that assume
        // the value cannot occur — AS 0 every AS-0 test in the decision process,
        // the identifier the tie-break and collision detection.
        let open = |my_as: u16, id: [u8; 4]| {
            let mut body = vec![VERSION];
            body.extend_from_slice(&my_as.to_be_bytes());
            body.extend_from_slice(&180u16.to_be_bytes());
            body.extend_from_slice(&id);
            body.push(0); // no optional parameters
            let mut m = Vec::new();
            m.extend_from_slice(&MARKER);
            m.extend_from_slice(&((HEADER_LEN + body.len()) as u16).to_be_bytes());
            m.push(1); // OPEN
            m.extend_from_slice(&body);
            Message::decode(&m, true, AddPath::NONE)
        };
        assert!(
            open(0, [10, 0, 0, 1]).is_err(),
            "AS 0 was accepted in an OPEN"
        );
        assert!(
            open(65001, [0, 0, 0, 0]).is_err(),
            "a zero BGP Identifier was accepted"
        );
        // AS_TRANS is not this case: a four-octet speaker puts it here on purpose.
        assert!(open(23456, [10, 0, 0, 1]).is_ok(), "AS_TRANS was refused");
        assert!(
            open(65001, [10, 0, 0, 1]).is_ok(),
            "a valid OPEN was refused"
        );
    }

    #[test]
    fn atomic_aggregate_wrong_length_is_discard_not_withdraw_rfc7606() {
        // RFC 7606 §7.6/§7.7: ATOMIC_AGGREGATE and AGGREGATOR cannot influence route
        // selection, so a malformed one is discarded on its own — the UPDATE's NLRI
        // stays *advertised* rather than being withdrawn as a malformed MED would be.
        // type 6 len 1 (must be 0); type 7 len 10 (must be 8 at a 4-octet AS width).
        for broken in [
            vec![0x40, 6, 1, 0],
            vec![0xC0, 7, 10, 0, 0, 0, 1, 10, 0, 0, 1, 9, 9],
        ] {
            let type_code = broken[1];
            let mut attrs = Vec::new();
            PathAttribute::Origin(Origin::Igp).encode(&mut attrs, true);
            PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])])
                .encode(&mut attrs, true);
            PathAttribute::NextHop(ip([10, 0, 0, 1])).encode(&mut attrs, true);
            attrs.extend_from_slice(&broken);

            let msg = frame_update(&update_body(&attrs));
            let Message::Update(u) = Message::decode(&msg, true, AddPath::NONE).expect("decodes")
            else {
                panic!("expected UPDATE")
            };
            assert_eq!(
                u.nlri,
                vec![p("10.0.0.0/24")],
                "type {type_code}: NLRI is kept"
            );
            assert!(
                u.withdrawn.is_empty(),
                "type {type_code}: nothing withdrawn"
            );
            assert_eq!(
                u.attributes.len(),
                3,
                "type {type_code}: only the good three"
            );
            assert!(
                !u.attributes.iter().any(|a| a.type_code() == type_code),
                "type {type_code}: the malformed attribute itself is gone"
            );
        }
    }

    /// MED with three octets instead of four: malformed, and not a duplicate.
    const BAD_MED: [u8; 6] = [0x80, 4, 3, 0, 0, 0];

    fn decode_mp_only(attrs: &[u8]) -> Update {
        let msg = frame_update(&mp_only_body(attrs));
        match Message::decode(&msg, true, AddPath::NONE).expect("decodes, not a reset") {
            Message::Update(u) => u,
            other => panic!("expected UPDATE, got {other:?}"),
        }
    }

    fn encoded(attrs: &[PathAttribute]) -> Vec<u8> {
        let mut out = Vec::new();
        for a in attrs {
            a.encode(&mut out, true);
        }
        out
    }

    #[test]
    fn treat_as_withdraw_covers_the_routes_of_mp_reach_rfc7606() {
        // RFC 7606 §2: treat-as-withdraw is for every route of the UPDATE, "just as if
        // the routes had been listed in the WITHDRAWN ROUTES field (or in the
        // MP_UNREACH_NLRI attribute if appropriate)".
        let evpn = EvpnNlri::Imet {
            rd: Rd([0, 1, 10, 0, 0, 1, 0, 1]),
            eth_tag: 0,
            orig_ip: "10.0.0.1".parse().unwrap(),
        };
        let vpn = VpnNlri {
            rd: Rd([0, 1, 10, 0, 0, 1, 0, 1]),
            prefix: p("10.9.0.0/16"),
            label: 100,
        };
        let v6 = p("2001:db8:1::/48");
        let v6_next_hop = vec![0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let unicast = |afi, prefix| {
            (
                PathAttribute::MpReachNlri {
                    afi,
                    safi: SAFI_UNICAST,
                    next_hop: v6_next_hop.clone(),
                    nlri: vec![prefix],
                    path_ids: vec![],
                },
                PathAttribute::MpUnreachNlri {
                    afi,
                    safi: SAFI_UNICAST,
                    withdrawn: vec![prefix],
                    path_ids: vec![],
                },
            )
        };
        let mut vpn_next_hop = vec![0; 8];
        vpn_next_hop.extend_from_slice(&[10, 0, 0, 1]);
        let cases = [
            unicast(AFI_IPV6, v6),
            // IPv4 with an IPv6 next hop (RFC 8950).
            unicast(AFI_IPV4, p("10.1.0.0/16")),
            (
                PathAttribute::MpReachEvpn {
                    next_hop: vec![10, 0, 0, 1],
                    nlri: vec![evpn.clone()],
                },
                PathAttribute::MpUnreachEvpn {
                    withdrawn: vec![evpn],
                },
            ),
            (
                PathAttribute::MpReachVpn {
                    next_hop: vpn_next_hop,
                    nlri: vec![vpn],
                },
                PathAttribute::MpUnreachVpn {
                    withdrawn: vec![vpn],
                },
            ),
        ];
        let path = encoded(&[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]),
        ]);
        for (reach, unreach) in cases {
            let reach = encoded(&[reach]);
            let before = [reach.as_slice(), &path, &BAD_MED].concat();
            let after = [BAD_MED.as_slice(), &path, &reach].concat();
            let no_path = reach.clone();
            for (what, attrs) in [
                ("malformed attribute after MP_REACH", before),
                ("malformed attribute before MP_REACH", after),
                ("mandatory attributes missing", no_path),
            ] {
                let u = decode_mp_only(&attrs);
                assert_eq!(u.attributes, vec![unreach.clone()], "{what}");
                assert_eq!(u.end_of_rib(), None, "{what}");
            }
        }
    }

    /// With ADD-PATH for IPv4 unicast, its routes carry Path Identifiers in MP_REACH_NLRI
    /// and MP_UNREACH_NLRI too (RFC 7911 §3, RFC 8950). Taken for routes, those octets
    /// are `0.0.0.0/0` and worse.
    #[test]
    fn multiprotocol_ipv4_routes_carry_path_identifiers_with_add_path() {
        let path = encoded(&[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]),
        ]);
        for next_hop in [vec![10, 0, 0, 1], vec![0x20; 16]] {
            let mut reach = vec![0, 1, 1, next_hop.len() as u8];
            reach.extend_from_slice(&next_hop);
            reach.push(0); // Reserved
            reach.extend_from_slice(&[0, 0, 0, 1, 24, 10, 1, 2]);
            reach.extend_from_slice(&[0, 0, 0, 2, 24, 10, 1, 2]);
            let unreach = [0, 1, 1, 0, 0, 0, 7, 24, 10, 1, 3];
            let mut attrs = vec![0x80, 14, reach.len() as u8];
            attrs.extend_from_slice(&reach);
            attrs.extend_from_slice(&[0x80, 15, unreach.len() as u8]);
            attrs.extend_from_slice(&unreach);
            attrs.extend_from_slice(&path);
            let wire = frame_update(&mp_only_body(&attrs));
            let ap = AddPath::ipv4(true);
            let Message::Update(u) = Message::decode(&wire, true, ap).unwrap() else {
                panic!("expected UPDATE")
            };
            let reach = PathAttribute::MpReachNlri {
                afi: AFI_IPV4,
                safi: SAFI_UNICAST,
                next_hop,
                nlri: vec![p("10.1.2.0/24"), p("10.1.2.0/24")],
                path_ids: vec![1, 2],
            };
            let unreach = PathAttribute::MpUnreachNlri {
                afi: AFI_IPV4,
                safi: SAFI_UNICAST,
                withdrawn: vec![p("10.1.3.0/24")],
                path_ids: vec![7],
            };
            assert_eq!(u.attributes[..2], [reach, unreach]);
            assert_eq!(Message::Update(u).encode(true, ap), wire);
        }
        // IPv6 has no ADD-PATH on such a session.
        let v6 = PathAttribute::MpUnreachNlri {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
            withdrawn: vec![p("2001:db8:1::/48")],
            path_ids: vec![],
        };
        let update = Message::Update(Update {
            attributes: vec![v6],
            ..Default::default()
        });
        let wire = update.encode(true, AddPath::ipv4(true));
        assert_eq!(wire, update.encode(true, AddPath::NONE));
        assert_eq!(
            Message::decode(&wire, true, AddPath::ipv4(true)),
            Ok(update)
        );
    }

    /// The NOTIFICATION with which an UPDATE of these attributes and 10.0.0.0/24, or of
    /// the attributes alone, ends the session.
    fn reset_by(attrs: &[u8], with_nlri: bool) -> Notification {
        let body = if with_nlri {
            update_body(attrs)
        } else {
            mp_only_body(attrs)
        };
        let error = Message::decode(&frame_update(&body), true, AddPath::NONE)
            .expect_err(&format!("{attrs:02x?} does not end the session"));
        error.notification().expect("a NOTIFICATION for the peer")
    }

    #[test]
    fn treat_as_withdraw_keeps_the_withdrawals_of_mp_unreach() {
        let unreach = PathAttribute::MpUnreachNlri {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
            withdrawn: vec![p("2001:db8:2::/48")],
            path_ids: vec![],
        };
        let attrs = [encoded(std::slice::from_ref(&unreach)), BAD_MED.to_vec()].concat();
        let msg = frame_update(&update_body(&attrs));
        let Ok(Message::Update(u)) = Message::decode(&msg, true, AddPath::NONE) else {
            panic!("expected UPDATE")
        };
        assert_eq!(u.attributes, vec![unreach]);
        assert_eq!(u.withdrawn, vec![p("10.0.0.0/24")]);
        // RFC 7606 §5.2: an attribute that is not about the withdrawn routes, and no
        // route that it could be about.
        assert_eq!(reset_by(&attrs, false).subcode, MALFORMED_ATTRIBUTE_LIST);
    }

    #[test]
    fn routes_that_cannot_be_read_end_the_session_rfc7606() {
        // Treating them as withdrawn needs to know them (§3 j). Ignored, the routes
        // announced before would stay in use.
        let path = encoded(&[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]),
            PathAttribute::NextHop(ip([10, 0, 0, 1])),
        ]);
        let good = mp_reach_ipv6(&[0x20; 16]);
        let mut cut_off = good.clone();
        cut_off.pop();
        cut_off[2] -= 1;
        let mut wrong_flags = good.clone();
        wrong_flags[0] = 0x40;
        let bad = [
            ("a prefix behind the end", cut_off),
            ("§7.11: a next hop length", mp_reach_ipv6(&[10, 0, 0, 1])),
            ("§5.3: the flags", wrong_flags),
            ("§5.3: MP_REACH below 5 octets", vec![0x80, 14, 3, 0, 2, 1]),
            ("§5.3: MP_UNREACH below 3 octets", vec![0x80, 15, 2, 0, 2]),
            ("§5.3: an IPv6 /129", vec![0x80, 15, 4, 0, 2, 1, 129]),
        ];
        for (what, attribute) in bad {
            // Also behind a fault that would only withdraw (§3 h).
            let behind_a_fault = [BAD_MED.as_slice(), &path, &attribute].concat();
            for (attrs, with_nlri) in [(&attribute, false), (&behind_a_fault, true)] {
                let sent = reset_by(attrs, with_nlri);
                assert_eq!(sent.code, 3, "{what}");
                assert_eq!(sent.subcode, OPTIONAL_ATTRIBUTE_ERROR, "{what}");
                assert_eq!(sent.data, attribute, "{what}");
            }
        }
        // The next hop length of every family, right before an NLRI field without routes.
        let families = [
            (AFI_IPV4, SAFI_UNICAST, &[4, 16, 32][..]),
            (AFI_IPV6, SAFI_UNICAST, &[16, 32]),
            (AFI_L2VPN, SAFI_EVPN, &[4, 16, 32]),
            (AFI_IPV4, SAFI_SR_POLICY, &[0, 4, 16, 32]),
            (AFI_LINK_STATE, SAFI_LINK_STATE, &[4, 16, 32]),
            (AFI_IPV4, SAFI_MPLS_VPN, &[12, 24, 48]),
        ];
        for (afi, safi, lengths) in families {
            for len in 0..=50 {
                let mut value = afi.to_be_bytes().to_vec();
                value.extend([safi, len]);
                value.resize(5 + usize::from(len), 0);
                let attribute = [&[0x80, 14, value.len() as u8], &value[..]].concat();
                let msg = frame_update(&mp_only_body(&[path.clone(), attribute].concat()));
                let read = Message::decode(&msg, true, AddPath::NONE);
                assert_eq!(read.is_ok(), lengths.contains(&len), "{afi}/{safi}: {len}");
            }
        }
        // §3 g: either attribute twice.
        let unreach = [0x80, 15, 3, 0, 2, 1];
        for twice in [good.repeat(2), unreach.repeat(2)] {
            let sent = reset_by(&[path.clone(), twice].concat(), true);
            assert_eq!(sent.subcode, MALFORMED_ATTRIBUTE_LIST);
        }
        // §5.2: MP_REACH lost behind an attribute that overruns.
        let overrun = [&[0x40, 1, 200, 0], good.as_slice()].concat();
        let sent = reset_by(&overrun, false);
        assert_eq!(sent.subcode, MALFORMED_ATTRIBUTE_LIST);
        // The base fields: a /33, and lengths behind the end of the message.
        let bodies: [(&[u8], u8); 4] = [
            (&[0, 0, 0, 0, 33, 10, 0, 0, 0, 0], INVALID_NETWORK_FIELD),
            (&[0, 2, 24, 10, 0, 0], INVALID_NETWORK_FIELD),
            (&[0, 9, 0, 0], MALFORMED_ATTRIBUTE_LIST),
            (&[0, 0, 0, 9], MALFORMED_ATTRIBUTE_LIST),
        ];
        for (body, subcode) in bodies {
            let error = Message::decode(&frame_update(body), true, AddPath::NONE).unwrap_err();
            let sent = error.notification().unwrap();
            assert_eq!(sent.subcode, subcode, "{body:?}");
        }
    }

    #[test]
    fn routes_wren_does_not_know_do_not_end_the_session() {
        let path = encoded(&[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]),
        ]);
        let known = [3, 3, 0x81, 6]; // FlowSpec: protocol = TCP
        let flow_label = [3, 13, 0x81, 6]; // RFC 8956 §3.7
        let flowspec = [&[0, 2, 133, 0, 0], &flow_label[..], &known].concat();
        // BGP-LS: an NLRI of type 6 (RFC 9514 §6) with two octets.
        let link_state = [0x40, 0x04, 71, 4, 10, 0, 0, 1, 0, 0, 6, 0, 2, 1, 2];
        let family = [0, 99, 77, 4, 10, 0, 0, 1, 0, 200];
        for (value, routes) in [(&flowspec[..], 1), (&link_state, 0), (&family, 0)] {
            let attribute = [&[0x80, 14, value.len() as u8], value].concat();
            let u = decode_mp_only(&[path.clone(), attribute].concat());
            let read: usize = u.attributes.iter().map(PathAttribute::announced).sum();
            assert_eq!(read, routes, "{value:?}");
        }
    }

    #[test]
    fn an_update_that_lost_something_is_not_an_end_of_rib_marker() {
        // Nothing usable is left of these UPDATEs, but only an UPDATE that was sent
        // empty is the marker (RFC 4724 §2). Taking one for it would flush the routes
        // retained for a restarting peer too early.
        let discarded = [0x40, 6, 1, 0]; // ATOMIC_AGGREGATE with a value
        let unknown_family = [0x80, 15, 3, 0, 99, 77];
        let unknown_rule = [0x80, 15, 7, 0, 2, 133, 3, 13, 0x81, 6];
        for attrs in [&discarded[..], &unknown_family, &unknown_rule] {
            assert_eq!(decode_mp_only(attrs).end_of_rib(), None, "{attrs:?}");
        }
        let marker = decode_mp_only(&[]);
        assert_eq!(marker.end_of_rib(), Some((AFI_IPV4, SAFI_UNICAST)));
    }

    #[test]
    fn well_formed_update_still_decodes_normally() {
        // The treat-as-withdraw path must not disturb a valid UPDATE: all mandatory
        // attributes present and well-formed → the NLRI is advertised as usual.
        let mut attrs = Vec::new();
        PathAttribute::Origin(Origin::Igp).encode(&mut attrs, true);
        PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]).encode(&mut attrs, true);
        PathAttribute::NextHop(ip([10, 0, 0, 1])).encode(&mut attrs, true);

        let msg = frame_update(&update_body(&attrs));
        let Message::Update(u) = Message::decode(&msg, true, AddPath::NONE).expect("decodes")
        else {
            panic!("expected UPDATE")
        };
        assert_eq!(u.nlri, vec![p("10.0.0.0/24")], "NLRI is advertised");
        assert!(u.withdrawn.is_empty(), "nothing withdrawn");
        assert_eq!(u.attributes.len(), 3);
    }

    #[test]
    fn route_refresh_roundtrips() {
        use crate::{AFI_IPV4, AFI_IPV6, SAFI_UNICAST};
        // Header (19) + AFI(2) + Reserved(1) + SAFI(1) = 23 octets, type 5.
        let bytes = Message::RouteRefresh {
            afi: AFI_IPV4,
            safi: SAFI_UNICAST,
        }
        .encode(true, AddPath::NONE);
        assert_eq!(bytes.len(), HEADER_LEN + 4);
        assert_eq!(bytes[18], 5); // ROUTE-REFRESH type code
        roundtrip(Message::RouteRefresh {
            afi: AFI_IPV4,
            safi: SAFI_UNICAST,
        });
        roundtrip(Message::RouteRefresh {
            afi: AFI_IPV6,
            safi: SAFI_UNICAST,
        });
        // A wrong-length body is rejected.
        let mut short = Message::RouteRefresh {
            afi: AFI_IPV4,
            safi: SAFI_UNICAST,
        }
        .encode(true, AddPath::NONE);
        short.truncate(HEADER_LEN + 3);
        short[17] = (HEADER_LEN + 3) as u8;
        assert!(matches!(
            Message::decode(&short, true, AddPath::NONE),
            Err(DecodeError::Malformed)
        ));
    }

    #[test]
    fn open_advertises_route_refresh_capability() {
        let open = Open::new(VERSION, 65001, DEFAULT_HOLD_TIME, ip([10, 0, 0, 1]));
        assert!(open.supports_route_refresh());
    }

    #[test]
    fn open_advertises_graceful_restart_capability() {
        use crate::{AFI_IPV4, AFI_IPV6, DEFAULT_RESTART_TIME, SAFI_UNICAST};
        let open = Open::new(VERSION, 65001, DEFAULT_HOLD_TIME, ip([10, 0, 0, 1]));
        assert!(open.supports_graceful_restart());
        assert_eq!(open.gr_restart_time(), Some(DEFAULT_RESTART_TIME));
        // Forwarding is preserved for both unicast families …
        assert!(open.gr_forwarding_preserved(AFI_IPV4, SAFI_UNICAST));
        assert!(open.gr_forwarding_preserved(AFI_IPV6, SAFI_UNICAST));
        // … but not for an unadvertised family.
        assert!(!open.gr_forwarding_preserved(AFI_IPV6, 2));
        assert_eq!(open.gr_family(AFI_IPV4, SAFI_UNICAST), Some(true));
        assert_eq!(open.gr_family(AFI_IPV6, 2), None);
        roundtrip(Message::Open(open));
    }

    #[test]
    fn end_of_rib_markers_are_recognised() {
        use crate::{AFI_IPV4, AFI_IPV6, SAFI_UNICAST};
        // IPv4-unicast marker: a completely empty UPDATE.
        let v4 = Update::end_of_rib_marker(AFI_IPV4, SAFI_UNICAST);
        assert_eq!(v4, Update::default());
        assert_eq!(v4.end_of_rib(), Some((AFI_IPV4, SAFI_UNICAST)));
        roundtrip(Message::Update(v4));
        // IPv6-unicast marker: an empty MP_UNREACH_NLRI, and it round-trips.
        let v6 = Update::end_of_rib_marker(AFI_IPV6, SAFI_UNICAST);
        assert_eq!(v6.end_of_rib(), Some((AFI_IPV6, SAFI_UNICAST)));
        roundtrip(Message::Update(v6));
        // VPN-IPv4 marker (RFC 4364 + RFC 4724 §2): built generically, it decodes
        // into the VPN-specific variant and is still recognised.
        let vpn = Update::end_of_rib_marker(AFI_IPV4, crate::SAFI_MPLS_VPN);
        let wire = Message::Update(vpn).encode(true, AddPath::NONE);
        let Ok(Message::Update(decoded)) = Message::decode(&wire, true, AddPath::NONE) else {
            panic!("the VPN-IPv4 End-of-RIB marker did not decode");
        };
        assert_eq!(decoded.end_of_rib(), Some((AFI_IPV4, crate::SAFI_MPLS_VPN)));
        // A real withdrawal is not an End-of-RIB marker.
        let real = Update {
            withdrawn: vec![p("10.0.0.0/8")],
            ..Update::default()
        };
        assert_eq!(real.end_of_rib(), None);
    }

    #[test]
    fn open_roundtrips_with_four_octet_as_capability() {
        let open = Open::new(VERSION, 196_618, DEFAULT_HOLD_TIME, ip([10, 0, 0, 1]));
        // A 4-octet AS is signalled as AS_TRANS on the wire, real AS in the cap.
        assert_eq!(open.my_as, crate::AS_TRANS);
        assert_eq!(open.effective_as(), 196_618);
        assert!(open.supports_four_octet_as());
        roundtrip(Message::Open(open));

        // A 2-octet AS sits directly in my_as and still advertises the capability.
        let open = Open::new(VERSION, 65001, DEFAULT_HOLD_TIME, ip([10, 0, 0, 1]));
        assert_eq!(open.my_as, 65001);
        assert_eq!(open.effective_as(), 65001);
        roundtrip(Message::Open(open));
    }

    #[test]
    fn open_advertises_and_detects_multiprotocol() {
        use crate::{AFI_IPV4, AFI_IPV6, SAFI_UNICAST};
        // Open::new advertises both unicast families out of the box. IPv4 is
        // named rather than left to RFC 4760 §8's "no MP capability at all"
        // default, which this OPEN forfeits the moment it carries the IPv6 entry
        // — a peer intersecting the advertised families would otherwise find no
        // IPv4 in the set and refuse the family outright.
        let open = Open::new(VERSION, 65001, DEFAULT_HOLD_TIME, ip([10, 0, 0, 1]));
        assert!(open.supports_multiprotocol(AFI_IPV4, SAFI_UNICAST));
        assert!(open.supports_multiprotocol(AFI_IPV6, SAFI_UNICAST));
        // A family nobody offered is still absent.
        assert!(!open.supports_multiprotocol(AFI_IPV6, crate::SAFI_FLOWSPEC));
        roundtrip(Message::Open(open));
    }

    #[test]
    fn ipv4_unicast_needs_naming_once_any_family_is() {
        use crate::{AFI_IPV4, SAFI_UNICAST};
        // Both unicast families named: IPv4 is on.
        let mut open = Open::new(VERSION, 65002, DEFAULT_HOLD_TIME, ip([10, 0, 0, 2]));
        assert!(open.supports_ipv4_unicast());
        // An IPv6-only session (FRR with IPv4 deactivated for the neighbour): the
        // OPEN lists IPv6 unicast and not IPv4, so IPv4 is not negotiated.
        open.capabilities.retain(|c| {
            !matches!(c, Capability::Multiprotocol { afi, safi }
                if *afi == AFI_IPV4 && *safi == SAFI_UNICAST)
        });
        assert!(!open.supports_ipv4_unicast());
        // No Multiprotocol capability at all: a base-protocol speaker, IPv4 only.
        open.capabilities
            .retain(|c| !matches!(c, Capability::Multiprotocol { .. }));
        assert!(open.supports_ipv4_unicast());
    }

    #[test]
    fn update_roundtrips_with_attributes_and_nlri() {
        roundtrip(Message::Update(Update {
            withdrawn: vec![p("198.51.100.0/24")],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001, 65002])]),
                PathAttribute::NextHop(ip([192, 0, 2, 1])),
                PathAttribute::LocalPref(100),
            ],
            nlri: vec![p("10.0.0.0/8"), p("203.0.113.0/24")],
            ..Default::default()
        }));
    }

    #[test]
    fn empty_update_is_a_keepalive_of_routes() {
        // A withdrawn-only / empty UPDATE is legal.
        roundtrip(Message::Update(Update::default()));
    }

    #[test]
    fn update_roundtrips_with_add_path_identifiers() {
        // With ADD-PATH (RFC 7911) every NLRI / withdrawn route on the wire carries
        // a 4-octet Path Identifier; the codec must round-trip them aligned 1:1.
        let ap = AddPath::ipv4(true);
        let update = Update {
            withdrawn: vec![p("198.51.100.0/24")],
            withdrawn_path_ids: vec![7],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![65001])]),
                PathAttribute::NextHop(ip([192, 0, 2, 1])),
            ],
            nlri: vec![p("10.0.0.0/8"), p("10.0.0.0/8")],
            nlri_path_ids: vec![1, 2],
            ..Default::default()
        };
        let bytes = Message::Update(update.clone()).encode(false, ap);
        let Message::Update(decoded) = Message::decode(&bytes, false, ap).unwrap() else {
            panic!("not an update");
        };
        assert_eq!(decoded.nlri, update.nlri);
        assert_eq!(decoded.nlri_path_ids, vec![1, 2]);
        assert_eq!(decoded.withdrawn_path_ids, vec![7]);
        // The same two prefixes with DIFFERENT path-ids are two distinct paths —
        // exactly what ADD-PATH exists to carry.
        assert_eq!(decoded.nlri.len(), 2);

        // Decoded WITHOUT add-path the 4-octet ids would be misread as prefixes —
        // proving the flag is required out-of-band (not self-describing).
        assert!(Message::decode(&bytes, false, AddPath::NONE)
            .map(|m| matches!(m, Message::Update(u) if u.nlri != update.nlri))
            .unwrap_or(true));
    }

    #[test]
    fn four_octet_speaker_interops_with_a_legacy_peer() {
        use crate::attr::reconstruct_as_path;

        // A 4-octet speaker (AS 196618) advertises toward a legacy 2-octet peer:
        // the AS_PATH is sent 2-octet (AS_TRANS in place of the big AS) and the
        // real value rides in AS4_PATH (RFC 6793).
        let update = Update {
            withdrawn: vec![],
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(vec![AsPathSegment::Sequence(vec![196_618, 65001])]),
                PathAttribute::As4Path(vec![AsPathSegment::Sequence(vec![196_618, 65001])]),
                PathAttribute::NextHop(ip([192, 0, 2, 1])),
            ],
            nlri: vec![p("10.0.0.0/8")],
            ..Default::default()
        };
        // Encode toward the legacy peer (four_octet = false).
        let bytes = Message::Update(update).encode(false, AddPath::NONE);
        let Message::Update(decoded) = Message::decode(&bytes, false, AddPath::NONE).unwrap()
        else {
            panic!("not an update");
        };

        // On the wire AS_PATH collapsed the 4-octet AS to AS_TRANS …
        let as_path = decoded.attributes.iter().find_map(|a| match a {
            PathAttribute::AsPath(s) => Some(s.clone()),
            _ => None,
        });
        assert_eq!(
            as_path,
            Some(vec![AsPathSegment::Sequence(vec![
                crate::AS_TRANS as u32,
                65001
            ])])
        );
        // … but AS4_PATH preserved the real value, and reconstruction restores it.
        let as4 = decoded.attributes.iter().find_map(|a| match a {
            PathAttribute::As4Path(s) => Some(s.clone()),
            _ => None,
        });
        assert_eq!(
            reconstruct_as_path(&as_path.unwrap(), &as4.unwrap()),
            vec![AsPathSegment::Sequence(vec![196_618, 65001])]
        );
    }

    #[test]
    fn notification_roundtrips() {
        roundtrip(Message::Notification(Notification {
            code: 6,
            subcode: 2,
            data: vec![0xde, 0xad],
        }));
    }

    #[test]
    fn decode_rejects_bad_marker_length_type_version() {
        let mut bytes = Message::Keepalive.encode(true, AddPath::NONE);
        bytes[0] ^= 0x01;
        assert_eq!(
            Message::decode(&bytes, true, AddPath::NONE),
            Err(DecodeError::BadMarker)
        );

        let mut bytes = Message::Keepalive.encode(true, AddPath::NONE);
        bytes.push(0); // length field no longer matches
        assert!(matches!(
            Message::decode(&bytes, true, AddPath::NONE),
            Err(DecodeError::BadLength { .. })
        ));

        let mut bytes = Message::Keepalive.encode(true, AddPath::NONE);
        bytes[18] = 9; // bad type
        assert_eq!(
            Message::decode(&bytes, true, AddPath::NONE),
            Err(DecodeError::BadType(9))
        );

        let mut bytes =
            Message::Open(Open::new(VERSION, 1, 90, ip([1, 1, 1, 1]))).encode(true, AddPath::NONE);
        bytes[HEADER_LEN] = 3; // version 3
        assert_eq!(
            Message::decode(&bytes, true, AddPath::NONE),
            Err(DecodeError::BadVersion(3))
        );
    }

    // =======================================================================
    // Byte-offset assertions (RFC 4271 §4)
    //
    // The `roundtrip` helper above encodes with wren and decodes with wren; it
    // checks the marker and the length field and nothing else. A field written
    // at the wrong offset is invisible to it, because the decoder reads it back
    // from the same wrong offset. The tests below name the offset the RFC names.
    // =======================================================================

    /// RFC 4271 §4.1: every message opens with a 16-octet all-ones Marker, a
    /// 2-octet Length at 16..18 covering the whole message, and a 1-octet Type
    /// at 18. §4.1 assigns OPEN 1, UPDATE 2, NOTIFICATION 3, KEEPALIVE 4, and
    /// RFC 2918 adds ROUTE-REFRESH 5.
    #[test]
    fn the_message_header_and_type_codes_are_the_ones_the_rfc_assigns() {
        for (t, code) in [
            (MessageType::Open, 1u8),
            (MessageType::Update, 2),
            (MessageType::Notification, 3),
            (MessageType::Keepalive, 4),
            (MessageType::RouteRefresh, 5),
        ] {
            assert_eq!(t.as_u8(), code, "{t:?} is message type {code}");
            assert_eq!(MessageType::from_u8(code), Some(t));
        }
        assert_eq!(MessageType::from_u8(0), None);
        assert_eq!(MessageType::from_u8(6), None);

        let b = Message::Keepalive.encode(true, AddPath::NONE);
        assert_eq!(&b[0..16], &[0xffu8; 16], "the Marker is 16 octets of 0xff");
        assert_eq!(
            &b[16..18],
            &[0, 19],
            "Length is bytes 16..18; a KEEPALIVE is 19"
        );
        assert_eq!(b[18], 4, "Type is byte 18");
        assert_eq!(b.len(), 19, "a KEEPALIVE is header-only");
    }

    /// RFC 4271 §4.2: the OPEN body is Version 19, My Autonomous System 20..22,
    /// Hold Time 22..24, BGP Identifier 24..28, Optional Parameters Length 28,
    /// then the parameters.
    ///
    /// My AS and Hold Time transposed round-trips perfectly and is fatal: the
    /// peer reads the AS number as a hold time (and vice versa), so §6.2's
    /// "Bad Peer AS" check fires and the session never opens. Note also that
    /// `my_as` is the *2-octet* field even for a 4-octet speaker — the real AS
    /// travels in the capability — so `AS_TRANS` (23456) is what a 4-octet AS
    /// must put here.
    #[test]
    fn an_open_body_is_encoded_in_the_rfc_field_order() {
        let msg = Message::Open(Open {
            version: 4,
            my_as: 0xfde8,     // 65000
            hold_time: 0x005a, // 90
            identifier: ip([10, 0, 0, 1]),
            capabilities: vec![],
        });
        let b = msg.encode(true, AddPath::NONE);
        assert_eq!(b[18], 1, "an OPEN is Type 1");
        assert_eq!(b[19], 4, "Version is byte 19");
        assert_eq!(
            &b[20..22],
            &[0xfd, 0xe8],
            "My Autonomous System is bytes 20..22"
        );
        assert_eq!(&b[22..24], &[0x00, 0x5a], "Hold Time is bytes 22..24");
        assert_eq!(&b[24..28], &[10, 0, 0, 1], "BGP Identifier is bytes 24..28");
        assert_eq!(b[28], 0, "Optional Parameters Length is byte 28");
        assert_eq!(b.len(), 29, "an OPEN with no parameters is 29 octets");
    }

    /// RFC 4271 §4.3: the UPDATE body is Withdrawn Routes Length 19..21, the
    /// withdrawn routes, Total Path Attribute Length, the attributes, then the
    /// NLRI to the end of the message — the NLRI carries no length of its own
    /// and is derived from the header Length.
    ///
    /// Swap the two length fields and a peer reads the attribute block as
    /// withdrawn routes: it withdraws prefixes nobody advertised and installs
    /// nothing. Wren's own decoder, reading them back in the same order, sees a
    /// perfectly good UPDATE.
    #[test]
    fn an_update_body_is_encoded_in_the_rfc_field_order() {
        let msg = Message::Update(Update {
            withdrawn: vec![p("192.0.2.0/24")],
            attributes: vec![PathAttribute::Origin(Origin::Igp)],
            nlri: vec![p("10.0.0.0/24")],
            nlri_path_ids: vec![],
            withdrawn_path_ids: vec![],
            ..Default::default()
        });
        let b = msg.encode(true, AddPath::NONE);
        assert_eq!(b[18], 2, "an UPDATE is Type 2");
        // One withdrawn /24 is 4 octets: a length byte plus three prefix octets.
        assert_eq!(
            &b[19..21],
            &[0, 4],
            "Withdrawn Routes Length is bytes 19..21"
        );
        assert_eq!(
            &b[21..25],
            &[24, 192, 0, 2],
            "the withdrawn prefix follows it"
        );
        // ORIGIN is 4 octets on the wire: flags, type, length, value.
        assert_eq!(
            &b[25..27],
            &[0, 4],
            "Total Path Attribute Length follows the withdrawals"
        );
        assert_eq!(&b[27..31], &[0x40, 1, 1, 0], "the ORIGIN attribute");
        assert_eq!(
            &b[31..],
            &[24, 10, 0, 0],
            "the NLRI runs to the end of the message"
        );
        assert_eq!(
            u16::from_be_bytes([b[16], b[17]]) as usize,
            b.len(),
            "only the header Length bounds the NLRI"
        );

        // An UPDATE with nothing in it is the 19-octet header plus two zero
        // length fields — the shape of an End-of-RIB marker (RFC 4724 §2).
        let eor = Message::Update(Update {
            withdrawn: vec![],
            attributes: vec![],
            nlri: vec![],
            nlri_path_ids: vec![],
            withdrawn_path_ids: vec![],
            ..Default::default()
        })
        .encode(true, AddPath::NONE);
        assert_eq!(eor.len(), 23);
        assert_eq!(&eor[19..23], &[0, 0, 0, 0]);
    }

    /// RFC 4271 §4.5: a NOTIFICATION is Error code 19, Error subcode 20, then
    /// the data. This is the last thing a peer hears before the session is torn
    /// down, and the pair is what an operator reads to find out why; transposed,
    /// every diagnosis on the far side is wrong.
    #[test]
    fn a_notification_body_is_the_code_then_the_subcode_then_data() {
        let msg = Message::Notification(Notification {
            code: 6,    // Cease
            subcode: 2, // Administrative Shutdown
            data: b"bye".to_vec(),
        });
        let b = msg.encode(true, AddPath::NONE);
        assert_eq!(b[18], 3, "a NOTIFICATION is Type 3");
        assert_eq!(b[19], 6, "Error code is byte 19");
        assert_eq!(b[20], 2, "Error subcode is byte 20");
        assert_eq!(&b[21..], b"bye", "the data follows from byte 21");
        assert_eq!(b.len(), 24);
    }

    /// RFC 2918 §3: a ROUTE-REFRESH body is AFI 19..21, a Reserved octet 21,
    /// and SAFI 22 — a fixed 23-octet message. The reserved octet between the
    /// two is easy to omit, which shifts the SAFI into it and makes the peer
    /// refresh the wrong address family (or none).
    #[test]
    fn a_route_refresh_body_has_a_reserved_octet_between_afi_and_safi() {
        let b = Message::RouteRefresh {
            afi: crate::AFI_IPV6,
            safi: crate::SAFI_UNICAST,
        }
        .encode(true, AddPath::NONE);
        assert_eq!(b[18], 5, "a ROUTE-REFRESH is Type 5");
        assert_eq!(&b[19..21], &[0, 2], "AFI is bytes 19..21; IPv6 is 2");
        assert_eq!(b[21], 0, "byte 21 is Reserved and must be zero");
        assert_eq!(b[22], 1, "SAFI is byte 22; unicast is 1");
        assert_eq!(b.len(), 23);
    }

    /// The decode side, from bytes laid out by hand rather than by wren's own
    /// encoder — the half a round trip cannot check.
    #[test]
    fn a_hand_built_open_decodes_each_field_from_its_rfc_offset() {
        let mut w = vec![0xffu8; 16];
        w.extend_from_slice(&[0, 29]); // length
        w.push(1); // OPEN
        w.push(4); // version
        w.extend_from_slice(&[0x5b, 0xa0]); // my AS = 23456 (AS_TRANS)
        w.extend_from_slice(&[0x00, 0xb4]); // hold time = 180
        w.extend_from_slice(&[192, 0, 2, 1]); // identifier
        w.push(0); // no optional parameters
        assert_eq!(w.len(), 29);
        match Message::decode(&w, true, AddPath::NONE).expect("a well-formed OPEN decodes") {
            Message::Open(o) => {
                assert_eq!(o.version, 4);
                assert_eq!(o.my_as, 23456);
                assert_eq!(o.hold_time, 180);
                assert_eq!(o.identifier, ip([192, 0, 2, 1]));
                assert!(o.capabilities.is_empty());
            }
            other => panic!("expected an OPEN, got {other:?}"),
        }
    }
}
