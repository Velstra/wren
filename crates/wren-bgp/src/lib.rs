//! # wren-bgp — BGP-4 (RFC 4271)
//!
//! The Border Gateway Protocol, built like [`wren_ospf`]: a dependency-free
//! (`std`-only) library holding the protocol's *pure* parts — the message and
//! path-attribute wire codec, and (later) the decision process / best-path
//! selection — so they are fully unit-testable with no sockets. The async TCP
//! session runner (port 179) that drives it lives in `wren-daemon`, behind tokio,
//! exactly as the RIP/OSPF runners do.
//!
//! What is in place so far:
//!
//! * [`message`] — the 19-byte message header (§4.1) and the four message types
//!   OPEN (§4.2), UPDATE (§4.3), NOTIFICATION (§4.5) and KEEPALIVE (§4.4), plus
//!   the NLRI / withdrawn-route prefix encoding (§4.3).
//! * [`attr`] — the UPDATE path attributes (§5): ORIGIN, AS_PATH, NEXT_HOP,
//!   MULTI_EXIT_DISC, LOCAL_PREF, ATOMIC_AGGREGATE and AGGREGATOR.
//! * [`decision`] — the decision process / best-path (§9.1.2.2).
//! * [`rib`] — the Adj-RIB-In / Loc-RIB with per-prefix path selection (§3.2).
//! * [`fsm`] — the per-peer session state machine (§8).
//!
//! The async TCP (port 179) session runner that drives all of this lives in
//! `wren-daemon` (`bgp.rs`), as the RIP/OSPF runners do.
//!
//! Multiprotocol BGP (RFC 4760) is supported at the wire-codec level: the
//! Multiprotocol Extensions capability ([`capability::Capability::Multiprotocol`],
//! code 1) advertises an `(AFI, SAFI)` pair in the OPEN, and the
//! [`attr::PathAttribute::MpReachNlri`] / [`attr::PathAttribute::MpUnreachNlri`]
//! attributes (types 14 / 15) carry IPv6-unicast reachability and withdrawals.
//! Wiring the runner to advertise and install IPv6 routes is still to come, as is
//! route reflection.
//!
//! Autonomous System numbers are **4-octet** throughout the library (RFC 6793):
//! ASNs are kept as `u32`, the 4-octet AS Number capability (`code 65`) is
//! negotiated in the OPEN, and AS_PATH is encoded 4-octet-wide between two
//! 4-octet-capable speakers. Toward a legacy 2-octet speaker the wire AS_PATH is
//! 2-octet (with [`AS_TRANS`] standing in for any AS that does not fit), and the
//! 4-octet values ride through transitively in AS4_PATH / AS4_AGGREGATOR. See
//! [`capability`] and [`attr::reconstruct_as_path`].

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wren_core::Prefix;

pub mod attr;
pub mod bmp;
pub mod capability;
pub mod community;
pub mod decision;
pub mod evpn;
pub mod evpn_es;
pub mod evpn_mh;
pub mod evpn_rib;
pub mod ext_community;
pub mod flowspec;
pub mod flowspec_rib;
pub mod fsm;
pub mod large_community;
pub mod link_state;
pub mod link_state_rib;
pub mod message;
pub mod nexthop;
pub mod rib;
pub mod rpki;
pub mod rtr;
pub mod sr_policy;
pub mod sr_policy_rib;
pub mod srv6;
pub mod vpn;
pub mod vpn_rib;

pub use nexthop::{decode_v6_next_hop, encode_v6_next_hop};

// ===========================================================================
// Protocol constants (RFC 4271)
// ===========================================================================

/// The BGP version this crate speaks (§4.2).
pub const VERSION: u8 = 4;

/// The well-known TCP port BGP listens on (§4).
pub const PORT: u16 = 179;

/// The 19-byte message header length: 16-byte marker + 2-byte length + 1 type.
pub const HEADER_LEN: usize = 19;

/// The message Marker (§4.1): all ones (historically the authentication field).
pub const MARKER: [u8; 16] = [0xff; 16];

/// The largest a BGP message may be, header included (§4.1).
pub const MAX_MESSAGE_LEN: usize = 4096;

/// The smallest a BGP message may be — a header-only KEEPALIVE (§4.1).
pub const MIN_MESSAGE_LEN: usize = HEADER_LEN;

/// A conventional default Hold Time, in seconds (§4.2 suggests 90; many use 180).
pub const DEFAULT_HOLD_TIME: u16 = 180;

/// The Restart Time advertised in the Graceful Restart capability (RFC 4724 §3),
/// in seconds: how long a helper should retain this speaker's routes after the
/// session drops, awaiting its return. The 12-bit field caps it at 4095.
pub const DEFAULT_RESTART_TIME: u16 = 120;

// ---------------------------------------------------------------------------
// Multiprotocol address families (RFC 4760 / IANA) — used by MP-BGP.
// ---------------------------------------------------------------------------

/// Address Family Identifier: IPv4.
pub const AFI_IPV4: u16 = 1;
/// Address Family Identifier: IPv6.
pub const AFI_IPV6: u16 = 2;
/// Subsequent Address Family Identifier: unicast forwarding.
pub const SAFI_UNICAST: u8 = 1;
/// Address Family Identifier: L2VPN — re-exported from [`evpn`].
pub use evpn::{AFI_L2VPN, SAFI_EVPN};
/// Subsequent Address Family Identifier: FlowSpec (RFC 8955) — re-exported from
/// [`flowspec`]. Rides under AFI 1 (IPv4) and AFI 2 (IPv6).
pub use flowspec::SAFI_FLOWSPEC;
/// Address Family / SAFI for BGP-LS (RFC 7752) — re-exported from [`link_state`].
pub use link_state::{AFI_LINK_STATE, SAFI_LINK_STATE};
/// Subsequent Address Family Identifier: SR Policy (SAFI 73) — re-exported from
/// [`sr_policy`]. Rides under AFI 1 (IPv4) and AFI 2 (IPv6) endpoints.
pub use sr_policy::SAFI_SR_POLICY;
/// Subsequent Address Family Identifier: MPLS-labeled VPN (SAFI 128, RFC 4364) —
/// re-exported from [`vpn`]. Under AFI 1 it carries VPN-IPv4 ("VPNv4").
pub use vpn::SAFI_MPLS_VPN;

/// The reserved 2-octet AS number that stands in for a 4-octet AS in any field a
/// legacy (2-octet) speaker reads — the OPEN `my_as` and a 2-octet AS_PATH /
/// AGGREGATOR (RFC 6793 §4 / RFC 4893).
pub const AS_TRANS: u16 = 23456;

/// Fit a 4-octet AS into a 2-octet field: itself when it fits, [`AS_TRANS`]
/// otherwise (RFC 6793 §4).
pub(crate) fn as_trans_fit(as_num: u32) -> u16 {
    if as_num > u16::MAX as u32 {
        AS_TRANS
    } else {
        as_num as u16
    }
}

/// The message types carried in the header's Type field (§4.1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MessageType {
    /// Open a session and negotiate parameters (§4.2).
    Open,
    /// Advertise/withdraw routes (§4.3).
    Update,
    /// Report an error and close the session (§4.5).
    Notification,
    /// Keep the session alive (§4.4).
    Keepalive,
    /// Ask the peer to re-advertise its Adj-RIB-Out (RFC 2918).
    RouteRefresh,
}

impl MessageType {
    /// Decode the on-wire Type byte.
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => MessageType::Open,
            2 => MessageType::Update,
            3 => MessageType::Notification,
            4 => MessageType::Keepalive,
            5 => MessageType::RouteRefresh,
            _ => return None,
        })
    }

    /// The on-wire Type byte.
    pub fn as_u8(self) -> u8 {
        match self {
            MessageType::Open => 1,
            MessageType::Update => 2,
            MessageType::Notification => 3,
            MessageType::Keepalive => 4,
            MessageType::RouteRefresh => 5,
        }
    }
}

// ===========================================================================
// NLRI prefix encoding (§4.3) — shared by NLRI and withdrawn routes.
// ===========================================================================
//
// A prefix is one length octet (the prefix length in bits) followed by the
// minimum number of whole octets needed to hold those bits (`ceil(len/8)`), most
// significant first. Base RFC 4271 NLRI is IPv4; IPv6 NLRI rides in MP-BGP.

/// Append `prefix` in BGP NLRI form (IPv4 only).
pub(crate) fn encode_prefix(out: &mut Vec<u8>, prefix: &Prefix) {
    let len = prefix.len();
    out.push(len);
    let octets = match prefix.addr() {
        IpAddr::V4(a) => a.octets(),
        IpAddr::V6(_) => return, // IPv4-only here
    };
    let n = len.div_ceil(8) as usize;
    out.extend_from_slice(&octets[..n]);
}

/// Decode a BGP NLRI prefix (IPv4) from the front of `buf`, returning the prefix
/// and the number of bytes consumed.
pub(crate) fn decode_prefix(buf: &[u8]) -> Option<(Prefix, usize)> {
    let len = *buf.first()?;
    if len > 32 {
        return None;
    }
    let n = (len as usize).div_ceil(8);
    if buf.len() < 1 + n {
        return None;
    }
    let mut octets = [0u8; 4];
    octets[..n].copy_from_slice(&buf[1..1 + n]);
    let prefix = Prefix::new(IpAddr::V4(Ipv4Addr::from(octets)), len).ok()?;
    Some((prefix, 1 + n))
}

/// Append `prefix` in BGP NLRI form for **either** address family — the length
/// octet plus the minimal whole octets of the address (`ceil(len/8)`). This is the
/// MP-BGP NLRI encoding (RFC 4760 §3/§4), where the address family is implied by
/// the enclosing MP_REACH_NLRI / MP_UNREACH_NLRI AFI rather than the prefix itself.
pub(crate) fn encode_prefix_any(out: &mut Vec<u8>, prefix: &Prefix) {
    let len = prefix.len();
    out.push(len);
    let n = len.div_ceil(8) as usize;
    match prefix.addr() {
        IpAddr::V4(a) => out.extend_from_slice(&a.octets()[..n]),
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()[..n]),
    }
}

/// Decode a BGP IPv6 NLRI prefix from the front of `buf` (the MP-BGP counterpart
/// of [`decode_prefix`] for AFI IPv6), returning the prefix and the bytes consumed.
pub(crate) fn decode_prefix_v6(buf: &[u8]) -> Option<(Prefix, usize)> {
    let len = *buf.first()?;
    if len > 128 {
        return None;
    }
    let n = (len as usize).div_ceil(8);
    if buf.len() < 1 + n {
        return None;
    }
    let mut octets = [0u8; 16];
    octets[..n].copy_from_slice(&buf[1..1 + n]);
    let prefix = Prefix::new(IpAddr::V6(Ipv6Addr::from(octets)), len).ok()?;
    Some((prefix, 1 + n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn message_type_roundtrips() {
        for t in [
            MessageType::Open,
            MessageType::Update,
            MessageType::Notification,
            MessageType::Keepalive,
            MessageType::RouteRefresh,
        ] {
            assert_eq!(MessageType::from_u8(t.as_u8()), Some(t));
        }
        assert_eq!(MessageType::from_u8(0), None);
        assert_eq!(MessageType::from_u8(6), None);
    }

    #[test]
    fn prefix_roundtrips_at_byte_boundaries() {
        for s in [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "192.168.0.0/16",
            "203.0.113.0/24",
            "198.51.100.7/32",
        ] {
            let mut buf = Vec::new();
            encode_prefix(&mut buf, &p(s));
            let (decoded, used) = decode_prefix(&buf).expect("decodes");
            assert_eq!(decoded, p(s));
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn prefix_uses_minimum_octets() {
        // /24 takes 3 address octets, /17 takes 3 too, /0 takes none.
        let mut buf = Vec::new();
        encode_prefix(&mut buf, &p("203.0.113.0/24"));
        assert_eq!(buf, vec![24, 203, 0, 113]);

        let mut buf = Vec::new();
        encode_prefix(&mut buf, &p("0.0.0.0/0"));
        assert_eq!(buf, vec![0]);

        let mut buf = Vec::new();
        encode_prefix(&mut buf, &p("10.128.0.0/9"));
        assert_eq!(buf, vec![9, 10, 128]);
    }

    #[test]
    fn decode_rejects_overlong_and_truncated() {
        assert!(decode_prefix(&[33, 1, 2, 3, 4, 5]).is_none()); // len > 32
        assert!(decode_prefix(&[24, 203, 0]).is_none()); // needs 3 octets, has 2
        assert!(decode_prefix(&[]).is_none());
    }

    #[test]
    fn ipv6_prefix_roundtrips_via_any_codec() {
        for s in [
            "::/0",
            "2001:db8::/32",
            "2001:db8:99::/64",
            "2001:db8::1/128",
        ] {
            let mut buf = Vec::new();
            encode_prefix_any(&mut buf, &p(s));
            let (decoded, used) = decode_prefix_v6(&buf).expect("decodes");
            assert_eq!(decoded, p(s));
            assert_eq!(used, buf.len());
        }
        // A /64 takes the length octet plus 8 address octets, no more.
        let mut buf = Vec::new();
        encode_prefix_any(&mut buf, &p("2001:db8:99::/64"));
        assert_eq!(
            buf,
            vec![64, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x99, 0x00, 0x00]
        );
    }

    #[test]
    fn decode_v6_rejects_overlong_and_truncated() {
        assert!(decode_prefix_v6(&[129, 0]).is_none()); // len > 128
        assert!(decode_prefix_v6(&[64, 0x20, 0x01]).is_none()); // needs 8 octets, has 2
        assert!(decode_prefix_v6(&[]).is_none());
    }
}
