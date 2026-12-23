//! BGP EVPN NLRI codec (RFC 7432, updated by RFC 9136 for IP-prefix routes).
//!
//! EVPN routes ride in MP_REACH_NLRI / MP_UNREACH_NLRI under AFI 25 (L2VPN) /
//! SAFI 70 (EVPN). Each NLRI is a `(route type, length, body)` triple; the body
//! layout depends on the route type. This module implements the route types the
//! daemon speaks —
//!
//! - **Type 1** Ethernet Auto-Discovery (§7.1) — per Ethernet Segment (Ethernet
//!   Tag `MAX-ET`, for mass withdrawal and the redundancy mode) or per EVI (for
//!   aliasing and the backup path),
//! - **Type 2** MAC/IP Advertisement (§7.2) — a MAC (optionally with an IP)
//!   learned in an EVPN instance,
//! - **Type 3** Inclusive Multicast Ethernet Tag (§7.3) — "I participate in
//!   this EVI; send me BUM traffic",
//! - **Type 4** Ethernet Segment (§7.4) — "I am attached to this segment",
//!   imported only by the other PEs on it and used for DF election,
//! - **Type 5** IP Prefix (RFC 9136 §3.1) — inter-subnet forwarding,
//!
//! plus decode-and-skip for every other type (§7: unknown route types MUST be
//! ignored using the length octet, not treated as an error).
//!
//! With the VXLAN encapsulation of RFC 8365 (§5.1.3), the 3-octet "MPLS label"
//! fields carry the 24-bit VNI directly; we store the raw 24-bit value.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wren_core::Prefix;

use crate::attr::{PathAttribute, FLAG_OPTIONAL, FLAG_TRANSITIVE};

/// Address Family Identifier: L2VPN (IANA).
pub const AFI_L2VPN: u16 = 25;
/// Subsequent Address Family Identifier: EVPN (RFC 7432).
pub const SAFI_EVPN: u8 = 70;

/// EVPN route type: Ethernet Auto-Discovery (RFC 7432 §7.1).
pub const ROUTE_TYPE_ETH_AUTO_DISCOVERY: u8 = 1;
/// EVPN route type: MAC/IP Advertisement (RFC 7432 §7.2).
pub const ROUTE_TYPE_MAC_IP: u8 = 2;
/// EVPN route type: Inclusive Multicast Ethernet Tag (RFC 7432 §7.3).
pub const ROUTE_TYPE_IMET: u8 = 3;
/// EVPN route type: Ethernet Segment (RFC 7432 §7.4).
pub const ROUTE_TYPE_ETH_SEGMENT: u8 = 4;
/// EVPN route type: IP Prefix (RFC 9136 §3.1).
pub const ROUTE_TYPE_IP_PREFIX: u8 = 5;

/// The BGP Encapsulation extended community (RFC 9012 §4.1): transitive opaque
/// (0x03), sub-type 0x0c, tunnel type in the last two octets.
pub const ENCAP_EXT_COMMUNITY_TYPE: u8 = 0x03;
/// Sub-type of the Encapsulation extended community.
pub const ENCAP_EXT_COMMUNITY_SUBTYPE: u8 = 0x0c;
/// BGP tunnel encapsulation type: VXLAN (IANA, RFC 8365).
pub const TUNNEL_TYPE_VXLAN: u16 = 8;

/// Build the Encapsulation extended community for a tunnel type (RFC 9012 §4.1),
/// e.g. [`TUNNEL_TYPE_VXLAN`] on every EVPN route of a VXLAN fabric (RFC 8365 §6).
pub fn encap_ext_community(tunnel_type: u16) -> [u8; 8] {
    let t = tunnel_type.to_be_bytes();
    [
        ENCAP_EXT_COMMUNITY_TYPE,
        ENCAP_EXT_COMMUNITY_SUBTYPE,
        0,
        0,
        0,
        0,
        t[0],
        t[1],
    ]
}

/// The PMSI Tunnel path attribute type code (RFC 6514 §5).
pub const PMSI_TUNNEL_ATTR: u8 = 22;
/// PMSI tunnel type: Ingress Replication (RFC 6514 §5), the type a VXLAN VTEP
/// announces on its IMET route (RFC 8365 §5.1.3).
pub const PMSI_TUNNEL_INGRESS_REPLICATION: u8 = 6;

/// The PMSI Tunnel attribute (RFC 6514 §5) of a VXLAN IMET route: tunnel type
/// Ingress Replication, the VNI in the 3-octet label field — as a plain 24-bit
/// value, not an MPLS label shifted by four bits (RFC 8365 §5.1.3) — and the
/// endpoint the BUM traffic of the EVI is replicated to. RFC 7432 §11.2 makes the
/// attribute mandatory on a type-3 route; a receiver that does not find it has no
/// flood entry for the sending VTEP. Optional transitive; no modelled codec, so it
/// travels as an opaque attribute.
pub fn pmsi_ingress_replication(vni: u32, endpoint: IpAddr) -> PathAttribute {
    let mut value = vec![0, PMSI_TUNNEL_INGRESS_REPLICATION];
    value.extend_from_slice(&vni.to_be_bytes()[1..]);
    match endpoint {
        IpAddr::V4(a) => value.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => value.extend_from_slice(&a.octets()),
    }
    PathAttribute::Unknown {
        flags: FLAG_OPTIONAL | FLAG_TRANSITIVE,
        type_code: PMSI_TUNNEL_ATTR,
        value,
    }
}

// ---------------------------------------------------------------------------
// Route Distinguisher (RFC 4364 §4.2)
// ---------------------------------------------------------------------------

/// A Route Distinguisher: 2-octet type + 6-octet value, kept as raw wire octets.
/// Type 0 is `2-octet-AS : 4-octet-value`, type 1 is `IPv4 : 2-octet-value`,
/// type 2 is `4-octet-AS : 2-octet-value`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Rd(pub [u8; 8]);

impl Rd {
    /// A type-1 RD `router-id : value` — the conventional per-PE, per-EVI form.
    pub fn from_ip(ip: Ipv4Addr, value: u16) -> Self {
        let mut b = [0u8; 8];
        b[0] = 0;
        b[1] = 1;
        b[2..6].copy_from_slice(&ip.octets());
        b[6..8].copy_from_slice(&value.to_be_bytes());
        Rd(b)
    }

    /// A type-0 RD `2-octet-AS : value`.
    pub fn from_as2(as_num: u16, value: u32) -> Self {
        let mut b = [0u8; 8];
        b[0] = 0;
        b[1] = 0;
        b[2..4].copy_from_slice(&as_num.to_be_bytes());
        b[4..8].copy_from_slice(&value.to_be_bytes());
        Rd(b)
    }
}

impl fmt::Display for Rd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        let rd_type = u16::from_be_bytes([b[0], b[1]]);
        match rd_type {
            0 => {
                let asn = u16::from_be_bytes([b[2], b[3]]);
                let val = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
                write!(f, "{asn}:{val}")
            }
            1 => {
                let ip = Ipv4Addr::new(b[2], b[3], b[4], b[5]);
                let val = u16::from_be_bytes([b[6], b[7]]);
                write!(f, "{ip}:{val}")
            }
            2 => {
                let asn = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                let val = u16::from_be_bytes([b[6], b[7]]);
                write!(f, "{asn}:{val}")
            }
            _ => write!(
                f,
                "raw:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// Ethernet Segment Identifier (RFC 7432 §5)
// ---------------------------------------------------------------------------

/// The Ethernet Segment Identifier lives with the rest of the multihoming
/// encodings; it is re-exported here because every route type but 3 carries one.
pub use crate::evpn_es::Esi;

/// The `MAX-ET` Ethernet Tag (RFC 7432 §8.2.1): an Ethernet A-D route carrying it is
/// the per-ES route, any other tag makes it the per-EVI route.
pub const ETH_TAG_MAX: u32 = u32::MAX;

// ---------------------------------------------------------------------------
// The NLRI itself
// ---------------------------------------------------------------------------

/// One decoded EVPN NLRI. The variants mirror the wire route types; `Unknown`
/// preserves anything we don't interpret so it can be ignored per §7 (and
/// withdrawn by exact octets if the peer withdraws it).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum EvpnNlri {
    /// Type 1 — Ethernet Auto-Discovery (§7.1). With `eth_tag` [`ETH_TAG_MAX`] it
    /// is the per-ES route (§8.2.1); otherwise the per-EVI route (§8.4.1).
    EthernetAd {
        rd: Rd,
        esi: Esi,
        eth_tag: u32,
        /// The MPLS label field: 0 on the per-ES route, the VNI on a per-EVI route
        /// under VXLAN (RFC 8365 §5.1.3).
        label: u32,
    },
    /// Type 2 — MAC/IP Advertisement (§7.2).
    MacIp {
        rd: Rd,
        esi: Esi,
        eth_tag: u32,
        mac: [u8; 6],
        /// The optional IP bound to the MAC (ARP/ND suppression, IRB).
        ip: Option<IpAddr>,
        /// Label1: the L2 VNI under VXLAN encapsulation (RFC 8365 §5.1.3).
        label1: u32,
        /// Label2: the L3 VNI for symmetric IRB, when present.
        label2: Option<u32>,
    },
    /// Type 3 — Inclusive Multicast Ethernet Tag (§7.3): EVI membership + BUM.
    Imet {
        rd: Rd,
        eth_tag: u32,
        /// The originating router's IP (the local VTEP).
        orig_ip: IpAddr,
    },
    /// Type 4 — Ethernet Segment (§7.4): the originating PE is attached to `esi`.
    EthernetSegment {
        rd: Rd,
        esi: Esi,
        /// The originating router's IP — the address DF election orders by (§8.5).
        orig_ip: IpAddr,
    },
    /// Type 5 — IP Prefix (RFC 9136 §3.1): inter-subnet forwarding.
    IpPrefix {
        rd: Rd,
        esi: Esi,
        eth_tag: u32,
        prefix: Prefix,
        /// The gateway address; unspecified (all-zero) when the label/next-hop
        /// fully identifies the egress (RFC 9136 §3.2).
        gw: IpAddr,
        /// The L3 VNI under VXLAN encapsulation.
        label: u32,
    },
    /// Any route type we don't interpret (types 6 and above, or a body that does
    /// not parse): kept as raw octets so it round-trips and can be skipped per §7.
    Unknown { route_type: u8, body: Vec<u8> },
}

/// What identifies an EVPN route: its NLRI without the fields that are treated as
/// attributes of the route, which are the labels, the ESI of a type-2 and a type-5 route,
/// and the gateway address (RFC 7432 §7.1 and §7.2, RFC 9136 §3.1). An announcement
/// replaces an earlier one with the same key, and a withdrawal may name other values.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct EvpnKey(EvpnNlri);

impl EvpnNlri {
    /// What identifies this route.
    pub fn key(&self) -> EvpnKey {
        let mut key = self.clone();
        match &mut key {
            EvpnNlri::EthernetAd { label, .. } => *label = 0,
            EvpnNlri::MacIp {
                esi,
                label1,
                label2,
                ..
            } => {
                *esi = Esi::ZERO;
                *label1 = 0;
                *label2 = None;
            }
            EvpnNlri::IpPrefix {
                esi,
                prefix,
                gw,
                label,
                ..
            } => {
                *esi = Esi::ZERO;
                *gw = if prefix.is_ipv4() {
                    Ipv4Addr::UNSPECIFIED.into()
                } else {
                    Ipv6Addr::UNSPECIFIED.into()
                };
                *label = 0;
            }
            EvpnNlri::Imet { .. } | EvpnNlri::EthernetSegment { .. } | EvpnNlri::Unknown { .. } => {
            }
        }
        EvpnKey(key)
    }

    /// The wire route type of this NLRI.
    pub fn route_type(&self) -> u8 {
        match self {
            EvpnNlri::EthernetAd { .. } => ROUTE_TYPE_ETH_AUTO_DISCOVERY,
            EvpnNlri::MacIp { .. } => ROUTE_TYPE_MAC_IP,
            EvpnNlri::Imet { .. } => ROUTE_TYPE_IMET,
            EvpnNlri::EthernetSegment { .. } => ROUTE_TYPE_ETH_SEGMENT,
            EvpnNlri::IpPrefix { .. } => ROUTE_TYPE_IP_PREFIX,
            EvpnNlri::Unknown { route_type, .. } => *route_type,
        }
    }

    /// The Route Distinguisher, when the variant carries one we interpret.
    pub fn rd(&self) -> Option<Rd> {
        match self {
            EvpnNlri::EthernetAd { rd, .. }
            | EvpnNlri::MacIp { rd, .. }
            | EvpnNlri::Imet { rd, .. }
            | EvpnNlri::EthernetSegment { rd, .. }
            | EvpnNlri::IpPrefix { rd, .. } => Some(*rd),
            EvpnNlri::Unknown { .. } => None,
        }
    }

    /// The Ethernet Segment Identifier, for the route types that carry one (all
    /// but type 3). A single-homed route carries [`Esi::ZERO`].
    pub fn esi(&self) -> Option<Esi> {
        match self {
            EvpnNlri::EthernetAd { esi, .. }
            | EvpnNlri::MacIp { esi, .. }
            | EvpnNlri::EthernetSegment { esi, .. }
            | EvpnNlri::IpPrefix { esi, .. } => Some(*esi),
            EvpnNlri::Imet { .. } | EvpnNlri::Unknown { .. } => None,
        }
    }
}

/// Push an IP address as `length-in-bits, octets` — the form the IMET and
/// Ethernet Segment routes use for the originating router's IP.
fn push_ip_with_len(out: &mut Vec<u8>, ip: &IpAddr) {
    match ip {
        IpAddr::V4(a) => {
            out.push(32);
            out.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            out.push(128);
            out.extend_from_slice(&a.octets());
        }
    }
}

/// Push a 3-octet label/VNI field (the low 24 bits of `v`).
fn push_u24(out: &mut Vec<u8>, v: u32) {
    let b = v.to_be_bytes();
    out.extend_from_slice(&b[1..4]);
}

fn read_u24(buf: &[u8]) -> Option<u32> {
    let b = buf.get(..3)?;
    Some(u32::from_be_bytes([0, b[0], b[1], b[2]]))
}

fn read_u32(buf: &[u8]) -> Option<u32> {
    let b = buf.get(..4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_rd(buf: &[u8]) -> Option<Rd> {
    let b = buf.get(..8)?;
    let mut rd = [0u8; 8];
    rd.copy_from_slice(b);
    Some(Rd(rd))
}

fn read_esi(buf: &[u8]) -> Option<Esi> {
    let b = buf.get(..10)?;
    let mut esi = [0u8; 10];
    esi.copy_from_slice(b);
    Some(Esi(esi))
}

/// Read an IP address whose length is given in **bits** (32 or 128), as the
/// MAC/IP and IMET route bodies encode it. 0 bits means "absent".
fn read_ip(buf: &[u8], bits: u8) -> Option<(Option<IpAddr>, usize)> {
    match bits {
        0 => Some((None, 0)),
        32 => {
            let b = buf.get(..4)?;
            Some((Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))), 4))
        }
        128 => {
            let b = buf.get(..16)?;
            let mut o = [0u8; 16];
            o.copy_from_slice(b);
            Some((Some(IpAddr::V6(Ipv6Addr::from(o))), 16))
        }
        _ => None,
    }
}

/// Append one EVPN NLRI in wire form: route type, length, body.
pub fn encode_evpn_nlri(out: &mut Vec<u8>, nlri: &EvpnNlri) {
    let mut body = Vec::new();
    match nlri {
        EvpnNlri::EthernetAd {
            rd,
            esi,
            eth_tag,
            label,
        } => {
            body.extend_from_slice(&rd.0);
            body.extend_from_slice(&esi.0);
            body.extend_from_slice(&eth_tag.to_be_bytes());
            push_u24(&mut body, *label);
        }
        EvpnNlri::MacIp {
            rd,
            esi,
            eth_tag,
            mac,
            ip,
            label1,
            label2,
        } => {
            body.extend_from_slice(&rd.0);
            body.extend_from_slice(&esi.0);
            body.extend_from_slice(&eth_tag.to_be_bytes());
            body.push(48); // MAC address length in bits — always 48 (§7.2)
            body.extend_from_slice(mac);
            match ip {
                None => body.push(0),
                Some(IpAddr::V4(a)) => {
                    body.push(32);
                    body.extend_from_slice(&a.octets());
                }
                Some(IpAddr::V6(a)) => {
                    body.push(128);
                    body.extend_from_slice(&a.octets());
                }
            }
            push_u24(&mut body, *label1);
            if let Some(l2) = label2 {
                push_u24(&mut body, *l2);
            }
        }
        EvpnNlri::Imet {
            rd,
            eth_tag,
            orig_ip,
        } => {
            body.extend_from_slice(&rd.0);
            body.extend_from_slice(&eth_tag.to_be_bytes());
            push_ip_with_len(&mut body, orig_ip);
        }
        EvpnNlri::EthernetSegment { rd, esi, orig_ip } => {
            body.extend_from_slice(&rd.0);
            body.extend_from_slice(&esi.0);
            push_ip_with_len(&mut body, orig_ip);
        }
        EvpnNlri::IpPrefix {
            rd,
            esi,
            eth_tag,
            prefix,
            gw,
            label,
        } => {
            body.extend_from_slice(&rd.0);
            body.extend_from_slice(&esi.0);
            body.extend_from_slice(&eth_tag.to_be_bytes());
            body.push(prefix.len());
            // RFC 9136 §3.1: prefix and gateway are fixed-width (4 or 16
            // octets), the total length disambiguates v4 (34) vs v6 (58).
            match (prefix.addr(), gw) {
                (IpAddr::V4(p), IpAddr::V4(g)) => {
                    body.extend_from_slice(&p.octets());
                    body.extend_from_slice(&g.octets());
                }
                (IpAddr::V6(p), IpAddr::V6(g)) => {
                    body.extend_from_slice(&p.octets());
                    body.extend_from_slice(&g.octets());
                }
                // Mixed families cannot be encoded; emit an unspecified
                // gateway of the prefix's family instead of corrupt NLRI.
                (IpAddr::V4(p), _) => {
                    body.extend_from_slice(&p.octets());
                    body.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
                }
                (IpAddr::V6(p), _) => {
                    body.extend_from_slice(&p.octets());
                    body.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
                }
            }
            push_u24(&mut body, *label);
        }
        EvpnNlri::Unknown { body: raw, .. } => body.extend_from_slice(raw),
    }
    out.push(nlri.route_type());
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
}

/// Decode one EVPN NLRI from the front of `buf`, returning it and the bytes
/// consumed. `None` means malformed framing (truncated); a well-framed body we
/// cannot interpret becomes [`EvpnNlri::Unknown`] per §7.
pub fn decode_evpn_nlri(buf: &[u8]) -> Option<(EvpnNlri, usize)> {
    let route_type = *buf.first()?;
    let len = *buf.get(1)? as usize;
    let body = buf.get(2..2 + len)?;
    let consumed = 2 + len;
    let nlri = decode_body(route_type, body).unwrap_or(EvpnNlri::Unknown {
        route_type,
        body: body.to_vec(),
    });
    Some((nlri, consumed))
}

/// Decode a route-type body; `None` falls back to `Unknown` in the caller (a
/// body that doesn't parse is ignored, not a session error — RFC 7606 spirit).
fn decode_body(route_type: u8, body: &[u8]) -> Option<EvpnNlri> {
    match route_type {
        ROUTE_TYPE_ETH_AUTO_DISCOVERY => {
            // §7.1: a fixed 25-octet body.
            if body.len() != 25 {
                return None;
            }
            Some(EvpnNlri::EthernetAd {
                rd: read_rd(body)?,
                esi: read_esi(body.get(8..)?)?,
                eth_tag: read_u32(body.get(18..)?)?,
                label: read_u24(body.get(22..)?)?,
            })
        }
        ROUTE_TYPE_ETH_SEGMENT => {
            // §7.4: RD, ESI, then the originating IP with its length in bits —
            // 23 octets for IPv4, 35 for IPv6, nothing trailing.
            let rd = read_rd(body)?;
            let esi = read_esi(body.get(8..)?)?;
            let ip_bits = *body.get(18)?;
            let (ip, ip_len) = read_ip(body.get(19..)?, ip_bits)?;
            if body.len() != 19 + ip_len {
                return None;
            }
            Some(EvpnNlri::EthernetSegment {
                rd,
                esi,
                orig_ip: ip?, // §7.4: the originating IP is mandatory
            })
        }
        ROUTE_TYPE_MAC_IP => {
            let rd = read_rd(body)?;
            let esi = read_esi(body.get(8..)?)?;
            let eth_tag = read_u32(body.get(18..)?)?;
            let mac_len = *body.get(22)?;
            if mac_len != 48 {
                return None; // §7.2: MAC length is always 48
            }
            let mac_b = body.get(23..29)?;
            let mut mac = [0u8; 6];
            mac.copy_from_slice(mac_b);
            let ip_bits = *body.get(29)?;
            let (ip, ip_len) = read_ip(body.get(30..)?, ip_bits)?;
            let after_ip = 30 + ip_len;
            let label1 = read_u24(body.get(after_ip..)?)?;
            let rest = body.len() - (after_ip + 3);
            let label2 = if rest >= 3 {
                Some(read_u24(body.get(after_ip + 3..)?)?)
            } else {
                None
            };
            Some(EvpnNlri::MacIp {
                rd,
                esi,
                eth_tag,
                mac,
                ip,
                label1,
                label2,
            })
        }
        ROUTE_TYPE_IMET => {
            let rd = read_rd(body)?;
            let eth_tag = read_u32(body.get(8..)?)?;
            let ip_bits = *body.get(12)?;
            let (ip, _) = read_ip(body.get(13..)?, ip_bits)?;
            Some(EvpnNlri::Imet {
                rd,
                eth_tag,
                orig_ip: ip?, // §7.3: the originating IP is mandatory
            })
        }
        ROUTE_TYPE_IP_PREFIX => {
            let rd = read_rd(body)?;
            let esi = read_esi(body.get(8..)?)?;
            let eth_tag = read_u32(body.get(18..)?)?;
            let plen = *body.get(22)?;
            // Fixed-width prefix + gateway; total body length picks the family.
            let (prefix_addr, gw, after) = match body.len() {
                34 => {
                    let p = body.get(23..27)?;
                    let g = body.get(27..31)?;
                    (
                        IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], p[3])),
                        IpAddr::V4(Ipv4Addr::new(g[0], g[1], g[2], g[3])),
                        31,
                    )
                }
                58 => {
                    let mut p = [0u8; 16];
                    p.copy_from_slice(body.get(23..39)?);
                    let mut g = [0u8; 16];
                    g.copy_from_slice(body.get(39..55)?);
                    (
                        IpAddr::V6(Ipv6Addr::from(p)),
                        IpAddr::V6(Ipv6Addr::from(g)),
                        55,
                    )
                }
                _ => return None,
            };
            let label = read_u24(body.get(after..)?)?;
            let prefix = Prefix::new(prefix_addr, plen).ok()?;
            Some(EvpnNlri::IpPrefix {
                rd,
                esi,
                eth_tag,
                prefix,
                gw,
                label,
            })
        }
        _ => None,
    }
}

/// Decode a run of EVPN NLRI filling an MP_REACH/MP_UNREACH body. Trailing
/// garbage that doesn't frame as `(type, len, body)` fails the whole run —
/// the attribute is then treated per RFC 7606 by the caller.
pub fn decode_evpn_nlris(mut buf: &[u8]) -> Option<Vec<EvpnNlri>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (nlri, used) = decode_evpn_nlri(buf)?;
        out.push(nlri);
        buf = &buf[used..];
    }
    Some(out)
}

impl fmt::Display for EvpnNlri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvpnNlri::EthernetAd {
                rd,
                esi,
                eth_tag,
                label,
            } => {
                write!(f, "[1]:{rd}:{esi}:")?;
                if *eth_tag == ETH_TAG_MAX {
                    write!(f, "max-et")?;
                } else {
                    write!(f, "{eth_tag}")?;
                }
                write!(f, " label {label}")
            }
            EvpnNlri::MacIp {
                rd,
                esi,
                mac,
                ip,
                label1,
                ..
            } => {
                write!(
                    f,
                    "[2]:{rd}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                )?;
                if let Some(ip) = ip {
                    write!(f, ":{ip}")?;
                }
                write!(f, " vni {label1}")?;
                // Only a multihomed MAC names its segment, so a single-homed line
                // reads exactly as it always has.
                if !esi.is_zero() {
                    write!(f, " esi {esi}")?;
                }
                Ok(())
            }
            EvpnNlri::EthernetSegment { rd, esi, orig_ip } => {
                write!(f, "[4]:{rd}:{esi}:{orig_ip}")
            }
            EvpnNlri::Imet { rd, orig_ip, .. } => write!(f, "[3]:{rd}:{orig_ip}"),
            EvpnNlri::IpPrefix {
                rd, prefix, label, ..
            } => write!(f, "[5]:{rd}:{prefix} vni {label}"),
            EvpnNlri::Unknown { route_type, body } => {
                write!(f, "[{route_type}]:len {}", body.len())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmsi_ingress_replication_carries_the_vni_and_vtep() {
        // Byte for byte what FRR sends for VNI 10100 from VTEP 10.0.0.2.
        let attr = pmsi_ingress_replication(10100, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let PathAttribute::Unknown {
            flags,
            type_code,
            value,
        } = attr
        else {
            panic!("an opaque attribute");
        };
        assert_eq!(flags, 0xc0);
        assert_eq!(type_code, 22);
        assert_eq!(value, [0, 6, 0x00, 0x27, 0x74, 10, 0, 0, 2]);
        // An IPv6 VTEP carries a 16-octet endpoint.
        let v6 = pmsi_ingress_replication(1, "2001:db8::1".parse().unwrap());
        assert!(matches!(v6, PathAttribute::Unknown { value, .. } if value.len() == 21));
    }

    fn rd() -> Rd {
        Rd::from_ip(Ipv4Addr::new(192, 0, 2, 1), 100)
    }

    fn roundtrip(nlri: &EvpnNlri) {
        let mut buf = Vec::new();
        encode_evpn_nlri(&mut buf, nlri);
        let (decoded, used) = decode_evpn_nlri(&buf).expect("decodes");
        assert_eq!(used, buf.len());
        assert_eq!(&decoded, nlri);
    }

    #[test]
    fn mac_ip_roundtrips_without_ip() {
        roundtrip(&EvpnNlri::MacIp {
            rd: rd(),
            esi: Esi::ZERO,
            eth_tag: 0,
            mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
            ip: None,
            label1: 10100,
            label2: None,
        });
    }

    #[test]
    fn mac_ip_roundtrips_with_v4_and_l3_label() {
        roundtrip(&EvpnNlri::MacIp {
            rd: rd(),
            esi: Esi::ZERO,
            eth_tag: 0,
            mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
            ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            label1: 10100,
            label2: Some(4001),
        });
    }

    #[test]
    fn mac_ip_roundtrips_with_v6() {
        roundtrip(&EvpnNlri::MacIp {
            rd: rd(),
            esi: Esi::ZERO,
            eth_tag: 0,
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            ip: Some(IpAddr::V6("2001:db8::5".parse().unwrap())),
            label1: 10100,
            label2: None,
        });
    }

    #[test]
    fn imet_roundtrips_v4_and_v6() {
        roundtrip(&EvpnNlri::Imet {
            rd: rd(),
            eth_tag: 0,
            orig_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        });
        roundtrip(&EvpnNlri::Imet {
            rd: rd(),
            eth_tag: 0,
            orig_ip: IpAddr::V6("2001:db8::1".parse().unwrap()),
        });
    }

    #[test]
    fn ip_prefix_roundtrips_v4_and_v6() {
        roundtrip(&EvpnNlri::IpPrefix {
            rd: rd(),
            esi: Esi::ZERO,
            eth_tag: 0,
            prefix: Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)), 24).unwrap(),
            gw: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label: 4001,
        });
        roundtrip(&EvpnNlri::IpPrefix {
            rd: rd(),
            esi: Esi::ZERO,
            eth_tag: 0,
            prefix: Prefix::new("2001:db8:1::".parse().unwrap(), 64).unwrap(),
            gw: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            label: 4001,
        });
    }

    #[test]
    fn unknown_route_type_is_skipped_not_rejected() {
        // A route type we don't interpret: framing is fine, so it decodes as
        // Unknown and consumes exactly its length.
        let mut buf = vec![200, 3, 0xaa, 0xbb, 0xcc];
        buf.extend_from_slice(&[ROUTE_TYPE_IMET, 0]); // second, garbage-bodied
        let (first, used) = decode_evpn_nlri(&buf).unwrap();
        assert_eq!(
            first,
            EvpnNlri::Unknown {
                route_type: 200,
                body: vec![0xaa, 0xbb, 0xcc],
            }
        );
        assert_eq!(used, 5);
    }

    /// A type-1 ESI used by the multihoming vectors below: LACP system MAC
    /// 02:00:5e:00:00:01, port key 300.
    const ESI_LACP: [u8; 10] = [0x01, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x01, 0x2c, 0x00];

    /// Encode `nlri`, compare against the expected wire octets field by field, and
    /// decode the octets back to the same value.
    fn assert_wire(nlri: &EvpnNlri, expected: &[u8]) {
        let mut buf = Vec::new();
        encode_evpn_nlri(&mut buf, nlri);
        assert_eq!(buf, expected, "encoding of {nlri}");
        let (decoded, used) = decode_evpn_nlri(expected).expect("decodes");
        assert_eq!(used, expected.len());
        assert_eq!(&decoded, nlri);
    }

    /// RFC 7432 §7.1 / §8.2.1: the per-ES A-D route — RD, ESI, Ethernet Tag
    /// MAX-ET, MPLS label 0 — is 25 octets.
    #[test]
    fn ethernet_ad_per_es_wire_layout() {
        let nlri = EvpnNlri::EthernetAd {
            rd: rd(),
            esi: Esi(ESI_LACP),
            eth_tag: ETH_TAG_MAX,
            label: 0,
        };
        let mut expected = vec![ROUTE_TYPE_ETH_AUTO_DISCOVERY, 25];
        expected.extend_from_slice(&[0x00, 0x01, 192, 0, 2, 1, 0x00, 100]); // RD 192.0.2.1:100
        expected.extend_from_slice(&ESI_LACP);
        expected.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // MAX-ET
        expected.extend_from_slice(&[0, 0, 0]); // label
        assert_wire(&nlri, &expected);
        assert_eq!(nlri.esi(), Some(Esi(ESI_LACP)));
        assert_eq!(
            nlri.to_string(),
            "[1]:192.0.2.1:100:01:02:00:5e:00:00:01:01:2c:00:max-et label 0"
        );
    }

    /// RFC 8365 §5.1.3: the per-EVI A-D route under VXLAN carries Ethernet Tag 0
    /// and the VNI in the label field.
    #[test]
    fn ethernet_ad_per_evi_wire_layout() {
        let nlri = EvpnNlri::EthernetAd {
            rd: rd(),
            esi: Esi(ESI_LACP),
            eth_tag: 0,
            label: 10100,
        };
        let mut expected = vec![ROUTE_TYPE_ETH_AUTO_DISCOVERY, 25];
        expected.extend_from_slice(&[0x00, 0x01, 192, 0, 2, 1, 0x00, 100]);
        expected.extend_from_slice(&ESI_LACP);
        expected.extend_from_slice(&[0, 0, 0, 0]);
        expected.extend_from_slice(&[0x00, 0x27, 0x74]); // 10100
        assert_wire(&nlri, &expected);
        assert!(nlri.to_string().ends_with(":0 label 10100"));
    }

    /// RFC 7432 §7.4: RD, ESI, IP length in bits, originating IP — 23 octets for
    /// IPv4, 35 for IPv6.
    #[test]
    fn ethernet_segment_wire_layout_v4_and_v6() {
        let v4 = EvpnNlri::EthernetSegment {
            rd: rd(),
            esi: Esi(ESI_LACP),
            orig_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        };
        let mut expected = vec![ROUTE_TYPE_ETH_SEGMENT, 23];
        expected.extend_from_slice(&[0x00, 0x01, 192, 0, 2, 1, 0x00, 100]);
        expected.extend_from_slice(&ESI_LACP);
        expected.extend_from_slice(&[32, 10, 0, 0, 1]);
        assert_wire(&v4, &expected);
        assert_eq!(
            v4.to_string(),
            "[4]:192.0.2.1:100:01:02:00:5e:00:00:01:01:2c:00:10.0.0.1"
        );

        let v6 = EvpnNlri::EthernetSegment {
            rd: rd(),
            esi: Esi(ESI_LACP),
            orig_ip: "2001:db8::1".parse().unwrap(),
        };
        let mut expected = vec![ROUTE_TYPE_ETH_SEGMENT, 35];
        expected.extend_from_slice(&[0x00, 0x01, 192, 0, 2, 1, 0x00, 100]);
        expected.extend_from_slice(&ESI_LACP);
        expected.push(128);
        expected.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_wire(&v6, &expected);
        assert_eq!(v6.route_type(), ROUTE_TYPE_ETH_SEGMENT);
        assert_eq!(v6.rd(), Some(rd()));
    }

    /// A MAC/IP route from a multihomed PE keeps its ESI through decode, and the
    /// rendered route names it.
    #[test]
    fn mac_ip_with_nonzero_esi_surfaces_the_esi() {
        let nlri = EvpnNlri::MacIp {
            rd: rd(),
            esi: Esi(ESI_LACP),
            eth_tag: 0,
            mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
            ip: None,
            label1: 10100,
            label2: None,
        };
        let mut expected = vec![ROUTE_TYPE_MAC_IP, 33];
        expected.extend_from_slice(&[0x00, 0x01, 192, 0, 2, 1, 0x00, 100]);
        expected.extend_from_slice(&ESI_LACP);
        expected.extend_from_slice(&[0, 0, 0, 0, 48, 0x02, 0x00, 0x5e, 0x10, 0x00, 0x01, 0]);
        expected.extend_from_slice(&[0x00, 0x27, 0x74]);
        assert_wire(&nlri, &expected);
        let (decoded, _) = decode_evpn_nlri(&expected).unwrap();
        assert_eq!(decoded.esi(), Some(Esi(ESI_LACP)));
        assert_eq!(
            decoded.to_string(),
            "[2]:192.0.2.1:100:02:00:5e:10:00:01 vni 10100 esi 01:02:00:5e:00:00:01:01:2c:00"
        );
    }

    /// Single-homed routes render exactly as before the ESI was shown.
    #[test]
    fn single_homed_mac_ip_display_is_unchanged() {
        let nlri = EvpnNlri::MacIp {
            rd: rd(),
            esi: Esi::ZERO,
            eth_tag: 0,
            mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
            ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            label1: 10100,
            label2: None,
        };
        assert_eq!(
            nlri.to_string(),
            "[2]:192.0.2.1:100:02:00:5e:10:00:01:10.0.0.5 vni 10100"
        );
    }

    /// Bodies of the wrong size are ignored as Unknown, never misread.
    #[test]
    fn malformed_type1_and_type4_bodies_become_unknown() {
        let mut ad = Vec::new();
        encode_evpn_nlri(
            &mut ad,
            &EvpnNlri::EthernetAd {
                rd: rd(),
                esi: Esi(ESI_LACP),
                eth_tag: 0,
                label: 1,
            },
        );
        // One octet short, and one octet long.
        let mut short = ad[..ad.len() - 1].to_vec();
        short[1] = 24;
        let mut long = ad.clone();
        long.push(0);
        long[1] = 26;
        for buf in [short, long] {
            let (nlri, used) = decode_evpn_nlri(&buf).unwrap();
            assert!(matches!(nlri, EvpnNlri::Unknown { route_type: 1, .. }));
            assert_eq!(used, buf.len());
        }

        let mut es = Vec::new();
        encode_evpn_nlri(
            &mut es,
            &EvpnNlri::EthernetSegment {
                rd: rd(),
                esi: Esi(ESI_LACP),
                orig_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            },
        );
        // Trailing octet after the IPv4 address.
        let mut trailing = es.clone();
        trailing.push(0);
        trailing[1] += 1;
        // An IP length of 0: the originating IP is mandatory.
        let mut no_ip = es[..2 + 19].to_vec();
        no_ip[1] = 19;
        no_ip[2 + 18] = 0;
        // An IP length that is neither 32 nor 128.
        let mut odd = es.clone();
        odd[2 + 18] = 24;
        for buf in [trailing, no_ip, odd] {
            let (nlri, _) = decode_evpn_nlri(&buf).unwrap();
            assert!(
                matches!(nlri, EvpnNlri::Unknown { route_type: 4, .. }),
                "{buf:?}"
            );
        }
    }

    #[test]
    fn malformed_body_becomes_unknown_but_truncated_framing_fails() {
        // Well-framed but nonsense MAC/IP body → Unknown (ignored), not error.
        let buf = [ROUTE_TYPE_MAC_IP, 2, 0x01, 0x02];
        let (nlri, used) = decode_evpn_nlri(&buf).unwrap();
        assert!(matches!(nlri, EvpnNlri::Unknown { .. }));
        assert_eq!(used, 4);
        // Truncated framing (length octet promises more than the buffer has).
        assert!(decode_evpn_nlri(&[ROUTE_TYPE_MAC_IP, 40, 0x00]).is_none());
        assert!(decode_evpn_nlri(&[]).is_none());
    }

    #[test]
    fn mac_len_other_than_48_is_ignored() {
        let mut buf = Vec::new();
        encode_evpn_nlri(
            &mut buf,
            &EvpnNlri::MacIp {
                rd: rd(),
                esi: Esi::ZERO,
                eth_tag: 0,
                mac: [0; 6],
                ip: None,
                label1: 1,
                label2: None,
            },
        );
        buf[2 + 22] = 24; // corrupt the MAC length field
        let (nlri, _) = decode_evpn_nlri(&buf).unwrap();
        assert!(matches!(nlri, EvpnNlri::Unknown { .. }));
    }

    #[test]
    fn nlri_run_decodes_all_or_nothing() {
        let mut buf = Vec::new();
        encode_evpn_nlri(
            &mut buf,
            &EvpnNlri::Imet {
                rd: rd(),
                eth_tag: 0,
                orig_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            },
        );
        let one = decode_evpn_nlris(&buf).unwrap();
        assert_eq!(one.len(), 1);
        buf.push(0x07); // trailing garbage that can't frame
        assert!(decode_evpn_nlris(&buf).is_none());
    }

    #[test]
    fn rd_formats_by_type() {
        assert_eq!(rd().to_string(), "192.0.2.1:100");
        assert_eq!(Rd::from_as2(65001, 10100).to_string(), "65001:10100");
    }

    #[test]
    fn encap_community_is_vxlan_shaped() {
        let c = encap_ext_community(TUNNEL_TYPE_VXLAN);
        assert_eq!(c, [0x03, 0x0c, 0, 0, 0, 0, 0, 8]);
    }
}
