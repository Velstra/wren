//! BGP/MPLS IP VPN NLRI codec — VPN-IPv4 (RFC 4364), AFI 1 / SAFI 128.
//!
//! A VPN-IPv4 route rides in MP_REACH_NLRI / MP_UNREACH_NLRI (RFC 4760) under
//! AFI 1 (IPv4) / SAFI 128 (MPLS-labeled VPN address). Each NLRI is the labeled
//! encoding of RFC 8277 §2 wrapped around a VPN-IPv4 address (RFC 4364 §4.3.4):
//!
//! ```text
//! +---------------------------+
//! |   Length (1 octet, bits)  |  = 24 × labels + 64 + prefix length
//! +---------------------------+
//! |   Label (3 octets)        |  20-bit label · 3-bit TC · 1-bit S (bottom of stack)
//! +---------------------------+
//! |   Route Distinguisher (8) |  RFC 4364 §4.2, types 0/1/2
//! +---------------------------+
//! |   IPv4 prefix (variable)  |  ceil(prefix length / 8) octets
//! +---------------------------+
//! ```
//!
//! Wren does not negotiate the Multiple Labels capability (RFC 8277 §2.1), so
//! every NLRI carries exactly one label: it is sent with the bottom-of-stack bit
//! set, and on receipt exactly one 3-octet label is read whatever its S bit says.
//! That is also what makes withdrawals parse: RFC 8277 §2.4 has a withdrawing
//! speaker put the compatibility value `0x800000` in the label field — S bit
//! clear — and has the receiver ignore it.
//!
//! The MP_REACH next hop is itself a VPN-IPv4 address (RFC 4364 §4.3.2): an
//! 8-octet Route Distinguisher of zero followed by the IPv4 address, 12 octets.
//!
//! The label is control-plane data only here: wren has no MPLS forwarding plane.
//! It is carried, selected and reported (`show bgp vpnv4`, `monitor vpnv4`) for a
//! dataplane that has one.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wren_core::Prefix;

pub use crate::evpn::Rd;

/// Subsequent Address Family Identifier: MPLS-labeled VPN address (RFC 4364
/// §4.3.4, IANA). Under AFI 1 it is VPN-IPv4 ("VPNv4").
pub const SAFI_MPLS_VPN: u8 = 128;

/// The label field a withdrawing speaker sends (RFC 8277 §2.4): the receiver
/// ignores it. Three octets, `0x800000` — note the S bit is clear.
pub const WITHDRAW_LABEL_FIELD: [u8; 3] = [0x80, 0x00, 0x00];

/// The largest 20-bit MPLS label value.
pub const MAX_LABEL: u32 = 0x000F_FFFF;

/// The first label outside the reserved range 0..=15 (RFC 3032 §2.1, RFC 7274).
pub const FIRST_UNRESERVED_LABEL: u32 = 16;

/// Octets of one label stack entry in an NLRI (RFC 8277 §2).
const LABEL_LEN: usize = 3;
/// Octets of a Route Distinguisher.
const RD_LEN: usize = 8;

impl From<wren_core::RouteDistinguisher> for Rd {
    fn from(rd: wren_core::RouteDistinguisher) -> Self {
        Rd(rd.to_bytes())
    }
}

/// Encode one label stack entry: the 20-bit `label`, TC 0, and the S bit.
pub fn encode_label(label: u32, bottom_of_stack: bool) -> [u8; 3] {
    let v = ((label & MAX_LABEL) << 4) | u32::from(bottom_of_stack);
    let b = v.to_be_bytes();
    [b[1], b[2], b[3]]
}

/// Decode one label stack entry into its 20-bit label and its S bit.
pub fn decode_label(b: [u8; 3]) -> (u32, bool) {
    let v = u32::from_be_bytes([0, b[0], b[1], b[2]]);
    (v >> 4, v & 1 == 1)
}

/// The identity of a VPN-IPv4 route: its Route Distinguisher and IPv4 prefix
/// (RFC 4364 §4.1). The label is an attribute of a path, not part of the key —
/// a withdrawal names the route by these two alone (RFC 8277 §2.4).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct VpnKey {
    /// The Route Distinguisher that makes the prefix unique across VPNs.
    pub rd: Rd,
    /// The customer IPv4 prefix.
    pub prefix: Prefix,
}

impl fmt::Display for VpnKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.rd, self.prefix)
    }
}

/// One VPN-IPv4 NLRI: a labeled, RD-qualified IPv4 prefix.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct VpnNlri {
    /// The Route Distinguisher.
    pub rd: Rd,
    /// The customer IPv4 prefix.
    pub prefix: Prefix,
    /// The 20-bit MPLS label. Meaningless in a withdrawal, which carries the
    /// RFC 8277 compatibility value instead.
    pub label: u32,
}

impl VpnNlri {
    /// The route's identity, `(RD, prefix)`.
    pub fn key(&self) -> VpnKey {
        VpnKey {
            rd: self.rd,
            prefix: self.prefix,
        }
    }
}

/// Append one VPN-IPv4 NLRI as advertised in MP_REACH_NLRI: length, the label
/// with the bottom-of-stack bit set, the RD, then the minimal prefix octets.
/// A non-IPv4 prefix writes nothing (this family is VPN-IPv4 only).
pub fn encode_vpn_nlri(out: &mut Vec<u8>, nlri: &VpnNlri) {
    encode_with_label(out, nlri, encode_label(nlri.label, true));
}

/// Append one VPN-IPv4 NLRI as withdrawn in MP_UNREACH_NLRI: identical to
/// [`encode_vpn_nlri`] except that the label field carries the RFC 8277 §2.4
/// compatibility value `0x800000`.
pub fn encode_vpn_withdraw(out: &mut Vec<u8>, nlri: &VpnNlri) {
    encode_with_label(out, nlri, WITHDRAW_LABEL_FIELD);
}

fn encode_with_label(out: &mut Vec<u8>, nlri: &VpnNlri, label: [u8; 3]) {
    let IpAddr::V4(addr) = nlri.prefix.addr() else {
        return;
    };
    let len = nlri.prefix.len();
    // 24 + 64 + 32 = 120 bits at most, so the length always fits its octet.
    out.push(((LABEL_LEN + RD_LEN) * 8) as u8 + len);
    out.extend_from_slice(&label);
    out.extend_from_slice(&nlri.rd.0);
    out.extend_from_slice(&addr.octets()[..len.div_ceil(8) as usize]);
}

/// Decode one VPN-IPv4 NLRI from the front of `buf`, returning it and the octets
/// consumed. Exactly one label is read (see the module docs). `None` when the
/// length is too short to hold a label and an RD, the prefix would exceed /32,
/// or the buffer is truncated.
pub fn decode_vpn_nlri(buf: &[u8]) -> Option<(VpnNlri, usize)> {
    let bits = usize::from(*buf.first()?);
    let fixed_bits = (LABEL_LEN + RD_LEN) * 8;
    let prefix_len = bits.checked_sub(fixed_bits)?;
    if prefix_len > 32 {
        return None;
    }
    let addr_octets = prefix_len.div_ceil(8);
    let total = 1 + LABEL_LEN + RD_LEN + addr_octets;
    let body = buf.get(1..total)?;
    let (label, _bottom) = decode_label([body[0], body[1], body[2]]);
    let mut rd = [0u8; RD_LEN];
    rd.copy_from_slice(&body[LABEL_LEN..LABEL_LEN + RD_LEN]);
    let mut octets = [0u8; 4];
    octets[..addr_octets].copy_from_slice(&body[LABEL_LEN + RD_LEN..]);
    let prefix = Prefix::new(IpAddr::V4(Ipv4Addr::from(octets)), prefix_len as u8).ok()?;
    Some((
        VpnNlri {
            rd: Rd(rd),
            prefix,
            label,
        },
        total,
    ))
}

/// Decode a whole run of VPN-IPv4 NLRI (an MP_REACH/MP_UNREACH NLRI field). All
/// or nothing: a malformed or truncated entry fails the run, and the attribute is
/// then handled per RFC 7606 by the caller, as for the other families.
pub fn decode_vpn_nlris(mut buf: &[u8]) -> Option<Vec<VpnNlri>> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (nlri, used) = decode_vpn_nlri(buf)?;
        out.push(nlri);
        buf = &buf[used..];
    }
    Some(out)
}

/// The MP_REACH next hop for a VPN-IPv4 route reached at `ip` (RFC 4364
/// §4.3.2): an all-zero Route Distinguisher followed by the IPv4 address.
pub fn encode_vpn_next_hop(ip: Ipv4Addr) -> Vec<u8> {
    let mut out = vec![0u8; RD_LEN];
    out.extend_from_slice(&ip.octets());
    out
}

/// Whether `len` is a next-hop length a VPN route may carry: 12 (RD + IPv4,
/// RFC 4364 §4.3.2), 24 (RD + IPv6, RFC 4659 §3.2 / RFC 8950) or 48 (two of
/// those, global then link-local).
pub fn valid_vpn_next_hop_len(len: usize) -> bool {
    matches!(len, 12 | 24 | 48)
}

/// Read the address out of a VPN next hop (see [`valid_vpn_next_hop_len`]): the
/// IPv4 address of a 12-octet one, the global IPv6 address of a 24/48-octet one.
/// The RD in front is ignored — RFC 4364 §4.3.2 fixes it at zero and gives it no
/// meaning.
pub fn decode_vpn_next_hop(nh: &[u8]) -> Option<IpAddr> {
    match nh.len() {
        12 => Some(IpAddr::V4(Ipv4Addr::new(nh[8], nh[9], nh[10], nh[11]))),
        24 | 48 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&nh[RD_LEN..RD_LEN + 16]);
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
        _ => None,
    }
}

impl fmt::Display for VpnNlri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} label {}", self.key(), self.label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    fn rd(s: &str) -> Rd {
        wren_core::RouteDistinguisher::parse(s).unwrap().into()
    }

    fn nlri(rd_s: &str, prefix: &str, label: u32) -> VpnNlri {
        VpnNlri {
            rd: rd(rd_s),
            prefix: p(prefix),
            label,
        }
    }

    fn encode(n: &VpnNlri) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_vpn_nlri(&mut buf, n);
        buf
    }

    #[test]
    fn label_entry_layout() {
        // RFC 3032 §2.1 / RFC 8277 §2: label in the top 20 bits, S in the lowest.
        assert_eq!(encode_label(16, true), [0x00, 0x01, 0x01]);
        assert_eq!(encode_label(16, false), [0x00, 0x01, 0x00]);
        assert_eq!(encode_label(MAX_LABEL, true), [0xff, 0xff, 0xf1]);
        assert_eq!(decode_label([0x00, 0x01, 0x01]), (16, true));
        // The RFC 8277 §2.4 withdrawal value decodes as label 0x80000, S clear.
        assert_eq!(decode_label(WITHDRAW_LABEL_FIELD), (0x80000, false));
    }

    #[test]
    fn type0_rd_nlri_is_byte_exact() {
        // Length 24 + 64 + 24 = 112 bits; label 16 with S; RD type 0 65000:100;
        // prefix 10.1.1.0/24 in three octets.
        let n = nlri("65000:100", "10.1.1.0/24", 16);
        let want = [
            0x70, // 112 bits
            0x00, 0x01, 0x01, // label 16, bottom of stack
            0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64, // RD 0:65000:100
            0x0a, 0x01, 0x01, // 10.1.1/24
        ];
        assert_eq!(encode(&n), want);
        assert_eq!(decode_vpn_nlri(&want), Some((n, want.len())));
    }

    #[test]
    fn type1_rd_nlri_is_byte_exact() {
        // RD type 1 192.0.2.1:7, label 1000 (0x3e8 → 0x003e81), host route.
        let n = nlri("192.0.2.1:7", "198.51.100.9/32", 1000);
        let want = [
            0x78, // 120 bits
            0x00, 0x3e, 0x81, // label 1000, S
            0x00, 0x01, 0xc0, 0x00, 0x02, 0x01, 0x00, 0x07, // RD 1:192.0.2.1:7
            0xc6, 0x33, 0x64, 0x09, // 198.51.100.9/32
        ];
        assert_eq!(encode(&n), want);
        assert_eq!(decode_vpn_nlri(&want), Some((n, want.len())));
    }

    #[test]
    fn type2_rd_and_default_route_are_byte_exact() {
        // RD type 2 4200000000:7 (0xfa56ea00); 0.0.0.0/0 carries no prefix octets.
        let n = nlri("4200000000:7", "0.0.0.0/0", 0xabcde);
        let want = [
            0x58, // 88 bits
            0xab, 0xcd, 0xe1, // label 0xabcde, S
            0x00, 0x02, 0xfa, 0x56, 0xea, 0x00, 0x00, 0x07, // RD 2:4200000000:7
        ];
        assert_eq!(encode(&n), want);
        assert_eq!(decode_vpn_nlri(&want), Some((n, want.len())));
    }

    #[test]
    fn withdrawal_carries_the_compatibility_label() {
        let n = nlri("65000:100", "10.1.0.0/17", 16);
        let mut buf = Vec::new();
        encode_vpn_withdraw(&mut buf, &n);
        assert_eq!(
            buf,
            [
                0x69, // 24 + 64 + 17 = 105 bits
                0x80, 0x00, 0x00, // RFC 8277 §2.4 compatibility label
                0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x64, //
                0x0a, 0x01, 0x00, // 10.1.0.0/17 in three octets
            ]
        );
        // The receiver reads one label regardless of the clear S bit and keys
        // the withdrawal by (RD, prefix) alone.
        let (got, used) = decode_vpn_nlri(&buf).unwrap();
        assert_eq!(used, buf.len());
        assert_eq!(got.key(), n.key());
    }

    #[test]
    fn host_bits_are_masked_on_decode() {
        // A sloppy encoder that leaves bits past the prefix length set still
        // yields the canonical prefix, as for the other families.
        let wire = [
            0x6c, 0x00, 0x01, 0x01, 0, 0, 0, 1, 0, 0, 0, 1, 0x0a, 0x01, 0x0f,
        ];
        let (got, _) = decode_vpn_nlri(&wire).unwrap();
        assert_eq!(got.prefix, p("10.1.0.0/20"));
    }

    #[test]
    fn malformed_nlri_is_rejected() {
        // Shorter than a label plus an RD.
        assert_eq!(
            decode_vpn_nlri(&[87, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
        // More than 32 prefix bits after the label and RD.
        let mut long = vec![121u8, 0, 0, 1];
        long.extend_from_slice(&[0; 8]);
        long.extend_from_slice(&[10, 0, 0, 0, 0]);
        assert_eq!(decode_vpn_nlri(&long), None);
        // Truncated prefix octets.
        assert_eq!(
            decode_vpn_nlri(&[112, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 10, 1]),
            None
        );
        assert_eq!(decode_vpn_nlri(&[]), None);
    }

    #[test]
    fn runs_decode_all_or_nothing() {
        let a = nlri("65000:1", "10.0.0.0/8", 16);
        let b = nlri("192.0.2.1:2", "172.16.4.0/22", 17);
        let mut buf = encode(&a);
        buf.extend(encode(&b));
        assert_eq!(decode_vpn_nlris(&buf), Some(vec![a, b]));
        assert_eq!(decode_vpn_nlris(&[]), Some(vec![]));
        buf.pop();
        assert_eq!(decode_vpn_nlris(&buf), None);
    }

    #[test]
    fn ipv6_prefix_encodes_nothing() {
        let n = VpnNlri {
            rd: rd("65000:1"),
            prefix: p("2001:db8::/32"),
            label: 16,
        };
        assert!(encode(&n).is_empty());
    }

    #[test]
    fn next_hop_is_a_zero_rd_then_the_address() {
        let nh = encode_vpn_next_hop(Ipv4Addr::new(10, 9, 0, 1));
        assert_eq!(nh, [0, 0, 0, 0, 0, 0, 0, 0, 10, 9, 0, 1]);
        assert_eq!(
            decode_vpn_next_hop(&nh),
            Some(IpAddr::V4(Ipv4Addr::new(10, 9, 0, 1)))
        );
        let mut v6 = vec![0u8; 8];
        v6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(
            decode_vpn_next_hop(&v6),
            Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(decode_vpn_next_hop(&[10, 9, 0, 1]), None);
        assert!(valid_vpn_next_hop_len(12) && !valid_vpn_next_hop_len(4));
    }

    #[test]
    fn rd_converts_from_the_core_type() {
        assert_eq!(rd("65000:100").to_string(), "65000:100");
        assert_eq!(rd("192.0.2.1:7").to_string(), "192.0.2.1:7");
        assert_eq!(rd("4200000000:7").to_string(), "4200000000:7");
    }

    #[test]
    fn displays_key_and_label() {
        let n = nlri("65000:100", "10.1.1.0/24", 16);
        assert_eq!(n.to_string(), "65000:100:10.1.1.0/24 label 16");
    }
}
