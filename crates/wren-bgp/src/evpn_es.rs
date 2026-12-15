//! Ethernet Segments for EVPN multihoming (RFC 7432 §5, §7.5, §7.6; RFC 8584 §2.2).
//!
//! An Ethernet Segment (ES) is the set of links that attaches one customer device
//! or network to several PEs. It is named by a 10-octet Ethernet Segment
//! Identifier ([`Esi`]): one type octet, then a 9-octet value whose layout the type
//! selects ([`EsiValue`]). ESI 0 means "single-homed" and `MAX-ESI` (all `0xff`) is
//! reserved.
//!
//! Three EVPN extended communities (type `0x06`) carry the segment's signalling:
//!
//! - the **ESI Label** ([`EsiLabel`], sub-type `0x01`), attached to the Ethernet
//!   A-D per-ES route: the redundancy mode (the Single-Active flag) and the label
//!   used for split-horizon filtering under MPLS;
//! - the **ES-Import Route Target** ([`es_import_route_target`], sub-type `0x02`),
//!   attached to the Ethernet Segment route so that only the PEs on the same
//!   segment import it;
//! - the **DF Election** community ([`DfElection`], sub-type `0x06`, RFC 8584),
//!   attached to the Ethernet Segment route to say which Designated Forwarder
//!   election algorithm the PE wants.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// Extended-community type of every EVPN community (RFC 7153 §5.2.1).
pub const EC_TYPE_EVPN: u8 = 0x06;
/// EVPN sub-type: ESI Label (RFC 7432 §7.5).
pub const EC_SUBTYPE_ESI_LABEL: u8 = 0x01;
/// EVPN sub-type: ES-Import Route Target (RFC 7432 §7.6).
pub const EC_SUBTYPE_ES_IMPORT_RT: u8 = 0x02;
/// EVPN sub-type: DF Election (RFC 8584 §2.2).
pub const EC_SUBTYPE_DF_ELECTION: u8 = 0x06;

/// The Single-Active bit in the ESI Label community's flags octet (RFC 7432 §7.5).
const ESI_LABEL_SINGLE_ACTIVE: u8 = 0x01;

/// DF election algorithm 0: the modulus-based default of RFC 7432 §8.5.
pub const DF_ALG_MODULUS: u8 = 0;
/// DF election algorithm 1: Highest Random Weight (RFC 8584 §3).
pub const DF_ALG_HRW: u8 = 1;
/// The AC-DF capability bit in the DF Election bitmap (RFC 8584 §2.2, bit 1 of
/// the 16-bit field counted from the most significant bit).
pub const DF_CAP_AC_DF: u16 = 0x4000;

/// The largest value a 20-bit MPLS label or 24-bit VNI field holds.
const LABEL_MASK: u32 = 0x00ff_ffff;

// ---------------------------------------------------------------------------
// Ethernet Segment Identifier (RFC 7432 §5)
// ---------------------------------------------------------------------------

/// A 10-octet Ethernet Segment Identifier. All-zero means "single-homed"
/// (RFC 7432 §5), which is what a non-multihomed VTEP always sends.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
pub struct Esi(pub [u8; 10]);

impl Esi {
    /// The reserved all-zero ESI of a single-homed segment.
    pub const ZERO: Esi = Esi([0; 10]);
    /// The reserved `MAX-ESI` (ten `0xff` octets).
    pub const MAX: Esi = Esi([0xff; 10]);

    /// Whether this is the single-homed ESI 0.
    pub fn is_zero(&self) -> bool {
        *self == Self::ZERO
    }

    /// Whether this is one of the two reserved values (ESI 0 or `MAX-ESI`), which
    /// name no multihomed segment.
    pub fn is_reserved(&self) -> bool {
        *self == Self::ZERO || *self == Self::MAX
    }

    /// The ESI type octet `T` (RFC 7432 §5).
    pub fn esi_type(&self) -> u8 {
        self.0[0]
    }

    /// The value carried in this segment's ES-Import Route Target: the high-order
    /// six octets of the 9-octet ESI Value (RFC 7432 §7.6). The RFC derives it this
    /// way for ESI types 1, 2 and 3, where those octets are a MAC address; the same
    /// rule is applied to every type so that all PEs on a segment derive one value.
    pub fn es_import(&self) -> [u8; 6] {
        let b = &self.0;
        [b[1], b[2], b[3], b[4], b[5], b[6]]
    }

    /// Decode the type-specific layout of the ESI Value.
    pub fn value(&self) -> EsiValue {
        let b = &self.0;
        let mac = [b[1], b[2], b[3], b[4], b[5], b[6]];
        let u16_at = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
        let u32_at = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        match b[0] {
            0 => EsiValue::Arbitrary(tail9(b)),
            1 => EsiValue::Lacp {
                system_mac: mac,
                port_key: u16_at(7),
            },
            2 => EsiValue::BridgedLan {
                root_mac: mac,
                root_priority: u16_at(7),
            },
            3 => EsiValue::Mac {
                system_mac: mac,
                discriminator: u32::from_be_bytes([0, b[7], b[8], b[9]]),
            },
            4 => EsiValue::RouterId {
                router_id: Ipv4Addr::new(b[1], b[2], b[3], b[4]),
                discriminator: u32_at(5),
            },
            5 => EsiValue::As {
                asn: u32_at(1),
                discriminator: u32_at(5),
            },
            t => EsiValue::Unknown {
                esi_type: t,
                value: tail9(b),
            },
        }
    }

    /// Encode an ESI from its type-specific layout (RFC 7432 §5). Fields wider than
    /// their slot are truncated to it: a type-3 discriminator keeps its low 24 bits.
    pub fn from_value(value: EsiValue) -> Esi {
        let mut b = [0u8; 10];
        match value {
            EsiValue::Arbitrary(v) => b[1..].copy_from_slice(&v),
            EsiValue::Lacp {
                system_mac,
                port_key,
            } => {
                b[0] = 1;
                b[1..7].copy_from_slice(&system_mac);
                b[7..9].copy_from_slice(&port_key.to_be_bytes());
            }
            EsiValue::BridgedLan {
                root_mac,
                root_priority,
            } => {
                b[0] = 2;
                b[1..7].copy_from_slice(&root_mac);
                b[7..9].copy_from_slice(&root_priority.to_be_bytes());
            }
            EsiValue::Mac {
                system_mac,
                discriminator,
            } => {
                b[0] = 3;
                b[1..7].copy_from_slice(&system_mac);
                b[7..10].copy_from_slice(&discriminator.to_be_bytes()[1..4]);
            }
            EsiValue::RouterId {
                router_id,
                discriminator,
            } => {
                b[0] = 4;
                b[1..5].copy_from_slice(&router_id.octets());
                b[5..9].copy_from_slice(&discriminator.to_be_bytes());
            }
            EsiValue::As { asn, discriminator } => {
                b[0] = 5;
                b[1..5].copy_from_slice(&asn.to_be_bytes());
                b[5..9].copy_from_slice(&discriminator.to_be_bytes());
            }
            EsiValue::Unknown { esi_type, value } => {
                b[0] = esi_type;
                b[1..].copy_from_slice(&value);
            }
        }
        Esi(b)
    }
}

fn tail9(b: &[u8; 10]) -> [u8; 9] {
    let mut v = [0u8; 9];
    v.copy_from_slice(&b[1..]);
    v
}

/// The type-specific content of an ESI Value (RFC 7432 §5).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EsiValue {
    /// Type 0: an arbitrary 9-octet value configured by the operator.
    Arbitrary([u8; 9]),
    /// Type 1: derived from IEEE 802.1AX LACP — the CE's system MAC and port key.
    Lacp {
        /// The CE's LACP system MAC address.
        system_mac: [u8; 6],
        /// The CE's LACP port key.
        port_key: u16,
    },
    /// Type 2: a bridged LAN — the root bridge's MAC and priority.
    BridgedLan {
        /// The root bridge MAC address.
        root_mac: [u8; 6],
        /// The root bridge priority.
        root_priority: u16,
    },
    /// Type 3: a system MAC and a 24-bit local discriminator.
    Mac {
        /// The PE's system MAC address.
        system_mac: [u8; 6],
        /// The local discriminator (low 24 bits significant).
        discriminator: u32,
    },
    /// Type 4: a router ID and a 32-bit local discriminator.
    RouterId {
        /// The system router ID.
        router_id: Ipv4Addr,
        /// The local discriminator.
        discriminator: u32,
    },
    /// Type 5: an AS number and a 32-bit local discriminator.
    As {
        /// The AS number (a 2-octet AS has two leading zero octets).
        asn: u32,
        /// The local discriminator.
        discriminator: u32,
    },
    /// A type RFC 7432 does not define, kept as raw octets.
    Unknown {
        /// The type octet.
        esi_type: u8,
        /// The 9-octet value.
        value: [u8; 9],
    },
}

impl fmt::Display for Esi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9]
        )
    }
}

/// Why a string is not an ESI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseEsiError;

impl fmt::Display for ParseEsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an ESI is ten colon-separated two-digit hex octets")
    }
}

impl std::error::Error for ParseEsiError {}

impl FromStr for Esi {
    type Err = ParseEsiError;

    /// Parse the colon-hex form [`Esi`] displays as, e.g.
    /// `00:11:22:33:44:55:66:77:88:99`: exactly ten two-digit hex octets.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut b = [0u8; 10];
        let mut parts = s.split(':');
        for slot in &mut b {
            let p = parts.next().ok_or(ParseEsiError)?;
            if p.len() != 2 || !p.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(ParseEsiError);
            }
            *slot = u8::from_str_radix(p, 16).map_err(|_| ParseEsiError)?;
        }
        if parts.next().is_some() {
            return Err(ParseEsiError);
        }
        Ok(Esi(b))
    }
}

// ---------------------------------------------------------------------------
// ESI Label extended community (RFC 7432 §7.5)
// ---------------------------------------------------------------------------

/// The content of an ESI Label extended community: the segment's redundancy mode
/// and its split-horizon label.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct EsiLabel {
    /// The Single-Active flag: `true` for Single-Active redundancy, `false` for
    /// All-Active.
    pub single_active: bool,
    /// The 24-bit ESI label field. Under MPLS it is the split-horizon label; VXLAN
    /// filters by the source VTEP instead (RFC 8365 §8.3.1), and the field is 0.
    pub label: u32,
}

impl EsiLabel {
    /// Encode as the 8-octet community: type `0x06`, sub-type `0x01`, the flags
    /// octet, two reserved octets, and the 3-octet label.
    pub fn to_ext_community(self) -> [u8; 8] {
        let l = (self.label & LABEL_MASK).to_be_bytes();
        let flags = if self.single_active {
            ESI_LABEL_SINGLE_ACTIVE
        } else {
            0
        };
        [
            EC_TYPE_EVPN,
            EC_SUBTYPE_ESI_LABEL,
            flags,
            0,
            0,
            l[1],
            l[2],
            l[3],
        ]
    }

    /// Decode an ESI Label community, or `None` if `ec` is another community.
    pub fn from_ext_community(ec: &[u8; 8]) -> Option<Self> {
        (ec[0] == EC_TYPE_EVPN && ec[1] == EC_SUBTYPE_ESI_LABEL).then(|| EsiLabel {
            single_active: ec[2] & ESI_LABEL_SINGLE_ACTIVE != 0,
            label: u32::from_be_bytes([0, ec[5], ec[6], ec[7]]),
        })
    }

    /// The first ESI Label community among `ecs`, if any.
    pub fn find(ecs: &[[u8; 8]]) -> Option<Self> {
        ecs.iter().find_map(Self::from_ext_community)
    }
}

// ---------------------------------------------------------------------------
// ES-Import Route Target (RFC 7432 §7.6)
// ---------------------------------------------------------------------------

/// The ES-Import Route Target for `esi`: type `0x06`, sub-type `0x02`, then the six
/// octets of [`Esi::es_import`].
pub fn es_import_route_target(esi: &Esi) -> [u8; 8] {
    let v = esi.es_import();
    [
        EC_TYPE_EVPN,
        EC_SUBTYPE_ES_IMPORT_RT,
        v[0],
        v[1],
        v[2],
        v[3],
        v[4],
        v[5],
    ]
}

/// The six-octet value of an ES-Import Route Target, or `None` if `ec` is another
/// community.
pub fn parse_es_import(ec: &[u8; 8]) -> Option<[u8; 6]> {
    (ec[0] == EC_TYPE_EVPN && ec[1] == EC_SUBTYPE_ES_IMPORT_RT)
        .then(|| [ec[2], ec[3], ec[4], ec[5], ec[6], ec[7]])
}

// ---------------------------------------------------------------------------
// DF Election extended community (RFC 8584 §2.2)
// ---------------------------------------------------------------------------

/// The content of a DF Election extended community: the election algorithm a PE
/// wants for the segment and the capabilities it asks for.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct DfElection {
    /// The 5-bit DF Alg ([`DF_ALG_MODULUS`], [`DF_ALG_HRW`], ...).
    pub alg: u8,
    /// The 16-bit capability bitmap ([`DF_CAP_AC_DF`], ...).
    pub bitmap: u16,
}

impl DfElection {
    /// The default modulus-based election with no capabilities.
    pub const MODULUS: DfElection = DfElection {
        alg: DF_ALG_MODULUS,
        bitmap: 0,
    };

    /// Encode as the 8-octet community: type `0x06`, sub-type `0x06`, three
    /// reserved bits and the 5-bit DF Alg, the 2-octet bitmap, three reserved
    /// octets.
    pub fn to_ext_community(self) -> [u8; 8] {
        let m = self.bitmap.to_be_bytes();
        [
            EC_TYPE_EVPN,
            EC_SUBTYPE_DF_ELECTION,
            self.alg & 0x1f,
            m[0],
            m[1],
            0,
            0,
            0,
        ]
    }

    /// Decode a DF Election community, or `None` if `ec` is another community. The
    /// reserved bits are ignored, as RFC 8584 §2.2 asks for algorithms 0 and 1.
    pub fn from_ext_community(ec: &[u8; 8]) -> Option<Self> {
        (ec[0] == EC_TYPE_EVPN && ec[1] == EC_SUBTYPE_DF_ELECTION).then(|| DfElection {
            alg: ec[2] & 0x1f,
            bitmap: u16::from_be_bytes([ec[3], ec[4]]),
        })
    }

    /// The election a received Ethernet Segment route asks for. RFC 8584 §2.2: no
    /// DF Election community, or more than one, means the default algorithm with
    /// no capabilities.
    pub fn of_route(ecs: &[[u8; 8]]) -> Self {
        let mut found = ecs.iter().filter_map(Self::from_ext_community);
        match (found.next(), found.next()) {
            (Some(one), None) => one,
            _ => Self::MODULUS,
        }
    }
}

impl fmt::Display for DfElection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.alg {
            DF_ALG_MODULUS => f.write_str("modulus")?,
            DF_ALG_HRW => f.write_str("hrw")?,
            n => write!(f, "alg-{n}")?,
        }
        if self.bitmap & DF_CAP_AC_DF != 0 {
            f.write_str("+ac-df")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each ESI type's layout, octet by octet from the RFC 7432 §5 field
    /// descriptions, decodes to the matching [`EsiValue`] and encodes back.
    #[test]
    fn esi_types_zero_to_five_follow_rfc7432_section5() {
        let cases: [([u8; 10], EsiValue); 6] = [
            (
                [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99],
                EsiValue::Arbitrary([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99]),
            ),
            // LACP: system MAC in the high six octets, port key in the next two,
            // the last octet zero.
            (
                [0x01, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x01, 0x2c, 0x00],
                EsiValue::Lacp {
                    system_mac: [0x02, 0x00, 0x5e, 0x00, 0x00, 0x01],
                    port_key: 300,
                },
            ),
            (
                [0x02, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x02, 0x80, 0x00, 0x00],
                EsiValue::BridgedLan {
                    root_mac: [0x02, 0x00, 0x5e, 0x00, 0x00, 0x02],
                    root_priority: 0x8000,
                },
            ),
            // MAC-based: the discriminator fills the low-order three octets.
            (
                [0x03, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03],
                EsiValue::Mac {
                    system_mac: [0x02, 0x00, 0x5e, 0x00, 0x00, 0x03],
                    discriminator: 0x01_0203,
                },
            ),
            // Router-ID: four octets of ID, four of discriminator, one zero.
            (
                [0x04, 192, 0, 2, 1, 0x00, 0x00, 0x00, 0x2a, 0x00],
                EsiValue::RouterId {
                    router_id: Ipv4Addr::new(192, 0, 2, 1),
                    discriminator: 42,
                },
            ),
            // AS-based: a 2-octet AS has two leading zero octets.
            (
                [0x05, 0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x07, 0x00],
                EsiValue::As {
                    asn: 65000,
                    discriminator: 7,
                },
            ),
        ];
        for (octets, value) in cases {
            let esi = Esi(octets);
            assert_eq!(esi.value(), value, "decode {esi}");
            assert_eq!(Esi::from_value(value), esi, "encode {value:?}");
            assert_eq!(esi.esi_type(), octets[0]);
        }
    }

    #[test]
    fn unknown_esi_type_round_trips_raw() {
        let esi = Esi([0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let v = esi.value();
        assert_eq!(
            v,
            EsiValue::Unknown {
                esi_type: 9,
                value: [1, 2, 3, 4, 5, 6, 7, 8, 9]
            }
        );
        assert_eq!(Esi::from_value(v), esi);
    }

    #[test]
    fn reserved_esis() {
        assert!(Esi::ZERO.is_zero() && Esi::ZERO.is_reserved());
        assert!(Esi::MAX.is_reserved() && !Esi::MAX.is_zero());
        assert!(!Esi([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).is_reserved());
    }

    #[test]
    fn esi_parses_its_display_form_only() {
        let esi: Esi = "03:02:00:5e:00:00:03:01:02:03".parse().unwrap();
        assert_eq!(esi.0, [3, 2, 0, 0x5e, 0, 0, 3, 1, 2, 3]);
        assert_eq!(esi.to_string(), "03:02:00:5e:00:00:03:01:02:03");
        for bad in [
            "",
            "03:02:00:5e:00:00:03:01:02",
            "03:02:00:5e:00:00:03:01:02:03:04",
            "3:02:00:5e:00:00:03:01:02:03",
            "03-02-00-5e-00-00-03-01-02-03",
            "zz:02:00:5e:00:00:03:01:02:03",
            "+1:02:00:5e:00:00:03:01:02:03",
        ] {
            assert!(bad.parse::<Esi>().is_err(), "{bad:?} must not parse");
        }
    }

    /// RFC 7432 §7.5: `06 01 | flags | 00 00 | label(3)`, Single-Active in the
    /// low-order flag bit.
    #[test]
    fn esi_label_community_layout() {
        let all_active = EsiLabel {
            single_active: false,
            label: 0x01_2345,
        };
        let ec = all_active.to_ext_community();
        assert_eq!(ec, [0x06, 0x01, 0x00, 0x00, 0x00, 0x01, 0x23, 0x45]);
        assert_eq!(EsiLabel::from_ext_community(&ec), Some(all_active));

        let single = EsiLabel {
            single_active: true,
            label: 0,
        };
        let ec = single.to_ext_community();
        assert_eq!(ec, [0x06, 0x01, 0x01, 0, 0, 0, 0, 0]);
        assert_eq!(EsiLabel::from_ext_community(&ec), Some(single));
        // Other flag bits are not the Single-Active bit.
        let other = [0x06, 0x01, 0x02, 0, 0, 0, 0, 0];
        assert!(!EsiLabel::from_ext_community(&other).unwrap().single_active);
        // Not an ESI Label community.
        assert_eq!(
            EsiLabel::from_ext_community(&[0x06, 0x00, 0, 0, 0, 0, 0, 1]),
            None
        );
        assert_eq!(
            EsiLabel::find(&[[0x00, 0x02, 0, 1, 0, 0, 0, 1], single.to_ext_community()]),
            Some(single)
        );
    }

    /// RFC 7432 §7.6: `06 02` then the high-order six octets of the ESI Value —
    /// for a type-1 (LACP) ESI, the CE's system MAC.
    #[test]
    fn es_import_route_target_carries_the_esi_mac() {
        let esi = Esi([0x01, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01, 0x01, 0x2c, 0x00]);
        let rt = es_import_route_target(&esi);
        assert_eq!(rt, [0x06, 0x02, 0x02, 0x00, 0x5e, 0x00, 0x00, 0x01]);
        assert_eq!(parse_es_import(&rt), Some(esi.es_import()));
        assert_eq!(parse_es_import(&[0x00, 0x02, 0, 0, 0, 0, 0, 0]), None);
    }

    /// RFC 8584 §2.2: `06 06 | RSV(3) Alg(5) | bitmap(2) | reserved(3)`.
    #[test]
    fn df_election_community_layout() {
        assert_eq!(
            DfElection::MODULUS.to_ext_community(),
            [0x06, 0x06, 0, 0, 0, 0, 0, 0]
        );
        let hrw_ac = DfElection {
            alg: DF_ALG_HRW,
            bitmap: DF_CAP_AC_DF,
        };
        let ec = hrw_ac.to_ext_community();
        assert_eq!(ec, [0x06, 0x06, 0x01, 0x40, 0x00, 0, 0, 0]);
        assert_eq!(DfElection::from_ext_community(&ec), Some(hrw_ac));
        assert_eq!(hrw_ac.to_string(), "hrw+ac-df");
        // The three reserved bits above the algorithm are ignored on receipt.
        let rsv = [0x06, 0x06, 0xe1, 0, 0, 0, 0, 0];
        assert_eq!(
            DfElection::from_ext_community(&rsv).unwrap().alg,
            DF_ALG_HRW
        );
    }

    /// RFC 8584 §2.2: absent, or present more than once, means the default.
    #[test]
    fn df_election_of_route_defaults_unless_exactly_one() {
        let hrw = DfElection {
            alg: DF_ALG_HRW,
            bitmap: 0,
        }
        .to_ext_community();
        assert_eq!(DfElection::of_route(&[]), DfElection::MODULUS);
        assert_eq!(DfElection::of_route(&[hrw]).alg, DF_ALG_HRW);
        assert_eq!(DfElection::of_route(&[hrw, hrw]), DfElection::MODULUS);
    }
}
