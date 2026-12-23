//! The `[spb]` section: Shortest Path Bridging (IEEE 802.1aq, RFC 6329), SPBM
//! and SPBV.
//!
//! SPB runs its own level-1 IS-IS instance on the bridge's network-to-network
//! ports, separate from the IP IS-IS of `[isis]`: point-to-point adjacencies
//! only (RFC 6329 §7), NLPID `0xC1` only, its own System ID (the bridge's nodal
//! B-MAC, §9). The section is off unless `enabled = true`.
//!
//! ```toml
//! [spb]
//! enabled = true
//! system-id = "0200.5e00.0001"   # the nodal B-MAC; required
//! bridge-priority = 32768
//! sp-source-id = 1               # 20 bits or "auto"; default: the low 20 bits of system-id
//! mt-id = 0
//! mcid-name = "IEEE802.1 SPB Default"   # the region: identical on every bridge
//! mcid-revision = 0
//! spvid-pool = "101-199"         # every SPVID of the region is drawn from it
//! mcid-check = "strict"
//! digest-convention = "loop-free-both"   # wait for neighbours to agree before forwarding
//!
//! [[spb.interface]]
//! name = "eth1"
//! metric = 10                    # SPB-LINK-METRIC
//! port-id = 0x8001
//!
//! [[spb.bvid]]                   # an SPBM B-VID
//! vid = 4051
//! mode = "spbm"
//! ect = 1                        # ECT-ALGORITHM 00-80-C2-01
//!
//! [[spb.bvid]]                   # an SPBV Base VID with this bridge's SPVID
//! vid = 100
//! mode = "spbv"
//! ect = 2
//! spvid = 101                    # or "auto": allocated from the SPVID pool
//!
//! [[spb.service]]                # an SPBM I-SID on a B-VID
//! isid = 10000
//! bvid = 4051
//! transmit = true
//! receive = true
//!
//! [[spb.spbv-mac]]               # an SPBV group (or unicast) MAC
//! vid = 100
//! mac = "01:00:5e:00:00:01"
//! ```
//!
//! [`Spb::resolve`] validates the section and returns it with every default
//! filled in and every string parsed; [`crate::Config::from_toml`] runs it, so a
//! bad `[spb]` fails at load with the offending field named.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use crate::ConfigError;

/// The largest SPB-LINK-METRIC an operator may configure: `2^24 - 1` itself
/// means "do not carry SPB traffic" (RFC 6329 §15.1) and is reserved for that.
pub const SPB_MAX_CONFIG_METRIC: u32 = 0x00ff_fffe;
/// The default SPB-LINK-METRIC of an NNI port.
pub const SPB_DEFAULT_METRIC: u32 = 10;
/// The default Bridge Priority (RFC 6329 §11; IEEE 802.1Q default 32768).
pub const SPB_DEFAULT_BRIDGE_PRIORITY: u16 = 0x8000;
/// The default area address: one byte of zero, the area a stand-alone SPB
/// implementation (NLPID `0xC1` only) MUST use (RFC 6329 §9).
pub const SPB_DEFAULT_AREA: &str = "00";
/// The default Hello interval in seconds.
pub const SPB_DEFAULT_HELLO_INTERVAL: u16 = 10;
/// The default Holding Time multiplier.
pub const SPB_DEFAULT_HELLO_MULTIPLIER: u16 = 3;
/// The most VLAN-ID tuples one SPB-Inst sub-TLV can carry (19 fixed bytes plus
/// 8 per tuple in a 255-byte value). RFC 6329 §14.1 puts SPB-Inst, once, in
/// fragment zero, so it cannot be split: more B-VIDs need a second SPB instance.
pub const SPB_MAX_BVIDS: usize = 29;
/// The highest ECT-ALGORITHM index with a shortest-path tie-breaker
/// (`00-80-C2-01` to `00-80-C2-10`, RFC 6329 §12).
pub const SPB_MAX_ECT_INDEX: u8 = 0x10;
/// The I-SID reserved for SPBM control traffic: `0x0000ff` (RFC 6329 §4.4 as
/// corrected by erratum 3503; the published text says `0xfff`).
pub const SPB_RESERVED_ISID: u32 = 0x0000_00ff;
/// The largest I-SID (24 bits).
pub const SPB_MAX_ISID: u32 = 0x00ff_ffff;
/// The largest SPSourceID (20 bits).
pub const SPB_MAX_SP_SOURCE_ID: u32 = 0x000f_ffff;
/// The most NNI ports: the circuit ID of a port is one byte, and zero is not used.
pub const SPB_MAX_INTERFACES: usize = 254;
/// The longest Linux interface name (`IFNAMSIZ` less its terminating NUL).
pub const SPB_MAX_IFNAME_LEN: usize = 15;
/// The default bound on LSPs from other bridges in the SPB database: room for
/// a region of several hundred bridges with many fragments each, and far below
/// the 65 536 the shared IS-IS database stops at.
pub const SPB_DEFAULT_MAX_LSPS: u32 = 4096;
/// The range `max-lsps` may be set in.
pub const SPB_MAX_LSPS_RANGE: std::ops::RangeInclusive<u32> = 64..=32768;
/// The default MCID Configuration Name: the SPB default configuration that
/// IEEE 802.1Q-2022 §13.8 recommends.
pub const SPB_DEFAULT_MCID_NAME: &str = "IEEE802.1 SPB Default";
/// The longest MCID Configuration Name, in bytes (IEEE 802.1Q-2022 §13.8 b).
pub const SPB_MAX_MCID_NAME_LEN: usize = 32;
/// The default SPVID pool when an SPBV Base VID is configured: the 400 VIDs
/// of the §13.8 SPB default configuration (also §27.10).
pub const SPB_DEFAULT_SPVID_POOL: (u16, u16) = (3600, 3999);

/// The `[spb]` section as written.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Spb {
    /// Whether the SPB instance runs. Defaults to false.
    #[serde(default)]
    pub enabled: bool,
    /// The bridge's System ID, which is also its nodal B-MAC (RFC 6329 §9):
    /// `"0200.5e00.0001"` or `"02:00:5e:00:00:01"`. Required; must be a unicast,
    /// non-zero MAC.
    #[serde(rename = "system-id")]
    pub system_id: Option<String>,
    /// The Bridge Priority that, with the System ID, forms the Bridge
    /// Identifier the ECT tie-breakers work on. Defaults to 32768.
    #[serde(rename = "bridge-priority")]
    pub bridge_priority: Option<u16>,
    /// The 20-bit SPSourceID that forms this bridge's SPBM multicast DAs
    /// (RFC 6329 §4.4), or `"auto"` to have it allocated (IEEE 802.1Q-2022
    /// §27.10). A configured one must be unique in the SPT Region. Defaults to
    /// the low 20 bits of the System ID (configured); that default may be 0
    /// only on a bridge without SPBM B-VIDs (§28.12.5 g).
    #[serde(rename = "sp-source-id")]
    pub sp_source_id: Option<AutoOr<u32>>,
    /// The multi-topology ID of the SPB instance. Defaults to 0.
    #[serde(rename = "mt-id")]
    pub mt_id: Option<u16>,
    /// The Configuration Name of the MCID (IEEE 802.1Q-2022 §13.8), at most
    /// 32 bytes. Must be the same on every bridge of the SPT Region. Defaults
    /// to `"IEEE802.1 SPB Default"`.
    #[serde(rename = "mcid-name")]
    pub mcid_name: Option<String>,
    /// The Revision Level of the MCID. Must be the same on every bridge of the
    /// region. Defaults to 0.
    #[serde(rename = "mcid-revision")]
    pub mcid_revision: Option<u16>,
    /// The region's SPVID pool: the VIDs SPBV SPVIDs are drawn from, mapped to
    /// the SPVID-Pool MSTID in the MCID (§27.4). Comma-separated VIDs and
    /// ranges, e.g. `"101-199"` or `"101-105,3600-3999"`; `""` is empty. Must be
    /// the same on every bridge, must not contain a `[[spb.bvid]]` VID, and
    /// must contain every configured `spvid`. Defaults to `"3600-3999"` (less
    /// any configured B-VID or Base VID) when an SPBV Base VID is configured,
    /// else empty.
    #[serde(rename = "spvid-pool")]
    pub spvid_pool: Option<String>,
    /// How a neighbour's MCID is judged: `"strict"` (IEEE 802.1Q-2022 §28.2 c,
    /// the default) keeps the link SPB operationally down unless the MCIDs
    /// match; `"ignore"` skips the comparison (not conformant; for neighbours
    /// that send an all-zero MCID).
    #[serde(rename = "mcid-check")]
    pub mcid_check: Option<SpbMcidCheck>,
    /// The Agreement Digest Convention (IEEE 802.1Q-2022 §28.4.3): which
    /// forwarding waits for a neighbour to agree on the topology after a
    /// change. `"loop-free-both"` (the default) holds back multicast and
    /// unicast, `"loop-free-mcast-only"` multicast only, `"off"` nothing.
    #[serde(rename = "digest-convention")]
    pub digest_convention: Option<SpbDigestConvention>,
    /// The IS-IS area address, as hex (dots ignored). Defaults to `"00"` (RFC
    /// 6329 §9: a stand-alone SPB implementation uses area 0).
    pub area: Option<String>,
    /// The Hello interval in seconds. Defaults to 10.
    #[serde(rename = "hello-interval")]
    pub hello_interval: Option<u16>,
    /// Holding Time = hello-interval × this. Defaults to 3.
    #[serde(rename = "hello-multiplier")]
    pub hello_multiplier: Option<u16>,
    /// The most LSPs from other bridges the SPB database holds; new LSP IDs
    /// beyond it are dropped (our own LSPs always fit). Defaults to 4096.
    #[serde(rename = "max-lsps")]
    pub max_lsps: Option<u32>,
    /// PDU authentication, as for `[isis]`: `"none"`, `"text"` (cleartext
    /// password), `"hmac-md5"` (RFC 5304) or `"hmac-sha256"` (RFC 5310).
    /// Every Hello, LSP and SNP we send carries it and every one received must
    /// match. Unset means none.
    #[serde(rename = "auth-type")]
    pub auth_type: Option<String>,
    /// The password or HMAC key. Required with any `auth-type` but `"none"`.
    #[serde(rename = "auth-key")]
    pub auth_key: Option<crate::Secret>,
    /// The Key ID sent with `"hmac-sha256"` (RFC 5310 §3.1). Defaults to 1.
    #[serde(rename = "auth-key-id")]
    pub auth_key_id: Option<u16>,
    /// The network-to-network ports SPB runs on.
    #[serde(default, rename = "interface")]
    pub interfaces: Vec<SpbInterface>,
    /// The B-VIDs (SPBM) and Base VIDs (SPBV) of the instance.
    #[serde(default, rename = "bvid")]
    pub bvids: Vec<SpbBvid>,
    /// SPBM services: I-SIDs on B-VIDs.
    #[serde(default, rename = "service")]
    pub services: Vec<SpbService>,
    /// SPBV MAC addresses advertised on a Base VID.
    #[serde(default, rename = "spbv-mac")]
    pub spbv_macs: Vec<SpbvMacDef>,
}

/// One `[[spb.interface]]`: an NNI port.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpbInterface {
    /// The interface name.
    pub name: String,
    /// The SPB-LINK-METRIC advertised for the port's adjacency, `1..=16777214`.
    /// Defaults to 10.
    pub metric: Option<u32>,
    /// The IEEE port identifier carried in the SPB-Metric sub-TLV (four bits of
    /// port priority, twelve of port number). Defaults to `0x8000` plus the
    /// port's position in this list, counting from 1.
    #[serde(rename = "port-id")]
    pub port_id: Option<u16>,
}

/// Whether a VID runs SPBM or SPBV.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpbMode {
    /// SPB-MAC: a B-VID carrying 802.1ah-encapsulated frames.
    Spbm,
    /// SPB-VID: a Base VID whose frames use per-bridge SPVIDs.
    Spbv,
}

/// How a neighbour's MCID is judged (`mcid-check`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpbMcidCheck {
    /// IEEE 802.1Q-2022 §28.2 c: a link whose neighbour advertises neither our
    /// MCID nor our Aux MCID (in either of its two) is a region boundary and
    /// stays SPB operationally down.
    #[default]
    Strict,
    /// The MCID is not compared. Not conformant: a bridge with another VID
    /// allocation can then share SPB traffic with this one.
    Ignore,
}

/// The Agreement Digest Convention (`digest-convention`, IEEE 802.1Q-2022
/// §28.4.3): what a bridge holds back after a topology change until the
/// neighbour on a port has computed the same topology (the agreement protocol
/// of §13.17).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpbDigestConvention {
    /// Multicast and unicast both wait for agreement (convention 2, the
    /// standard's default).
    #[default]
    LoopFreeBoth,
    /// Only multicast waits (convention 3). Unicast relies on the data plane's
    /// ingress check to drop frames that arrive on the wrong port.
    LoopFreeMcastOnly,
    /// Nothing waits: forwarding follows each computation at once (convention
    /// 1). The digest is still sent.
    Off,
}

/// One `[[spb.bvid]]`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpbBvid {
    /// The B-VID (SPBM) or Base VID (SPBV), `1..=4094`.
    pub vid: u16,
    /// `"spbm"` or `"spbv"`.
    pub mode: SpbMode,
    /// The ECT-ALGORITHM index `1..=16` (`00-80-C2-01` .. `00-80-C2-10`).
    /// Defaults to 1.
    pub ect: Option<u8>,
    /// SPBV only, and required there: this bridge's SPVID for the Base VID,
    /// `1..=4094`, distinct from every Base VID and every other SPVID; or
    /// `"auto"` to have one allocated from `spvid-pool` (IEEE 802.1Q-2022
    /// §27.10).
    pub spvid: Option<AutoOr<u16>>,
}

/// A value that is either configured or `"auto"` (allocated at run time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoOr<T> {
    /// `"auto"`.
    Auto,
    /// A configured value.
    Value(T),
}

impl<'de, T> Deserialize<'de> for AutoOr<T>
where
    T: TryFrom<i64>,
{
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visit<T>(std::marker::PhantomData<T>);
        impl<T: TryFrom<i64>> serde::de::Visitor<'_> for Visit<T> {
            type Value = AutoOr<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a number or \"auto\"")
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                T::try_from(v).map(AutoOr::Value).map_err(|_| {
                    E::invalid_value(serde::de::Unexpected::Signed(v), &"a number in range")
                })
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                let v = i64::try_from(v).map_err(|_| {
                    E::invalid_value(serde::de::Unexpected::Unsigned(v), &"a number in range")
                })?;
                self.visit_i64(v)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v == "auto" {
                    Ok(AutoOr::Auto)
                } else {
                    Err(E::invalid_value(serde::de::Unexpected::Str(v), &self))
                }
            }
        }
        d.deserialize_any(Visit(std::marker::PhantomData))
    }
}

/// One `[[spb.service]]`: membership of an SPBM I-SID on a B-VID.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpbService {
    /// The 24-bit I-SID. 0 and `0x0000ff` (SPBM control) are reserved.
    pub isid: u32,
    /// The SPBM B-VID the I-SID is carried on.
    pub bvid: u16,
    /// T: this bridge transmits on the I-SID. Defaults to true.
    pub transmit: Option<bool>,
    /// R: this bridge receives on the I-SID. Defaults to true.
    pub receive: Option<bool>,
}

/// One `[[spb.spbv-mac]]`: a MAC address advertised in SPBV-ADDR.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SpbvMacDef {
    /// The SPBV Base VID the MAC belongs to.
    pub vid: u16,
    /// The MAC, `"aa:bb:cc:dd:ee:ff"`. A group MAC builds a pruned tree; a
    /// unicast one gets a unicast FDB entry at the other bridges.
    pub mac: String,
    /// T: transmit allowed. Defaults to true.
    pub transmit: Option<bool>,
    /// R: receive allowed. Defaults to true.
    pub receive: Option<bool>,
}

/// A validated `[spb]` section: defaults filled in, strings parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpbSettings {
    /// The System ID (nodal B-MAC).
    pub system_id: [u8; 6],
    pub bridge_priority: u16,
    /// The SPSourceID: the configured one, or with
    /// [`Self::sp_source_id_auto`] the allocated one, 0 until allocated.
    pub sp_source_id: u32,
    /// `sp-source-id = "auto"`: allocated at run time, advertised with the V
    /// bit (IEEE 802.1Q-2022 §28.12.5 f).
    pub sp_source_id_auto: bool,
    pub mt_id: u16,
    /// The area address bytes.
    pub area: Vec<u8>,
    pub hello_interval: u16,
    pub hello_multiplier: u16,
    /// The bound on LSPs from other bridges.
    pub max_lsps: u32,
    /// PDU authentication, if configured.
    pub auth: Option<SpbAuth>,
    pub interfaces: Vec<SpbPortSettings>,
    /// Sorted by VID.
    pub bvids: Vec<SpbBvidSettings>,
    /// Sorted by (B-VID, I-SID).
    pub services: Vec<SpbServiceSettings>,
    /// Sorted by (Base VID, MAC).
    pub spbv_macs: Vec<SpbvMacSettings>,
    /// What the MCID is made of and how a neighbour's is judged.
    pub region: SpbRegionSettings,
}

/// The validated SPT Region settings: the MCID's name and revision, the SPVID
/// pool its table covers, the MCID check, and what waits for a neighbour's
/// agreement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpbRegionSettings {
    pub mcid_name: String,
    pub mcid_revision: u16,
    /// Inclusive VID ranges, ascending, disjoint and not adjacent.
    pub spvid_pool: Vec<(u16, u16)>,
    /// Whether `spvid-pool` was configured; false means the default.
    pub spvid_pool_configured: bool,
    pub mcid_check: SpbMcidCheck,
    pub digest_convention: SpbDigestConvention,
}

impl Default for SpbRegionSettings {
    /// The IEEE 802.1Q-2022 §13.8 name and revision, an empty pool, strict,
    /// loop-free for both.
    fn default() -> Self {
        SpbRegionSettings {
            mcid_name: SPB_DEFAULT_MCID_NAME.into(),
            mcid_revision: 0,
            spvid_pool: Vec::new(),
            spvid_pool_configured: false,
            mcid_check: SpbMcidCheck::Strict,
            digest_convention: SpbDigestConvention::LoopFreeBoth,
        }
    }
}

impl SpbSettings {
    /// The configured SPVIDs that lie outside the SPVID pool. Only possible
    /// with the default pool (a configured pool must contain every SPVID): the
    /// configuration still loads, as it did before the pool existed, but
    /// IEEE 802.1Q-2022 §12.25.4.1.2 d) wants every SPVID in the pool.
    pub fn spvids_outside_pool(&self) -> Vec<u16> {
        self.bvids
            .iter()
            .filter_map(|b| b.spvid)
            .filter(|&v| !in_ranges(&self.region.spvid_pool, v))
            .collect()
    }
}

fn in_ranges(ranges: &[(u16, u16)], vid: u16) -> bool {
    ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&vid))
}

/// Inclusive ranges, ascending and merged, of a set of VIDs.
fn to_ranges(vids: &BTreeSet<u16>) -> Vec<(u16, u16)> {
    let mut out: Vec<(u16, u16)> = Vec::new();
    for &v in vids {
        match out.last_mut() {
            Some((_, hi)) if *hi + 1 == v => *hi = v,
            _ => out.push((v, v)),
        }
    }
    out
}

/// Parse an SPVID pool: comma-separated VIDs and `lo-hi` ranges, each within
/// `1..=4094`. Overlaps and duplicates merge; `""` is the empty pool.
pub fn parse_vid_ranges(text: &str) -> Result<Vec<(u16, u16)>, String> {
    let vid = |t: &str| -> Result<u16, String> {
        let v: u16 = t
            .trim()
            .parse()
            .map_err(|_| format!("{:?} is not a VID", t.trim()))?;
        if (1..=4094).contains(&v) {
            Ok(v)
        } else {
            Err(format!("{v} is not a usable VID (1..=4094)"))
        }
    };
    let mut set = BTreeSet::new();
    for item in text.split(',').map(str::trim) {
        if item.is_empty() {
            if text.trim().is_empty() {
                continue;
            }
            return Err("an empty item between commas".into());
        }
        let (lo, hi) = match item.split_once('-') {
            Some((a, b)) => (vid(a)?, vid(b)?),
            None => {
                let v = vid(item)?;
                (v, v)
            }
        };
        if lo > hi {
            return Err(format!("range {lo}-{hi} runs backwards"));
        }
        set.extend(lo..=hi);
    }
    Ok(to_ranges(&set))
}

/// A validated `[spb]` authentication scheme and its key.
#[derive(Clone, PartialEq, Eq)]
pub enum SpbAuth {
    /// A cleartext password (ISO 10589 §9.8).
    Text(Vec<u8>),
    /// HMAC-MD5 (RFC 5304).
    HmacMd5(Vec<u8>),
    /// HMAC-SHA-256 (RFC 5310) with its Key ID.
    HmacSha256 { key: Vec<u8>, key_id: u16 },
}

impl std::fmt::Debug for SpbAuth {
    // Never print the key (the settings are logged as a reload signature).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpbAuth::Text(_) => f.write_str("Text(..)"),
            SpbAuth::HmacMd5(_) => f.write_str("HmacMd5(..)"),
            SpbAuth::HmacSha256 { key_id, .. } => {
                write!(f, "HmacSha256 {{ key_id: {key_id}, .. }}")
            }
        }
    }
}

/// A validated NNI port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpbPortSettings {
    pub name: String,
    pub metric: u32,
    pub port_id: u16,
}

/// A validated B-VID / Base VID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpbBvidSettings {
    pub vid: u16,
    pub mode: SpbMode,
    /// The ECT-ALGORITHM index, `1..=16`.
    pub ect: u8,
    /// The SPVID (SPBV only): the configured one, or with
    /// [`Self::spvid_auto`] the allocated one, `None` until allocated.
    pub spvid: Option<u16>,
    /// `spvid = "auto"`: allocated at run time, advertised with the A bit
    /// (IEEE 802.1Q-2022 §28.12.5 h3).
    pub spvid_auto: bool,
}

/// A validated SPBM service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpbServiceSettings {
    pub isid: u32,
    pub bvid: u16,
    pub transmit: bool,
    pub receive: bool,
}

/// A validated SPBV MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpbvMacSettings {
    pub vid: u16,
    pub mac: [u8; 6],
    pub transmit: bool,
    pub receive: bool,
}

fn invalid(msg: String) -> ConfigError {
    ConfigError::Invalid(format!("[spb] {msg}"))
}

/// Parse a MAC written as `aa:bb:cc:dd:ee:ff`, `aa-bb-…` or `aabb.ccdd.eeff`.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(mac)
}

fn parse_area(s: &str) -> Option<Vec<u8>> {
    let hex: String = s.chars().filter(|c| *c != '.').collect();
    if hex.is_empty() || hex.len() > 26 || hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect()
}

fn check_vid(vid: u16, what: &str) -> Result<(), ConfigError> {
    if (1..=4094).contains(&vid) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} {vid} is not a usable VID (1..=4094)"
        )))
    }
}

impl Spb {
    /// Validate the section and resolve every default. Errors name the field.
    pub fn resolve(&self) -> Result<SpbSettings, ConfigError> {
        let system_id = self.resolve_system_id()?;
        let (sp_source_id, sp_source_id_auto) = self.resolve_sp_source_id(system_id)?;
        let mt_id = self.mt_id.unwrap_or(0);
        if mt_id > 0x0fff {
            return Err(invalid(format!("mt-id {mt_id} is out of range (0..=4095)")));
        }
        if (1..=4).contains(&mt_id) || mt_id == 0x0fff {
            return Err(invalid(format!(
                "mt-id {mt_id} is reserved (RFC 5120: 1-4 are the IP topologies, 4095 is reserved)"
            )));
        }
        let bridge_priority = self.bridge_priority.unwrap_or(SPB_DEFAULT_BRIDGE_PRIORITY);
        if bridge_priority & 0x0fff != 0 {
            return Err(invalid(format!(
                "bridge-priority {bridge_priority:#06x} must be a multiple of 4096 \
                 (IEEE 802.1Q: the low 12 bits belong to the system ID extension)"
            )));
        }
        let max_lsps = self.max_lsps.unwrap_or(SPB_DEFAULT_MAX_LSPS);
        if !SPB_MAX_LSPS_RANGE.contains(&max_lsps) {
            return Err(invalid(format!(
                "max-lsps {max_lsps} is out of range ({}..={})",
                SPB_MAX_LSPS_RANGE.start(),
                SPB_MAX_LSPS_RANGE.end()
            )));
        }
        let auth = self.resolve_auth()?;
        let area_text = self.area.as_deref().unwrap_or(SPB_DEFAULT_AREA);
        let area = parse_area(area_text).ok_or_else(|| {
            invalid(format!(
                "area {area_text:?} must be 1 to 13 bytes of hex, e.g. \"00\" or \"49.0001\""
            ))
        })?;
        let hello_interval = self.hello_interval.unwrap_or(SPB_DEFAULT_HELLO_INTERVAL);
        let hello_multiplier = self
            .hello_multiplier
            .unwrap_or(SPB_DEFAULT_HELLO_MULTIPLIER);
        if hello_interval == 0 {
            return Err(invalid("hello-interval must be at least 1".into()));
        }
        if !(2..=100).contains(&hello_multiplier) {
            return Err(invalid(format!(
                "hello-multiplier {hello_multiplier} is out of range (2..=100)"
            )));
        }
        if u32::from(hello_interval) * u32::from(hello_multiplier) > u32::from(u16::MAX) {
            return Err(invalid(format!(
                "hello-interval {hello_interval} × hello-multiplier {hello_multiplier} \
                 exceeds the 16-bit Holding Time"
            )));
        }
        let interfaces = self.resolve_interfaces()?;
        let bvids = self.resolve_bvids()?;
        // SPSourceID 0 marks a bridge with SPBM VLANs as unallocated, which
        // leaves it out of every SPF (IEEE 802.1Q-2022 §27.10). Without SPBM
        // it is allowed (§28.12.5 g).
        if bvids.iter().any(|b| b.mode == SpbMode::Spbm) && sp_source_id == 0 && !sp_source_id_auto
        {
            return Err(invalid(
                "an SPBM B-VID needs a non-zero sp-source-id, and the low 20 bits of \
                 system-id are zero: set sp-source-id to 1..=0xfffff or \"auto\""
                    .into(),
            ));
        }
        let services = self.resolve_services(&bvids)?;
        let spbv_macs = self.resolve_spbv_macs(&bvids)?;
        let region = self.resolve_region(&bvids)?;
        Ok(SpbSettings {
            system_id,
            bridge_priority,
            sp_source_id,
            sp_source_id_auto,
            mt_id,
            area,
            hello_interval,
            hello_multiplier,
            max_lsps,
            auth,
            interfaces,
            bvids,
            services,
            spbv_macs,
            region,
        })
    }

    /// The MCID name and revision, the SPVID pool and the MCID check.
    fn resolve_region(&self, bvids: &[SpbBvidSettings]) -> Result<SpbRegionSettings, ConfigError> {
        let mcid_name = self
            .mcid_name
            .clone()
            .unwrap_or_else(|| SPB_DEFAULT_MCID_NAME.into());
        if mcid_name.len() > SPB_MAX_MCID_NAME_LEN {
            return Err(invalid(format!(
                "mcid-name {mcid_name:?} is {} bytes; at most {SPB_MAX_MCID_NAME_LEN} \
                 (IEEE 802.1Q §13.8)",
                mcid_name.len()
            )));
        }
        if mcid_name.contains('\0') {
            return Err(invalid("mcid-name must not contain a NUL character".into()));
        }
        let base: BTreeSet<u16> = bvids.iter().map(|b| b.vid).collect();
        let (spvid_pool, spvid_pool_configured) = match self.spvid_pool.as_deref() {
            Some(text) => {
                let pool = parse_vid_ranges(text)
                    .map_err(|e| invalid(format!("spvid-pool {text:?}: {e}")))?;
                if let Some(v) = base.iter().find(|&&v| in_ranges(&pool, v)) {
                    return Err(invalid(format!(
                        "spvid-pool {text:?} contains {v}, a [[spb.bvid]] VID: a VID is a \
                         B-VID, a Base VID or a pool VID, never two (IEEE 802.1Q §27.11)"
                    )));
                }
                if let Some(b) = bvids
                    .iter()
                    .find(|b| b.spvid.is_some_and(|s| !in_ranges(&pool, s)))
                {
                    return Err(invalid(format!(
                        "bvid {}: spvid {} is not in spvid-pool {text:?} \
                         (IEEE 802.1Q §12.25.4.1.2: every SPVID comes from the pool)",
                        b.vid,
                        b.spvid.unwrap_or_default()
                    )));
                }
                (pool, true)
            }
            None if bvids.iter().any(|b| b.mode == SpbMode::Spbv) => {
                let (lo, hi) = SPB_DEFAULT_SPVID_POOL;
                let vids: BTreeSet<u16> = (lo..=hi).filter(|v| !base.contains(v)).collect();
                (to_ranges(&vids), false)
            }
            None => (Vec::new(), false),
        };
        if spvid_pool.is_empty() {
            if let Some(b) = bvids.iter().find(|b| b.spvid_auto) {
                return Err(invalid(format!(
                    "bvid {}: spvid = \"auto\" needs a VID to allocate, and spvid-pool \
                     is empty (IEEE 802.1Q §27.10)",
                    b.vid
                )));
            }
        }
        Ok(SpbRegionSettings {
            mcid_name,
            mcid_revision: self.mcid_revision.unwrap_or(0),
            spvid_pool,
            spvid_pool_configured,
            mcid_check: self.mcid_check.unwrap_or_default(),
            digest_convention: self.digest_convention.unwrap_or_default(),
        })
    }

    fn resolve_auth(&self) -> Result<Option<SpbAuth>, ConfigError> {
        let key = |ty: &str| -> Result<Vec<u8>, ConfigError> {
            match self.auth_key.as_deref() {
                Some(k) if !k.is_empty() => Ok(k.as_bytes().to_vec()),
                _ => Err(invalid(format!(
                    "auth-type {ty:?} requires a non-empty auth-key"
                ))),
            }
        };
        let auth = match self.auth_type.as_deref() {
            None | Some("none") => None,
            Some("text") => {
                let pw = key("text")?;
                if pw.len() > 254 {
                    return Err(invalid(
                        "a \"text\" auth-key is at most 254 bytes (it travels in one TLV)".into(),
                    ));
                }
                Some(SpbAuth::Text(pw))
            }
            Some("hmac-md5") => Some(SpbAuth::HmacMd5(key("hmac-md5")?)),
            Some("hmac-sha256") => Some(SpbAuth::HmacSha256 {
                key: key("hmac-sha256")?,
                key_id: self.auth_key_id.unwrap_or(1),
            }),
            // Not the value: it may be the key, written into the wrong option.
            Some(_) => {
                return Err(invalid(
                    "unknown auth-type (want none, text, hmac-md5 or hmac-sha256)".into(),
                ))
            }
        };
        if auth.is_none() && self.auth_key.is_some() {
            return Err(invalid(
                "auth-key is set but auth-type is not: set auth-type (e.g. \"hmac-sha256\")".into(),
            ));
        }
        Ok(auth)
    }

    fn resolve_system_id(&self) -> Result<[u8; 6], ConfigError> {
        let text = self.system_id.as_deref().ok_or_else(|| {
            invalid(
                "system-id is required (the bridge's nodal B-MAC, e.g. \"0200.5e00.0001\")".into(),
            )
        })?;
        let mac = parse_mac(text).ok_or_else(|| {
            invalid(format!(
                "system-id {text:?} must be 12 hex digits, e.g. \"0200.5e00.0001\""
            ))
        })?;
        if mac == [0; 6] {
            return Err(invalid("system-id must not be zero".into()));
        }
        if mac[0] & 0x01 != 0 {
            return Err(invalid(format!(
                "system-id {text:?} is a group MAC; the nodal B-MAC must be unicast"
            )));
        }
        Ok(mac)
    }

    /// The SPSourceID and whether it is auto-allocated. Never 0 when
    /// configured: a bridge advertising 0 is left out of every bridge's SPF
    /// (IEEE 802.1Q-2022 §27.10), SPBM or not, since every SPT bridge has an
    /// SPSourceID (§27.10 NOTE 1).
    fn resolve_sp_source_id(&self, system_id: [u8; 6]) -> Result<(u32, bool), ConfigError> {
        match self.sp_source_id {
            Some(AutoOr::Auto) => Ok((0, true)),
            Some(AutoOr::Value(0)) => Err(invalid(
                "sp-source-id 0 means \"not yet allocated\" (IEEE 802.1Q §27.10); configure \
                 1..=0xfffff or \"auto\""
                    .into(),
            )),
            Some(AutoOr::Value(id)) if id > SPB_MAX_SP_SOURCE_ID => Err(invalid(format!(
                "sp-source-id {id:#x} does not fit 20 bits (1..=0xfffff)"
            ))),
            Some(AutoOr::Value(id)) => Ok((id, false)),
            // 0 when the low 20 bits are zero: refused below with SPBM VLANs,
            // fine without (IEEE 802.1Q-2022 §28.12.5 g).
            None => Ok((
                (u32::from(system_id[3] & 0x0f) << 16)
                    | (u32::from(system_id[4]) << 8)
                    | u32::from(system_id[5]),
                false,
            )),
        }
    }

    fn resolve_interfaces(&self) -> Result<Vec<SpbPortSettings>, ConfigError> {
        if self.interfaces.is_empty() {
            return Err(invalid("needs at least one [[spb.interface]]".into()));
        }
        if self.interfaces.len() > SPB_MAX_INTERFACES {
            return Err(invalid(format!(
                "{} interfaces; at most {SPB_MAX_INTERFACES} are supported",
                self.interfaces.len()
            )));
        }
        let mut names = BTreeSet::new();
        let mut port_ids = BTreeMap::new();
        let mut out = Vec::with_capacity(self.interfaces.len());
        for (i, ifc) in self.interfaces.iter().enumerate() {
            if ifc.name.is_empty() {
                return Err(invalid("an interface has an empty name".into()));
            }
            if ifc.name.len() > SPB_MAX_IFNAME_LEN {
                return Err(invalid(format!(
                    "interface {:?} is longer than {SPB_MAX_IFNAME_LEN} bytes, the Linux limit",
                    ifc.name
                )));
            }
            if !names.insert(ifc.name.as_str()) {
                return Err(invalid(format!("interface {:?} is listed twice", ifc.name)));
            }
            let metric = ifc.metric.unwrap_or(SPB_DEFAULT_METRIC);
            if !(1..=SPB_MAX_CONFIG_METRIC).contains(&metric) {
                return Err(invalid(format!(
                    "interface {:?}: metric {metric} is out of range (1..={SPB_MAX_CONFIG_METRIC}; \
                     2^24-1 is reserved for \"do not use\")",
                    ifc.name
                )));
            }
            let port_id = ifc.port_id.unwrap_or(0x8000 | (i as u16 + 1));
            if port_id & 0x0fff == 0 {
                return Err(invalid(format!(
                    "interface {:?}: port-id {port_id:#06x} has port number 0",
                    ifc.name
                )));
            }
            if let Some(other) = port_ids.insert(port_id & 0x0fff, ifc.name.as_str()) {
                return Err(invalid(format!(
                    "interfaces {other:?} and {:?} share port number {}",
                    ifc.name,
                    port_id & 0x0fff
                )));
            }
            out.push(SpbPortSettings {
                name: ifc.name.clone(),
                metric,
                port_id,
            });
        }
        Ok(out)
    }

    fn resolve_bvids(&self) -> Result<Vec<SpbBvidSettings>, ConfigError> {
        if self.bvids.is_empty() {
            return Err(invalid("needs at least one [[spb.bvid]]".into()));
        }
        if self.bvids.len() > SPB_MAX_BVIDS {
            return Err(invalid(format!(
                "{} B-VIDs; one SPB instance carries at most {SPB_MAX_BVIDS} \
                 (its SPB-Inst sub-TLV cannot be split, RFC 6329 §14.1)",
                self.bvids.len()
            )));
        }
        // Every VID on the wire, base and SPVID alike, must be distinct.
        let mut used: BTreeMap<u16, String> = BTreeMap::new();
        let mut claim = |vid: u16, what: String| match used.insert(vid, what.clone()) {
            Some(prev) => Err(invalid(format!(
                "VID {vid} is used twice: {prev} and {what}"
            ))),
            None => Ok(()),
        };
        let mut out = Vec::with_capacity(self.bvids.len());
        for b in &self.bvids {
            check_vid(b.vid, "bvid vid")?;
            claim(b.vid, format!("bvid {}", b.vid))?;
            let ect = b.ect.unwrap_or(1);
            if !(1..=SPB_MAX_ECT_INDEX).contains(&ect) {
                return Err(invalid(format!(
                    "bvid {}: ect {ect} is out of range (1..=16, ECT-ALGORITHM 00-80-C2-01..10)",
                    b.vid
                )));
            }
            let spvid = match (b.mode, b.spvid) {
                (SpbMode::Spbm, Some(_)) => {
                    return Err(invalid(format!(
                        "bvid {}: spvid is only for mode = \"spbv\"",
                        b.vid
                    )))
                }
                (SpbMode::Spbm, None) => None,
                (SpbMode::Spbv, None) => {
                    return Err(invalid(format!(
                        "bvid {}: mode = \"spbv\" needs an spvid (a VID, or \"auto\")",
                        b.vid
                    )))
                }
                (SpbMode::Spbv, Some(AutoOr::Auto)) => None,
                (SpbMode::Spbv, Some(AutoOr::Value(s))) => {
                    if s == 0 || s >= 4095 {
                        return Err(invalid(format!(
                            "bvid {}: spvid {s} is not a usable VID (1..=4094)",
                            b.vid
                        )));
                    }
                    claim(s, format!("the spvid of bvid {}", b.vid))?;
                    Some(s)
                }
            };
            out.push(SpbBvidSettings {
                vid: b.vid,
                mode: b.mode,
                ect,
                spvid,
                spvid_auto: b.spvid == Some(AutoOr::Auto),
            });
        }
        out.sort_by_key(|b| b.vid);
        Ok(out)
    }

    fn resolve_services(
        &self,
        bvids: &[SpbBvidSettings],
    ) -> Result<Vec<SpbServiceSettings>, ConfigError> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(self.services.len());
        for s in &self.services {
            if s.isid == 0 || s.isid > SPB_MAX_ISID {
                return Err(invalid(format!(
                    "service isid {} is out of range (1..=16777215)",
                    s.isid
                )));
            }
            if s.isid == SPB_RESERVED_ISID {
                return Err(invalid(format!(
                    "service isid {} (0x0000ff) is reserved for SPBM control traffic \
                     (RFC 6329 §4.4, erratum 3503)",
                    s.isid
                )));
            }
            match bvids.iter().find(|b| b.vid == s.bvid) {
                Some(b) if b.mode == SpbMode::Spbm => {}
                Some(_) => {
                    return Err(invalid(format!(
                        "service isid {}: bvid {} is an SPBV Base VID, not an SPBM B-VID",
                        s.isid, s.bvid
                    )))
                }
                None => {
                    return Err(invalid(format!(
                        "service isid {}: bvid {} is not a configured [[spb.bvid]]",
                        s.isid, s.bvid
                    )))
                }
            }
            if !seen.insert((s.bvid, s.isid)) {
                return Err(invalid(format!(
                    "service isid {} on bvid {} is listed twice",
                    s.isid, s.bvid
                )));
            }
            out.push(SpbServiceSettings {
                isid: s.isid,
                bvid: s.bvid,
                transmit: s.transmit.unwrap_or(true),
                receive: s.receive.unwrap_or(true),
            });
        }
        out.sort_by_key(|s| (s.bvid, s.isid));
        Ok(out)
    }

    fn resolve_spbv_macs(
        &self,
        bvids: &[SpbBvidSettings],
    ) -> Result<Vec<SpbvMacSettings>, ConfigError> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(self.spbv_macs.len());
        for m in &self.spbv_macs {
            let mac = parse_mac(&m.mac).ok_or_else(|| {
                invalid(format!(
                    "spbv-mac {:?} must be a MAC, e.g. \"01:00:5e:00:00:01\"",
                    m.mac
                ))
            })?;
            if mac == [0; 6] || mac == [0xff; 6] {
                return Err(invalid(format!(
                    "spbv-mac {}: the all-zero and broadcast addresses cannot be advertised",
                    m.mac
                )));
            }
            match bvids.iter().find(|b| b.vid == m.vid) {
                Some(b) if b.mode == SpbMode::Spbv => {}
                Some(_) => {
                    return Err(invalid(format!(
                        "spbv-mac {}: vid {} is an SPBM B-VID, not an SPBV Base VID",
                        m.mac, m.vid
                    )))
                }
                None => {
                    return Err(invalid(format!(
                        "spbv-mac {}: vid {} is not a configured [[spb.bvid]]",
                        m.mac, m.vid
                    )))
                }
            }
            if !seen.insert((m.vid, mac)) {
                return Err(invalid(format!(
                    "spbv-mac {} on vid {} is listed twice",
                    m.mac, m.vid
                )));
            }
            out.push(SpbvMacSettings {
                vid: m.vid,
                mac,
                transmit: m.transmit.unwrap_or(true),
                receive: m.receive.unwrap_or(true),
            });
        }
        out.sort_by_key(|m| (m.vid, m.mac));
        Ok(out)
    }
}

#[cfg(test)]
#[path = "spb_tests.rs"]
mod tests;
