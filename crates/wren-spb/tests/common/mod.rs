//! Shared test scaffolding: SPB bridges described in a few lines and turned
//! into real IS-IS LSPs (so every test also goes through the LSDB reader), a
//! seeded random topology generator, and a hop-by-hop forwarding simulator
//! that only ever looks at each bridge's own, independently computed state.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};

use wren_isis::lsdb::Lsdb;
use wren_isis::mt::{MtCap, MtField, MtIsReach, MT_FLAG_OVERLOAD};
use wren_isis::pdu::Lsp;
use wren_isis::spb::{
    ect_algorithm, encode_is_reach_sub_tlvs, IsReachSubTlv, IsidEntry, MtCapSubTlv, SpbInstance,
    SpbLinkMetric, SpbmServiceId, SpbvAddr, SpbvMac, VlanIdTuple,
};
use wren_isis::tlv::{ExtIsReach, Tlv};
use wren_isis::{IsLevel, LspId, SystemId};
use wren_spb::{ForwardingState, SpbTopology};

/// System ID `4455-6677-00nn`, the addressing of the RFC 6329 §5 example.
pub fn sid(n: u8) -> SystemId {
    SystemId::new([0x44, 0x55, 0x66, 0x77, 0x00, n])
}

/// System ID with a free 16-bit suffix (for topologies over 255 bridges).
pub fn sid16(n: u16) -> SystemId {
    let [hi, lo] = n.to_be_bytes();
    SystemId::new([0x44, 0x55, 0x66, 0x77, hi, lo])
}

/// One bridge, as a test describes it.
#[derive(Clone, Debug)]
pub struct Bridge {
    pub sys: SystemId,
    pub priority: u16,
    pub sp_source_id: u32,
    /// The V bit: the SPSourceID was auto-allocated.
    pub auto_sp_source_id: bool,
    pub trees: Vec<VlanIdTuple>,
    pub services: Vec<SpbmServiceId>,
    pub spbv_addrs: Vec<SpbvAddr>,
    pub mt_overload: bool,
    pub lsp_overload: bool,
    /// Advertised adjacencies: neighbour → SPB metric (`None` = no SPB-Metric
    /// sub-TLV), and the neighbour's pseudonode byte.
    pub links: Vec<(SystemId, u8, Option<u32>)>,
}

impl Bridge {
    /// A bridge with priority 0 and its SPSourceID set to the low 20 bits of
    /// its System ID (as in the RFC 6329 §5 example).
    pub fn new(sys: SystemId) -> Self {
        let b = sys.0;
        let sp = (u32::from(b[3] & 0x0f) << 16) | (u32::from(b[4]) << 8) | u32::from(b[5]);
        Bridge {
            sys,
            priority: 0,
            sp_source_id: sp,
            auto_sp_source_id: false,
            trees: Vec::new(),
            services: Vec::new(),
            spbv_addrs: Vec::new(),
            mt_overload: false,
            lsp_overload: false,
            links: Vec::new(),
        }
    }

    /// Add an SPBM B-VID with ECT index `ect`.
    pub fn spbm(mut self, bvid: u16, ect: u8) -> Self {
        self.trees.push(VlanIdTuple {
            use_flag: true,
            spbm: true,
            auto_spvid: false,
            reserved: 0,
            ect_algorithm: ect_algorithm(ect),
            base_vid: bvid,
            spvid: 0,
        });
        self
    }

    /// Add an SPBV Base VID with ECT index `ect` and this bridge's SPVID.
    pub fn spbv(mut self, base_vid: u16, ect: u8, spvid: u16) -> Self {
        self.trees.push(VlanIdTuple {
            use_flag: true,
            spbm: false,
            auto_spvid: false,
            reserved: 0,
            ect_algorithm: ect_algorithm(ect),
            base_vid,
            spvid,
        });
        self
    }

    /// Add an SPBV Base VID whose SPVID was auto-allocated (A bit set; 0 =
    /// not allocated yet).
    pub fn spbv_auto(mut self, base_vid: u16, ect: u8, spvid: u16) -> Self {
        self = self.spbv(base_vid, ect, spvid);
        self.trees.last_mut().expect("just added").auto_spvid = true;
        self
    }

    /// Join I-SID `isid` on B-VID `bvid` (B-MAC = System ID).
    pub fn isid(mut self, bvid: u16, isid: u32, t: bool, r: bool) -> Self {
        let entry = IsidEntry {
            transmit: t,
            receive: r,
            reserved: 0,
            isid,
        };
        match self
            .services
            .iter_mut()
            .find(|s| s.base_vid == bvid && s.b_mac == self.sys.0)
        {
            Some(s) => s.isids.push(entry),
            None => self.services.push(SpbmServiceId {
                b_mac: self.sys.0,
                reserved: 0,
                base_vid: bvid,
                isids: vec![entry],
            }),
        }
        self
    }

    /// Advertise an extra B-MAC on B-VID `bvid` with no I-SIDs.
    pub fn b_mac(mut self, bvid: u16, mac: [u8; 6]) -> Self {
        self.services.push(SpbmServiceId {
            b_mac: mac,
            reserved: 0,
            base_vid: bvid,
            isids: vec![],
        });
        self
    }

    /// Advertise MAC `mac` (group or unicast) under SPVID `spvid` (SPBV-ADDR).
    pub fn spbv_mac(mut self, spvid: u16, mac: [u8; 6], t: bool, r: bool) -> Self {
        let m = SpbvMac {
            transmit: t,
            receive: r,
            reserved: 0,
            mac,
        };
        match self.spbv_addrs.iter_mut().find(|a| a.spvid == spvid) {
            Some(a) => a.macs.push(m),
            None => self.spbv_addrs.push(SpbvAddr {
                reserved: 0,
                sr: 0,
                spvid,
                macs: vec![m],
            }),
        }
        self
    }

    /// Advertise an adjacency to `nbr` with SPB metric `metric`.
    pub fn link(mut self, nbr: SystemId, metric: u32) -> Self {
        self.links.push((nbr, 0, Some(metric)));
        self
    }

    /// The fragment-zero LSP for SPB instance `mt_id`.
    pub fn lsp(&self, mt_id: u16) -> Lsp {
        let mut subs = vec![MtCapSubTlv::SpbInstance(SpbInstance {
            cist_root_id: [0; 8],
            cist_external_root_path_cost: 0,
            bridge_priority: self.priority,
            reserved: 0,
            auto_sp_source_id: self.auto_sp_source_id,
            sp_source_id: self.sp_source_id,
            trees: self.trees.clone(),
        })];
        subs.extend(
            self.services
                .iter()
                .cloned()
                .map(MtCapSubTlv::SpbmServiceId),
        );
        subs.extend(self.spbv_addrs.iter().cloned().map(MtCapSubTlv::SpbvAddr));
        let mut mt = MtField::new(mt_id);
        if self.mt_overload {
            mt.flags |= MT_FLAG_OVERLOAD;
        }
        let reaches: Vec<ExtIsReach> = self
            .links
            .iter()
            .map(|(nbr, pn, metric)| {
                let mut neighbor_id = [0u8; 7];
                neighbor_id[..6].copy_from_slice(&nbr.0);
                neighbor_id[6] = *pn;
                let sub_tlvs = match metric {
                    Some(m) => {
                        encode_is_reach_sub_tlvs(&[IsReachSubTlv::SpbMetric(SpbLinkMetric {
                            metric: *m,
                            num_ports: 1,
                            port_id: 0,
                        })])
                    }
                    None => Vec::new(),
                };
                ExtIsReach {
                    neighbor_id,
                    metric: 10,
                    sub_tlvs,
                }
            })
            .collect();
        let reach_tlv = if mt_id == 0 {
            Tlv::ExtendedIsReachability(reaches)
        } else {
            Tlv::MtIsReachability(MtIsReach {
                mt: MtField::new(mt_id),
                reaches,
            })
        };
        Lsp {
            level: IsLevel::L1,
            remaining_lifetime: 1200,
            lsp_id: LspId::new(self.sys, 0, 0),
            sequence_number: 1,
            checksum: 0,
            partition: false,
            attached: 0,
            overload: self.lsp_overload,
            is_type: IsLevel::L1,
            tlvs: vec![
                Tlv::ProtocolsSupported(vec![wren_isis::NLPID_SPB]),
                Tlv::MtCapability(MtCap { mt, sub_tlvs: subs }),
                reach_tlv,
            ],
        }
    }
}

/// Add a symmetric link `a`–`b` with metric `m` on both ends.
pub fn connect(bridges: &mut [Bridge], a: usize, b: usize, m: u32) {
    connect2(bridges, a, b, m, m);
}

/// Add a link `a`–`b`, advertised by `a` with `ma` and by `b` with `mb`.
pub fn connect2(bridges: &mut [Bridge], a: usize, b: usize, ma: u32, mb: u32) {
    let (sa, sb) = (bridges[a].sys, bridges[b].sys);
    bridges[a].links.push((sb, 0, Some(ma)));
    bridges[b].links.push((sa, 0, Some(mb)));
}

/// An LSDB holding every bridge's LSP for `mt_id`.
pub fn lsdb(bridges: &[Bridge], mt_id: u16) -> Lsdb {
    let mut db = Lsdb::new();
    for b in bridges {
        db.install(b.lsp(mt_id));
    }
    db
}

/// The topology of `bridges` for MT ID 0.
pub fn topology(bridges: &[Bridge]) -> SpbTopology {
    SpbTopology::from_lsdb(&lsdb(bridges, 0), 0)
}

/// Every bridge's independently computed state.
pub fn all_states(topo: &SpbTopology) -> BTreeMap<SystemId, ForwardingState> {
    topo.nodes()
        .iter()
        .map(|n| (n.system_id, wren_spb::compute(topo, n.system_id)))
        .collect()
}

// ---------------------------------------------------------------------------
// Seeded randomness
// ---------------------------------------------------------------------------

/// SplitMix64: tiny, seedable, good enough to draw test topologies.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    /// True with probability `percent` / 100.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// A connected random topology: a random spanning tree plus `extra` chords.
/// Metrics come from `1..=max_metric` (a small range makes equal-cost ties
/// common, which is what the tie-breaker needs to be exercised on). Each end
/// draws its own metric with probability `asym_percent`. Bridge IDs get a
/// random priority from a few values and a shuffled System ID suffix.
pub fn random_bridges(
    rng: &mut Rng,
    n: usize,
    extra: usize,
    max_metric: u32,
    asym_percent: u64,
) -> Vec<Bridge> {
    let mut suffix: Vec<u16> = (1..=n as u16).collect();
    for i in (1..suffix.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        suffix.swap(i, j);
    }
    let mut bridges: Vec<Bridge> = suffix
        .iter()
        .map(|&s| {
            let mut b = Bridge::new(sid16(s));
            b.priority = [0x0000, 0x0000, 0x1000, 0x8000][rng.below(4) as usize];
            b
        })
        .collect();
    let mut edges = BTreeSet::new();
    let draw = |rng: &mut Rng| 1 + rng.below(u64::from(max_metric)) as u32;
    for i in 1..n {
        let j = rng.below(i as u64) as usize;
        edges.insert((j, i));
    }
    let mut tries = 0;
    while edges.len() < n - 1 + extra && tries < 100 * (extra + 1) {
        tries += 1;
        let a = rng.below(n as u64) as usize;
        let b = rng.below(n as u64) as usize;
        if a != b {
            edges.insert((a.min(b), a.max(b)));
        }
    }
    for (a, b) in edges {
        let ma = draw(rng);
        let mb = if rng.chance(asym_percent) {
            draw(rng)
        } else {
            ma
        };
        connect2(&mut bridges, a, b, ma, mb);
    }
    bridges
}
