use super::*;
use wren_isis::SystemId;

/// `4455.6677.01nn`, the bridges of the 802.1aq digest examples.
fn bid(priority: u16, n: u8) -> BridgeId {
    BridgeId::new(priority, SystemId([0x44, 0x55, 0x66, 0x77, 0x01, n]))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The 32-byte field of `edges` (from, to, MT ID, metric) over `mt_ids`,
/// under the default convention.
fn field(mt_ids: &[u16], edges: &[(BridgeId, BridgeId, u16, u32)]) -> String {
    let mut b = DigestBuilder::new(mt_ids);
    for &(from, to, mt, metric) in edges {
        b.set(from, to, mt, &[metric]);
    }
    AgreementDigest::new(Convention::LoopFreeBoth, &b.digest()).hex()
}

/// MD5 of an Edge message given as hex.
fn md5_hex(msg: &str) -> String {
    let bytes: Vec<u8> = (0..msg.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&msg[i..i + 2], 16).unwrap())
        .collect();
    hex(&md5(&bytes))
}

// --- Golden vectors ----------------------------------------------------------
//
// Recomputed independently (Python hashlib) from §28.4.6 before being pinned.
// V1 has the inputs of the 2011 802.1aq digest example (priority 0, MT 0,
// metric 10 both ways); its Computed Topology Digest is that example's, but
// byte 1 is 0x20 (Convention 2 in the HIGH nibble, §28.4.3), where the
// example had 0x02. The others are derived from §28.4.6 alone: no published
// values exist.

#[test]
fn v1_two_bridges_priority_0() {
    let (a, b) = (bid(0, 1), bid(0, 2));
    // The Edge message: greater Bridge ID, lesser, then MT 0 with the metric
    // the greater one advertises and the one the lesser advertises.
    let msg = "00004455667701020000445566770101000000000a00000a";
    assert_eq!(md5_hex(msg), "2f3af493059e68f92792719ccbe949ef");
    // Two Edges with the same signature: the sum is twice the MD5.
    assert_eq!(
        field(&[0], &[(a, b, 0, 10), (b, a, 0, 10)]),
        "002000020000000000000000000000005e75e9260b3cd1f24f24e33997d293de"
    );
}

#[test]
fn v2_the_greater_bridge_id_metric_comes_first() {
    // A (lesser) advertises 10, B (greater) 20.
    let (a, b) = (bid(0x8000, 1), bid(0x8000, 2));
    let msg = "80004455667701028000445566770101000000001400000a";
    assert_eq!(md5_hex(msg), "334cead0617b5643bcd63f155557365f");
    assert_eq!(
        field(&[0], &[(a, b, 0, 10), (b, a, 0, 20)]),
        "002000020000000000000000000000006699d5a0c2f6ac8779ac7e2aaaae6cbe"
    );
}

#[test]
fn v3_two_topologies_largest_mt_id_first() {
    // MT 0: 10 both ways. MT 2: A→B 30, B→A 40. One signature covers both
    // MT IDs, MT 2 first; the Edge Count is 2 directions × 2 topologies.
    let (a, b) = (bid(0x8000, 1), bid(0x8000, 2));
    let msg = "80004455667701028000445566770101000200002800001e000000000a00000a";
    assert_eq!(md5_hex(msg), "40b08053a219afd501f6852c6d6f3fdb");
    let edges = [(a, b, 0, 10), (b, a, 0, 10), (a, b, 2, 30), (b, a, 2, 40)];
    let got = field(&[0, 2], &edges);
    assert_eq!(
        got,
        "00200004000000000000000000000000816100a744335faa03ed0a58dade7fb6"
    );
    // The declared order does not matter.
    assert_eq!(field(&[2, 0], &edges), got);
}

#[test]
fn v4_a_triangle_carries_into_the_top_bytes() {
    let (a, b, c) = (bid(0x8000, 1), bid(0x8000, 2), bid(0x8000, 3));
    let mut edges = Vec::new();
    for (x, y) in [(a, b), (b, c), (a, c)] {
        edges.push((x, y, 0, 10));
        edges.push((y, x, 0, 10));
    }
    assert_eq!(
        field(&[0], &edges),
        "00200006000000000000000000000003061ada32e09400e11527c5ffa258034e"
    );
}

#[test]
fn v5_the_priority_outranks_the_mac() {
    // 0101 has priority 0x8000, 0102 has 0x1000: 0101 is the greater.
    let (hi, lo) = (bid(0x8000, 1), bid(0x1000, 2));
    let msg = "80004455667701011000445566770102000000001400000a";
    assert_eq!(md5_hex(msg), "388d5c279c33ce91c8098bdacfd9636b");
    assert_eq!(
        field(&[0], &[(hi, lo, 0, 20), (lo, hi, 0, 10)]),
        "00200002000000000000000000000000711ab84f38679d23901317b59fb2c6d6"
    );
}

#[test]
fn v6_an_operationally_down_edge_counts_with_its_metric() {
    let (a, b) = (bid(0x8000, 1), bid(0x8000, 2));
    let msg = "80004455667701028000445566770101000000000affffff";
    assert_eq!(md5_hex(msg), "58842d545136540d907b201094317c12");
    assert_eq!(
        field(&[0], &[(a, b, 0, 0xff_ffff), (b, a, 0, 10)]),
        "00200002000000000000000000000000b1085aa8a26ca81b20f640212862f824"
    );
}

#[test]
fn a_one_way_edge_is_one_edge_with_metric_0_for_the_other_end() {
    let (a, b) = (bid(0x8000, 1), bid(0x8000, 2));
    let msg = "80004455667701028000445566770101000000000000000a";
    let sig = md5_hex(msg);
    assert_eq!(sig, "c1bbd7a5257d5ee4b1bc55fb00834ad4");
    assert_eq!(
        field(&[0], &[(a, b, 0, 10)]),
        format!("002000010000000000000000{:0>40}", sig)
    );
}

/// The field of `ends` (from, to, every metric `from` advertises for `to`)
/// in MT 0.
fn field_of_lists(ends: &[(BridgeId, BridgeId, &[u32])]) -> String {
    let mut b = DigestBuilder::new(&[0]);
    for &(from, to, metrics) in ends {
        b.set(from, to, 0, metrics);
    }
    AgreementDigest::new(Convention::LoopFreeBoth, &b.digest()).hex()
}

#[test]
fn p1_parallel_links_are_two_edges_each() {
    // Two links between A and B, metric 10 on all four ends (§28.4.5: each
    // physical link is two Edges): four Edges with the same signature.
    let (a, b) = (bid(0x8000, 1), bid(0x8000, 2));
    let msg = "80004455667701028000445566770101000000000a00000a";
    assert_eq!(md5_hex(msg), "7eee95987f4b1c8746d56d2730938141");
    assert_eq!(
        field_of_lists(&[(a, b, &[10, 10]), (b, a, &[10, 10])]),
        "00200004000000000000000000000001fbba5661fd2c721d1b55b49cc24e0504"
    );
}

#[test]
fn p2_parallel_links_pair_their_ends_in_ascending_metric_order() {
    // A advertises 20 and 10, B (greater) 30 and 10: paired as B 10 / A 10
    // and B 30 / A 20, whatever order the LSPs list them in.
    let (a, b) = (bid(0x8000, 1), bid(0x8000, 2));
    let msg = "80004455667701028000445566770101000000001e000014";
    assert_eq!(md5_hex(msg), "0cb7946335dbde6f6a2a18226ec8ef9f");
    let want = "00200004000000000000000000000001174c53f76a4df5ed61ff0a933eb8e1c0";
    assert_eq!(
        field_of_lists(&[(a, b, &[20, 10]), (b, a, &[30, 10])]),
        want
    );
    assert_eq!(
        field_of_lists(&[(b, a, &[10, 30]), (a, b, &[10, 20])]),
        want
    );
}

#[test]
fn p3_a_parallel_link_advertised_by_one_end_only_is_one_edge() {
    let (a, b) = (bid(0x8000, 1), bid(0x8000, 2));
    assert_eq!(
        field_of_lists(&[(a, b, &[10, 10]), (b, a, &[10])]),
        "00200003000000000000000000000001bf9902d6241397f33f67304961aa4d56"
    );
}

// --- Incremental maintenance ---------------------------------------------------

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }
}

#[test]
fn incremental_changes_equal_a_full_recomputation() {
    let mut rng = Rng(7);
    for round in 0..50 {
        let bridges: Vec<BridgeId> = (1..=8)
            .map(|n| bid([0x8000, 0x1000, 0][(n % 3) as usize], n))
            .collect();
        let mt_ids = [0u16, 5];
        let mut live = DigestBuilder::new(&mt_ids);
        let mut edges: BTreeMap<(BridgeId, BridgeId, u16), Vec<u32>> = BTreeMap::new();
        for _ in 0..200 {
            let from = bridges[rng.below(8) as usize];
            let to = bridges[rng.below(8) as usize];
            let mt = mt_ids[rng.below(2) as usize];
            // None, one or (parallel links) up to three adjacencies.
            let metrics: Vec<u32> = (0..rng.below(4))
                .map(|_| match rng.below(3) {
                    0 => 0xff_ffff,
                    _ => 1 + rng.below(20) as u32,
                })
                .collect();
            live.set(from, to, mt, &metrics);
            if from != to {
                if metrics.is_empty() {
                    edges.remove(&(from, to, mt));
                } else {
                    edges.insert((from, to, mt), metrics);
                }
            }
        }
        let mut full = DigestBuilder::new(&mt_ids);
        for (&(from, to, mt), m) in &edges {
            let mut m = m.clone();
            m.reverse(); // the order of the advertisements does not matter
            full.set(from, to, mt, &m);
        }
        assert_eq!(live.digest(), full.digest(), "round {round}");
        assert_eq!(
            usize::from(live.digest().edge_count),
            edges.values().map(Vec::len).sum::<usize>()
        );
        // Removing every Edge gets back to nothing.
        for &(from, to, mt) in edges.keys() {
            live.set(from, to, mt, &[]);
        }
        assert_eq!(live.digest(), TopologyDigest::default());
    }
}

#[test]
fn edges_of_undeclared_topologies_and_self_loops_are_ignored() {
    let (a, b) = (bid(0, 1), bid(0, 2));
    let mut d = DigestBuilder::new(&[0]);
    d.set(a, b, 7, &[10]);
    d.set(a, a, 0, &[10]);
    assert_eq!(d.digest(), TopologyDigest::default());
}

#[test]
fn the_edge_count_wraps_modulo_2_16() {
    let mut d = DigestBuilder::new(&[0]);
    // 33 000 bridges each advertising one neighbour: 66 000 Edges.
    for n in 0..33_000u32 {
        let sys = |k: u32| {
            let b = k.to_be_bytes();
            BridgeId::new(0, SystemId([0, 0, b[0], b[1], b[2], b[3]]))
        };
        d.set(sys(2 * n), sys(2 * n + 1), 0, &[1]);
        d.set(sys(2 * n + 1), sys(2 * n), 0, &[1]);
    }
    assert_eq!(d.digest().edge_count, (66_000 % 65_536) as u16);
}

#[test]
fn the_160_bit_sum_wraps() {
    let mut s = U160 {
        hi: u32::MAX,
        lo: u128::MAX,
    };
    s.add(1);
    assert_eq!(s, U160::default());
    s.sub(1);
    assert_eq!(s.to_bytes(), [0xff; 20]);
}

// --- Byte layout -----------------------------------------------------------------

#[test]
fn the_field_layout_puts_identifiers_in_the_high_nibbles() {
    let topo = TopologyDigest {
        edge_count: 0x1234,
        computed: [0xab; 20],
    };
    for (conv, byte1) in [
        (Convention::Off, 0x10),
        (Convention::LoopFreeBoth, 0x20),
        (Convention::LoopFreeMcastOnly, 0x30),
    ] {
        let d = AgreementDigest::new(conv, &topo);
        assert_eq!(d.0[0], 0x00, "Format 0, capabilities 0");
        assert_eq!(d.0[1], byte1, "{conv:?}");
        assert_eq!(&d.0[2..4], &[0x12, 0x34]);
        assert_eq!(&d.0[4..12], &[0; 8], "unused, sent as 0");
        assert_eq!(&d.0[12..], &[0xab; 20]);
        assert_eq!(d.format_id(), 0);
        assert_eq!(Convention::from_wire(d.convention_id()), Some(conv));
        assert_eq!(d.edge_count(), 0x1234);
        assert_eq!(d.computed(), [0xab; 20]);
    }
    assert_eq!(Convention::from_wire(0), None);
    assert_eq!(Convention::from_wire(4), None);
    assert_eq!(Convention::default(), Convention::LoopFreeBoth);
}

#[test]
fn matching_ignores_convention_capabilities_and_unused_bytes() {
    let topo = TopologyDigest {
        edge_count: 4,
        computed: [7; 20],
    };
    let ours = AgreementDigest::new(Convention::LoopFreeBoth, &topo);
    let mut theirs = AgreementDigest::new(Convention::Off, &topo);
    assert!(ours.matches(&theirs), "another convention still matches");
    theirs.0[0] |= 0x0f; // format capabilities
    theirs.0[1] |= 0x0f; // convention capabilities
    theirs.0[4..12].copy_from_slice(&[0x55; 8]);
    assert!(ours.matches(&theirs));
    assert!(theirs.matches(&ours));
    // The topology part must be equal.
    let mut other = theirs;
    other.0[3] ^= 1;
    assert!(!ours.matches(&other), "Edge Count");
    let mut other = theirs;
    other.0[31] ^= 1;
    assert!(!ours.matches(&other), "Computed Topology Digest");
}

#[test]
fn a_format_other_than_0_never_matches() {
    let ours = AgreementDigest::new(Convention::LoopFreeBoth, &TopologyDigest::default());
    for format in 1..16u8 {
        let mut theirs = ours;
        theirs.0[0] = format << 4;
        assert!(!ours.matches(&theirs), "format {format}");
        assert!(!theirs.matches(&theirs), "format {format} against itself");
    }
}

#[test]
fn only_a_32_byte_field_is_a_digest() {
    assert!(AgreementDigest::from_bytes(&[0; 32]).is_some());
    assert!(AgreementDigest::from_bytes(&[0; 31]).is_none());
    assert!(AgreementDigest::from_bytes(&[0; 33]).is_none());
    assert!(AgreementDigest::from_bytes(&[]).is_none());
}
