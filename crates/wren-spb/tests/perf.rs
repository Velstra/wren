//! Size sanity. SPB needs one shortest-path tree per bridge that transmits on
//! a shared service, per ECT set, so a bridge in a network where every bridge
//! transmits computes all-pairs trees. RFC 6329 §4 gives the design targets:
//! about 100 bridges for SPBV and 1000 for SPBM.
//!
//! The ignored test prints timings; run it optimised:
//!
//! ```text
//! cargo test -p wren-spb --release --test perf -- --ignored --nocapture
//! ```

mod common;

use std::time::Instant;

use common::{random_bridges, topology, Bridge, Rng};

/// `n` bridges, two SPBM B-VIDs on two ECT algorithms, every bridge a
/// transmitter and receiver of `isids` I-SIDs on both.
fn network(n: usize, isids: u32, seed: u64) -> Vec<Bridge> {
    let mut rng = Rng::new(seed);
    random_bridges(&mut rng, n, n, 4, 0)
        .into_iter()
        .map(|b| {
            let mut b = b.spbm(100, 1).spbm(101, 2);
            for isid in 1..=isids {
                b = b.isid(100, isid, true, true).isid(101, isid, true, true);
            }
            b
        })
        .collect()
}

#[test]
fn one_hundred_bridges_on_two_ect_sets_all_transmitting() {
    let topo = topology(&network(100, 4, 7));
    let me = topo.node(0).system_id;
    let state = wren_spb::compute(&topo, me);
    // 99 remote nodal B-MACs per B-VID.
    assert_eq!(state.spbm_unicast.len(), 2 * 99);
    // Every bridge receives every I-SID, so `me` is on every tree: 100
    // sources x 4 I-SIDs x 2 B-VIDs.
    assert_eq!(state.spbm_multicast.len(), 100 * 4 * 2);
}

#[test]
#[ignore = "timing report; run with --release --ignored --nocapture"]
fn timing_report() {
    for (n, isids) in [(100, 10), (300, 10), (1000, 10)] {
        let bridges = network(n, isids, 11);
        let t = Instant::now();
        let topo = topology(&bridges);
        let read = t.elapsed();
        let me = topo.node(n / 2).system_id;
        let t = Instant::now();
        let state = wren_spb::compute(&topo, me);
        let one = t.elapsed();
        println!(
            "{n} bridges, 2 ECT sets, {isids} I-SIDs each, all T+R: LSDB read {read:?}, \
             one bridge's state {one:?} ({} unicast, {} multicast entries)",
            state.spbm_unicast.len(),
            state.spbm_multicast.len()
        );
    }
}
