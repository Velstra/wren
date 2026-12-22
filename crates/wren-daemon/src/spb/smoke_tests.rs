//! The offline half of `scripts/spb-smoke.sh`: build the database the four
//! smoke bridges would flood (from the same configuration files, through the
//! same origination and the PDU wire round trip), compute every bridge's
//! forwarding state with `wren-spb`, and check it against
//! `scripts/spb-smoke/expected-fdb.txt`. The smoke script compares the live
//! `show spb fdb` of each bridge with the same file, so the live daemons are
//! held to what the computation says offline.
//!
//! `WREN_SPB_BLESS=1 cargo test -p wren-daemon spb::smoke` rewrites the file.

use std::collections::{BTreeMap, BTreeSet};

use wren_config::spb::SpbSettings;
use wren_isis::lsdb::Lsdb;
use wren_isis::pdu::{Lsp, Pdu, PduBody};
use wren_isis::{IsLevel, LspId, SystemId};
use wren_spb::allocation::{pick, SP_SOURCE_ID_SPACE};
use wren_spb::BridgeId;

use super::feed::{self, LocalInfo};
use super::originate::{lsp_fragments, AdjAdvert};
use super::show::{render_fdb, FdbTable};

const FIXTURES: [(&str, &str); 4] = [
    ("a", include_str!("../../../../scripts/spb-smoke/a.toml")),
    ("b", include_str!("../../../../scripts/spb-smoke/b.toml")),
    ("c", include_str!("../../../../scripts/spb-smoke/c.toml")),
    ("d", include_str!("../../../../scripts/spb-smoke/d.toml")),
];

const EXPECTED: &str = include_str!("../../../../scripts/spb-smoke/expected-fdb.txt");

fn settings(text: &str) -> SpbSettings {
    wren_config::Config::from_toml(text)
        .expect("fixture parses")
        .spb_settings()
        .expect("fixture resolves")
        .expect("fixture enables spb")
}

/// Every bridge's ports with the neighbour behind each: port `xy` leads to `y`.
/// A port to a bridge that is not one of the four (`ae`, to the wrong-key
/// bridge e) never has an adjacency and is left out.
fn ports(
    bridges: &BTreeMap<&str, SpbSettings>,
) -> BTreeMap<&'static str, BTreeMap<String, SystemId>> {
    FIXTURES
        .iter()
        .map(|(name, _)| {
            let cfg = &bridges[name];
            let map = cfg
                .interfaces
                .iter()
                .filter_map(|p| {
                    let peer = bridges.get(&p.name[1..])?;
                    Some((p.name.clone(), SystemId(peer.system_id)))
                })
                .collect();
            (*name, map)
        })
        .collect()
}

/// The database after flooding: every bridge's fragments, wire round trip
/// included, with all adjacencies up.
fn flooded(
    bridges: &BTreeMap<&str, SpbSettings>,
    ports: &BTreeMap<&str, BTreeMap<String, SystemId>>,
) -> Lsdb {
    let mut db = Lsdb::new();
    for (name, cfg) in bridges {
        let adjs: Vec<AdjAdvert> = cfg
            .interfaces
            .iter()
            .filter_map(|p| {
                Some(AdjAdvert {
                    neighbor: *ports[name].get(&p.name)?,
                    metric: p.metric,
                    port_id: p.port_id,
                })
            })
            .collect();
        for (i, tlvs) in lsp_fragments(cfg, &adjs)
            .expect("fits")
            .into_iter()
            .enumerate()
        {
            let bytes = Pdu {
                max_area_addresses: 0,
                body: PduBody::Lsp(Lsp {
                    level: IsLevel::L1,
                    remaining_lifetime: 1200,
                    lsp_id: LspId::new(SystemId(cfg.system_id), 0, i as u8),
                    sequence_number: 1,
                    checksum: 0,
                    partition: false,
                    attached: 0,
                    overload: false,
                    is_type: IsLevel::L1,
                    tlvs,
                }),
            }
            .encode();
            let Ok(Pdu {
                body: PduBody::Lsp(lsp),
                ..
            }) = Pdu::decode(&bytes)
            else {
                panic!("fragment {i} of {name} does not decode");
            };
            db.install(lsp);
        }
    }
    db
}

/// Give every bridge with `sp-source-id = "auto"` the SPSourceID its runner
/// allocates once it holds the other bridges' LSPs (IEEE 802.1Q-2022 §27.10):
/// the candidate among the values the configured bridges leave free.
fn allocate(bridges: &mut BTreeMap<&str, SpbSettings>) {
    let taken: BTreeSet<u32> = bridges
        .values()
        .filter(|c| !c.sp_source_id_auto)
        .map(|c| c.sp_source_id)
        .collect();
    for cfg in bridges.values_mut().filter(|c| c.sp_source_id_auto) {
        let me = BridgeId::new(cfg.bridge_priority, SystemId(cfg.system_id));
        cfg.sp_source_id = pick(me, SP_SOURCE_ID_SPACE, &taken).expect("a free SPSourceID");
    }
}

/// `## <bridge>` then its `show spb fdb`, for every bridge.
fn expected_fdb() -> String {
    let mut bridges: BTreeMap<&str, SpbSettings> =
        FIXTURES.iter().map(|(n, t)| (*n, settings(t))).collect();
    allocate(&mut bridges);
    let ports = ports(&bridges);
    let db = flooded(&bridges, &ports);
    let mut out = String::new();
    for (name, cfg) in &bridges {
        let me = SystemId(cfg.system_id);
        let state = wren_spb::compute_from_lsdb(&db, cfg.mt_id, me);
        assert!(state.issues.is_empty(), "{name}: {:?}", state.issues);
        let resolved = feed::resolve(&state, &ports[name]);
        let local = LocalInfo {
            system_id: me,
            sp_source_id: cfg.sp_source_id,
            mt_id: cfg.mt_id,
        };
        out.push_str(&format!("## {name}\n"));
        out.push_str(&render_fdb(&local, &resolved, FdbTable::All));
    }
    out
}

/// d's SPSourceID is auto-allocated: it gets one, nobody else's, and the
/// configured ones are untouched.
#[test]
fn the_auto_bridge_gets_a_free_sp_source_id() {
    let mut bridges: BTreeMap<&str, SpbSettings> =
        FIXTURES.iter().map(|(n, t)| (*n, settings(t))).collect();
    assert!(bridges["d"].sp_source_id_auto && bridges["d"].sp_source_id == 0);
    allocate(&mut bridges);
    let ids: BTreeSet<u32> = bridges.values().map(|c| c.sp_source_id).collect();
    assert_eq!(ids.len(), 4, "{ids:?}");
    assert!(!ids.contains(&0));
    assert_eq!(["a", "b", "c"].map(|n| bridges[n].sp_source_id), [1, 2, 3]);
}

#[test]
fn smoke_fdb_matches_the_checked_in_expectation() {
    let got = expected_fdb();
    if std::env::var_os("WREN_SPB_BLESS").is_some() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/spb-smoke/expected-fdb.txt"
        );
        std::fs::write(path, &got).expect("write expectation");
        return;
    }
    assert_eq!(
        got, EXPECTED,
        "rerun with WREN_SPB_BLESS=1 if the change is intended"
    );
}

/// The lines of one bridge's section of the expectation.
fn section<'a>(text: &'a str, bridge: &str) -> Vec<&'a str> {
    let head = format!("## {bridge}");
    text.lines()
        .skip_while(|l| *l != head)
        .skip(1)
        .take_while(|l| !l.starts_with("## "))
        .collect()
}

fn unicast_port<'a>(lines: &[&'a str], bvid: u16, mac: &str) -> &'a str {
    let prefix = format!("unicast bvid {bvid} mac {mac} port ");
    let line = lines
        .iter()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no {prefix}"));
    line[prefix.len()..].split(' ').next().unwrap()
}

/// The point of two ECT algorithms: between opposite corners of the square
/// both paths cost the same, and B-VID 4051 (ECT 1, low PATH ID) takes one
/// while B-VID 4052 (ECT 2, high PATH ID) takes the other.
#[test]
fn the_two_bvids_split_equal_cost_paths() {
    let got = expected_fdb();
    let a = section(&got, "a");
    let c_mac = "02:00:5e:00:00:03";
    // a→c: {a,b,c} has the lower PATH ID, {a,d,c} the higher.
    assert_eq!(unicast_port(&a, 4051, c_mac), "ab");
    assert_eq!(unicast_port(&a, 4052, c_mac), "ad");
    // b→d: {a,b,d} lower than {b,c,d}.
    let b = section(&got, "b");
    let d_mac = "02:00:5e:00:00:04";
    assert_eq!(unicast_port(&b, 4051, d_mac), "ba");
    assert_eq!(unicast_port(&b, 4052, d_mac), "bc");
    // Adjacent bridges are one hop on both.
    assert_eq!(unicast_port(&a, 4051, "02:00:5e:00:00:02"), "ab");
    assert_eq!(unicast_port(&a, 4052, "02:00:5e:00:00:02"), "ab");
}

/// Multicast follows the T/R bits: d only receives I-SID 10000, so it roots
/// no tree for it, and the trees of a and c reach it.
#[test]
fn multicast_trees_follow_transmit_and_receive() {
    let got = expected_fdb();
    let d = section(&got, "d");
    let d_trees: Vec<&&str> = d
        .iter()
        .filter(|l| l.starts_with("mcast bvid 4051 isid 10000 "))
        .collect();
    assert!(d_trees
        .iter()
        .all(|l| !l.contains("source 02:00:5e:00:00:04")));
    assert!(d_trees
        .iter()
        .any(|l| l.contains("source 02:00:5e:00:00:01") && l.ends_with("local yes")));
    assert!(d_trees
        .iter()
        .any(|l| l.contains("source 02:00:5e:00:00:03") && l.ends_with("local yes")));
    // b only transmits I-SID 20000: its tree reaches a and d, nobody's
    // reaches it as a receiver.
    let b = section(&got, "b");
    assert!(b.iter().any(|l| l
        .starts_with("mcast bvid 4052 isid 20000 source 02:00:5e:00:00:02 ")
        && l.contains(" in local ")));
}
