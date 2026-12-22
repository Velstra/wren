//! `show spb …`: the query grammar and the (pure) renderers.

use std::fmt::Write as _;

use wren_config::spb::{SpbAuth, SpbBvidSettings, SpbMcidCheck, SpbMode, SpbRegionSettings};
use wren_isis::adjacency::AdjState;
use wren_isis::spb::Mcid;
use wren_isis::SystemId;
use wren_spb::agreement::Fields;
use wren_spb::digest::{AgreementDigest, Convention};
use wren_spb::mcid::hex;
use wren_spb::{EctAlgorithm, Issue, SpbTopology, Spt};

use super::feed::{entry_line, mac, snapshot, FeedState, LocalInfo, SpbEvent};

/// Which forwarding tables `show spb fdb` prints.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdbTable {
    All,
    /// SPBM unicast (B-VID, B-MAC).
    Unicast,
    /// SPBM (B-VID, I-SID, source) trees.
    Multicast,
    /// SPBV: SPVID trees, group and unicast MACs.
    Spbv,
}

/// A `show spb …` query.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpbQuery {
    /// The instance summary and the computation's issues.
    Summary,
    /// The NNI ports and their adjacencies.
    Adjacency,
    /// The forwarding tables, ports resolved.
    Fdb(FdbTable),
    /// The shortest path to a bridge, per configured VID or under one ECT
    /// algorithm.
    Path { to: SystemId, ect: Option<u8> },
    /// The SPB IS-IS database.
    Database,
}

/// Parse `show spb [adjacency|fdb [unicast|multicast|spbv]|path <system-id>
/// [ect <n>]|database]`. `None` for anything else.
pub fn parse_spb_query(line: &str) -> Option<SpbQuery> {
    let mut t = line.split_whitespace();
    if t.next()? != "show" || t.next()? != "spb" {
        return None;
    }
    let q = match t.next() {
        None | Some("summary") => SpbQuery::Summary,
        Some("adjacency" | "adjacencies" | "neighbors" | "neighbours") => SpbQuery::Adjacency,
        Some("database" | "db" | "lsdb") => SpbQuery::Database,
        Some("fdb") => SpbQuery::Fdb(match t.next() {
            None => FdbTable::All,
            Some("unicast") => FdbTable::Unicast,
            Some("multicast" | "mcast") => FdbTable::Multicast,
            Some("spbv") => FdbTable::Spbv,
            Some(_) => return None,
        }),
        Some("path") => {
            let to = wren_config::spb::parse_mac(t.next()?).map(SystemId)?;
            let ect = match t.next() {
                None => None,
                Some("ect") => Some(t.next()?.parse::<u8>().ok()?),
                Some(_) => return None,
            };
            SpbQuery::Path { to, ect }
        }
        Some(_) => return None,
    };
    if t.next().is_some() {
        return None;
    }
    Some(q)
}

/// One NNI port, for `show spb adjacency`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AdjInfo {
    pub port: String,
    pub port_id: u16,
    pub metric: u32,
    /// Whether the interface could be opened (a missing one is retried).
    pub open: bool,
    /// The neighbour heard on the port, its SNPA, the adjacency state and the
    /// seconds of holding time left.
    pub neighbor: Option<(SystemId, [u8; 6], AdjState, u64)>,
    /// With the adjacency up: whether the link is SPB operationally up, or
    /// why it is down (IEEE 802.1Q-2022 §28.2).
    pub spb_oper: Option<Result<(), String>>,
    /// The agreement protocol with the neighbour (802.1Q §13.17).
    pub agreement: Option<AgreeInfo>,
    /// Why the last Hello on the port was refused, if it was.
    pub refused: Option<String>,
}

/// One port's agreement, for `show spb adjacency`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct AgreeInfo {
    /// Whether the neighbour's Hellos carry an SPB-Digest.
    pub peer_sends: bool,
    /// What the port sends (V, AN, DAN, digest) and last received.
    pub sent: Fields,
    pub received: Fields,
    /// A topology match is declared.
    pub matched: bool,
    /// Agreements sent and not yet discarded by the neighbour.
    pub outstanding: usize,
    /// How long the two digests have differed, once that is unusually long.
    pub mismatch_secs: Option<u64>,
}

/// Everything `show spb` prints.
pub(crate) struct Summary<'a> {
    pub local: LocalInfo,
    /// `sp-source-id = "auto"`.
    pub sp_source_id_auto: bool,
    /// Whether the database counted as acquired at the last allocation pass
    /// (only meaningful with an auto-allocated value).
    pub db_acquired: bool,
    pub bridge_priority: u16,
    pub bvids: &'a [SpbBvidSettings],
    pub services: usize,
    pub spbv_macs: usize,
    pub ports: usize,
    pub adjacencies_up: usize,
    /// Of those, the links SPB operationally up.
    pub spb_oper_up: usize,
    /// The MCID sent (as MCID and Aux MCID) and the region settings.
    pub mcid: &'a Mcid,
    pub region: &'a SpbRegionSettings,
    pub lsps: usize,
    pub max_lsps: u32,
    pub bridges: usize,
    /// The authentication scheme, `"none"` without.
    pub auth: &'static str,
    /// Why the last computation was refused.
    pub over_limit: Option<&'a str>,
    /// Failed computations, the last reason, and computation worker restarts.
    pub compute_failures: u64,
    pub last_compute_failure: Option<&'a str>,
    pub worker_restarts: u32,
    /// Sequence-number holds so far, in a row, and fragments withdrawn now.
    pub seq_holds: u64,
    pub consecutive_holds: u32,
    pub held_fragments: usize,
    pub computations: u64,
    pub last_change_secs: Option<u64>,
    pub feed: &'a FeedState,
    /// The Agreement Digest of the last computation and the convention.
    pub digest: Option<AgreementDigest>,
    pub convention: Convention,
    /// Entries of the last computation the agreement protocol holds back.
    pub withheld: usize,
    pub issues: &'a [Issue],
}

fn state_name(s: AdjState) -> &'static str {
    match s {
        AdjState::Down => "Down",
        AdjState::Initializing => "Init",
        AdjState::Up => "Up",
    }
}

fn mode_name(m: SpbMode) -> &'static str {
    match m {
        SpbMode::Spbm => "spbm",
        SpbMode::Spbv => "spbv",
    }
}

pub(crate) fn render_summary(s: &Summary<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "SPB instance mt {}: system-id {} ({}) bridge-priority {:#06x} sp-source-id {}",
        s.local.mt_id,
        s.local.system_id,
        mac(&s.local.system_id.0),
        s.bridge_priority,
        allocated(
            // A configured 0 (SPBV only) is shown as it is advertised.
            (s.local.sp_source_id != 0 || !s.sp_source_id_auto)
                .then(|| format!("{:#07x}", s.local.sp_source_id)),
            s.sp_source_id_auto,
            s.db_acquired
        )
    );
    for b in s.bvids {
        let _ = write!(
            out,
            "  vid {} {} ect 00-80-c2-{:02x}",
            b.vid,
            mode_name(b.mode),
            b.ect
        );
        if b.mode == SpbMode::Spbv {
            let spvid = allocated(b.spvid.map(|v| v.to_string()), b.spvid_auto, s.db_acquired);
            let _ = write!(out, " spvid {spvid}");
        }
        out.push('\n');
    }
    let _ = writeln!(
        out,
        "  services {} spbv-macs {} ports {} adjacencies-up {} lsps {} (max {} remote) bridges {} auth {}",
        s.services,
        s.spbv_macs,
        s.ports,
        s.adjacencies_up,
        s.lsps,
        s.max_lsps,
        s.bridges,
        s.auth
    );
    let _ = writeln!(
        out,
        "  mcid name {:?} revision {} digest {} aux-mcid same check {}",
        s.region.mcid_name,
        s.mcid.revision,
        hex(&s.mcid.digest),
        match s.region.mcid_check {
            SpbMcidCheck::Strict => "strict",
            SpbMcidCheck::Ignore => "ignore",
        }
    );
    let pool = s
        .region
        .spvid_pool
        .iter()
        .map(|&(lo, hi)| {
            if lo == hi {
                lo.to_string()
            } else {
                format!("{lo}-{hi}")
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    let _ = writeln!(
        out,
        "  spvid-pool {}{} spb-oper-up {} of {} adjacencies",
        if pool.is_empty() { "none" } else { &pool },
        if s.region.spvid_pool_configured {
            ""
        } else {
            " (default)"
        },
        s.spb_oper_up,
        s.adjacencies_up
    );
    let _ = writeln!(
        out,
        "  fdb unicast {} multicast {} spvid {} spbv-multicast {} spbv-unicast {}",
        s.feed.spbm_unicast.len(),
        s.feed.spbm_multicast.len(),
        s.feed.spbv_spvid.len(),
        s.feed.spbv_multicast.len(),
        s.feed.spbv_unicast.len()
    );
    let _ = writeln!(
        out,
        "  agreement convention {} digest {} edges {} withheld {}",
        s.convention.name(),
        s.digest.map_or_else(|| "-".into(), |d| d.hex()),
        s.digest.map_or(0, |d| d.edge_count()),
        s.withheld
    );
    let last = match s.last_change_secs {
        Some(secs) => format!("{secs}s ago"),
        None => "never".into(),
    };
    let _ = writeln!(
        out,
        "  computations {} last-fdb-change {last}",
        s.computations
    );
    if let Some(why) = s.over_limit {
        let _ = writeln!(
            out,
            "  computation refused, last state kept (through ports still up): {why}"
        );
    }
    if s.compute_failures > 0 || s.worker_restarts > 0 {
        let _ = writeln!(
            out,
            "  computation failures {} worker-restarts {} last-failure \"{}\"",
            s.compute_failures,
            s.worker_restarts,
            s.last_compute_failure.unwrap_or("-")
        );
    }
    if s.seq_holds > 0 {
        let _ = writeln!(
            out,
            "  sequence-number holds {} consecutive {} fragments-withdrawn {}",
            s.seq_holds, s.consecutive_holds, s.held_fragments
        );
    }
    if s.issues.is_empty() {
        out.push_str("  issues none\n");
    } else {
        for i in s.issues {
            let _ = writeln!(out, "  issue {}", render_issue(i));
        }
    }
    out
}

/// An identifier as `show spb` prints it: the value, `(auto)` when it was
/// auto-allocated, and why an auto one has no value yet.
fn allocated(value: Option<String>, auto: bool, acquired: bool) -> String {
    match (value, auto) {
        (Some(v), false) => v,
        (Some(v), true) => format!("{v} (auto)"),
        (None, true) if !acquired => "- (auto, waiting for the database)".into(),
        (None, true) => "- (auto, none free)".into(),
        (None, false) => "-".into(),
    }
}

fn render_issue(i: &Issue) -> String {
    match i {
        Issue::UnsupportedEct { vid, ect_algorithm } => {
            format!("vid {vid}: unsupported ECT-ALGORITHM {ect_algorithm:#010x}")
        }
        Issue::DuplicateVid { vid } => format!("vid {vid} listed twice in SPB-Inst"),
        Issue::MacConflict {
            vid,
            mac: m,
            kept,
            dropped,
        } => format!(
            "vid {vid}: MAC {} advertised by {kept} and {dropped}",
            mac(m)
        ),
        Issue::SpSourceIdConflict {
            sp_source_id,
            kept,
            kept_auto,
            dropped,
            dropped_auto,
        } => format!(
            "SPSourceID {sp_source_id:#07x} {}",
            clash(*kept, *kept_auto, *dropped, *dropped_auto)
        ),
        Issue::SpSourceIdUnassigned { bridge } => {
            format!("{bridge} has no SPSourceID yet (left out of the computation)")
        }
        Issue::SpbvAddrUnplaced { bridge, spvid } => {
            format!("{bridge}: SPBV-ADDR with SPVID {spvid} it does not own")
        }
        Issue::SpvidConflict {
            spvid,
            kept,
            kept_auto,
            dropped,
            dropped_auto,
        } => format!(
            "SPVID {spvid} {}",
            clash(*kept, *kept_auto, *dropped, *dropped_auto)
        ),
        Issue::SpvidUnassigned { bridge, base_vid } => {
            format!("{bridge} has no SPVID for base VID {base_vid} yet (it roots no tree)")
        }
    }
}

/// The rest of an identifier clash line (IEEE 802.1Q-2022 §27.10: the least
/// Bridge ID keeps the value): who keeps it, who loses it, and who must act.
fn clash(kept: SystemId, kept_auto: bool, dropped: SystemId, dropped_auto: bool) -> String {
    let how = |auto: bool| if auto { "auto" } else { "configured" };
    let next = match (kept_auto, dropped_auto) {
        (_, true) => "the loser re-allocates",
        (false, false) => "both configured: operator action required",
        (true, false) => "the configured value is unused while the auto-allocated holder keeps it",
    };
    format!(
        "advertised by {kept} ({}, kept) and {dropped} ({}): {next}",
        how(kept_auto),
        how(dropped_auto)
    )
}

pub(crate) fn render_adjacencies(adjs: &[AdjInfo]) -> String {
    let mut out = String::new();
    for a in adjs {
        let _ = write!(
            out,
            "{} port-id {:#06x} metric {}",
            a.port, a.port_id, a.metric
        );
        match &a.neighbor {
            Some((sys, snpa, state, hold)) => {
                let _ = write!(
                    out,
                    " neighbor {sys} snpa {} state {} hold {hold}s",
                    mac(snpa),
                    state_name(*state)
                );
            }
            None => out.push_str(" neighbor - state Down"),
        }
        match &a.spb_oper {
            Some(Ok(())) => out.push_str(" spb-oper up"),
            Some(Err(why)) => {
                let _ = write!(out, " spb-oper down \"{why}\" (metric 16777215 advertised)");
            }
            None => {}
        }
        if let Some(g) = &a.agreement {
            out.push_str(&agreement_words(g));
        }
        if !a.open {
            out.push_str(" not-open (retrying)");
        }
        if let Some(r) = &a.refused {
            let _ = write!(out, " refused \"{r}\"");
        }
        out.push('\n');
    }
    out
}

/// The agreement part of an adjacency line: what the port sends, what it
/// last heard, and whether the topologies match.
fn agreement_words(g: &AgreeInfo) -> String {
    let fields = |f: &Fields| format!("an {} dan {} v {}", f.an, f.dan, u8::from(f.valid));
    let sent = fields(&g.sent);
    if !g.peer_sends {
        return format!(" agreement tx {sent} rx none (neighbor sends no SPB-Digest: not gated)");
    }
    let digest = match (g.sent.digest, g.received.digest) {
        (Some(a), Some(b)) if a.matches(&b) => "same",
        (_, None) => "unusable",
        _ => "differs",
    };
    let mismatch = g
        .mismatch_secs
        .map(|s| format!(" (digest mismatch since {s} s)"))
        .unwrap_or_default();
    format!(
        " agreement tx {sent} rx {} digest {digest} match {} outstanding {}{mismatch}",
        fields(&g.received),
        if g.matched { "yes" } else { "no" },
        g.outstanding
    )
}

/// `show spb fdb`: the same lines `monitor spb` installs, without the `+ spb`.
pub(crate) fn render_fdb(local: &LocalInfo, feed: &FeedState, table: FdbTable) -> String {
    let mut out = String::new();
    for e in snapshot(local, feed) {
        let wanted = match (&e, table) {
            (SpbEvent::Local(_) | SpbEvent::Port(_) | SpbEvent::EndOfDump, _) => false,
            (_, FdbTable::All) => true,
            (SpbEvent::Unicast(_), FdbTable::Unicast) => true,
            (SpbEvent::SpbmMcast(_), FdbTable::Multicast) => true,
            (
                SpbEvent::Spvid(_) | SpbEvent::SpbvMcast(_) | SpbEvent::SpbvUnicast(_),
                FdbTable::Spbv,
            ) => true,
            _ => false,
        };
        if let (true, Some(line)) = (wanted, entry_line(&e)) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    if out.is_empty() {
        out.push_str("(no entries)\n");
    }
    out
}

/// `show spb path`: the path from `me` to `to` per configured VID (over the
/// bridges that carry the VID, as the computation does), or under ECT index
/// `ect` over every bridge.
pub(crate) fn render_path(
    topo: &SpbTopology,
    me: SystemId,
    to: SystemId,
    ect: Option<u8>,
    bvids: &[SpbBvidSettings],
) -> String {
    let (Some(src), Some(dst)) = (topo.index_of(me), topo.index_of(to)) else {
        return format!("{to}: not an SPB bridge in the database\n");
    };
    let mut runs: Vec<(String, EctAlgorithm, Vec<bool>)> = Vec::new();
    match ect {
        Some(n) => {
            let Some(alg) = EctAlgorithm::from_index(n) else {
                return format!("error: ect {n} is not 1..=16\n");
            };
            runs.push((format!("ect {n}"), alg, vec![true; topo.len()]));
        }
        None => {
            for b in bvids {
                let Some(alg) = EctAlgorithm::from_index(b.ect) else {
                    continue;
                };
                let spbm = b.mode == SpbMode::Spbm;
                let active = topo
                    .nodes()
                    .iter()
                    .map(|n| {
                        n.instance.trees.iter().any(|t| {
                            t.base_vid == b.vid && t.spbm == spbm && t.ect_algorithm == alg.to_u32()
                        })
                    })
                    .collect();
                runs.push((
                    format!("vid {} {} ect {}", b.vid, mode_name(b.mode), b.ect),
                    alg,
                    active,
                ));
            }
        }
    }
    let mut out = String::new();
    for (label, alg, active) in runs {
        let tree = Spt::compute(topo, &active, src, alg);
        match tree.path(dst) {
            Some(path) => {
                let hops: Vec<String> = path
                    .iter()
                    .map(|&i| topo.node(i).system_id.to_string())
                    .collect();
                let _ = writeln!(
                    out,
                    "{label}: cost {} hops {} path {}",
                    tree.cost(dst).unwrap_or(0),
                    tree.hops(dst).unwrap_or(0),
                    hops.join(" > ")
                );
            }
            None => {
                let _ = writeln!(out, "{label}: unreachable");
            }
        }
    }
    out
}

impl super::Runner {
    /// Answer a `show spb …` query from the runner's state.
    pub(super) fn answer(&self, q: SpbQuery) -> String {
        match q {
            SpbQuery::Summary => render_summary(&Summary {
                local: self.local(),
                sp_source_id_auto: self.cfg.sp_source_id_auto,
                db_acquired: self.alloc.acquired,
                bridge_priority: self.cfg.bridge_priority,
                bvids: &self.cfg.bvids,
                services: self.cfg.services.len(),
                spbv_macs: self.cfg.spbv_macs.len(),
                ports: self.ports.len(),
                adjacencies_up: self.ports.iter().filter(|p| p.up()).count(),
                spb_oper_up: self.ports.iter().filter(|p| p.spb_up()).count(),
                mcid: &self.mcid,
                region: &self.cfg.region,
                lsps: self.db.len(),
                max_lsps: self.cfg.max_lsps,
                bridges: self
                    .db
                    .iter()
                    .filter(|l| l.lsp_id.pseudonode == 0 && l.lsp_id.fragment == 0)
                    .filter(|l| l.remaining_lifetime > 0)
                    .count(),
                auth: match &self.cfg.auth {
                    None => "none",
                    Some(SpbAuth::Text(_)) => "text",
                    Some(SpbAuth::HmacMd5(_)) => "hmac-md5",
                    Some(SpbAuth::HmacSha256 { .. }) => "hmac-sha256",
                },
                over_limit: self.over_limit.as_deref(),
                compute_failures: self.compute_failures,
                last_compute_failure: self.last_compute_failure.as_deref(),
                worker_restarts: self.worker_restarts,
                seq_holds: self.holds,
                consecutive_holds: self.consecutive_holds,
                held_fragments: self.seq_hold.len(),
                computations: self.computations,
                last_change_secs: self.last_change.map(|t| self.now.saturating_sub(t)),
                feed: &self.feed,
                digest: self.agreement_digest(),
                convention: self.convention,
                withheld: self.withheld,
                issues: &self.state.issues,
            }),
            SpbQuery::Adjacency => render_adjacencies(&self.adj_infos()),
            SpbQuery::Fdb(table) => render_fdb(&self.local(), &self.feed, table),
            SpbQuery::Path { to, ect } => render_path(
                &SpbTopology::from_lsdb(&self.db, self.cfg.mt_id),
                self.me,
                to,
                ect,
                &self.cfg.bvids,
            ),
            SpbQuery::Database => {
                let infos: Vec<crate::isis::IsisLspInfo> = self
                    .db
                    .iter()
                    .map(|l| crate::isis::IsisLspInfo {
                        level: 1,
                        lsp_id: l.lsp_id,
                        seq: l.sequence_number,
                        checksum: l.checksum,
                        lifetime: l.remaining_lifetime,
                        attached: l.attached,
                        partition: l.partition,
                        overload: l.overload,
                    })
                    .collect();
                crate::isis::render_isis_database(&infos)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_show_spb_form() {
        assert_eq!(parse_spb_query("show spb"), Some(SpbQuery::Summary));
        assert_eq!(
            parse_spb_query("show spb adjacency"),
            Some(SpbQuery::Adjacency)
        );
        assert_eq!(
            parse_spb_query("show spb neighbors"),
            Some(SpbQuery::Adjacency)
        );
        assert_eq!(
            parse_spb_query("show spb database"),
            Some(SpbQuery::Database)
        );
        assert_eq!(
            parse_spb_query("show spb fdb"),
            Some(SpbQuery::Fdb(FdbTable::All))
        );
        assert_eq!(
            parse_spb_query("show spb fdb unicast"),
            Some(SpbQuery::Fdb(FdbTable::Unicast))
        );
        assert_eq!(
            parse_spb_query("show spb fdb multicast"),
            Some(SpbQuery::Fdb(FdbTable::Multicast))
        );
        assert_eq!(
            parse_spb_query("show spb fdb spbv"),
            Some(SpbQuery::Fdb(FdbTable::Spbv))
        );
        let to = SystemId([2, 0, 0x5e, 0, 0, 3]);
        assert_eq!(
            parse_spb_query("show spb path 0200.5e00.0003"),
            Some(SpbQuery::Path { to, ect: None })
        );
        assert_eq!(
            parse_spb_query("show spb path 02:00:5e:00:00:03 ect 2"),
            Some(SpbQuery::Path { to, ect: Some(2) })
        );
    }

    #[test]
    fn rejects_malformed_show_spb() {
        for bad in [
            "show isis",
            "show spb nonsense",
            "show spb fdb bogus",
            "show spb fdb unicast extra",
            "show spb path",
            "show spb path nothex",
            "show spb path 0200.5e00.0003 ect",
            "show spb path 0200.5e00.0003 ect x",
            "show spb path 0200.5e00.0003 metric 2",
            "show spb adjacency extra",
            "",
        ] {
            assert_eq!(parse_spb_query(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn identifiers_say_whether_they_were_auto_allocated() {
        assert_eq!(allocated(Some("0x005ec".into()), false, true), "0x005ec");
        assert_eq!(allocated(Some("3665".into()), true, true), "3665 (auto)");
        assert_eq!(
            allocated(None, true, false),
            "- (auto, waiting for the database)"
        );
        assert_eq!(allocated(None, true, true), "- (auto, none free)");
    }

    #[test]
    fn clash_lines_say_who_keeps_the_value_and_who_acts() {
        let (one, two) = (
            SystemId([2, 0, 0x5e, 0, 0, 1]),
            SystemId([2, 0, 0x5e, 0, 0, 2]),
        );
        let src = |kept_auto, dropped_auto| {
            render_issue(&Issue::SpSourceIdConflict {
                sp_source_id: 0x5ec,
                kept: one,
                kept_auto,
                dropped: two,
                dropped_auto,
            })
        };
        assert_eq!(
            src(false, false),
            "SPSourceID 0x005ec advertised by 0200.5e00.0001 (configured, kept) and \
             0200.5e00.0002 (configured): both configured: operator action required"
        );
        assert!(src(true, true).ends_with("(auto): the loser re-allocates"));
        assert!(src(true, false).contains("unused while the auto-allocated holder keeps it"));
        assert_eq!(
            render_issue(&Issue::SpvidConflict {
                spvid: 3665,
                kept: one,
                kept_auto: false,
                dropped: two,
                dropped_auto: true,
            }),
            "SPVID 3665 advertised by 0200.5e00.0001 (configured, kept) and \
             0200.5e00.0002 (auto): the loser re-allocates"
        );
    }

    #[test]
    fn adjacency_lines_name_state_and_refusal() {
        let s = render_adjacencies(&[
            AdjInfo {
                port: "ab".into(),
                port_id: 0x8001,
                metric: 10,
                open: true,
                neighbor: Some((
                    SystemId([2, 0, 0x5e, 0, 0, 2]),
                    [0xaa, 0, 0, 0, 0, 2],
                    AdjState::Up,
                    3,
                )),
                spb_oper: Some(Ok(())),
                agreement: None,
                refused: None,
            },
            AdjInfo {
                port: "ac".into(),
                port_id: 0x8003,
                metric: 10,
                open: true,
                neighbor: Some((
                    SystemId([2, 0, 0x5e, 0, 0, 3]),
                    [0xaa, 0, 0, 0, 0, 3],
                    AdjState::Up,
                    2,
                )),
                spb_oper: Some(Err("no SPB-MCID in the neighbour's Hello".into())),
                agreement: None,
                refused: None,
            },
            AdjInfo {
                port: "ad".into(),
                port_id: 0x8002,
                metric: 20,
                open: false,
                neighbor: None,
                spb_oper: None,
                agreement: None,
                refused: Some("no NLPID 0xC1 (not an SPB bridge)".into()),
            },
        ]);
        assert_eq!(
            s,
            "ab port-id 0x8001 metric 10 neighbor 0200.5e00.0002 snpa aa:00:00:00:00:02 state Up hold 3s spb-oper up\n\
             ac port-id 0x8003 metric 10 neighbor 0200.5e00.0003 snpa aa:00:00:00:00:03 state Up hold 2s spb-oper down \"no SPB-MCID in the neighbour's Hello\" (metric 16777215 advertised)\n\
             ad port-id 0x8002 metric 20 neighbor - state Down not-open (retrying) refused \"no NLPID 0xC1 (not an SPB bridge)\"\n"
        );
    }
}
