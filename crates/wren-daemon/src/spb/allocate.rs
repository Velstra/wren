//! When `sp-source-id = "auto"` and `spvid = "auto"` allocate (IEEE
//! 802.1Q-2022 §27.10). The rules themselves (least Bridge ID owns a clashing
//! value, the candidate is `Bridge ID mod free`) are [`wren_spb::allocation`];
//! this module runs them against the database and puts the result into the
//! LSPs, with the V bit (SPSourceID) or A bit (SPVID) set.
//!
//! * **Nothing before the database is acquired** (§27.10): until then the
//!   bridge advertises SPSourceID 0, so the other bridges leave it out of
//!   their SPF, and SPVID 0, so nobody installs state for its traffic.
//! * **Acquired** is not defined by §27.10; the implementation choice is
//!   that every port with an up adjacency is synchronised. A port is
//!   synchronised once its neighbour's CSNPs since the adjacency came up have
//!   described the whole LSP ID space (in any order, see [`DbSync`]) and every
//!   LSP they list as newer than ours has arrived. As a bounded fallback, it
//!   is also synchronised once the adjacency has been up for
//!   [`SYNC_FALLBACK_SECS`] and no LSP of an ID new to the database has
//!   arrived through it for [`SYNC_QUIET_SECS`] (refreshes of LSPs held do
//!   not count), and in any case once it has been up for
//!   [`SYNC_CEILING_SECS`]. That covers a CSNP lost or sent before our side
//!   was up, a neighbour that sends CSNPs only at adjacency-up, an LSP we
//!   refuse, and a database that keeps growing. An adjacency coming up
//!   again restarts this for its port, so a port that flaps more often than
//!   every [`SYNC_FALLBACK_SECS`] never synchronises by the fallback (only by
//!   a complete CSNP description within one up period) and keeps the whole
//!   bridge from acquiring the database; values already held are kept
//!   meanwhile. With no adjacency up, the bridge allocates once one holding
//!   time has passed since it started, which lets a first adjacency form
//!   first.
//! * **Re-evaluated every housekeeping second**, after the database changed or
//!   not: §27.10 sets no timer (NOTE 3 leaves timing to ISIS-SPB), so there is
//!   no hold-down. A value held is kept until the database is acquired, even
//!   if another bridge claims it too: the claims seen may be incomplete
//!   (after a new adjacency, say), and the least Bridge ID settles the clash
//!   once it is acquired. Then a value lost is replaced at once. A value is
//!   lost to a lesser Bridge ID and, being auto-allocated, to any configured
//!   claim (see [`wren_spb::allocation`]).
//! * **Freed with the LSPs**: claims are read from live LSPs only, so a purged
//!   or aged-out bridge's values become candidates again.
//! * SPVIDs come from the region's `spvid-pool` (resolved in
//!   `SpbSettings::region`: by default 3600-3999 less any configured VID),
//!   minus every Base VID and every SPVID in use. A held SPVID outside the
//!   pool is given up. One is allocated for every `spvid = "auto"` Base VID
//!   (wren treats itself as a potential source on each, §27.10 b 1). With the
//!   pool exhausted the Base VID keeps SPVID 0: the bridge roots no tree for
//!   it, and allocations already held are kept (§27.10).
//! * Allocations are not kept across a restart (retrying them is optional in
//!   §27.10).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use tracing::{info, warn};
use wren_isis::lsdb::{Lsdb, SyncAction};
use wren_isis::tlv::LspEntry;
use wren_isis::LspId;
use wren_spb::allocation::{self, Claims, SP_SOURCE_ID_SPACE};
use wren_spb::BridgeId;

use super::{Runner, CSNP_SECS};

/// An LSP ID as the 64-bit number CSNP ranges are ordered by.
fn id_key(id: &LspId) -> u64 {
    let mut b = Vec::with_capacity(8);
    id.encode(&mut b);
    let mut key = [0u8; 8];
    key.copy_from_slice(&b);
    u64::from_be_bytes(key)
}

/// The most CSNPs one neighbour's description keeps. A neighbour's database
/// of `max-lsps` (at most 65 536) LSPs takes at most about a thousand full
/// CSNPs, and every complete later set drops the earlier one, so only a
/// neighbour sending ever-shifting partial ranges reaches this; the oldest
/// are then forgotten.
const MAX_DESCRIBED_CSNPS: usize = 2048;

/// What one CSNP described: its range of LSP IDs and the entries it listed in
/// that range.
#[derive(Debug)]
struct Described {
    range: (u64, u64),
    entries: Vec<LspEntry>,
}

/// How much of one neighbour's database its CSNPs have described since the
/// adjacency came up, and what of it we still lack.
///
/// Every CSNP is kept until later CSNPs have described its whole range again;
/// only then does what it listed stop counting. Ranges may come in any order,
/// overlap, or share their boundary LSP ID (as one CSNP set split at an LSP
/// both halves name): an LSP listed by any CSNP still kept must be held, and
/// a CSNP that leaves out an LSP another one lists does not cancel it.
#[derive(Default, Debug)]
pub(super) struct DbSync {
    /// Oldest first.
    described: Vec<Described>,
}

impl DbSync {
    /// Take in one CSNP covering `[start, end]` with `entries`.
    pub(super) fn csnp(&mut self, start: LspId, end: LspId, entries: &[LspEntry]) {
        let range = (id_key(&start), id_key(&end));
        if range.0 > range.1 {
            return;
        }
        let entries = entries
            .iter()
            .filter(|e| (range.0..=range.1).contains(&id_key(&e.lsp_id)))
            .copied()
            .collect();
        self.described.push(Described { range, entries });
        // Forget every CSNP whose range newer ones describe again in full.
        let mut newer = Ranges::default();
        let mut keep = vec![true; self.described.len()];
        for (i, d) in self.described.iter().enumerate().rev() {
            keep[i] = !newer.covers(d.range);
            newer.add(d.range);
        }
        let mut keep = keep.into_iter();
        self.described.retain(|_| keep.next().unwrap_or(true));
        let excess = self.described.len().saturating_sub(MAX_DESCRIBED_CSNPS);
        self.described.drain(..excess);
    }

    /// Whether the neighbour's whole database is described and held.
    pub(super) fn complete(&self, db: &Lsdb) -> bool {
        let mut all = Ranges::default();
        for d in &self.described {
            all.add(d.range);
        }
        all.covers((0, u64::MAX))
            && self
                .described
                .iter()
                .flat_map(|d| &d.entries)
                .all(|e| db.evaluate_entry(e) != SyncAction::Request)
    }
}

/// A union of inclusive `u64` ranges, kept merged: start to end.
#[derive(Default, Debug)]
struct Ranges(BTreeMap<u64, u64>);

impl Ranges {
    fn add(&mut self, (mut start, mut end): (u64, u64)) {
        // The range starting at or before `start` may overlap or touch it.
        if let Some((&s, &e)) = self.0.range(..=start).next_back() {
            if e.saturating_add(1) >= start {
                start = s;
                end = end.max(e);
                self.0.remove(&s);
            }
        }
        // So may every range starting inside it or just after it.
        while let Some((&s, &e)) = self.0.range(start..).next() {
            if s > end.saturating_add(1) {
                break;
            }
            end = end.max(e);
            self.0.remove(&s);
        }
        self.0.insert(start, end);
    }

    fn covers(&self, (start, end): (u64, u64)) -> bool {
        self.0
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &e)| end <= e)
    }
}

/// How long an adjacency must have been up before its port may count as
/// synchronised without a complete CSNP description: three CSNP intervals.
/// ISO 10589 does not require periodic CSNPs on point-to-point links, a CSNP
/// sent before our side of the three-way handshake is up is dropped, and an
/// LSP we refuse (`max-lsps`, authentication) never arrives; none of them may
/// hold the allocation back for good. An implementation choice.
pub(super) const SYNC_FALLBACK_SECS: u64 = 3 * CSNP_SECS;
/// And how long no LSP of an ID new to the database may have arrived through
/// that port: one CSNP interval, the time a neighbour still flooding its
/// database would need to send the next one. Refreshes of LSPs already held
/// do not count: in a large database they arrive more often than that. An
/// implementation choice.
pub(super) const SYNC_QUIET_SECS: u64 = CSNP_SECS;
/// After this long up a port counts as synchronised even if new LSP IDs keep
/// arriving through it (a database still growing, or a neighbour inventing
/// IDs): three times [`SYNC_FALLBACK_SECS`]. An implementation choice.
pub(super) const SYNC_CEILING_SECS: u64 = 3 * SYNC_FALLBACK_SECS;

/// What is known about one up adjacency's neighbour's database.
#[derive(Debug)]
struct PortSync {
    /// Its CSNPs since the adjacency came up.
    desc: DbSync,
    /// When the adjacency came up (first seen up).
    up_since: u64,
    /// When an LSP of an ID the database did not hold last arrived through
    /// the port.
    last_new: u64,
}

impl PortSync {
    fn new(now: u64) -> Self {
        PortSync {
            desc: DbSync::default(),
            up_since: now,
            last_new: now,
        }
    }

    /// Fully described and held, or up long enough and quiet, or up for
    /// [`SYNC_CEILING_SECS`]: see [`SYNC_FALLBACK_SECS`].
    fn synchronised(&self, db: &Lsdb, now: u64) -> bool {
        let up = now.saturating_sub(self.up_since);
        self.desc.complete(db)
            || (up >= SYNC_FALLBACK_SECS && now.saturating_sub(self.last_new) >= SYNC_QUIET_SECS)
            || up >= SYNC_CEILING_SECS
    }
}

/// The runner's allocation state.
#[derive(Default, Debug)]
pub(super) struct Allocation {
    /// Per port index with an up adjacency: how far its neighbour's database
    /// is known.
    syncs: BTreeMap<usize, PortSync>,
    /// Whether the database counted as acquired at the last evaluation.
    pub(super) acquired: bool,
    /// Base VIDs whose SPVID could not be allocated, logged once.
    exhausted: BTreeSet<u16>,
}

/// An SPVID pool of inclusive, ascending, disjoint ranges as the allocation's
/// value space: the span from its first to its last VID, and the VIDs of the
/// gaps between the ranges, which are never picked. Counting the gaps as taken
/// keeps the §27.10 candidate an index into the pool's free VIDs. `None` for
/// an empty pool.
fn spvid_space(pool: &[(u16, u16)]) -> Option<(RangeInclusive<u32>, BTreeSet<u32>)> {
    let (first, last) = (pool.first()?, pool.last()?);
    let gaps = pool
        .windows(2)
        .flat_map(|w| u32::from(w[0].1) + 1..u32::from(w[1].0))
        .collect();
    Some((u32::from(first.0)..=u32::from(last.1), gaps))
}

impl Runner {
    /// A CSNP from the neighbour on port `idx` (whose adjacency is up).
    pub(super) fn note_csnp(&mut self, idx: usize, start: LspId, end: LspId, entries: &[LspEntry]) {
        let now = self.now;
        self.alloc
            .syncs
            .entry(idx)
            .or_insert_with(|| PortSync::new(now))
            .desc
            .csnp(start, end, entries);
    }

    /// An LSP of an ID the database did not hold arrived through port `idx`.
    pub(super) fn note_new_lsp(&mut self, idx: usize) {
        let now = self.now;
        self.alloc
            .syncs
            .entry(idx)
            .or_insert_with(|| PortSync::new(now))
            .last_new = now;
    }

    /// The adjacency on port `idx` came up or went down: what is known of its
    /// neighbour's database starts afresh.
    pub(super) fn forget_sync(&mut self, idx: usize) {
        self.alloc.syncs.remove(&idx);
        if self.ports[idx].up() {
            self.alloc.syncs.insert(idx, PortSync::new(self.now));
        }
    }

    /// Whether the database counts as acquired (see the module docs).
    fn db_acquired(&mut self) -> bool {
        let up: Vec<usize> = (0..self.ports.len())
            .filter(|&i| self.ports[i].up())
            .collect();
        if up.is_empty() {
            return self.now >= u64::from(self.holding);
        }
        let (db, now) = (&self.db, self.now);
        let syncs = &mut self.alloc.syncs;
        up.iter().all(|i| {
            syncs
                .entry(*i)
                .or_insert_with(|| PortSync::new(now))
                .synchronised(db, now)
        })
    }

    /// One allocation pass: allocate, keep or replace the auto-allocated
    /// SPSourceID and SPVIDs, and re-originate if any changed.
    pub(super) async fn allocate(&mut self) {
        let auto_spvids: Vec<usize> = (0..self.cfg.bvids.len())
            .filter(|&i| self.cfg.bvids[i].spvid_auto)
            .collect();
        if !self.cfg.sp_source_id_auto && auto_spvids.is_empty() {
            return;
        }
        let acquired = self.db_acquired();
        self.alloc.acquired = acquired;
        let me = BridgeId::new(self.cfg.bridge_priority, self.me);
        let others = Claims::from_lsdb(&self.db, self.cfg.mt_id).without(self.me);
        let mut changed = false;

        if self.cfg.sp_source_id_auto {
            let old = self.cfg.sp_source_id;
            let current = (old != 0).then_some(old);
            let reserved = BTreeSet::new();
            let new = allocation::step(
                me,
                current,
                SP_SOURCE_ID_SPACE,
                &others.sp_source_ids,
                &reserved,
                acquired,
            )
            .unwrap_or(0);
            if new != old {
                log_change("SPSourceID", None, old, new);
                self.cfg.sp_source_id = new;
                changed = true;
            }
        }

        // Never an SPVID: a VID outside the pool, any Base VID (ours or
        // another bridge's, §27.11 b) or one of our configured SPVIDs.
        // An empty pool is an empty space: nothing is ever picked from it.
        let (space, mut reserved) = spvid_space(&self.cfg.region.spvid_pool)
            .unwrap_or_else(|| (RangeInclusive::new(1, 0), BTreeSet::new()));
        reserved.extend(others.base_vids.iter().map(|&v| u32::from(v)));
        for b in &self.cfg.bvids {
            reserved.insert(u32::from(b.vid));
            if let (Some(s), false) = (b.spvid, b.spvid_auto) {
                reserved.insert(u32::from(s));
            }
        }
        for &i in &auto_spvids {
            // Nor one we hold for another Base VID.
            let mut taken = reserved.clone();
            taken.extend(
                auto_spvids
                    .iter()
                    .filter(|&&j| j != i)
                    .filter_map(|&j| self.cfg.bvids[j].spvid.map(u32::from)),
            );
            let b = self.cfg.bvids[i];
            // Gaps in the pool are reserved; outside its span is checked here.
            let current = b.spvid.map(u32::from).filter(|v| space.contains(v));
            let new =
                allocation::step(me, current, space.clone(), &others.spvids, &taken, acquired)
                    .map(|v| v as u16);
            if new.is_none() && acquired {
                if self.alloc.exhausted.insert(b.vid) {
                    warn!(base_vid = b.vid, "SPB SPVID pool exhausted: the Base VID has no SPVID, this bridge roots no tree for it (802.1Q §27.10)");
                }
            } else {
                self.alloc.exhausted.remove(&b.vid);
            }
            if new != b.spvid {
                log_change(
                    "SPVID",
                    Some(b.vid),
                    b.spvid.map_or(0, u32::from),
                    new.map_or(0, u32::from),
                );
                self.cfg.bvids[i].spvid = new;
                changed = true;
            }
        }
        if changed {
            self.reoriginate().await;
        }
    }
}

/// Log an allocation change of `what` (for `base_vid`) from `old` to `new`, 0
/// meaning none.
fn log_change(what: &str, base_vid: Option<u16>, old: u32, new: u32) {
    match (old, new) {
        (0, _) => info!(what, base_vid, value = new, "SPB auto-allocated a value"),
        (_, 0) => warn!(
            what,
            base_vid,
            lost = old,
            "SPB lost an auto-allocated value; advertising none until the database is acquired"
        ),
        _ => warn!(
            what,
            base_vid,
            lost = old,
            value = new,
            "SPB lost an auto-allocated value to another bridge and allocated a new one"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wren_isis::SystemId;

    fn id(n: u8, frag: u8) -> LspId {
        LspId::new(SystemId([2, 0, 0x5e, 0, 0, n]), 0, frag)
    }

    fn entry(id: LspId, seq: u32) -> LspEntry {
        LspEntry {
            remaining_lifetime: 1000,
            lsp_id: id,
            sequence_number: seq,
            checksum: 0x1234,
        }
    }

    fn lsp_of(e: &LspEntry) -> wren_isis::pdu::Lsp {
        wren_isis::pdu::Lsp {
            level: wren_isis::IsLevel::L1,
            remaining_lifetime: e.remaining_lifetime,
            lsp_id: e.lsp_id,
            sequence_number: e.sequence_number,
            checksum: e.checksum,
            partition: false,
            attached: 0,
            overload: false,
            is_type: wren_isis::IsLevel::L1,
            tlvs: vec![],
        }
    }

    fn min() -> LspId {
        LspId::new(SystemId([0; 6]), 0, 0)
    }

    fn max() -> LspId {
        LspId::new(SystemId([0xff; 6]), 0xff, 0xff)
    }

    #[test]
    fn a_csnp_set_from_the_lowest_to_the_highest_id_completes_the_description() {
        let db = Lsdb::new();
        let mut s = DbSync::default();
        assert!(!s.complete(&db));
        // Ranges may come in any order: a later one first covers only itself.
        s.csnp(id(5, 0), max(), &[]);
        assert!(!s.complete(&db));
        // Two ranges that share their boundary (wren's own split) join.
        s.csnp(min(), id(3, 0), &[]);
        assert!(!s.complete(&db));
        s.csnp(id(3, 0), max(), &[]);
        assert!(s.complete(&db));

        // Ranges that start just after the previous end (the usual split) join.
        let mut s = DbSync::default();
        s.csnp(min(), id(3, 0), &[]);
        s.csnp(id(3, 1), max(), &[]);
        assert!(s.complete(&db));
        // A gap does not.
        let mut s = DbSync::default();
        s.csnp(min(), id(3, 0), &[]);
        s.csnp(id(3, 2), max(), &[]);
        assert!(!s.complete(&db));
    }

    #[test]
    fn listed_lsps_we_lack_must_arrive_before_the_description_is_complete() {
        let mut db = Lsdb::new();
        let mut s = DbSync::default();
        s.csnp(min(), max(), &[entry(id(2, 0), 5)]);
        assert!(!s.complete(&db), "the listed LSP is missing");
        // An older copy is not enough.
        let lsp = |seq| wren_isis::pdu::Lsp {
            level: wren_isis::IsLevel::L1,
            remaining_lifetime: 1000,
            lsp_id: id(2, 0),
            sequence_number: seq,
            checksum: 0x1234,
            partition: false,
            attached: 0,
            overload: false,
            is_type: wren_isis::IsLevel::L1,
            tlvs: vec![],
        };
        db.install(lsp(4));
        assert!(!s.complete(&db));
        db.install(lsp(5));
        assert!(s.complete(&db));
        // A later CSNP no longer listing it (the neighbour dropped it) also
        // settles it.
        let db = Lsdb::new();
        let mut s = DbSync::default();
        s.csnp(min(), max(), &[entry(id(2, 0), 5)]);
        s.csnp(min(), max(), &[]);
        assert!(s.complete(&db));
    }

    /// One CSNP set split at an LSP both halves name (as wren's own split used
    /// to): the first half lists it, the second does not. It is still wanted.
    #[test]
    fn an_lsp_listed_at_a_shared_boundary_is_still_wanted() {
        let mut db = Lsdb::new();
        let mut s = DbSync::default();
        let held = [entry(id(1, 0), 1), entry(id(2, 0), 1)];
        for e in &held {
            db.install(lsp_of(e));
        }
        let boundary = entry(id(3, 0), 1);
        s.csnp(min(), id(3, 0), &[held[0], held[1], boundary]);
        s.csnp(id(3, 0), max(), &[]);
        assert!(!s.complete(&db), "the boundary LSP is missing");
        db.install(lsp_of(&boundary));
        assert!(s.complete(&db));
    }

    /// Another stack's overlapping ranges: one CSNP leaving out what an
    /// overlapping one lists does not cancel it; a later set describing the
    /// whole range again does.
    #[test]
    fn overlapping_ranges_cancel_a_listing_only_when_described_again_in_full() {
        let db = Lsdb::new();
        let mut s = DbSync::default();
        s.csnp(min(), id(5, 0), &[entry(id(4, 0), 1)]);
        s.csnp(id(3, 0), max(), &[]);
        assert!(!s.complete(&db));
        // The next set no longer lists it: the neighbour dropped it.
        s.csnp(min(), id(5, 0), &[]);
        assert!(s.complete(&db));
    }

    /// Repeated CSNP sets do not pile up: each complete set retires the one
    /// before, and a sender of endless partial ranges is capped.
    #[test]
    fn the_description_stays_bounded() {
        let db = Lsdb::new();
        let mut s = DbSync::default();
        for _ in 0..100 {
            s.csnp(min(), id(3, 0), &[]);
            s.csnp(id(3, 1), id(9, 0), &[]);
            s.csnp(id(9, 1), max(), &[]);
        }
        assert_eq!(s.described.len(), 3);
        assert!(s.complete(&db));
        let mut s = DbSync::default();
        for n in 0..(MAX_DESCRIBED_CSNPS as u64 + 10) {
            let at = LspId::new(SystemId([2, 0, 0, 0, (n >> 8) as u8, n as u8]), 0, 0);
            s.csnp(at, at, &[]);
        }
        assert_eq!(s.described.len(), MAX_DESCRIBED_CSNPS);
    }

    #[test]
    fn ranges_merge_when_they_touch() {
        let mut r = Ranges::default();
        r.add((10, 20));
        r.add((30, 40));
        assert!(!r.covers((10, 40)));
        r.add((21, 29));
        assert_eq!(r.0.iter().collect::<Vec<_>>(), [(&10, &40)]);
        r.add((5, 9));
        assert_eq!(r.0.len(), 1, "9 touches 10");
        r.add((50, 60));
        r.add((45, 55));
        assert!(r.covers((45, 60)) && !r.covers((41, 45)));
        r.add((0, u64::MAX));
        assert!(r.covers((0, u64::MAX)));
        assert_eq!(r.0.len(), 1);
        r.add((u64::MAX, u64::MAX));
        assert_eq!(r.0.len(), 1);
    }

    /// A pool of several ranges picks as §27.10 does over its VIDs alone: the
    /// gaps between the ranges neither count as free nor get picked.
    #[test]
    fn a_split_spvid_pool_indexes_only_its_own_vids() {
        let pool = [(101, 105), (3600, 3999)];
        let (space, gaps) = spvid_space(&pool).expect("not empty");
        assert_eq!(space, 101..=3999);
        assert_eq!(gaps.len(), 3600 - 106);
        let vids: Vec<u32> = pool
            .iter()
            .flat_map(|&(a, b)| u32::from(a)..=u32::from(b))
            .collect();
        for bid in [0x8000_0200_5e00_0001u64, 0x1000_0200_5e00_0007, 3] {
            let me = BridgeId(bid.to_be_bytes());
            let index = (bid % vids.len() as u64) as usize;
            assert_eq!(
                allocation::pick(me, space.clone(), &gaps),
                Some(vids[index]),
                "{bid:#x}"
            );
        }
        assert_eq!(spvid_space(&[]), None);
        assert_eq!(
            spvid_space(&[(3600, 3999)]),
            Some((3600..=3999, BTreeSet::new()))
        );
    }
}

#[cfg(test)]
#[path = "allocate_tests.rs"]
mod runner_tests;
