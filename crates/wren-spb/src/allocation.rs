//! SPSourceID and SPVID allocation (IEEE 802.1Q-2022 §27.10), the pure part:
//! who owns a value two bridges claim, and which value a bridge picks next.
//!
//! * **Ownership.** A value of one kind (SPSourceID, or SPVID) claimed by
//!   several bridges is granted to the bridge with the numerically least
//!   Bridge Identifier (Bridge Priority ++ System ID, §14.2.5), whether the
//!   claims were configured or auto-allocated. Every bridge applies the same
//!   rule to the same database, so no further protocol confirms an allocation.
//!   [`owner`] is that rule; [`crate::compute()`] uses it for forwarding.
//! * **Giving a value up.** A bridge whose *auto-allocated* value is owned by
//!   another bridge picks a new one; two *configured* values that clash need
//!   the operator. §27.10 gives a configured claim no precedence over an auto
//!   one. As an implementation choice wren's auto-allocated value also yields
//!   to any configured claim on it, even one with a greater Bridge ID: the
//!   clash then ends whichever reading the other bridges follow (RFC 6329 and
//!   earlier drafts let configured values win), see [`yields_to`].
//! * **Candidates.** The values nobody advertises, in ascending order; the
//!   bridge takes the one at index `Bridge ID mod (number of free values)`.
//!   A second value (another SPVID) is picked the same way from what is left
//!   ([`pick`]). §27.10 NOTE 4 allows other selection functions; this is the
//!   one the standard describes.
//!
//! The timing (nothing is allocated before the IS-IS database is acquired,
//! SPSourceID 0 meanwhile) is the runner's; see `wren-daemon`'s SPB runner.
//! Claims age out with the LSPs that carry them: [`Claims::from_lsdb`] reads
//! only live LSPs, so a purged or expired bridge frees its values.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use wren_isis::lsdb::Lsdb;
use wren_isis::spb::{MtCapSubTlv, SpbInstance};
use wren_isis::tlv::Tlv;
use wren_isis::SystemId;

use crate::ect::BridgeId;

/// The SPSourceID field is 20 bits.
pub const SP_SOURCE_ID_MASK: u32 = 0x000f_ffff;

/// The values an SPSourceID can be allocated from: 0 means "not allocated"
/// (§27.10, 802.1Q §28.12.5 g), every other 20-bit value may be used.
pub const SP_SOURCE_ID_SPACE: RangeInclusive<u32> = 1..=SP_SOURCE_ID_MASK;

/// One bridge's claim on one value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claim {
    /// The claiming bridge.
    pub bridge: SystemId,
    /// Its Bridge Identifier.
    pub bridge_id: BridgeId,
    /// The value claimed (an SPSourceID or an SPVID), never 0.
    pub value: u32,
    /// Auto-allocated (the V bit of SPB-Inst for an SPSourceID, the A bit of
    /// the VLAN-ID tuple for an SPVID) rather than configured.
    pub auto: bool,
}

/// The owner of a value among the claims on it: the least Bridge ID (§27.10).
pub fn owner<'a>(claims: impl IntoIterator<Item = &'a Claim>) -> Option<&'a Claim> {
    claims.into_iter().min_by_key(|c| c.bridge_id)
}

/// What the database says is in use in one SPB instance.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Claims {
    /// Every non-zero SPSourceID, one claim per bridge.
    pub sp_source_ids: Vec<Claim>,
    /// Every non-zero SPVID of an SPBV (M=0) VLAN-ID tuple.
    pub spvids: Vec<Claim>,
    /// Every Base VID any bridge lists; never a candidate SPVID (802.1Q
    /// §27.11 b keeps SPVIDs apart from Base VIDs).
    pub base_vids: BTreeSet<u16>,
}

impl Claims {
    /// The claims of every bridge whose live fragment-zero LSP carries an
    /// SPB-Inst sub-TLV for `mt_id`, including bridges still advertising
    /// SPSourceID 0 (their SPVIDs and Base VIDs are in use all the same).
    pub fn from_lsdb(db: &Lsdb, mt_id: u16) -> Self {
        let mut claims = Claims::default();
        for lsp in db.iter() {
            let id = lsp.lsp_id;
            if lsp.remaining_lifetime == 0 || id.pseudonode != 0 || id.fragment != 0 {
                continue;
            }
            if let Some(inst) = spb_instance(&lsp.tlvs, mt_id) {
                claims.add(id.system_id, inst);
            }
        }
        claims
    }

    /// Add one bridge's SPB-Inst.
    pub fn add(&mut self, bridge: SystemId, inst: &SpbInstance) {
        let bridge_id = BridgeId::new(inst.bridge_priority, bridge);
        let sp_source_id = inst.sp_source_id & SP_SOURCE_ID_MASK;
        if sp_source_id != 0 {
            self.sp_source_ids.push(Claim {
                bridge,
                bridge_id,
                value: sp_source_id,
                auto: inst.auto_sp_source_id,
            });
        }
        for t in &inst.trees {
            self.base_vids.insert(t.base_vid);
            if !t.spbm && t.spvid != 0 {
                self.spvids.push(Claim {
                    bridge,
                    bridge_id,
                    value: u32::from(t.spvid),
                    auto: t.auto_spvid,
                });
            }
        }
    }

    /// The claims of every bridge but `me`.
    pub fn without(&self, me: SystemId) -> Claims {
        let keep = |c: &&Claim| c.bridge != me;
        Claims {
            sp_source_ids: self.sp_source_ids.iter().filter(keep).copied().collect(),
            spvids: self.spvids.iter().filter(keep).copied().collect(),
            base_vids: self.base_vids.clone(),
        }
    }
}

/// The first SPB-Inst sub-TLV for `mt_id` among `tlvs`.
fn spb_instance(tlvs: &[Tlv], mt_id: u16) -> Option<&SpbInstance> {
    tlvs.iter().find_map(|t| match t {
        Tlv::MtCapability(cap) if cap.mt.mt_id == mt_id => {
            cap.sub_tlvs.iter().find_map(|s| match s {
                MtCapSubTlv::SpbInstance(inst) => Some(inst),
                _ => None,
            })
        }
        _ => None,
    })
}

/// The claim a bridge (Bridge ID `me`) holding `value` must give it up to, if
/// any: another claim on the value with a lesser Bridge ID (§27.10), or, when
/// `auto` (our value was auto-allocated), any configured claim on it (the
/// implementation choice in the module docs). The least such claim is
/// returned. A bridge's configured value is never given up: it simply is not
/// owned while a lesser Bridge ID claims it.
pub fn yields_to(me: BridgeId, value: u32, auto: bool, others: &[Claim]) -> Option<&Claim> {
    owner(
        others
            .iter()
            .filter(|c| c.value == value && (c.bridge_id < me || (auto && !c.auto))),
    )
}

/// The `index`-th value of `space` not in `taken`, counting from 0.
fn nth_free(space: &RangeInclusive<u32>, taken: &BTreeSet<u32>, index: u64) -> Option<u32> {
    let mut value = u64::from(*space.start()) + index;
    for &t in taken.range(space.clone()) {
        if u64::from(t) <= value {
            value += 1;
        } else {
            break;
        }
    }
    (value <= u64::from(*space.end())).then_some(value as u32)
}

/// The candidate a bridge picks (§27.10): the free values of `space` (those
/// not in `taken`) arranged in ascending order, and of them the one at index
/// `bridge_id mod (number of free values)`. `None` when none is free.
pub fn pick(bridge_id: BridgeId, space: RangeInclusive<u32>, taken: &BTreeSet<u32>) -> Option<u32> {
    if space.is_empty() {
        return None;
    }
    let size = u64::from(*space.end() - *space.start()) + 1;
    let used = taken.range(space.clone()).count() as u64;
    let free = size - used;
    if free == 0 {
        return None;
    }
    let index = u64::from_be_bytes(bridge_id.0) % free;
    nth_free(&space, taken, index)
}

/// One allocation step for one auto-allocated value of a bridge with Bridge
/// ID `me`, against the claims of the *other* bridges.
///
/// * The `current` value is given up if it is listed in `reserved` (values
///   that may never be used, such as Base VIDs for an SPVID), or if the
///   database is acquired (`may_pick`) and another bridge's claim wins it
///   ([`yields_to`]). Otherwise it is kept: while the database is not
///   acquired a clash is not acted on, because the claims seen may be
///   incomplete; once it is, the least Bridge ID settles it.
/// * A value given up, or none held, is replaced only when `may_pick`: a new
///   value is picked from `space` minus every value the others claim and
///   `reserved`. With nothing free, or before the database is acquired, the
///   result is `None`: advertise 0.
pub fn step(
    me: BridgeId,
    current: Option<u32>,
    space: RangeInclusive<u32>,
    others: &[Claim],
    reserved: &BTreeSet<u32>,
    may_pick: bool,
) -> Option<u32> {
    if let Some(v) = current {
        if !reserved.contains(&v) && (!may_pick || yields_to(me, v, true, others).is_none()) {
            return Some(v);
        }
    }
    if !may_pick {
        return None;
    }
    let mut taken: BTreeSet<u32> = others.iter().map(|c| c.value).collect();
    taken.extend(reserved);
    pick(me, space, &taken)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Bridge ID of the vectors: priority 0x8000, System ID 0200.5e00.000n.
    fn bid(n: u8) -> BridgeId {
        BridgeId::new(0x8000, sys(n))
    }

    fn sys(n: u8) -> SystemId {
        SystemId::new([0x02, 0x00, 0x5e, 0x00, 0x00, n])
    }

    fn claim(n: u8, priority: u16, value: u32, auto: bool) -> Claim {
        Claim {
            bridge: sys(n),
            bridge_id: BridgeId::new(priority, sys(n)),
            value,
            auto,
        }
    }

    const POOL: RangeInclusive<u32> = 3600..=3999;

    #[test]
    fn candidate_vectors() {
        // SPSourceID, nothing in use: 0x8000_0200_5e00_0001 mod 1 048 575 is
        // 1515, and the 1516th value counting from 1 is 0x5ec.
        assert_eq!(
            pick(bid(1), SP_SOURCE_ID_SPACE, &BTreeSet::new()),
            Some(0x5ec)
        );
        // Priority 0x8000, System ID 4455.6677.0101.
        let rfc = BridgeId::new(0x8000, SystemId::new([0x44, 0x55, 0x66, 0x77, 0x01, 0x01]));
        assert_eq!(
            pick(rfc, SP_SOURCE_ID_SPACE, &BTreeSet::new()),
            Some(0xc57b5)
        );
        // SPVID from the 400-value default pool: index 65, then (with 3665
        // taken) index BID mod 399 = 177 of what is left.
        let mut taken = BTreeSet::new();
        assert_eq!(pick(bid(1), POOL, &taken), Some(3665));
        taken.insert(3665);
        assert_eq!(pick(bid(1), POOL, &taken), Some(3778));
        // With 3600..=3609 in use: 390 free, index 135.
        let taken: BTreeSet<u32> = (3600..=3609).collect();
        assert_eq!(pick(bid(1), POOL, &taken), Some(3745));
    }

    #[test]
    fn the_pick_skips_every_taken_value_and_is_none_when_all_are() {
        // Values outside the space do not shrink it.
        let taken: BTreeSet<u32> = [1, 2, 4000, 5000].into();
        assert_eq!(pick(bid(1), POOL, &taken), Some(3665));
        // A single free value is the only candidate whatever the Bridge ID.
        let all_but_one: BTreeSet<u32> = POOL.filter(|&v| v != 3777).collect();
        for n in 1..=9 {
            assert_eq!(pick(bid(n), POOL, &all_but_one), Some(3777));
        }
        let all: BTreeSet<u32> = POOL.collect();
        assert_eq!(pick(bid(1), POOL, &all), None);
        // The result is always free and in the space.
        let taken: BTreeSet<u32> = (3600..3999).step_by(3).collect();
        for n in 1..=50 {
            let v = pick(bid(n), POOL, &taken).unwrap();
            assert!(POOL.contains(&v) && !taken.contains(&v));
        }
    }

    // --- the clash matrix (§27.10) --------------------------------------------
    //
    // Two bridges claim one value. `me` is bridge 2; the other is bridge 1
    // (lesser Bridge ID) or bridge 3 (greater). The owner is always the least
    // Bridge ID; whether `me` re-picks depends on how each claim was made.

    #[test]
    fn auto_against_auto_the_least_bridge_id_keeps_the_other_repicks() {
        let lesser = [claim(1, 0x8000, 3665, true)];
        let greater = [claim(3, 0x8000, 3665, true)];
        let none = BTreeSet::new();
        // me (2) loses to 1: a new value, never the lost one.
        let new = step(bid(2), Some(3665), POOL, &lesser, &none, true).unwrap();
        assert_ne!(new, 3665);
        assert_eq!(yields_to(bid(2), 3665, true, &lesser), Some(&lesser[0]));
        // me (2) beats 3: keeps it.
        assert_eq!(
            step(bid(2), Some(3665), POOL, &greater, &none, true),
            Some(3665)
        );
        let mine = claim(2, 0x8000, 3665, true);
        assert_eq!(owner(&[greater[0], mine]), Some(&mine));
        assert_eq!(owner(&[lesser[0], mine]), Some(&lesser[0]));
    }

    #[test]
    fn configured_against_auto_both_bridge_id_orders() {
        let none = BTreeSet::new();
        // My auto value against a configured one with a lesser Bridge ID: it
        // is theirs (§27.10), so I re-pick.
        let cfg_lesser = [claim(1, 0x8000, 3665, false)];
        assert_ne!(
            step(bid(2), Some(3665), POOL, &cfg_lesser, &none, true),
            Some(3665)
        );
        // ... and with a greater Bridge ID: §27.10 grants it to me, but my auto
        // value yields to a configured one (implementation choice), so I
        // still re-pick and the clash ends.
        let cfg_greater = [claim(3, 0x8000, 3665, false)];
        assert_eq!(
            owner(&[cfg_greater[0], claim(2, 0x8000, 3665, true)])
                .unwrap()
                .bridge,
            sys(2)
        );
        assert_eq!(
            yields_to(bid(2), 3665, true, &cfg_greater),
            Some(&cfg_greater[0])
        );
        assert_ne!(
            step(bid(2), Some(3665), POOL, &cfg_greater, &none, true),
            Some(3665)
        );
        // My configured value against an auto one: never given up. A lesser
        // auto Bridge ID owns it meanwhile (it moves only if it yields, as wren
        // does).
        let auto_lesser = [claim(1, 0x8000, 3665, true)];
        let auto_greater = [claim(3, 0x8000, 3665, true)];
        assert_eq!(yields_to(bid(2), 3665, false, &auto_greater), None);
        assert_eq!(
            yields_to(bid(2), 3665, false, &auto_lesser),
            Some(&auto_lesser[0])
        );
        assert_eq!(
            owner(&[auto_lesser[0], claim(2, 0x8000, 3665, false)])
                .unwrap()
                .bridge,
            sys(1)
        );
    }

    #[test]
    fn configured_against_configured_the_least_bridge_id_owns_it() {
        let mine = claim(2, 0x8000, 0x12345, false);
        let lesser = claim(1, 0x8000, 0x12345, false);
        let greater = claim(3, 0x8000, 0x12345, false);
        assert_eq!(owner(&[mine, greater]), Some(&mine));
        assert_eq!(owner(&[mine, lesser]), Some(&lesser));
        // The configured loser is told whom it loses to; nothing re-picks.
        assert_eq!(yields_to(bid(2), 0x12345, false, &[lesser]), Some(&lesser));
        assert_eq!(yields_to(bid(2), 0x12345, false, &[greater]), None);
    }

    #[test]
    fn the_priority_dominates_the_system_id() {
        // Bridge 9 with priority 0x1000 beats bridge 1 with 0x8000.
        let low_priority = claim(9, 0x1000, 7, true);
        let small_sys = claim(1, 0x8000, 7, true);
        assert_eq!(owner(&[small_sys, low_priority]), Some(&low_priority));
    }

    #[test]
    fn nothing_is_picked_before_the_database_is_acquired() {
        let none = BTreeSet::new();
        assert_eq!(step(bid(1), None, POOL, &[], &none, false), None);
        // A value already held is kept meanwhile, even one a lesser Bridge ID
        // also claims: the clash is settled once the database is acquired.
        assert_eq!(
            step(bid(2), Some(3700), POOL, &[], &none, false),
            Some(3700)
        );
        let lesser = [claim(1, 0x8000, 3700, true)];
        assert_eq!(
            step(bid(2), Some(3700), POOL, &lesser, &none, false),
            Some(3700)
        );
        assert_ne!(
            step(bid(2), Some(3700), POOL, &lesser, &none, true),
            Some(3700)
        );
        // A reserved value goes at once, and nothing replaces it yet.
        let reserved = BTreeSet::from([3700]);
        assert_eq!(step(bid(2), Some(3700), POOL, &[], &reserved, false), None);
    }

    #[test]
    fn exhaustion_keeps_existing_allocations() {
        // Every pool value but mine is claimed by others: I keep mine.
        let others: Vec<Claim> = POOL
            .filter(|&v| v != 3700)
            .map(|v| claim(1, 0x8000, v, true))
            .collect();
        let none = BTreeSet::new();
        assert_eq!(
            step(bid(2), Some(3700), POOL, &others, &none, true),
            Some(3700)
        );
        // A bridge with nothing gets nothing.
        let all: Vec<Claim> = POOL.map(|v| claim(1, 0x8000, v, true)).collect();
        assert_eq!(step(bid(2), None, POOL, &all, &none, true), None);
    }

    #[test]
    fn reserved_values_are_never_picked_nor_kept() {
        let reserved: BTreeSet<u32> = [3665].into();
        // bid(1) would pick 3665 from a free pool; reserved, it takes the
        // next candidate from the 399 left.
        assert_eq!(step(bid(1), None, POOL, &[], &reserved, true), Some(3778));
        assert_eq!(
            step(bid(1), Some(3665), POOL, &[], &reserved, true),
            Some(3778)
        );
    }
}
