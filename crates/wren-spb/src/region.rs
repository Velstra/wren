//! Whether an SPB adjacency may carry SPB traffic: "SPB Operationally up" or
//! "down" (IEEE 802.1Q-2022 §28.2, §28.9, §27.4.1).
//!
//! The IS-IS adjacency itself forms by the IS-IS rules alone, whatever the
//! SPB configuration on either end (§27.4.1): LSPs flood across it, so an SPT
//! Domain spans several regions. Only the SPB use of the link is withheld,
//! by advertising its SPB Link Metric as `2^24 - 1` (§28.2 b, §28.12.7),
//! which every bridge's path computation leaves out. The link is SPB
//! operationally up only when, in this order:
//!
//! 1. **MCID** (§28.2 c): the neighbour's MCID or Aux MCID equals ours or our
//!    Aux MCID. Otherwise the link is a region boundary, and nothing else is
//!    looked at ([`mcid_matches`]).
//! 2. **No change in use** (§28.2 e, f): a neighbour that altered the
//!    ECT-ALGORITHM or mode of a Base VID while a Use-Flag for it was set
//!    keeps the link down ([`altered_in_use`]). §28.2 f names no way back.
//!    The latch here is released ([`latch_released`]) when the neighbour
//!    lists that VID with our ECT-ALGORITHM and mode again (the alteration
//!    is undone, and the link can advance as §28.2 b-d describe for any
//!    link), when both Use-Flags of the VID are clear, or when the adjacency
//!    goes down. The NOTE to §28.2 f gives the latch's purpose, isolating an
//!    aberrant bridge; one that has undone its change no longer is.
//!    Released this way, the latch takes a link down only where step 3
//!    would too; what it adds is the reason, an alteration in use, which
//!    §28.2 e calls a serious error, in place of a plain mismatch.
//! 3. **Base VIDs** (§28.2 d, §28.9): for every Base VID either end lists,
//!    if either end's Hello Use-Flag for it is set, both list it with the same
//!    ECT-ALGORITHM and mode. With both Use-Flags clear the VID is matched
//!    whatever it says, so an unused VID can be moved to another algorithm
//!    bridge by bridge ([`check_base_vids`]).
//!
//! The Hello Use-Flag of a Base VID is the logical OR of the U bits that every
//! bridge of the region advertises for it in its SPB Instance sub-TLV,
//! this bridge's own included (§28.12.4 e): [`region_use_flags`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use wren_isis::lsdb::Lsdb;
use wren_isis::spb::{BvidTuple, Mcid, MtCapSubTlv};
use wren_isis::tlv::Tlv;

use crate::mcid::{hex, name_text};

/// What a neighbour's SPB Hello says about its region and Base VIDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HelloSpb {
    /// The (MCID, Aux MCID) of the SPB-MCID sub-TLV in the MT-Port-Cap TLV of
    /// MTID 0 (§28.12.2); `None` if the Hello has none.
    pub mcids: Option<(Mcid, Mcid)>,
    /// The ECT-VID tuples of the SPB-B-VID sub-TLVs for the topology.
    pub tuples: Vec<BvidTuple>,
}

/// Why a link is SPB operationally down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperDown {
    /// The neighbour's Hello carries no SPB-MCID sub-TLV in MTID 0.
    NoMcid,
    /// Neither of the neighbour's MCIDs is one of ours: a region boundary.
    McidMismatch {
        /// Our MCID.
        ours: Mcid,
        /// The neighbour's MCID.
        theirs: Mcid,
    },
    /// A Base VID with a Use-Flag set that the two ends do not list alike.
    BaseVid {
        vid: u16,
        /// (ECT-ALGORITHM, SPBM, Use-Flag) of each tuple we list for it.
        ours: Vec<(u32, bool, bool)>,
        /// The same for the neighbour.
        theirs: Vec<(u32, bool, bool)>,
    },
    /// The neighbour altered the ECT-ALGORITHM or mode of a Base VID while a
    /// Use-Flag for it was set (§28.2 f).
    AlteredInUse { vid: u16 },
}

fn fmt_mcid(m: &Mcid) -> String {
    // Single quotes and escaped: the name is the neighbour's, and the reason
    // is shown inside double quotes.
    format!(
        "'{}' rev {} digest {}",
        name_text(m).escape_debug(),
        m.revision,
        hex(&m.digest)
    )
}

fn fmt_tuples(vid: u16, t: &[(u32, bool, bool)]) -> String {
    if t.is_empty() {
        return "none".into();
    }
    t.iter()
        .map(|(ect, m, u)| {
            format!(
                "{vid}/{:02x}/{}{}",
                ect & 0xff,
                if *m { "m" } else { "v" },
                if *u { " U" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}

impl fmt::Display for OperDown {
    /// The part before the first `:` is wren's own wording; what follows may
    /// quote the neighbour.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OperDown::NoMcid => f.write_str("no SPB-MCID in the neighbour's Hello"),
            OperDown::McidMismatch { ours, theirs } => write!(
                f,
                "MCID mismatch (region boundary): ours {}, theirs {}",
                fmt_mcid(ours),
                fmt_mcid(theirs)
            ),
            OperDown::BaseVid { vid, ours, theirs } => write!(
                f,
                "Base VID {vid} differs with a Use-Flag set: ours {}, theirs {}",
                fmt_tuples(*vid, ours),
                fmt_tuples(*vid, theirs)
            ),
            OperDown::AlteredInUse { vid } => write!(
                f,
                "Base VID {vid} changed in use: the neighbour altered its ECT-ALGORITHM \
                 or mode while a Use-Flag was set"
            ),
        }
    }
}

/// §28.2 c: whether any of the neighbour's two MCIDs equals any of ours.
pub fn mcid_matches(ours: (&Mcid, &Mcid), theirs: (&Mcid, &Mcid)) -> bool {
    [ours.0, ours.1]
        .iter()
        .any(|m| *m == theirs.0 || *m == theirs.1)
}

/// The tuples of each Base VID: (ECT-ALGORITHM, SPBM, Use-Flag), sorted.
fn by_vid(tuples: &[BvidTuple]) -> BTreeMap<u16, Vec<(u32, bool, bool)>> {
    let mut out: BTreeMap<u16, Vec<(u32, bool, bool)>> = BTreeMap::new();
    for t in tuples {
        out.entry(t.base_vid)
            .or_default()
            .push((t.ect_algorithm, t.spbm, t.use_flag));
    }
    for v in out.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    out
}

fn assignment(t: &[(u32, bool, bool)]) -> BTreeSet<(u32, bool)> {
    t.iter().map(|&(ect, m, _)| (ect, m)).collect()
}

fn any_use(t: &[(u32, bool, bool)]) -> bool {
    t.iter().any(|&(_, _, u)| u)
}

/// §28.2 d, §28.9: every Base VID either end lists is "matched" — both
/// Use-Flags clear, or both ends list it with exactly the same ECT-ALGORITHM
/// and mode. A VID listed by one end only, with its Use-Flag set there, is not
/// matched. The first unmatched VID is the error.
pub fn check_base_vids(ours: &[BvidTuple], theirs: &[BvidTuple]) -> Result<(), OperDown> {
    let (ours, theirs) = (by_vid(ours), by_vid(theirs));
    let vids: BTreeSet<u16> = ours.keys().chain(theirs.keys()).copied().collect();
    for vid in vids {
        let o = ours.get(&vid).map(Vec::as_slice).unwrap_or_default();
        let t = theirs.get(&vid).map(Vec::as_slice).unwrap_or_default();
        if !(any_use(o) || any_use(t)) {
            continue;
        }
        if o.is_empty() || t.is_empty() || assignment(o) != assignment(t) {
            return Err(OperDown::BaseVid {
                vid,
                ours: o.to_vec(),
                theirs: t.to_vec(),
            });
        }
    }
    Ok(())
}

/// §28.2 f: the first Base VID the neighbour lists both `before` and `after`
/// with another ECT-ALGORITHM or mode while a Use-Flag for it — ours in
/// `ours`, or the neighbour's in its `before` Hello — was set. The flags are
/// those in force when the change was made (§28.2 e): a Use-Flag that first
/// appears in the `after` Hello, with the change, does not count. A VID that
/// appears or disappears is not an alteration.
pub fn altered_in_use(
    ours: &[BvidTuple],
    before: &[BvidTuple],
    after: &[BvidTuple],
) -> Option<u16> {
    let (ours, before, after) = (by_vid(ours), by_vid(before), by_vid(after));
    before.iter().find_map(|(vid, b)| {
        let a = after.get(vid)?;
        let o = ours.get(vid).map(Vec::as_slice).unwrap_or_default();
        let in_use = any_use(o) || any_use(b);
        (in_use && assignment(a) != assignment(b)).then_some(*vid)
    })
}

/// §28.2 e, seen from our own side: every Base VID that `before` (the Hello
/// tuples we sent until now) lists with a Use-Flag set and `after` (the
/// tuples of a new configuration) lists with another ECT-ALGORITHM or mode.
/// Changing those is the alteration our neighbours take the link down for
/// (§28.2 f).
pub fn reassigned_in_use(before: &[BvidTuple], after: &[BvidTuple]) -> Vec<u16> {
    let (before, after) = (by_vid(before), by_vid(after));
    before
        .iter()
        .filter(|(vid, b)| {
            any_use(b)
                && after
                    .get(*vid)
                    .is_some_and(|a| assignment(a) != assignment(b))
        })
        .map(|(vid, _)| *vid)
        .collect()
}

/// Whether the latch of [`altered_in_use`] on `vid` may be released: the
/// neighbour lists `vid` with exactly our ECT-ALGORITHM and mode again, or
/// both ends' Use-Flags for it are clear now. (The runner also drops the
/// latch when the adjacency goes down.)
pub fn latch_released(vid: u16, ours: &[BvidTuple], theirs: &[BvidTuple]) -> bool {
    let (o, t) = (by_vid(ours), by_vid(theirs));
    let (o, t) = (
        o.get(&vid).map(Vec::as_slice).unwrap_or_default(),
        t.get(&vid).map(Vec::as_slice).unwrap_or_default(),
    );
    let undone = !o.is_empty() && assignment(o) == assignment(t);
    undone || !(any_use(o) || any_use(t))
}

/// The local end of the comparison.
#[derive(Clone, Copy, Debug)]
pub struct Local<'a> {
    pub mcid: &'a Mcid,
    pub aux_mcid: &'a Mcid,
    /// Our ECT-VID tuples, with the Hello Use-Flags we send.
    pub tuples: &'a [BvidTuple],
    /// Whether the MCIDs are compared (§28.2 c); off only on operator request.
    pub check_mcid: bool,
}

/// The SPB operational state of a link: `Ok` is "SPB Operationally up".
/// `latched` is a Base VID [`altered_in_use`] found earlier and not released.
pub fn oper_state(local: &Local<'_>, nbr: &HelloSpb, latched: Option<u16>) -> Result<(), OperDown> {
    if local.check_mcid {
        let Some((m, aux)) = &nbr.mcids else {
            return Err(OperDown::NoMcid);
        };
        if !mcid_matches((local.mcid, local.aux_mcid), (m, aux)) {
            return Err(OperDown::McidMismatch {
                ours: *local.mcid,
                theirs: *m,
            });
        }
    }
    if let Some(vid) = latched {
        return Err(OperDown::AlteredInUse { vid });
    }
    check_base_vids(local.tuples, &nbr.tuples)
}

/// The (Base VID, ECT-ALGORITHM) pairs some bridge in `db` marks as in use:
/// the U bit of a VLAN-ID tuple in the SPB Instance sub-TLV for `mt_id` of a
/// live fragment zero (§28.12.4 e, §28.12.5). The Hello Use-Flag of our tuple
/// for a pair is whether the pair is in this set (OR'd with our own U bit).
///
/// The database holds every bridge whose LSPs reach this one, which may
/// include bridges of a neighbouring region (the IS-IS adjacency at a region
/// boundary stays up). Counting them too can only set more Use-Flags, which
/// only makes the §28.2 d) comparison stricter.
pub fn region_use_flags(db: &Lsdb, mt_id: u16) -> BTreeSet<(u16, u32)> {
    let mut out = BTreeSet::new();
    let zero = db
        .iter()
        .filter(|l| l.remaining_lifetime > 0 && l.lsp_id.pseudonode == 0 && l.lsp_id.fragment == 0);
    for lsp in zero {
        let inst = lsp
            .tlvs
            .iter()
            .filter_map(|t| match t {
                Tlv::MtCapability(cap) if cap.mt.mt_id == mt_id => Some(&cap.sub_tlvs),
                _ => None,
            })
            .flatten()
            .find_map(|s| match s {
                MtCapSubTlv::SpbInstance(i) => Some(i),
                _ => None,
            });
        if let Some(inst) = inst {
            out.extend(
                inst.trees
                    .iter()
                    .filter(|t| t.use_flag)
                    .map(|t| (t.base_vid, t.ect_algorithm)),
            );
        }
    }
    out
}

#[cfg(test)]
#[path = "region_tests.rs"]
mod tests;
