//! The forwarding feed: [`wren_spb::ForwardingState`] with neighbours resolved
//! to the NNI ports their adjacencies live on, the change events between two
//! such states, and their line format.
//!
//! This is what `show spb fdb` prints and what `monitor spb` streams to the data
//! plane (the fabric's 802.1ah / SPVID maps). The kernel has no 802.1ah, so
//! nothing here is programmed into it.
//!
//! # `monitor spb` line format
//!
//! ```text
//! + spb local system-id <mac> sp-source-id <hex> mt <id>
//! + spb port <if> neighbor <mac>                                 (adjacency up)
//! - spb port <if>                                                (adjacency down)
//! + spb unicast bvid <vid> mac <mac> port <if> nexthop <mac> owner <mac>
//! - spb unicast bvid <vid> mac <mac>
//! + spb mcast bvid <vid> isid <isid> source <mac> da <mac> spsrc <hex> in <if|local> out <if,..|-> local yes|no
//! - spb mcast bvid <vid> isid <isid> source <mac>
//! + spb spvid <spvid> base <vid> source <mac> in <if|local> out <if,..|->
//! - spb spvid <spvid>
//! + spb spbv-mcast spvid <spvid> group <mac> base <vid> source <mac> in <if|local> out <if,..|-> local yes|no
//! - spb spbv-mcast spvid <spvid> group <mac>
//! + spb spbv-unicast vid <vid> mac <mac> port <if> nexthop <mac> owner <mac>
//! - spb spbv-unicast vid <vid> mac <mac>
//! % end-of-dump
//! ```
//!
//! `+` installs or replaces the entry with that key (the words up to `port`,
//! `da`, `base` or `group` … `base`); `-` removes it. A System ID is printed as
//! the MAC it is (the nodal B-MAC). `in local` marks a tree this bridge is the
//! source of; `out -` an empty port set. A replicate-to set names ports, never
//! neighbours, so it is what the data plane copies to.
//!
//! An entry whose next hop or ingress neighbour has no up adjacency on any port
//! (possible for a moment between an adjacency change and the next
//! computation) is left out, and a neighbour without a port is dropped from a
//! replicate-to set; the entry appears once the port is known again.
//!
//! The changes of one computation reach a subscriber as one queue item
//! ([`SpbEvent::Batch`]) and are written as their lines, in order: the stream
//! is the same as if they had been queued one by one, but a single large
//! recompute can no longer overflow the backlog of a client that keeps
//! reading.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use wren_isis::SystemId;
use wren_spb::diff::{diff_map, Change};
use wren_spb::{
    ForwardingState, Mac, SpbmMulticastKey, SpbvMulticastKey, UnicastEntry, UnicastKey,
};

/// A unicast entry resolved to a port.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Hop {
    pub port: String,
    pub next_hop: SystemId,
    pub owner: SystemId,
}

/// An SPBM (S, G) tree at this bridge.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct McTree {
    pub sp_source_id: u32,
    pub da: Mac,
    /// The ingress port; `None` at the source.
    pub incoming: Option<String>,
    pub outgoing: BTreeSet<String>,
    pub local: bool,
}

/// An SPVID tree at this bridge.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct SpvidTree {
    pub base_vid: u16,
    pub source: SystemId,
    pub incoming: Option<String>,
    pub outgoing: BTreeSet<String>,
}

/// An SPBV group tree at this bridge.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct SpbvMcTree {
    pub base_vid: u16,
    pub source: SystemId,
    pub incoming: Option<String>,
    pub outgoing: BTreeSet<String>,
    pub local: bool,
}

/// The forwarding state with ports instead of neighbours.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct FeedState {
    /// This bridge as the entries below were computed for it; `None` only for
    /// a state no computation or runner made.
    pub local: Option<LocalInfo>,
    /// Each port with an up adjacency, and its neighbour.
    pub ports: BTreeMap<String, SystemId>,
    pub spbm_unicast: BTreeMap<UnicastKey, Hop>,
    pub spbm_multicast: BTreeMap<SpbmMulticastKey, McTree>,
    pub spbv_spvid: BTreeMap<u16, SpvidTree>,
    pub spbv_multicast: BTreeMap<SpbvMulticastKey, SpbvMcTree>,
    pub spbv_unicast: BTreeMap<UnicastKey, Hop>,
}

/// What this bridge is: first in every snapshot, and first in a batch that
/// changes it (an auto-allocated SPSourceID). A data plane builds the group
/// B-DA of the trees this bridge roots from it, so it must not go stale.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct LocalInfo {
    pub system_id: SystemId,
    pub sp_source_id: u32,
    pub mt_id: u16,
}

/// One item of the `monitor spb` stream.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum SpbEvent {
    Local(LocalInfo),
    Port(Change<String, SystemId>),
    Unicast(Change<UnicastKey, Hop>),
    SpbmMcast(Change<SpbmMulticastKey, McTree>),
    Spvid(Change<u16, SpvidTree>),
    SpbvMcast(Change<SpbvMulticastKey, SpbvMcTree>),
    SpbvUnicast(Change<UnicastKey, Hop>),
    EndOfDump,
    /// The changes of one computation, delivered to a subscriber as one queue
    /// item (so a large recompute counts once against its backlog) and written
    /// as the lines of its events, in order.
    Batch(Arc<Vec<SpbEvent>>),
    /// No SPB instance is running (the stream ends after it).
    NotRunning,
}

/// The port of each neighbour: `ports` maps port → neighbour; a neighbour on
/// several ports (parallel links) is reached over the first port by name.
fn port_of(ports: &BTreeMap<String, SystemId>) -> BTreeMap<SystemId, String> {
    let mut out = BTreeMap::new();
    for (port, nbr) in ports {
        out.entry(*nbr).or_insert_with(|| port.clone());
    }
    out
}

fn hop(e: &UnicastEntry, by_nbr: &BTreeMap<SystemId, String>) -> Option<Hop> {
    Some(Hop {
        port: by_nbr.get(&e.next_hop)?.clone(),
        next_hop: e.next_hop,
        owner: e.owner,
    })
}

/// The ingress port of a tree: `Some(None)` at the source, `None` if the
/// ingress neighbour has no port.
fn ingress(
    incoming: Option<SystemId>,
    by_nbr: &BTreeMap<SystemId, String>,
) -> Option<Option<String>> {
    match incoming {
        None => Some(None),
        Some(n) => by_nbr.get(&n).map(|p| Some(p.clone())),
    }
}

fn egress(outgoing: &BTreeSet<SystemId>, by_nbr: &BTreeMap<SystemId, String>) -> BTreeSet<String> {
    outgoing
        .iter()
        .filter_map(|n| by_nbr.get(n).cloned())
        .collect()
}

/// Resolve `state` against the up adjacencies `ports` (port → neighbour). The
/// caller sets [`FeedState::local`].
pub(crate) fn resolve(state: &ForwardingState, ports: &BTreeMap<String, SystemId>) -> FeedState {
    let by_nbr = port_of(ports);
    let unicast = |t: &BTreeMap<UnicastKey, UnicastEntry>| {
        t.iter()
            .filter_map(|(k, e)| Some((*k, hop(e, &by_nbr)?)))
            .collect()
    };
    let spbm_multicast = state
        .spbm_multicast
        .iter()
        .filter_map(|(k, e)| {
            let incoming = ingress(e.incoming, &by_nbr)?;
            let outgoing = egress(&e.outgoing, &by_nbr);
            (e.local || !outgoing.is_empty()).then(|| {
                let tree = McTree {
                    sp_source_id: e.sp_source_id,
                    da: e.da,
                    incoming,
                    outgoing,
                    local: e.local,
                };
                (*k, tree)
            })
        })
        .collect();
    let spbv_spvid = state
        .spbv_spvid
        .iter()
        .filter_map(|(k, e)| {
            let tree = SpvidTree {
                base_vid: e.base_vid,
                source: e.source,
                incoming: ingress(e.incoming, &by_nbr)?,
                outgoing: egress(&e.outgoing, &by_nbr),
            };
            Some((*k, tree))
        })
        .collect();
    let spbv_multicast = state
        .spbv_multicast
        .iter()
        .filter_map(|(k, e)| {
            let incoming = ingress(e.incoming, &by_nbr)?;
            let outgoing = egress(&e.outgoing, &by_nbr);
            (e.local || !outgoing.is_empty()).then(|| {
                let tree = SpbvMcTree {
                    base_vid: e.base_vid,
                    source: e.source,
                    incoming,
                    outgoing,
                    local: e.local,
                };
                (*k, tree)
            })
        })
        .collect();
    FeedState {
        local: None,
        ports: ports.clone(),
        spbm_unicast: unicast(&state.spbm_unicast),
        spbm_multicast,
        spbv_spvid,
        spbv_multicast,
        spbv_unicast: unicast(&state.spbv_unicast),
    }
}

/// The events that turn `old` into `new`: this bridge if it changed, then
/// ports (so a consumer knows a port before an entry names it), then the
/// multicast tables, then the
/// unicast ones, each in key order. Multicast leads so that, within one batch,
/// a multicast tree is cut back before a unicast path that could loop with
/// it changes (IEEE 802.1Q-2022 §27.14.1 b).
pub(crate) fn events_between(old: &FeedState, new: &FeedState) -> Vec<SpbEvent> {
    let mut out: Vec<SpbEvent> = Vec::new();
    if let Some(local) = new.local.filter(|_| new.local != old.local) {
        out.push(SpbEvent::Local(local));
    }
    let ports = diff_map(&old.ports, &new.ports);
    // Port additions lead, port removals trail: entries never name a port the
    // consumer does not know.
    let (gone, came): (Vec<_>, Vec<_>) = ports
        .into_iter()
        .partition(|c| matches!(c, Change::Remove(_)));
    out.extend(came.into_iter().map(SpbEvent::Port));
    out.extend(
        diff_map(&old.spbm_multicast, &new.spbm_multicast)
            .into_iter()
            .map(SpbEvent::SpbmMcast),
    );
    out.extend(
        diff_map(&old.spbv_spvid, &new.spbv_spvid)
            .into_iter()
            .map(SpbEvent::Spvid),
    );
    out.extend(
        diff_map(&old.spbv_multicast, &new.spbv_multicast)
            .into_iter()
            .map(SpbEvent::SpbvMcast),
    );
    out.extend(
        diff_map(&old.spbm_unicast, &new.spbm_unicast)
            .into_iter()
            .map(SpbEvent::Unicast),
    );
    out.extend(
        diff_map(&old.spbv_unicast, &new.spbv_unicast)
            .into_iter()
            .map(SpbEvent::SpbvUnicast),
    );
    out.extend(gone.into_iter().map(SpbEvent::Port));
    out
}

/// A full snapshot: this bridge, every port and entry, then end-of-dump.
pub(crate) fn snapshot(state: &FeedState) -> Vec<SpbEvent> {
    let mut out = events_between(&FeedState::default(), state);
    out.push(SpbEvent::EndOfDump);
    out
}

/// A MAC (or a System ID, which is one) as lower-case colon hex.
pub(crate) fn mac(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

fn port_in(p: &Option<String>) -> &str {
    p.as_deref().unwrap_or("local")
}

fn port_set(s: &BTreeSet<String>) -> String {
    if s.is_empty() {
        "-".into()
    } else {
        s.iter().cloned().collect::<Vec<_>>().join(",")
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// The body of an install line (what follows `+ spb `), shared with `show spb
/// fdb`; `None` for the events that have no entry.
pub(crate) fn entry_line(e: &SpbEvent) -> Option<String> {
    let mut s = String::new();
    match e {
        SpbEvent::Local(l) => {
            let _ = write!(
                s,
                "local system-id {} sp-source-id {:#07x} mt {}",
                mac(&l.system_id.0),
                l.sp_source_id,
                l.mt_id
            );
        }
        SpbEvent::Port(Change::Add(p, n) | Change::Replace(p, n)) => {
            let _ = write!(s, "port {p} neighbor {}", mac(&n.0));
        }
        SpbEvent::Unicast(Change::Add(k, h) | Change::Replace(k, h)) => {
            let _ = write!(
                s,
                "unicast bvid {} mac {} {}",
                k.vid,
                mac(&k.mac),
                hop_words(h)
            );
        }
        SpbEvent::SpbvUnicast(Change::Add(k, h) | Change::Replace(k, h)) => {
            let _ = write!(
                s,
                "spbv-unicast vid {} mac {} {}",
                k.vid,
                mac(&k.mac),
                hop_words(h)
            );
        }
        SpbEvent::SpbmMcast(Change::Add(k, t) | Change::Replace(k, t)) => {
            let _ = write!(
                s,
                "mcast bvid {} isid {} source {} da {} spsrc {:#07x} in {} out {} local {}",
                k.bvid,
                k.isid,
                mac(&k.source.0),
                mac(&t.da),
                t.sp_source_id,
                port_in(&t.incoming),
                port_set(&t.outgoing),
                yes_no(t.local)
            );
        }
        SpbEvent::Spvid(Change::Add(spvid, t) | Change::Replace(spvid, t)) => {
            let _ = write!(
                s,
                "spvid {spvid} base {} source {} in {} out {}",
                t.base_vid,
                mac(&t.source.0),
                port_in(&t.incoming),
                port_set(&t.outgoing)
            );
        }
        SpbEvent::SpbvMcast(Change::Add(k, t) | Change::Replace(k, t)) => {
            let _ = write!(
                s,
                "spbv-mcast spvid {} group {} base {} source {} in {} out {} local {}",
                k.spvid,
                mac(&k.group),
                t.base_vid,
                mac(&t.source.0),
                port_in(&t.incoming),
                port_set(&t.outgoing),
                yes_no(t.local)
            );
        }
        _ => return None,
    }
    Some(s)
}

fn hop_words(h: &Hop) -> String {
    format!(
        "port {} nexthop {} owner {}",
        h.port,
        mac(&h.next_hop.0),
        mac(&h.owner.0)
    )
}

/// One line of the `monitor spb` stream (see the module docs).
pub(crate) fn format_spb_event(e: &SpbEvent) -> String {
    if let SpbEvent::Batch(events) = e {
        return events.iter().map(format_spb_event).collect();
    }
    if let Some(body) = entry_line(e) {
        return format!("+ spb {body}\n");
    }
    match e {
        SpbEvent::Port(Change::Remove(p)) => format!("- spb port {p}\n"),
        SpbEvent::Unicast(Change::Remove(k)) => {
            format!("- spb unicast bvid {} mac {}\n", k.vid, mac(&k.mac))
        }
        SpbEvent::SpbvUnicast(Change::Remove(k)) => {
            format!("- spb spbv-unicast vid {} mac {}\n", k.vid, mac(&k.mac))
        }
        SpbEvent::SpbmMcast(Change::Remove(k)) => format!(
            "- spb mcast bvid {} isid {} source {}\n",
            k.bvid,
            k.isid,
            mac(&k.source.0)
        ),
        SpbEvent::Spvid(Change::Remove(spvid)) => format!("- spb spvid {spvid}\n"),
        SpbEvent::SpbvMcast(Change::Remove(k)) => {
            format!(
                "- spb spbv-mcast spvid {} group {}\n",
                k.spvid,
                mac(&k.group)
            )
        }
        SpbEvent::EndOfDump => "% end-of-dump\n".into(),
        SpbEvent::NotRunning => "error: spb is not enabled\n".into(),
        // Every install form was rendered above.
        _ => String::new(),
    }
}

#[cfg(test)]
#[path = "feed_tests.rs"]
mod tests;
