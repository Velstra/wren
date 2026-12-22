//! The agreement protocol on the SPB ports (IEEE 802.1Q-2022 §13.17, §28.4,
//! §28.12.3): what the SPB-Digest sub-TLV of each Hello says, and what the
//! published forwarding holds back until a neighbour agrees.
//!
//! Every computation yields, besides the forwarding state, the Agreement
//! Digest of the database it ran on and where this bridge sits on every tree
//! ([`wren_spb::compute_with_trees`]). Each port's neighbour runs a
//! [`PortAgreement`] machine ([`wren_spb::agreement`]) fed by its Hellos and
//! by each computation; its sent fields go into the port's next Hello, which
//! goes out at once (within [`super::PACE_MILLIS`]) whenever they change.
//!
//! What subscribers and `show spb fdb` get is the computation **gated** per
//! port ([`gated`]):
//!
//! * a multicast tree (SPBM, SPBV group) whose ingress port may not forward
//!   on it yet is published with no replicate-to ports and no local delivery
//!   (`out - local no`): frames arriving on the tree are dropped. An SPVID
//!   tree, which has no local flag, is withheld instead. Otherwise each
//!   replicate-to port that may not forward on it yet is left out of the set;
//! * with the `loop-free-both` convention, a unicast entry whose port may not
//!   forward on the destination's tree yet is withheld.
//!
//! A port forwards on a tree as [`Gate`] decides from the agreements still
//! outstanding on it. A port gets [`Gate::Open`] when the convention is
//! `off`, or when the neighbour's Hello carries no SPB-Digest (RFC 6329
//! §13.2: loop prevention by Agreement Digest is then done by neither side),
//! so a neighbour without the agreement protocol is never held back.
//!
//! Within a batch every multicast change comes before every unicast change
//! (802.1Q §27.14.1 b; see [`super::feed::events_between`]). Once a batch is
//! published, every port whose agreement carries the current digest sets V
//! (AGREE_SPT): this bridge's forwarding now conforms to it. The data plane
//! does not acknowledge a batch; V is set when the batch reaches the
//! subscribers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tracing::info;
use wren_config::spb::SpbDigestConvention;
use wren_isis::spb::SpbDigest;
use wren_isis::SystemId;
use wren_spb::agreement::{Fields, Gate, PortAgreement};
use wren_spb::digest::{AgreementDigest, Convention, TopologyDigest};
use wren_spb::{TreeKey, TreePositions};

use super::feed::{self, FeedState, Hop};
use super::{compute, Runner};

/// Where this bridge sat on every tree when an agreement was sent or matched.
pub(super) type Snapshot = Arc<TreePositions>;

/// The agreement with the neighbour heard on one port. Starts afresh with
/// every neighbour and whenever its adjacency goes down.
#[derive(Debug, Default)]
pub(super) struct NbrAgreement {
    pub(super) machine: PortAgreement<Snapshot>,
    /// Whether the neighbour's last Hello carried an SPB-Digest sub-TLV.
    pub(super) peer_sends: bool,
}

/// The convention a `digest-convention` setting names.
pub(super) fn convention(c: SpbDigestConvention) -> Convention {
    match c {
        SpbDigestConvention::LoopFreeBoth => Convention::LoopFreeBoth,
        SpbDigestConvention::LoopFreeMcastOnly => Convention::LoopFreeMcastOnly,
        SpbDigestConvention::Off => Convention::Off,
    }
}

/// The agreement fields of a received SPB-Digest sub-TLV. A digest that is
/// not 32 bytes is kept as none: it never matches.
pub(super) fn received(d: &SpbDigest) -> Fields {
    Fields {
        valid: d.valid,
        an: d.agreement_number & 3,
        dan: d.discarded_agreement_number & 3,
        digest: AgreementDigest::from_bytes(&d.digest),
    }
}

/// The SPB-Digest sub-TLV for `f`. Before this bridge has a digest to send
/// it sends an empty topology under `convention`, with V clear.
pub(super) fn sub_tlv(f: &Fields, convention: Convention) -> SpbDigest {
    let digest = f
        .digest
        .unwrap_or_else(|| AgreementDigest::new(convention, &TopologyDigest::default()));
    SpbDigest {
        reserved: 0,
        valid: f.valid,
        agreement_number: f.an,
        discarded_agreement_number: f.dan,
        digest: digest.0.to_vec(),
    }
}

/// The gate of each port with a neighbour, by port name.
pub(super) type Gates<'a> = BTreeMap<String, Gate<'a>>;

/// Look up a port's gate; a port without one is closed.
fn gate<'g, 'a>(gates: &'g Gates<'a>, port: &str) -> &'g Gate<'a> {
    const CLOSED: &Gate<'static> = &Gate::Closed;
    gates.get(port).unwrap_or(CLOSED)
}

/// A multicast tree's ingress port and replicate-to set as the gates allow:
/// nothing at all if the ingress may not forward on the tree yet.
fn gated_tree(
    tree: &TreeKey,
    incoming: &Option<String>,
    outgoing: &BTreeSet<String>,
    ctx: &Ctx<'_, '_>,
) -> Option<BTreeSet<String>> {
    if let Some(port) = incoming {
        if !gate(ctx.gates, port).root_port(tree, ctx.trees) {
            return None;
        }
    }
    Some(
        outgoing
            .iter()
            .filter(|port| {
                ctx.ports.get(*port).is_some_and(|&child| {
                    gate(ctx.gates, port).designated_port(tree, child, ctx.trees)
                })
            })
            .cloned()
            .collect(),
    )
}

/// What gating looks at.
struct Ctx<'g, 'a> {
    gates: &'g Gates<'a>,
    trees: &'g TreePositions,
    ports: &'g BTreeMap<String, SystemId>,
}

/// Whether a unicast entry of `vid` may be published.
fn unicast_ok(vid: u16, hop: &Hop, ctx: &Ctx<'_, '_>) -> bool {
    let tree = TreeKey {
        vid,
        root: hop.owner,
    };
    gate(ctx.gates, &hop.port).root_port(&tree, ctx.trees)
}

/// `feed` (one computation, resolved to ports) as the agreements on the ports
/// allow it to be published (see the module docs). `trees` is where the
/// computation put this bridge; `unicast` whether unicast waits too.
pub(super) fn gated(
    feed: &FeedState,
    trees: &TreePositions,
    gates: &Gates<'_>,
    unicast: bool,
) -> FeedState {
    let ctx = Ctx {
        gates,
        trees,
        ports: &feed.ports,
    };
    let mut out = feed.clone();
    for (k, t) in &mut out.spbm_multicast {
        let tree = TreeKey {
            vid: k.bvid,
            root: k.source,
        };
        match gated_tree(&tree, &t.incoming, &t.outgoing, &ctx) {
            Some(allowed) => t.outgoing = allowed,
            None => {
                t.outgoing.clear();
                t.local = false;
            }
        }
    }
    // An SPVID entry has no local flag, and a data plane may deliver what
    // arrives on it: a tree whose ingress may not forward is withheld, so
    // frames on the SPVID are dropped, as `out - local no` does for the
    // others.
    out.spbv_spvid.retain(|_, t| {
        let tree = TreeKey {
            vid: t.base_vid,
            root: t.source,
        };
        match gated_tree(&tree, &t.incoming, &t.outgoing, &ctx) {
            Some(allowed) => {
                t.outgoing = allowed;
                true
            }
            None => false,
        }
    });
    for t in out.spbv_multicast.values_mut() {
        let tree = TreeKey {
            vid: t.base_vid,
            root: t.source,
        };
        match gated_tree(&tree, &t.incoming, &t.outgoing, &ctx) {
            Some(allowed) => t.outgoing = allowed,
            None => {
                t.outgoing.clear();
                t.local = false;
            }
        }
    }
    if unicast {
        out.spbm_unicast.retain(|k, h| unicast_ok(k.vid, h, &ctx));
        out.spbv_unicast.retain(|k, h| unicast_ok(k.vid, h, &ctx));
    }
    out
}

/// How many entries of `computed` the published `feed` holds back (left out,
/// or with fewer ports).
pub(super) fn withheld(computed: &FeedState, feed: &FeedState) -> usize {
    fn count<K: Ord, V: PartialEq>(a: &BTreeMap<K, V>, b: &BTreeMap<K, V>) -> usize {
        a.iter().filter(|(k, v)| b.get(*k) != Some(*v)).count()
    }
    count(&computed.spbm_unicast, &feed.spbm_unicast)
        + count(&computed.spbm_multicast, &feed.spbm_multicast)
        + count(&computed.spbv_spvid, &feed.spbv_spvid)
        + count(&computed.spbv_multicast, &feed.spbv_multicast)
        + count(&computed.spbv_unicast, &feed.spbv_unicast)
}

impl Runner {
    /// The Agreement Digest of the last computation (agreementDigest), `None`
    /// before the first.
    pub(super) fn agreement_digest(&self) -> Option<AgreementDigest> {
        self.topology
            .as_ref()
            .map(|t| AgreementDigest::new(self.convention, t))
    }

    /// The gate of every port with a neighbour.
    fn gates(&self) -> Gates<'_> {
        self.ports
            .iter()
            .filter_map(|p| {
                let a = &p.nbr.as_ref()?.agreement;
                let gate = if self.convention == Convention::Off || !a.peer_sends {
                    Gate::Open
                } else {
                    Gate::of(
                        a.machine
                            .constraints()
                            .map(|c| c.into_iter().map(|s| s.map(|t| &**t)).collect()),
                    )
                };
                Some((p.name.clone(), gate))
            })
            .collect()
    }

    /// Publish the last computation as the agreements allow it now: stream
    /// the changes from what subscribers have, then set V on every port whose
    /// agreement carries the current digest (AGREE_SPT), sending a Hello
    /// where that changed what the port sends.
    pub(super) fn publish_gated(&mut self) {
        let unicast = self.convention == Convention::LoopFreeBoth;
        let new = gated(&self.computed_feed, &self.trees, &self.gates(), unicast);
        let events = feed::events_between(&self.feed, &new);
        if !events.is_empty() {
            self.last_change = Some(self.now);
            info!(
                changes = events.len(),
                unicast = new.spbm_unicast.len(),
                multicast = new.spbm_multicast.len(),
                spvid = new.spbv_spvid.len(),
                withheld = withheld(&self.computed_feed, &new),
                "SPB forwarding changed"
            );
            compute::publish(&mut self.subscribers, events);
        }
        self.feed = new;
        let Some(digest) = self.agreement_digest() else {
            return;
        };
        for port in &mut self.ports {
            let Some(nbr) = &mut port.nbr else { continue };
            let before = nbr.agreement.machine.sent_fields();
            nbr.agreement.machine.agree_spt(&digest);
            if nbr.agreement.machine.sent_fields() != before {
                port.hello_due = true;
            }
        }
    }

    /// A computation finished: every port's agreement takes the new digest
    /// (updtDigest), and the forwarding is published as the agreements allow.
    pub(super) fn agreement_computed(&mut self) {
        let Some(digest) = self.agreement_digest() else {
            return;
        };
        let trees = self.trees.clone();
        for port in &mut self.ports {
            let Some(nbr) = &mut port.nbr else { continue };
            let m = &mut nbr.agreement.machine;
            let before = m.sent_fields();
            if !nbr.agreement.peer_sends {
                m.peer_without_digest();
            }
            m.computed(&digest, &trees);
            if !nbr.agreement.peer_sends {
                // Before (so the digest is taken at once) and after (so
                // nothing stays outstanding) the computation.
                m.peer_without_digest();
            }
            if m.sent_fields() != before {
                port.hello_due = true;
            }
        }
        self.publish_gated();
    }

    /// Port `idx`'s neighbour sent a Hello with `digest` (its SPB-Digest
    /// sub-TLV, if any): run rcvAgreements, and publish again if that changed
    /// what the port may forward.
    pub(super) fn agreement_heard(&mut self, idx: usize, digest: Option<&SpbDigest>) {
        let current = self.agreement_digest();
        let trees = self.trees.clone();
        let port = &mut self.ports[idx];
        let Some(nbr) = &mut port.nbr else { return };
        let a = &mut nbr.agreement;
        let before = (a.machine.sent_fields(), a.machine.revision(), a.peer_sends);
        match digest {
            Some(d) => {
                if !a.peer_sends {
                    info!(port = %port.name, neighbor = %nbr.system_id,
                        "SPB neighbor sends an Agreement Digest: forwarding waits for agreement");
                }
                a.peer_sends = true;
                a.machine
                    .receive(&received(d), current.as_ref().map(|d| (d, &trees)));
            }
            None => {
                if a.peer_sends {
                    info!(port = %port.name, neighbor = %nbr.system_id,
                        "SPB neighbor sends no Agreement Digest: no agreement on this port \
                         (RFC 6329 §13.2)");
                }
                a.peer_sends = false;
                a.machine.peer_without_digest();
            }
        }
        let after = (a.machine.sent_fields(), a.machine.revision(), a.peer_sends);
        if after.0 != before.0 {
            port.hello_due = true;
        }
        if after.1 != before.1 || after.2 != before.2 {
            self.publish_gated();
        } else if let Some(d) = current {
            // AGREE_SPT: a digest taken now already has the forwarding
            // published for it.
            let m = &mut self.ports[idx]
                .nbr
                .as_mut()
                .expect("checked above")
                .agreement;
            let was = m.machine.sent_fields();
            m.machine.agree_spt(&d);
            if m.machine.sent_fields() != was {
                self.ports[idx].hello_due = true;
            }
        }
    }

    /// The SPB-Digest sub-TLV port `idx` sends now.
    pub(super) fn digest_to_send(&self, idx: usize) -> SpbDigest {
        let fields = match &self.ports[idx].nbr {
            Some(n) => n.agreement.machine.sent_fields(),
            None => PortAgreement::<Snapshot>::new().sent_fields(),
        };
        sub_tlv(&fields, self.convention)
    }
}

#[cfg(test)]
#[path = "agree_tests.rs"]
mod tests;
