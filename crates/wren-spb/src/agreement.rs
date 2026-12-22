//! The agreement protocol of IEEE 802.1Q-2022 §13.17: before a bridge
//! forwards traffic that a topology change made unsafe, its neighbour must
//! have computed from the same database.
//!
//! Neighbours exchange their [`AgreementDigest`] in every SPB Hello (SPB-Digest
//! sub-TLV, §28.12.3) with three small fields: V (the digest is valid: this
//! bridge's forwarding conforms to it), A (the Agreement Number, AN) and D (the
//! Discarded Agreement Number, DAN), both counted modulo 4. A bridge takes a
//! new digest under a new AN, and a neighbour that has computed the same
//! digest answers with DAN = that AN + 1; once each side has seen the other
//! acknowledge its current AN, a **topology match** is declared on the port.
//! AN and DAN let the exchange survive lost, duplicated and (by one Hello)
//! reordered Hellos.
//!
//! # The port machine ([`PortAgreement`])
//!
//! One per port, holding the variables of §13.27 under their standard names
//! (initial values from Figure 13-16):
//!
//! | Variable | Sent / received | Here |
//! |---|---|---|
//! | agreeDigest (13.27.8) | sent digest | `agree_digest` |
//! | agreeDigestValid (13.27.9) | sent V | `agree_digest_valid` |
//! | agreeN (13.27.16) | sent A | `agree_n`, starts at 1 |
//! | agreedND (13.27.12) | sent D | `agreed_nd`, starts at 0 |
//! | agreedDigest (13.27.6) | received digest | `agreed_digest` |
//! | agreedDigestValid (13.27.7) | received V | `agreed_digest_valid` |
//! | agreedN (13.27.11) | received A | `agreed_n`, starts at 0 |
//! | agreeND (13.27.17) | received D | `agree_nd`, starts at 0 |
//! | agreedMisorder (13.27.10) | | starts TRUE |
//! | agreedTopology (13.27.14) | | the topology match |
//!
//! [`PortAgreement::receive`] is rcvAgreements (§13.29.14), which runs
//! updtDigest (§13.29.32); [`PortAgreement::computed`] is what follows a new
//! computation (agreedTopology reset, updtDigest); [`PortAgreement::agree_spt`]
//! is the AGREE_SPT transition of Figure 13-19, which sets V once the bridge's
//! forwarding conforms to the digest. Two slips of the text are read as
//! obviously meant: updtDigest j) "agreeND is set equal to agreeN plus one" is
//! a test, not an assignment (RFC 6329 §13.2 states it as one), and §28.12.3
//! d) cites the received agreedN (13.27.11) for the A field, which carries the
//! sent agreeN (13.27.16).
//!
//! One deliberate deviation: a Hello whose AN is one behind the last one
//! (AN = agreedN + 3, a Hello overtaken by a newer one) sets agreedMisorder
//! as the standard says, but its numbers are not taken: the Hello counts as
//! lost. Taking them, as rcvAgreements does, lets its old DAN be read later
//! against a newer AN of this bridge as an acknowledgement the neighbour
//! never sent (the property test in this module finds such false matches
//! within a few hundred random runs). Only when three Hellos in a row stay
//! one behind is the neighbour believed to have gone back (it restarted)
//! and its numbers taken. Ignoring a Hello is always safe: the protocol
//! already survives losing one.
//!
//! Neither the standard nor this deviation detects two Hellos with the same
//! AN swapped, or a Hello two ANs behind (it reads as two ahead). The
//! property test's guarantee (no false match under loss, duplication and
//! reordering of Hellos with different ANs) holds between two bridges that
//! both deviate; against a peer that takes overtaken Hellos' numbers, a
//! false match stays possible, rarely, when a Hello is delayed across two
//! recomputations.
//!
//! # What the digest does not protect
//!
//! The digest covers the SPB-Metric advertisements only. Changes that move
//! trees without changing any of them are not held back by the agreement: an
//! overload bit, a bridge left out of the computation for advertising
//! SPSourceID 0 or taken in once its SPSourceID is allocated, I-SID
//! membership and SPBV MACs.
//!
//! # When a port may forward on a tree ([`Gate`])
//!
//! §13.17 summarises, for a bridge whose ports are all inside the SPT Region,
//! when a port may forward on one tree:
//!
//! * a **Root Port** (towards the tree's root) once a topology match has been
//!   declared, and as long as no agreement sent through the port since that
//!   match and still outstanding is for a topology in which this bridge is
//!   farther from the root than now, or in which the port had another role;
//! * a **Designated Port** (towards a child) once a match has been declared,
//!   and as long as no such agreement is for a topology in which the neighbour
//!   is as close to the root as this bridge is now, or closer, or in which the
//!   port was a Root or Alternate Port.
//!
//! Tree positions name neighbours, not ports: with parallel links to one
//! neighbour, a move from one link to another is not seen.
//!
//! A distance is the path cost to the root ([`TreePosition::cost`](crate::state::TreePosition::cost)): the
//! priority vectors of §13.9 are not totally ordered for SPTs, and the summary
//! is stated in distances ("farther from", "as close or closer"). The roles
//! are compared conservatively: a Root Port must have been the Root Port in
//! every topology it is checked against (an Alternate Port turned Root Port
//! waits for the next match too), and a Designated Port must have led to the
//! same child. Outstanding are the agreements whose AN the neighbour has not
//! discarded yet: from the received DAN up to the current AN, none once the
//! DAN is the current AN plus one.
//!
//! [`PortAgreement`] keeps, for each AN it sent and for the last match, a
//! snapshot of type `S` (the runner uses where the bridge sat on every tree,
//! [`TreePositions`]); [`PortAgreement::constraints`] hands the ones that
//! still bind to a [`Gate`]. A port whose neighbour sends no digest, or a
//! convention that does not wait for agreement, gets [`Gate::Open`].

use crate::digest::AgreementDigest;
use crate::state::{TreeKey, TreePositions};
use wren_isis::SystemId;

/// How many Hellos in a row one AN behind are ignored before the neighbour is
/// believed to have gone back.
const IGNORED_BEHIND: u8 = 3;

/// `a + n` modulo 4: Agreement Numbers are two bits.
fn plus(a: u8, n: u8) -> u8 {
    (a + n) % 4
}

/// The agreement fields of one SPB-Digest sub-TLV, sent or received.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fields {
    /// V: the digest is valid.
    pub valid: bool,
    /// A: the Agreement Number, `0..=3`.
    pub an: u8,
    /// D: the Discarded Agreement Number, `0..=3`.
    pub dan: u8,
    /// The Agreement Digest; `None` before this bridge has one to send, and on
    /// receipt when the field is not 32 bytes (it never matches).
    pub digest: Option<AgreementDigest>,
}

/// The agreement state of one port (see the module docs).
#[derive(Clone, Debug)]
pub struct PortAgreement<S> {
    agree_digest: Option<AgreementDigest>,
    agree_digest_valid: bool,
    agree_n: u8,
    agreed_nd: u8,
    agreed_digest: Option<AgreementDigest>,
    agreed_digest_valid: bool,
    agreed_n: u8,
    agree_nd: u8,
    agreed_misorder: bool,
    agreed_topology: bool,
    /// How many Hellos in a row came one AN behind and were ignored.
    behind: u8,
    /// The snapshot each AN was sent for, by AN.
    sent: [Option<S>; 4],
    /// The snapshot of the last topology match.
    matched: Option<S>,
    /// Bumped whenever [`Self::constraints`] may have changed.
    revision: u64,
}

impl<S: Clone> Default for PortAgreement<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Clone> PortAgreement<S> {
    /// A port at BEGIN or just re-enabled (Figure 13-16): AN 1, every other
    /// number 0, misordered, no digest, no match.
    pub fn new() -> Self {
        PortAgreement {
            agree_digest: None,
            agree_digest_valid: false,
            agree_n: 1,
            agreed_nd: 0,
            agreed_digest: None,
            agreed_digest_valid: false,
            agreed_n: 0,
            agree_nd: 0,
            agreed_misorder: true,
            agreed_topology: false,
            behind: 0,
            sent: [None, None, None, None],
            matched: None,
            revision: 0,
        }
    }

    /// What this port sends: agreeDigestValid, agreeN, agreedND, agreeDigest.
    pub fn sent_fields(&self) -> Fields {
        Fields {
            valid: self.agree_digest_valid,
            an: self.agree_n,
            dan: self.agreed_nd,
            digest: self.agree_digest,
        }
    }

    /// What the neighbour last sent: agreedDigestValid, agreedN, agreeND,
    /// agreedDigest.
    pub fn received_fields(&self) -> Fields {
        Fields {
            valid: self.agreed_digest_valid,
            an: self.agreed_n,
            dan: self.agree_nd,
            digest: self.agreed_digest,
        }
    }

    /// Whether a topology match is declared now (agreedTopology).
    pub fn topology_matched(&self) -> bool {
        self.agreed_topology
    }

    /// Whether a topology match was ever declared on the port.
    pub fn matched_ever(&self) -> bool {
        self.matched.is_some()
    }

    /// agreedMisorder.
    pub fn misordered(&self) -> bool {
        self.agreed_misorder
    }

    /// A number that changes whenever [`Self::constraints`] may have.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The ANs this port sent that the neighbour has not discarded: from the
    /// received DAN up to the current AN (both included); none once the DAN is
    /// the current AN plus one. Newest first.
    pub fn outstanding(&self) -> Vec<u8> {
        let behind = (self.agree_n + 4 - self.agree_nd) % 4;
        if behind == 3 {
            return Vec::new();
        }
        (0..=behind).map(|k| (self.agree_n + 4 - k) % 4).collect()
    }

    /// The snapshots forwarding through this port is checked against: the
    /// last match's, then each outstanding AN's (`None` for an AN sent before
    /// this bridge had a digest). `None` before any match: nothing may be
    /// forwarded yet.
    pub fn constraints(&self) -> Option<Vec<Option<&S>>> {
        let matched = self.matched.as_ref()?;
        let mut v = vec![Some(matched)];
        v.extend(
            self.outstanding()
                .into_iter()
                .map(|n| self.sent[usize::from(n)].as_ref()),
        );
        Some(v)
    }

    /// rcvAgreements (§13.29.14) for a received SPB-Digest sub-TLV, then
    /// updtDigest against `current`, the bridge's agreementDigest and its
    /// snapshot (`None` before the first computation).
    pub fn receive(&mut self, rx: &Fields, current: Option<(&AgreementDigest, &S)>) {
        let (an, dan) = (rx.an & 3, rx.dan & 3);
        if an == plus(self.agreed_n, 3) {
            self.agreed_misorder = true;
            // An older Hello overtaken by a newer one. The standard flags it
            // and still takes its numbers; but its DAN may then be read
            // against a later AN of ours as an acknowledgement it never was.
            // It is ignored instead, as if lost, unless the neighbour keeps
            // sending that AN (it went back: it restarted).
            self.behind += 1;
            if self.behind < IGNORED_BEHIND {
                return;
            }
        }
        self.behind = 0;
        self.agreed_n = an;
        if self.agree_nd != dan {
            self.agree_nd = dan;
            self.revision += 1;
        }
        self.agreed_digest = rx.digest;
        self.agreed_digest_valid = rx.valid;
        self.updt_digest(current);
    }

    /// A computation finished with `digest` (the new agreementDigest) and
    /// `snapshot`: agreedTopology is reset (§13.27.14) and updtDigest runs
    /// (§13.29.32). When the digest is the one the current AN already
    /// carries, that agreement now stands for the new snapshot.
    pub fn computed(&mut self, digest: &AgreementDigest, snapshot: &S) {
        self.agreed_topology = false;
        self.updt_digest(Some((digest, snapshot)));
        if self.agree_digest == Some(*digest) {
            self.sent[usize::from(self.agree_n)] = Some(snapshot.clone());
            self.revision += 1;
        }
    }

    /// AGREE_SPT (Figure 13-19): set V once this bridge's forwarding conforms
    /// to `current`, the digest it computed last, if that is the one the port
    /// sends.
    pub fn agree_spt(&mut self, current: &AgreementDigest) {
        if !self.agree_digest_valid && self.agree_digest == Some(*current) {
            self.agree_digest_valid = true;
        }
    }

    /// The neighbour's Hello carries no SPB-Digest: nothing sent through the
    /// port stays outstanding (agreeND := agreeN, as §13.27.15 does for a
    /// neighbour that sends no agreements), so a new digest is taken at once.
    pub fn peer_without_digest(&mut self) {
        if self.agree_nd != self.agree_n {
            self.agree_nd = self.agree_n;
            self.revision += 1;
        }
    }

    /// updtDigest (§13.29.32).
    fn updt_digest(&mut self, current: Option<(&AgreementDigest, &S)>) {
        let Some((d, snapshot)) = current else {
            // No agreementDigest yet: nothing to take or match (k).
            self.agreed_nd = self.agreed_n;
            return;
        };
        // a)-e): take the new digest under the next AN, if the neighbour has
        // discarded the current one or acknowledged it.
        if self.agree_digest != Some(*d)
            && (self.agree_n == self.agree_nd || plus(self.agree_n, 1) == self.agree_nd)
        {
            self.agree_digest = Some(*d);
            self.agree_digest_valid = false;
            self.agree_n = plus(self.agree_n, 1);
            self.sent[usize::from(self.agree_n)] = Some(snapshot.clone());
            self.revision += 1;
        }
        let same = self.agree_digest == Some(*d)
            && self.agreed_digest_valid
            && self.agreed_digest.is_some_and(|theirs| theirs.matches(d));
        if !same {
            // k): discard the neighbour's agreement.
            self.agreed_nd = self.agreed_n;
            return;
        }
        // h): acknowledge the neighbour's agreement.
        self.agreed_nd = plus(self.agreed_n, 1);
        // i), j): the neighbour acknowledged ours.
        if (self.agree_nd == self.agree_n && !self.agreed_misorder)
            || self.agree_nd == plus(self.agree_n, 1)
        {
            if !self.agreed_topology {
                self.matched = Some(snapshot.clone());
                self.revision += 1;
            }
            self.agreed_topology = true;
            self.agreed_misorder = false;
        }
    }
}

/// Whether forwarding through one port may follow the computation now.
#[derive(Clone, Debug)]
pub enum Gate<'a> {
    /// No agreement is needed: the neighbour sends no digest, or the
    /// convention does not wait for one.
    Open,
    /// No topology match yet: nothing is forwarded through the port.
    Closed,
    /// Allowed where every snapshot here agrees ([`PortAgreement::constraints`]).
    Check(Vec<Option<&'a TreePositions>>),
}

impl<'a> Gate<'a> {
    /// The gate of a port with `constraints` ([`PortAgreement::constraints`]).
    pub fn of(constraints: Option<Vec<Option<&'a TreePositions>>>) -> Self {
        match constraints {
            None => Gate::Closed,
            Some(c) => Gate::Check(c),
        }
    }

    /// Whether the port is the Root Port of `tree` and may forward on it:
    /// `now` puts its neighbour on the path to the root, and in every
    /// snapshot it did too, with this bridge no farther from the root than
    /// now (§13.17 a, b).
    pub fn root_port(&self, tree: &TreeKey, now: &TreePositions) -> bool {
        let then = match self {
            Gate::Open => return true,
            Gate::Closed => return false,
            Gate::Check(then) => then,
        };
        let Some(pos) = now.get(tree) else {
            return false;
        };
        let Some(parent) = pos.parent else {
            return false;
        };
        then.iter().all(|snap| {
            snap.and_then(|s| s.get(tree))
                .is_some_and(|was| was.parent == Some(parent) && was.cost <= pos.cost)
        })
    }

    /// Whether the port to `child` is a Designated Port of `tree` that may
    /// forward on it: `now` makes the neighbour a child of this bridge,
    /// farther from the root, and every snapshot did too, with the neighbour
    /// farther from the root than this bridge is now (§13.17 c, d).
    pub fn designated_port(&self, tree: &TreeKey, child: SystemId, now: &TreePositions) -> bool {
        let then = match self {
            Gate::Open => return true,
            Gate::Closed => return false,
            Gate::Check(then) => then,
        };
        let Some(pos) = now.get(tree) else {
            return false;
        };
        if !pos.children.get(&child).is_some_and(|&c| c > pos.cost) {
            return false;
        }
        then.iter().all(|snap| {
            snap.and_then(|s| s.get(tree))
                .and_then(|was| was.children.get(&child))
                .is_some_and(|&c| c > pos.cost)
        })
    }
}

#[cfg(test)]
#[path = "agreement_tests.rs"]
mod tests;
