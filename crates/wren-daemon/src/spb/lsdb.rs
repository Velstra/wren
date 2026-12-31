//! The SPB instance's database half: receiving LSPs and SNPs within the
//! database bound, serving requested LSPs at a bounded rate, originating,
//! refreshing and purging our own fragments without ever wrapping a sequence
//! number, and ageing.

use std::collections::HashSet;

use tracing::{error, info, warn};
use wren_isis::lsdb::{must_outrun, Install};
use wren_isis::pdu::{Csnp, Lsp, Pdu, PduBody, Psnp};
use wren_isis::spb::SPB_MAX_LINK_METRIC;
use wren_isis::tlv::{LspEntry, Tlv};
use wren_isis::{IsLevel, LspId};

use super::originate::{self, AdjAdvert};
use super::{
    Runner, HOLDS_BEFORE_ALARM, HOUSEKEEPING_SECS, LSP_LIFETIME, LSP_REFRESH_BELOW,
    MAX_CSNP_LSP_ENTRIES, ZERO_AGE_LIFETIME,
};
use crate::isis::csnp_fragments;

/// LSPs one port sends per pacing tick from its request queue: with a tick of
/// 100 ms, at most 100 LSPs a second per port however many a neighbour asks
/// for, and however often.
pub(super) const REQUEST_BURST: usize = 10;
/// How long a fragment whose sequence number ran out stays withdrawn before
/// it restarts at 1: MaxAge plus ZeroAgeLifetime (ISO 10589 §7.3.16.1), after
/// which no copy of it can be left anywhere in the domain.
pub(super) const SEQ_HOLD_SECS: u64 = LSP_LIFETIME as u64 + ZERO_AGE_LIFETIME;
/// How often a full database may log that it dropped an LSP (seconds).
const FULL_LOG_SECS: u64 = 60;

impl Runner {
    /// How many LSPs of other bridges the database holds.
    fn remote_lsps(&self) -> usize {
        let own = self
            .seqs
            .keys()
            .filter(|&&f| self.db.contains(&self.own_id(f)))
            .count();
        self.db.len() - own
    }

    pub(super) async fn process_lsp(&mut self, idx: usize, lsp: Lsp, raw: &[u8]) {
        if lsp.level != IsLevel::L1 || !self.ports[idx].up() {
            return;
        }
        if lsp.lsp_id.system_id == self.me {
            if lsp.lsp_id.pseudonode == 0 {
                self.process_own_lsp(lsp).await;
            }
            return;
        }
        // The bound applies to other bridges' LSP IDs only: ours are always
        // stored, so a full database never makes us re-originate.
        if !self.db.contains(&lsp.lsp_id) && self.remote_lsps() >= self.cfg.max_lsps as usize {
            if self.full_log.allow(self.now, FULL_LOG_SECS) {
                let left_out = self.full_log.take_suppressed();
                warn!(
                    max_lsps = self.cfg.max_lsps,
                    left_out, "SPB database full; dropping LSPs of new LSP IDs"
                );
            }
            return;
        }
        let id = lsp.lsp_id;
        let installed = self.db.install(lsp);
        // Only a new LSP ID shows the neighbour still describing its
        // database; refreshes arrive all the time (see SYNC_QUIET_SECS).
        if matches!(installed, Install::New) {
            self.note_new_lsp(idx);
        }
        if installed.changed() {
            self.dirty = true;
            for port in &mut self.ports {
                port.requested.remove(&id);
            }
            self.flood(raw, Some(idx)).await;
        }
    }

    /// A copy of one of our own fragments came back. One that is not our
    /// current instance and not older (see [`must_outrun`]) must not stand
    /// (ISO 10589 §7.3.16.1): re-originate the fragment above it, or
    /// purge it if we no longer originate that fragment. Above the largest
    /// sequence number nothing can be originated: the fragment is purged and
    /// withdrawn until no copy can be left (see [`Self::hold_fragment`]).
    pub(super) async fn process_own_lsp(&mut self, lsp: Lsp) {
        let frag = lsp.lsp_id.fragment;
        let ours = self.seqs.get(&frag).copied().unwrap_or(0);
        if self.seq_hold.contains_key(&frag) {
            // Withdrawn: answer any live copy with a purge at least as recent.
            if lsp.remaining_lifetime != 0 && lsp.sequence_number >= ours {
                self.seqs.insert(frag, lsp.sequence_number);
                self.flood_purge(frag, lsp.sequence_number).await;
            }
            return;
        }
        let outrun = match self.db.get(&lsp.lsp_id) {
            Some(current) if self.own.contains_key(&frag) => must_outrun(&lsp, ours, current),
            _ => lsp.sequence_number > ours,
        };
        if !outrun {
            return;
        }
        self.seqs.insert(frag, lsp.sequence_number);
        match self.own.get(&frag).cloned() {
            Some(tlvs) => self.originate_fragment(frag, tlvs).await,
            None if lsp.remaining_lifetime != 0 => {
                self.flood_purge(frag, lsp.sequence_number).await;
            }
            None => {}
        }
    }

    pub(super) async fn process_csnp(&mut self, idx: usize, csnp: Csnp) {
        if csnp.level != IsLevel::L1 || !self.ports[idx].up() {
            return;
        }
        let entries = lsp_entries(&csnp.tlvs);
        self.note_csnp(idx, csnp.start_lsp_id, csnp.end_lsp_id, &entries);
        let sync = self
            .db
            .evaluate_csnp(&entries, csnp.start_lsp_id, csnp.end_lsp_id);
        // Queued, not sent here: a CSNP is answered at the pacing rate, and a
        // repeated one adds nothing to the queue.
        self.ports[idx].requested.extend(sync.send);
        self.request_lsps(idx, &sync.request).await;
    }

    /// Ask the neighbour on `idx` for `ids` with a PSNP whose entries carry
    /// sequence number 0, which is older than any instance it holds.
    async fn request_lsps(&mut self, idx: usize, ids: &[LspId]) {
        if ids.is_empty() {
            return;
        }
        let psnp = self.request_psnp(ids);
        self.send_on(idx, &psnp).await;
    }

    /// Build and encode a PSNP that requests `ids`.
    pub(super) fn request_psnp(&self, ids: &[LspId]) -> Vec<u8> {
        let entries: Vec<LspEntry> = ids
            .iter()
            .map(|id| LspEntry {
                remaining_lifetime: 0,
                lsp_id: *id,
                sequence_number: 0,
                checksum: 0,
            })
            .collect();
        self.encode(Pdu {
            max_area_addresses: 0,
            body: PduBody::Psnp(Psnp {
                level: IsLevel::L1,
                source_id: (self.me, 0),
                tlvs: Tlv::lsp_entries(&entries),
            }),
        })
    }

    /// Handle a PSNP per ISO 10589 §7.3.15.2: an entry equal to our copy
    /// acknowledges it and needs nothing; only an entry older than our copy
    /// (a request carries sequence number 0) gets our copy sent, and an entry
    /// newer than ours is requested from the neighbour.
    pub(super) async fn process_psnp(&mut self, idx: usize, psnp: Psnp) {
        if psnp.level != IsLevel::L1 || !self.ports[idx].up() {
            return;
        }
        let sync = self.db.evaluate_psnp(&lsp_entries(&psnp.tlvs));
        self.ports[idx].requested.extend(sync.send);
        self.request_lsps(idx, &sync.request).await;
    }

    /// Send up to [`REQUEST_BURST`] requested LSPs out of each port.
    pub(super) async fn serve_requests(&mut self) {
        for idx in 0..self.ports.len() {
            if !self.ports[idx].up() {
                self.ports[idx].requested.clear();
                continue;
            }
            for _ in 0..REQUEST_BURST {
                let Some(id) = self.ports[idx].requested.pop_first() else {
                    break;
                };
                self.send_lsp(idx, &id).await;
            }
        }
    }

    // --- origination ---------------------------------------------------------

    /// Rebuild our fragments from the configuration and the up adjacencies
    /// (SPB-Metric `2^24 - 1` for a link SPB operationally down), re-originate the ones whose content changed and purge the ones no longer
    /// needed.
    pub(super) async fn reoriginate(&mut self) {
        let adjs: Vec<AdjAdvert> = self
            .ports
            .iter()
            .filter_map(|p| {
                let n = p.nbr.as_ref().filter(|n| n.adj.is_up())?;
                Some(AdjAdvert {
                    neighbor: n.system_id,
                    // An SPB operationally down link (802.1Q §28.2 b): the
                    // maximum, which no bridge's computation uses.
                    metric: if n.oper.is_ok() {
                        p.metric
                    } else {
                        SPB_MAX_LINK_METRIC
                    },
                    port_id: p.port_id,
                })
            })
            .collect();
        let frags = match originate::lsp_fragments(&self.cfg, &adjs) {
            Ok(f) => f,
            Err(e) => {
                // Checked at startup with no adjacency; the adjacencies add a
                // handful of TLVs at most.
                error!(error = %e, "SPB LSP not re-originated");
                return;
            }
        };
        let count = frags.len();
        for (i, tlvs) in frags.into_iter().enumerate() {
            let i = i as u8;
            if self.own.get(&i) != Some(&tlvs) {
                self.originate_fragment(i, tlvs).await;
            }
        }
        let stale: Vec<u8> = self
            .own
            .keys()
            .copied()
            .filter(|&f| usize::from(f) >= count)
            .collect();
        for f in stale {
            self.own.remove(&f);
            if !self.seq_hold.contains_key(&f) {
                let seq = self.seqs.get(&f).copied().unwrap_or(0);
                self.flood_purge(f, seq).await;
            }
        }
    }

    /// Originate fragment `frag` with `tlvs` at the next sequence number. A
    /// withdrawn fragment only records its content; one whose sequence number
    /// is spent is withdrawn instead.
    pub(super) async fn originate_fragment(&mut self, frag: u8, tlvs: Vec<Tlv>) {
        self.own.insert(frag, tlvs.clone());
        if self.seq_hold.contains_key(&frag) {
            return;
        }
        let Some(seq) = self.seqs.get(&frag).copied().unwrap_or(0).checked_add(1) else {
            return self.hold_fragment(frag).await;
        };
        self.seqs.insert(frag, seq);
        let lsp = Lsp {
            level: IsLevel::L1,
            remaining_lifetime: LSP_LIFETIME,
            lsp_id: self.own_id(frag),
            sequence_number: seq,
            checksum: 0,
            partition: false,
            attached: 0,
            overload: false,
            is_type: IsLevel::L1,
            tlvs,
        };
        self.install_and_flood(lsp).await;
    }

    /// The sequence number of `frag` is spent (ISO 10589 §7.3.16.1): purge the
    /// fragment at the largest sequence number and withdraw it for MaxAge plus
    /// ZeroAgeLifetime, after which it restarts at 1.
    async fn hold_fragment(&mut self, frag: u8) {
        error!(
            fragment = frag,
            hold_secs = SEQ_HOLD_SECS,
            "SPB LSP sequence number reached its maximum (a forged or very old copy?); \
             purging the fragment and withdrawing it before restarting at 1 \
             (ISO 10589 §7.3.16.1)"
        );
        self.seqs.insert(frag, u32::MAX);
        self.seq_hold.insert(frag, self.now + SEQ_HOLD_SECS);
        self.count_hold();
        self.flood_purge(frag, u32::MAX).await;
    }

    /// Count a hold; one that starts while another runs, or within a hold time
    /// after the last ended, continues a series. A long series means someone
    /// keeps sending copies of our LSPs at the largest sequence number, which
    /// without authentication nothing stops (ISO 10589 behaves the same).
    fn count_hold(&mut self) {
        self.holds += 1;
        let ongoing = self.seq_hold.len() > 1
            || self
                .last_hold_end
                .is_some_and(|end| self.now.saturating_sub(end) <= SEQ_HOLD_SECS);
        self.consecutive_holds = if ongoing {
            self.consecutive_holds + 1
        } else {
            1
        };
        if self.consecutive_holds > HOLDS_BEFORE_ALARM {
            error!(
                consecutive = self.consecutive_holds,
                authenticated = self.auth.is_some(),
                "SPB LSPs keep being forced to the largest sequence number; this bridge's \
                 fragments stay withdrawn while it lasts. Configure [spb] authentication \
                 to refuse such copies"
            );
        }
    }

    /// Restart the withdrawn fragments whose hold has passed, at sequence 1.
    async fn release_held(&mut self) {
        let due: Vec<u8> = self
            .seq_hold
            .iter()
            .filter(|&(_, &until)| until <= self.now)
            .map(|(&f, _)| f)
            .collect();
        for frag in due {
            self.seq_hold.remove(&frag);
            self.last_hold_end = Some(self.now);
            self.seqs.insert(frag, 0);
            self.db.remove(&self.own_id(frag));
            info!(
                fragment = frag,
                "SPB LSP fragment restarts at sequence number 1"
            );
            if let Some(tlvs) = self.own.get(&frag).cloned() {
                self.originate_fragment(frag, tlvs).await;
            }
        }
    }

    /// Purge our fragment `frag` at sequence number `seq`: the LSP header at
    /// zero lifetime, with no TLVs but authentication (ISO 10589 §7.3.16.4,
    /// RFC 5304 §2). At an equal sequence number a purge wins (§7.3.16.3).
    async fn flood_purge(&mut self, frag: u8, seq: u32) {
        let purge = Lsp {
            level: IsLevel::L1,
            remaining_lifetime: 0,
            lsp_id: self.own_id(frag),
            sequence_number: seq,
            checksum: 0,
            partition: false,
            attached: 0,
            overload: false,
            is_type: IsLevel::L1,
            tlvs: Vec::new(),
        };
        self.install_and_flood(purge).await;
    }

    /// Encode one of our LSPs, store the decoded copy (which carries the
    /// computed checksum and digest) and flood it out of every up port.
    async fn install_and_flood(&mut self, lsp: Lsp) {
        let id = lsp.lsp_id;
        let bytes = self.encode(Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp),
        });
        if let Ok(Pdu {
            body: PduBody::Lsp(stored),
            ..
        }) = Pdu::decode(&bytes)
        {
            // Replace outright: our own copy is authoritative, and a forged
            // copy at an equal sequence number must not outrank it here.
            self.db.remove(&id);
            self.db.install(stored);
        }
        for port in &mut self.ports {
            port.requested.remove(&id);
        }
        self.dirty = true;
        self.flood(&bytes, None).await;
    }

    // --- transmit ------------------------------------------------------------

    /// Send our copy of `id`, if we hold one, out of port `idx`.
    pub(super) async fn send_lsp(&mut self, idx: usize, id: &LspId) {
        let Some(lsp) = self.db.get(id) else { return };
        // A stored LSP re-encodes byte for byte, its Authentication TLV
        // included, so the originator's digest still verifies.
        let bytes = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp.clone()),
        }
        .encode();
        self.send_on(idx, &bytes).await;
    }

    /// Send an encoded LSP out of every port with an up adjacency but `except`.
    pub(super) async fn flood(&mut self, bytes: &[u8], except: Option<usize>) {
        for idx in 0..self.ports.len() {
            if Some(idx) != except && self.ports[idx].up() {
                self.send_on(idx, bytes).await;
            }
        }
    }

    /// Build and encode the CSNPs that together describe the whole database.
    pub(super) fn csnps(&self) -> Vec<Vec<u8>> {
        csnp_fragments(self.db.summary(), MAX_CSNP_LSP_ENTRIES)
            .into_iter()
            .map(|(start, end, chunk)| {
                self.encode(Pdu {
                    max_area_addresses: 0,
                    body: PduBody::Csnp(Csnp {
                        level: IsLevel::L1,
                        source_id: (self.me, 0),
                        start_lsp_id: start,
                        end_lsp_id: end,
                        tlvs: Tlv::lsp_entries(&chunk),
                    }),
                })
            })
            .collect()
    }

    /// Describe the database in CSNPs on `only`, or on every port with an up
    /// adjacency.
    pub(super) async fn send_csnps(&mut self, only: Option<usize>) {
        let csnps = self.csnps();
        for idx in 0..self.ports.len() {
            if only.is_some_and(|o| o != idx) || !self.ports[idx].up() {
                continue;
            }
            for bytes in &csnps {
                self.send_on(idx, bytes).await;
            }
        }
    }

    // --- timers ----------------------------------------------------------------

    pub(super) async fn housekeeping(&mut self) {
        self.log_mismatches();
        self.check_links();
        self.open_ports();
        self.expire_neighbours().await;
        if !self.db.age(HOUSEKEEPING_SECS as u16).is_empty() {
            self.dirty = true;
        }
        self.sweep_zero_age();
        self.release_held().await;
        let low: Vec<u8> = self
            .own
            .keys()
            .copied()
            .filter(|f| !self.seq_hold.contains_key(f))
            .filter(|&f| {
                self.db
                    .get(&self.own_id(f))
                    .is_none_or(|l| l.remaining_lifetime < LSP_REFRESH_BELOW)
            })
            .collect();
        for f in low {
            let tlvs = self.own[&f].clone();
            self.originate_fragment(f, tlvs).await;
        }
        if self.dirty {
            self.refresh_region().await;
        }
        self.allocate().await;
    }

    /// Drop LSPs that have been at zero lifetime for ZeroAgeLifetime. Linear in
    /// the database: tens of thousands of purges cost one pass.
    pub(super) fn sweep_zero_age(&mut self) {
        let now = self.now;
        let zero: HashSet<LspId> = self
            .db
            .iter()
            .filter(|l| l.remaining_lifetime == 0)
            .map(|l| l.lsp_id)
            .collect();
        self.zero_since.retain(|id, _| zero.contains(id));
        let mut expired = Vec::new();
        for id in zero {
            let since = *self.zero_since.entry(id).or_insert(now);
            if now.saturating_sub(since) >= ZERO_AGE_LIFETIME {
                expired.push(id);
            }
        }
        for id in &expired {
            self.db.remove(id);
            self.zero_since.remove(id);
        }
        if !expired.is_empty() {
            self.dirty = true;
        }
    }
}

/// The LSP entries of an SNP.
pub(super) fn lsp_entries(tlvs: &[Tlv]) -> Vec<LspEntry> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::LspEntries(e) => Some(e.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}
