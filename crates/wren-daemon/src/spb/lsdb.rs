//! The SPB instance's database half: receiving LSPs and SNPs, originating,
//! refreshing and purging our own fragments.

use tracing::error;
use wren_isis::pdu::{Csnp, Lsp, Pdu, PduBody, Psnp};
use wren_isis::tlv::{LspEntry, Tlv};
use wren_isis::IsLevel;

use super::originate::{self, AdjAdvert};
use super::{Runner, LSP_LIFETIME};

impl Runner {
    pub(super) async fn process_lsp(&mut self, idx: usize, lsp: Lsp, raw: &[u8]) {
        if lsp.level != IsLevel::L1 || !self.ports[idx].up() {
            return;
        }
        if lsp.lsp_id.system_id == self.me && lsp.lsp_id.pseudonode == 0 {
            return self.process_own_lsp(lsp).await;
        }
        if self.db.install(lsp).changed() {
            self.dirty = true;
            self.flood(raw, Some(idx)).await;
        }
    }

    /// A copy of one of our own fragments came back. One with a higher
    /// sequence number than ours (a pre-restart copy, or a forgery) must not
    /// stand (ISO 10589 §7.3.16.1): re-originate the fragment above it, or
    /// purge it if we no longer originate that fragment.
    pub(super) async fn process_own_lsp(&mut self, lsp: Lsp) {
        let frag = lsp.lsp_id.fragment;
        let ours = self.seqs.get(&frag).copied().unwrap_or(0);
        if lsp.sequence_number <= ours {
            return;
        }
        self.seqs.insert(frag, lsp.sequence_number);
        match self.own.get(&frag).cloned() {
            Some(tlvs) => self.originate_fragment(frag, tlvs).await,
            None => {
                self.db.install(lsp);
                self.purge_own(frag).await;
            }
        }
    }

    pub(super) async fn process_csnp(&mut self, idx: usize, csnp: Csnp) {
        if csnp.level != IsLevel::L1 || !self.ports[idx].up() {
            return;
        }
        let entries = lsp_entries(&csnp.tlvs);
        let sync = self
            .db
            .evaluate_csnp(&entries, csnp.start_lsp_id, csnp.end_lsp_id);
        for id in &sync.send {
            self.send_lsp(idx, id).await;
        }
        if !sync.request.is_empty() {
            let psnp = Pdu {
                max_area_addresses: 0,
                body: PduBody::Psnp(Psnp {
                    level: IsLevel::L1,
                    source_id: (self.me, 0),
                    tlvs: vec![Tlv::LspEntries(
                        sync.request
                            .iter()
                            .map(|id| LspEntry {
                                remaining_lifetime: 0,
                                lsp_id: *id,
                                sequence_number: 0,
                                checksum: 0,
                            })
                            .collect(),
                    )],
                }),
            }
            .encode();
            self.send_on(idx, &psnp).await;
        }
    }

    pub(super) async fn process_psnp(&mut self, idx: usize, psnp: Psnp) {
        if psnp.level != IsLevel::L1 || !self.ports[idx].up() {
            return;
        }
        for e in lsp_entries(&psnp.tlvs) {
            self.send_lsp(idx, &e.lsp_id).await;
        }
    }

    // --- origination ---------------------------------------------------------

    /// Rebuild our fragments from the configuration and the up adjacencies,
    /// re-originate the ones whose content changed and purge the ones no longer
    /// needed.
    pub(super) async fn reoriginate(&mut self) {
        let adjs: Vec<AdjAdvert> = self
            .ports
            .iter()
            .filter_map(|p| {
                let n = p.nbr.as_ref().filter(|n| n.adj.is_up())?;
                Some(AdjAdvert {
                    neighbor: n.system_id,
                    metric: p.metric,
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
            self.purge_own(f).await;
        }
    }

    /// Originate fragment `frag` with `tlvs` at the next sequence number.
    pub(super) async fn originate_fragment(&mut self, frag: u8, tlvs: Vec<Tlv>) {
        let seq = self.seqs.get(&frag).copied().unwrap_or(0).wrapping_add(1);
        self.seqs.insert(frag, seq);
        self.own.insert(frag, tlvs.clone());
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
        let bytes = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp),
        }
        .encode();
        // Store the decoded copy, which carries the computed checksum.
        if let Ok(Pdu {
            body: PduBody::Lsp(stored),
            ..
        }) = Pdu::decode(&bytes)
        {
            self.db.install(stored);
        }
        self.dirty = true;
        self.flood(&bytes, None).await;
    }

    /// Purge our fragment `frag`: flood it at zero lifetime with the next
    /// sequence number. The purged copy stays in the database until
    /// ZeroAgeLifetime has passed.
    async fn purge_own(&mut self, frag: u8) {
        self.own.remove(&frag);
        let id = self.own_id(frag);
        let Some(mut lsp) = self.db.remove(&id) else {
            return;
        };
        let seq = self.seqs.get(&frag).copied().unwrap_or(0).wrapping_add(1);
        self.seqs.insert(frag, seq);
        lsp.remaining_lifetime = 0;
        lsp.sequence_number = seq;
        let bytes = Pdu {
            max_area_addresses: 0,
            body: PduBody::Lsp(lsp),
        }
        .encode();
        if let Ok(Pdu {
            body: PduBody::Lsp(stored),
            ..
        }) = Pdu::decode(&bytes)
        {
            self.db.install(stored);
        }
        self.dirty = true;
        self.flood(&bytes, None).await;
    }
}

/// The LSP entries of an SNP.
fn lsp_entries(tlvs: &[Tlv]) -> Vec<LspEntry> {
    tlvs.iter()
        .filter_map(|t| match t {
            Tlv::LspEntries(e) => Some(e.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}
