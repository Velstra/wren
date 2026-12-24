//! What the OSPFv2 and OSPFv3 runners share of the database exchange (RFC 2328
//! §10, which RFC 5340 takes over unchanged).

use std::time::Duration;

use tokio::time::Instant;

/// When something that is repeated until it is answered was last sent.
#[derive(Clone, Copy, Default)]
pub(crate) struct LastSent(Option<Instant>);

impl LastSent {
    pub(crate) fn now() -> Self {
        LastSent(Some(Instant::now()))
    }

    /// Whether to send it again: at least `interval` has passed since.
    pub(crate) fn is_due(self, interval: Duration) -> bool {
        self.0.is_none_or(|sent| sent.elapsed() >= interval)
    }
}

/// Whether a Database Description received in an adjacency-forming state past
/// ExStart is a SeqNumberMismatch per RFC 2328 §10.6: the Init bit is set (the
/// neighbour restarted its exchange), or its Master/Slave bit contradicts the
/// negotiated roles (`we_are_master` ⇒ the neighbour must be slave, and vice
/// versa). Either means we must drop back to ExStart and resynchronise rather than
/// wait out the inactivity timer. The caller has dealt with duplicates before, and
/// checks the DD sequence number itself.
pub(crate) fn dd_seqnum_mismatch(recv_init: bool, recv_master: bool, we_are_master: bool) -> bool {
    recv_init || recv_master == we_are_master
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dd_seqnum_mismatch_detects_restart_and_role_desync() {
        // Consistent roles, no Init bit: normal exchange, not a mismatch.
        // We are master → neighbour slave (MS=0).
        assert!(!dd_seqnum_mismatch(false, false, true));
        // We are slave → neighbour master (MS=1).
        assert!(!dd_seqnum_mismatch(false, true, false));

        // The Init bit set past ExStart means the neighbour restarted its exchange.
        assert!(dd_seqnum_mismatch(true, false, true));
        assert!(dd_seqnum_mismatch(true, true, false));

        // Role desync: both claim master, or both claim slave.
        assert!(dd_seqnum_mismatch(false, true, true)); // we master, neighbour master
        assert!(dd_seqnum_mismatch(false, false, false)); // we slave, neighbour slave
    }
}
