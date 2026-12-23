//! A limit for log lines that a peer can cause at any rate.

/// A log line allowed at most once per interval, counting the ones left out.
#[derive(Default)]
pub(crate) struct LogLimit {
    last: Option<u64>,
    suppressed: u64,
}

impl LogLimit {
    /// Whether to log now, at most once per `every` seconds; counts the rest.
    pub(crate) fn allow(&mut self, now: u64, every: u64) -> bool {
        match self.last {
            Some(t) if now.saturating_sub(t) < every => {
                self.suppressed += 1;
                false
            }
            _ => {
                self.last = Some(now);
                true
            }
        }
    }

    /// The count left out since the last allowed line, reset.
    pub(crate) fn take_suppressed(&mut self) -> u64 {
        std::mem::take(&mut self.suppressed)
    }
}
