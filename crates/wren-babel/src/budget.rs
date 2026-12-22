//! A bound on how often others can make us do something.

/// Allows `burst` units at once, and one more every `refill` milliseconds.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Budget {
    burst: u64,
    refill: u64,
    /// When all that was spent is refilled.
    full_at: u64,
}

impl Budget {
    pub const fn new(burst: u64, refill: u64) -> Self {
        Budget {
            burst,
            refill,
            full_at: 0,
        }
    }

    /// How many units are left at `now`.
    pub fn left(&self, now: u64) -> u64 {
        let missing = self.full_at.saturating_sub(now).div_ceil(self.refill);
        self.burst.saturating_sub(missing)
    }

    /// When there is a unit to spend, `now` or later.
    pub fn next(&self, now: u64) -> u64 {
        now.max(self.full_at.saturating_sub((self.burst - 1) * self.refill))
    }

    /// Spend `units`, if that many are left.
    pub fn spend(&mut self, units: u64, now: u64) -> bool {
        let allowed = units <= self.left(now);
        if allowed {
            self.full_at = self.full_at.max(now) + units * self.refill;
        }
        allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_is_allowed_and_then_one_per_interval() {
        let mut b = Budget::new(3, 100);
        assert_eq!(b.left(5000), 3);
        assert!(!b.spend(4, 5000));
        assert!(b.spend(2, 5000) && b.spend(1, 5000) && !b.spend(1, 5000));
        assert!(!b.spend(1, 5099));
        assert_eq!(b.next(5050), 5100);
        assert!(b.spend(1, 5100) && !b.spend(1, 5100));
        assert_eq!((b.next(5100), b.next(5300)), (5200, 5300));
        assert_eq!(b.left(5300), 2);
        assert_eq!(b.left(9000), 3, "no more than the burst");
    }
}
