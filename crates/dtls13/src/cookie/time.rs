//! Wall-clock time, passed in by the caller.

use std::time::{Duration, SystemTime};

/// Wall-clock time in whole seconds since the Unix epoch.
///
/// The crate never reads a clock: every call that needs the time takes a
/// `UnixTime`. It is wall-clock time, not [`std::time::Instant`], because
/// several server instances behind one address must agree on a cookie's
/// age (docs/DESIGN.md §3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime(u64);

impl UnixTime {
    /// The Unix epoch.
    pub const EPOCH: Self = Self(0);

    /// `secs` seconds after the Unix epoch.
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs)
    }

    /// Seconds since the Unix epoch.
    pub const fn as_secs(self) -> u64 {
        self.0
    }

    /// A [`SystemTime`], rounded down to the second. Times before the
    /// epoch become the epoch.
    pub fn from_system_time(t: SystemTime) -> Self {
        Self(
            t.duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_secs(),
        )
    }

    /// `self` plus `secs` seconds, saturating.
    pub const fn saturating_add_secs(self, secs: u64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// `self` minus `secs` seconds, saturating at the epoch.
    pub const fn saturating_sub_secs(self, secs: u64) -> Self {
        Self(self.0.saturating_sub(secs))
    }

    /// The 32-bit timestamp a cookie carries: the low 32 bits of the
    /// seconds. Ages are computed modulo 2^32 ([`Self::age_of`]), so the
    /// wrap in 2106 does not matter.
    pub(crate) const fn stamp(self) -> u32 {
        // the truncation is the point: the cookie carries the low 32 bits
        self.0 as u32
    }

    /// The age of a cookie issued at `stamp`, as seen at `self`: positive
    /// for the past, negative for the future, computed modulo 2^32 (any
    /// lifetime and skew this crate accepts are far below 2^31 seconds).
    pub(crate) const fn age_of(self, stamp: u32) -> i64 {
        // two's complement difference of two 32-bit stamps
        self.stamp().wrapping_sub(stamp) as i32 as i64
    }
}

impl From<SystemTime> for UnixTime {
    fn from(t: SystemTime) -> Self {
        Self::from_system_time(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_time_rounds_down_and_clamps_at_the_epoch() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_999);
        assert_eq!(UnixTime::from(t), UnixTime::from_secs(1_700_000_000));
        let before = SystemTime::UNIX_EPOCH - Duration::from_secs(5);
        assert_eq!(UnixTime::from_system_time(before), UnixTime::EPOCH);
    }

    #[test]
    fn ages_wrap_modulo_2_32() {
        let now = UnixTime::from_secs(1 << 32); // stamp 0
        assert_eq!(now.stamp(), 0);
        assert_eq!(now.age_of(u32::MAX), 1);
        assert_eq!(now.age_of(30u32.wrapping_neg()), 30);
        assert_eq!(now.age_of(5), -5);
        let now = UnixTime::from_secs(1_000);
        assert_eq!(now.age_of(970), 30);
        assert_eq!(now.age_of(1_002), -2);
        assert_eq!(
            UnixTime::from_secs(3).saturating_sub_secs(10),
            UnixTime::EPOCH
        );
        assert_eq!(
            UnixTime::from_secs(u64::MAX).saturating_add_secs(1),
            UnixTime::from_secs(u64::MAX)
        );
    }
}
