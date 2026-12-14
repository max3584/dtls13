//! How long cookies live and how often scheduled keys rotate.

use std::time::Duration;

use crate::cookie::error::CookieError;

/// The default cookie lifetime: 30 s (docs/DESIGN.md §3.9, §5.1).
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(30);

/// The default tolerance for cookies issued in the future: 5 s, for server
/// instances whose clocks differ a little.
pub const DEFAULT_MAX_SKEW: Duration = Duration::from_secs(5);

/// The default rotation period of a scheduled key set
/// ([`CookieKeys::with_schedule`](crate::cookie::CookieKeys::with_schedule)): one
/// hour.
pub const DEFAULT_ROTATION_PERIOD: Duration = Duration::from_secs(3600);

/// The longest lifetime accepted: one hour. Cookies are only for the
/// handshake that asked for them (RFC 9147 §5.1: "cookies are only valid
/// for the existing handshake and cannot be stored for future
/// handshakes"), and the lifetime is how long a captured cookie can be
/// replayed from its address.
pub const MAX_LIFETIME: Duration = Duration::from_secs(3600);

/// The largest clock skew accepted: one minute.
pub const MAX_SKEW_LIMIT: Duration = Duration::from_secs(60);

/// The longest rotation period accepted: 2^32 - 1 seconds.
pub const MAX_ROTATION_PERIOD: Duration = Duration::from_secs(u32::MAX as u64);

/// Cookie timing. Durations count in whole seconds (cookies carry a
/// timestamp in seconds); fractions of a second are dropped.
///
/// The struct is `#[non_exhaustive]`: start from
/// [`CookieConfig::default()`] and assign the fields to change:
///
/// ```
/// # use std::time::Duration;
/// let mut config = dtls13::cookie::CookieConfig::default();
/// config.lifetime = Duration::from_secs(60);
/// config.rotation_period = Duration::from_secs(600);
/// assert!(config.validate().is_ok());
/// ```
///
/// The default lifetime (30 s) is shorter than the longest retransmission
/// timeout (60 s, RFC 9147 §5.8.2): a DTLS 1.3 ClientHello2 retransmitted
/// more than 30 s after its cookie was issued gets
/// [`CookieError::Expired`](crate::cookie::CookieError::Expired), so the server
/// sends illegal_parameter (RFC 9147 §5.1, MUST) and the client starts
/// again from a new ClientHello. A longer lifetime trades this for a
/// longer replay window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CookieConfig {
    /// How long a cookie is accepted after it was issued: a cookie issued
    /// at `t` is accepted up to and including `t + lifetime`. RFC 9147
    /// §5.1: "the server can store timestamps in the cookie and reject
    /// cookies that were generated outside a certain interval of time".
    /// 1 s to [`MAX_LIFETIME`]; [`DEFAULT_LIFETIME`] by default.
    pub lifetime: Duration,
    /// How far in the future a cookie's timestamp may be (another
    /// instance with a clock ahead of ours issued it). Up to
    /// [`MAX_SKEW_LIMIT`]; [`DEFAULT_MAX_SKEW`] by default.
    pub max_skew: Duration,
    /// The rotation period of a scheduled key set: the key changes every
    /// `rotation_period` seconds of Unix time. At least `lifetime +
    /// max_skew`, so a fresh cookie's generation is always within one of
    /// the generation of `now`, which a refreshed set caches; up to
    /// [`MAX_ROTATION_PERIOD`]. Not used by keys set by hand.
    /// [`DEFAULT_ROTATION_PERIOD`] by default.
    pub rotation_period: Duration,
}

impl Default for CookieConfig {
    fn default() -> Self {
        Self {
            lifetime: DEFAULT_LIFETIME,
            max_skew: DEFAULT_MAX_SKEW,
            rotation_period: DEFAULT_ROTATION_PERIOD,
        }
    }
}

impl CookieConfig {
    /// Checks the ranges above.
    ///
    /// # Errors
    ///
    /// [`CookieError::InvalidConfig`] naming the value out of range.
    pub fn validate(&self) -> Result<(), CookieError> {
        let lifetime = self.lifetime.as_secs();
        let skew = self.max_skew.as_secs();
        let period = self.rotation_period.as_secs();
        if lifetime == 0 || lifetime > MAX_LIFETIME.as_secs() {
            return Err(CookieError::InvalidConfig("lifetime"));
        }
        if skew > MAX_SKEW_LIMIT.as_secs() {
            return Err(CookieError::InvalidConfig("max_skew"));
        }
        // lifetime + skew <= 3660, no overflow
        if period < lifetime.saturating_add(skew) || period > MAX_ROTATION_PERIOD.as_secs() {
            return Err(CookieError::InvalidConfig("rotation_period"));
        }
        Ok(())
    }

    pub(crate) fn lifetime_secs(&self) -> i64 {
        // at most MAX_LIFETIME after validate
        i64::try_from(self.lifetime.as_secs()).unwrap_or(i64::MAX)
    }

    pub(crate) fn skew_secs(&self) -> i64 {
        i64::try_from(self.max_skew.as_secs()).unwrap_or(i64::MAX)
    }

    pub(crate) fn period_secs(&self) -> u64 {
        self.rotation_period.as_secs()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(lifetime: u64, skew: u64, period: u64) -> CookieConfig {
        CookieConfig {
            lifetime: Duration::from_secs(lifetime),
            max_skew: Duration::from_secs(skew),
            rotation_period: Duration::from_secs(period),
        }
    }

    #[test]
    fn ranges() {
        assert_eq!(CookieConfig::default().validate(), Ok(()));
        assert_eq!(with(1, 0, 1).validate(), Ok(()));
        assert_eq!(with(3600, 60, 3660).validate(), Ok(()));
        assert_eq!(with(30, 5, u64::from(u32::MAX)).validate(), Ok(()));
        let bad =
            |c: CookieConfig, what| assert_eq!(c.validate(), Err(CookieError::InvalidConfig(what)));
        bad(with(0, 0, 10), "lifetime");
        bad(with(3601, 0, 4000), "lifetime");
        bad(with(30, 61, 100), "max_skew");
        bad(with(30, 5, 34), "rotation_period");
        bad(with(30, 5, u64::from(u32::MAX) + 1), "rotation_period");
        // fractions are dropped
        let c = CookieConfig {
            lifetime: Duration::from_millis(999),
            ..CookieConfig::default()
        };
        bad(c, "lifetime");
    }
}
