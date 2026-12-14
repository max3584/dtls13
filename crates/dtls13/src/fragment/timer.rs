//! The retransmission timer (RFC 9147 §5.8.2, RFC 6347 §4.2.4.1).

use std::time::{Duration, Instant};

use crate::fragment::error::FragmentError;

/// The initial timer value: 1 s (RFC 9147 §5.8.2: "implementations SHOULD
/// use an initial timer value of 1000 ms"; RFC 6347 §4.2.4.1).
pub const DEFAULT_INITIAL_TIMEOUT: Duration = Duration::from_secs(1);
/// The cap of the doubling: 60 s (RFC 9147 §5.8.2: "double the value at
/// each retransmission, up to no less than 60 seconds").
pub const DEFAULT_MAX_TIMEOUT: Duration = Duration::from_secs(60);
/// The floor under an RTT-based value: 100 ms. RFC 9147 sets none; the
/// floor keeps a tiny or forged RTT sample from making the timer fire in
/// a tight loop.
pub const DEFAULT_MIN_TIMEOUT: Duration = Duration::from_millis(100);
/// Retransmissions of one flight before giving up: 7 (docs/DESIGN.md
/// §5.5). With the defaults the retransmissions go out 1, 3, 7, 15, 31,
/// 63 and 123 s after the first transmission (the doubling stops at the
/// 60 s cap) and the timer gives up at 183 s, past the 30 s handshake
/// deadline of the handshake layer.
pub const DEFAULT_MAX_RETRANSMISSIONS: u32 = 7;
/// The largest timer value a configuration may use (1 hour), so that
/// `now + timeout` never overflows an `Instant`.
pub const MAX_TIMEOUT_LIMIT: Duration = Duration::from_secs(3600);

/// Settings of the retransmission timer (RFC 9147 §5.8.2, RFC 6347
/// §4.2.4.1). The defaults: 1 s initial, doubling to 60 s, a 100 ms floor,
/// 7 retransmissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TimerConfig {
    /// The first timer value, and the value after a long idle period.
    /// RFC 9147 §5.8.2: profiles may differ ("It is RECOMMENDED that for
    /// DTLS-SRTP \[RFC5764\], a default timeout of 400 ms be used").
    pub initial: Duration,
    /// The floor of the timer value (applies to RTT samples).
    pub min: Duration,
    /// The cap of the doubling. RFC 9147 asks for no less than 60 s
    /// (SHOULD); a shorter cap is allowed for deployments that need it.
    pub max: Duration,
    /// Retransmissions of one flight before the handshake gives up.
    pub max_retransmissions: u32,
}

impl Default for TimerConfig {
    fn default() -> Self {
        Self {
            initial: DEFAULT_INITIAL_TIMEOUT,
            min: DEFAULT_MIN_TIMEOUT,
            max: DEFAULT_MAX_TIMEOUT,
            max_retransmissions: DEFAULT_MAX_RETRANSMISSIONS,
        }
    }
}

impl TimerConfig {
    internal! {
        /// Checks `0 < min <= initial <= max <= 1 hour`.
        pub fn validate(&self) -> Result<(), FragmentError> {
            if self.min.is_zero() {
                return Err(FragmentError::InvalidConfig("timer min is zero"));
            }
            if !(self.min <= self.initial && self.initial <= self.max) {
                return Err(FragmentError::InvalidConfig(
                    "timer values must be min <= initial <= max",
                ));
            }
            if self.max > MAX_TIMEOUT_LIMIT {
                return Err(FragmentError::InvalidConfig("timer max is above 1 hour"));
            }
            Ok(())
        }
    }
}

/// What to do when the timer was polled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TimerAction {
    /// Nothing yet (not armed, or the deadline is in the future).
    Wait,
    /// Retransmit the flight; the timer was doubled and re-armed (RFC
    /// 9147 §5.8.1: "the implementation transitions to the SENDING
    /// state, where it retransmits the flight, adjusts and re-arms the
    /// retransmit timer").
    Retransmit,
    /// The flight was retransmitted
    /// [`max_retransmissions`](TimerConfig::max_retransmissions) times
    /// without an answer: give up the handshake. The timer is disarmed.
    GiveUp,
}

/// The retransmission timer of one side (RFC 9147 §5.8.2, RFC 6347
/// §4.2.4.1). Time comes from the caller; the timer never reads a clock.
///
/// - [`arm`](Self::arm) when a new flight was sent (SENDING to WAITING);
/// - [`on_timeout`](Self::on_timeout) when [`deadline`](Self::deadline)
///   passed: retransmit and wait with a doubled value, up to the cap;
/// - [`disarm`](Self::disarm) when the flight was acknowledged, or the
///   peer's next flight arrived;
/// - [`on_rtt_sample`](Self::on_rtt_sample) (DTLS 1.3) when a flight was
///   acknowledged without having been retransmitted: the value becomes
///   1.5 times the round trip ("the value SHOULD be adjusted to 1.5 times
///   the measured round trip time for that message"), or
///   [`reset`](Self::reset) (DTLS 1.2: "Implementations SHOULD retain the
///   current timer value until a transmission without loss occurs, at
///   which time the value may be reset to the initial value").
///
/// The value carries over from one flight to the next ("Implementations
/// SHOULD retain the current timer value until a message is transmitted
/// and acknowledged without having to be retransmitted") and goes back to
/// the initial value when a flight is armed after an idle period of 10
/// times the current value ("After a long period of idleness, no less
/// than 10 times the current timer value, implementations MAY reset the
/// timer to the initial value").
#[derive(Clone, Debug)]
pub struct RetransmitTimer {
    config: TimerConfig,
    current: Duration,
    deadline: Option<Instant>,
    retransmissions: u32,
    idle_since: Option<Instant>,
    last_peer_resend: Option<Instant>,
}

impl RetransmitTimer {
    /// A disarmed timer at the initial value.
    pub fn new(config: TimerConfig) -> Result<Self, FragmentError> {
        config.validate()?;
        Ok(Self {
            config,
            current: config.initial,
            deadline: None,
            retransmissions: 0,
            idle_since: None,
            last_peer_resend: None,
        })
    }

    /// The configuration.
    #[cfg(feature = "unstable-internals")]
    pub fn config(&self) -> &TimerConfig {
        &self.config
    }

    /// The current timer value.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub fn current(&self) -> Duration {
        self.current
    }

    /// When the timer fires, if armed.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// True while armed.
    #[cfg(feature = "unstable-internals")]
    pub fn is_armed(&self) -> bool {
        self.deadline.is_some()
    }

    /// Retransmissions of the current flight so far.
    #[cfg(feature = "unstable-internals")]
    pub fn retransmissions(&self) -> u32 {
        self.retransmissions
    }

    /// The delay before acknowledging a partly received flight: a quarter
    /// of the current value (RFC 9147 §7.1: "One approach is to set a
    /// timer for 1/4 the current retransmit timer value when the first
    /// record in the flight is received and then send an ACK when that
    /// timer expires").
    pub fn ack_delay(&self) -> Duration {
        self.current.checked_div(4).unwrap_or(self.current)
    }

    /// A new flight was sent at `now`: wait one timer value. The
    /// retransmission count starts again; after an idle period of 10
    /// times the current value the value goes back to the initial one.
    pub fn arm(&mut self, now: Instant) {
        if let Some(idle) = self.idle_since
            && now.saturating_duration_since(idle) >= self.current.saturating_mul(10)
        {
            self.current = self.config.initial;
        }
        self.idle_since = None;
        self.retransmissions = 0;
        // a resend for the previous flight must not hold back the first
        // one for this flight
        self.last_peer_resend = None;
        self.deadline = Some(after(now, self.current));
    }

    /// The flight needs no more retransmissions (acknowledged, or the next
    /// flight arrived): cancel the timer. The idle period starts at `now`.
    pub fn disarm(&mut self, now: Instant) {
        self.deadline = None;
        self.idle_since = Some(now);
    }

    /// Polls the timer at `now`.
    pub fn on_timeout(&mut self, now: Instant) -> TimerAction {
        match self.deadline {
            Some(deadline) if now >= deadline => {}
            _ => return TimerAction::Wait,
        }
        if self.retransmissions >= self.config.max_retransmissions {
            self.deadline = None;
            self.idle_since = Some(now);
            return TimerAction::GiveUp;
        }
        self.retransmissions = self.retransmissions.saturating_add(1);
        self.current = self.current.saturating_mul(2).min(self.config.max);
        self.deadline = Some(after(now, self.current));
        TimerAction::Retransmit
    }

    /// A round-trip measurement (DTLS 1.3, a flight acknowledged without
    /// retransmission, or external information such as ICE; RFC 9147
    /// §5.8.2: "implementations SHOULD use 1.5 times that RTT estimate as
    /// the retransmit timer"). The value becomes `1.5 * rtt`, within
    /// [`min`](TimerConfig::min) and [`max`](TimerConfig::max). An armed
    /// deadline is not moved.
    pub fn on_rtt_sample(&mut self, rtt: Duration) {
        let value = rtt
            .saturating_mul(3)
            .checked_div(2)
            .unwrap_or(self.config.max);
        self.current = value.clamp(self.config.min, self.config.max);
    }

    /// Back to the initial value (DTLS 1.2, after a flight without loss).
    #[cfg(feature = "unstable-internals")]
    pub fn reset(&mut self) {
        self.current = self.config.initial;
    }

    /// The peer retransmitted a flight we already answered (RFC 9147
    /// §5.8.1 case 3, RFC 6347 §4.2.4: our flight may have been lost).
    /// Returns true if we should retransmit now: at most once per timer
    /// value, so that a peer, or anyone replaying its unprotected
    /// messages, cannot make us send our flight faster than the timer
    /// would (docs/DESIGN.md §5.5). Unlike a timeout, this does not
    /// double the value, count towards the limit, or move the deadline,
    /// so replayed messages can neither end nor delay the handshake.
    pub fn on_peer_retransmit(&mut self, now: Instant) -> bool {
        if let Some(last) = self.last_peer_resend
            && now.saturating_duration_since(last) < self.current
        {
            return false;
        }
        self.last_peer_resend = Some(now);
        true
    }
}

/// `now + d`, or `now` if that cannot be represented (never with a
/// validated configuration: values are at most an hour).
fn after(now: Instant, d: Duration) -> Instant {
    now.checked_add(d).unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation() {
        assert!(TimerConfig::default().validate().is_ok());
        let bad = TimerConfig {
            min: Duration::ZERO,
            ..TimerConfig::default()
        };
        assert!(RetransmitTimer::new(bad).is_err());
        let bad = TimerConfig {
            initial: Duration::from_secs(61),
            ..TimerConfig::default()
        };
        assert!(bad.validate().is_err());
        let bad = TimerConfig {
            max: Duration::from_secs(3601),
            ..TimerConfig::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn wait_until_due() {
        let t0 = Instant::now();
        let mut t = RetransmitTimer::new(TimerConfig::default()).unwrap();
        assert_eq!(t.on_timeout(t0), TimerAction::Wait);
        t.arm(t0);
        assert_eq!(
            t.on_timeout(t0 + Duration::from_millis(999)),
            TimerAction::Wait
        );
        assert_eq!(
            t.on_timeout(t0 + Duration::from_secs(1)),
            TimerAction::Retransmit
        );
        assert_eq!(t.current(), Duration::from_secs(2));
    }
}
