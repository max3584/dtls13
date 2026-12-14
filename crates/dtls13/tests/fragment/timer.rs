//! The retransmission timer on simulated time (RFC 9147 §5.8.2, RFC 6347
//! §4.2.4.1, docs/DESIGN.md §5.5).

use std::time::{Duration, Instant};

use dtls13::fragment::{RetransmitTimer, TimerAction, TimerConfig};

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn ms(m: u64) -> Duration {
    Duration::from_millis(m)
}

/// RFC 9147 §5.8.2: "implementations SHOULD use an initial timer value of
/// 1000 ms and double the value at each retransmission, up to no less
/// than 60 seconds".
#[test]
fn doubling_schedule_and_cap() {
    let mut cfg = TimerConfig::default();
    cfg.max_retransmissions = 20;
    let mut t = RetransmitTimer::new(cfg).unwrap();
    let t0 = Instant::now();
    t.arm(t0);
    let mut now = t0;
    let mut waits = Vec::new();
    for _ in 0..9 {
        let deadline = t.deadline().unwrap();
        waits.push(deadline - now);
        // just before: nothing
        assert_eq!(t.on_timeout(deadline - ms(1)), TimerAction::Wait);
        now = deadline;
        assert_eq!(t.on_timeout(now), TimerAction::Retransmit);
    }
    assert_eq!(
        waits,
        [1, 2, 4, 8, 16, 32, 60, 60, 60].map(secs),
        "1 s, doubling, capped at 60 s"
    );
    assert_eq!(t.retransmissions(), 9);
}

/// docs/DESIGN.md §5.5: "Maximum 7 retransmissions of a flight".
#[test]
fn gives_up_after_the_limit() {
    let mut t = RetransmitTimer::new(TimerConfig::default()).unwrap();
    let t0 = Instant::now();
    t.arm(t0);
    let mut sent_at = Vec::new();
    let gave_up_at = loop {
        let d = t.deadline().unwrap();
        match t.on_timeout(d) {
            TimerAction::Retransmit => sent_at.push(d - t0),
            TimerAction::GiveUp => break d - t0,
            other => panic!("{other:?}"),
        }
    };
    // 1 + 2 + 4 + ... until the 60 s cap: the last one at 123 s
    assert_eq!(sent_at, [1, 3, 7, 15, 31, 63, 123].map(secs));
    assert_eq!(gave_up_at, secs(183));
    assert!(!t.is_armed());
    assert_eq!(t.on_timeout(t0 + secs(10_000)), TimerAction::Wait);
    // a new flight starts a new count
    t.arm(t0 + secs(200));
    assert_eq!(t.retransmissions(), 0);
}

/// RFC 9147 §5.8.2: "the value SHOULD be adjusted to 1.5 times the
/// measured round trip time for that message".
#[test]
fn rtt_sample() {
    let mut t = RetransmitTimer::new(TimerConfig::default()).unwrap();
    t.on_rtt_sample(ms(200));
    assert_eq!(t.current(), ms(300));
    let t0 = Instant::now();
    t.arm(t0);
    assert_eq!(t.deadline(), Some(t0 + ms(300)));
    assert_eq!(t.ack_delay(), ms(75), "RFC 9147 §7.1: 1/4 the timer");
    // within the floor and the cap
    t.on_rtt_sample(ms(1));
    assert_eq!(t.current(), ms(100));
    t.on_rtt_sample(secs(1000));
    assert_eq!(t.current(), secs(60));
    t.on_rtt_sample(Duration::MAX);
    assert_eq!(t.current(), secs(60));
    // an armed deadline does not move
    assert_eq!(t.deadline(), Some(t0 + ms(300)));
    // DTLS 1.2: back to the initial value after a flight without loss
    t.reset();
    assert_eq!(t.current(), secs(1));
}

/// RFC 9147 §5.8.2: "Implementations SHOULD retain the current timer
/// value until a message is transmitted and acknowledged without having
/// to be retransmitted"; "After a long period of idleness, no less than
/// 10 times the current timer value, implementations MAY reset the timer
/// to the initial value."
#[test]
fn value_kept_across_flights_and_reset_after_idleness() {
    let mut t = RetransmitTimer::new(TimerConfig::default()).unwrap();
    let t0 = Instant::now();
    t.arm(t0);
    assert_eq!(t.on_timeout(t0 + secs(1)), TimerAction::Retransmit);
    assert_eq!(t.on_timeout(t0 + secs(3)), TimerAction::Retransmit);
    assert_eq!(t.current(), secs(4));
    t.disarm(t0 + secs(4));
    // the next flight soon after: the value stays
    t.arm(t0 + secs(5));
    assert_eq!(t.deadline(), Some(t0 + secs(9)));
    t.disarm(t0 + secs(6));
    // just under 10 x 4 s of idleness: still 4 s
    t.arm(t0 + secs(6) + secs(40) - ms(1));
    assert_eq!(t.current(), secs(4));
    t.disarm(t0 + secs(50));
    // 10 x 4 s of idleness: back to 1 s
    t.arm(t0 + secs(90));
    assert_eq!(t.current(), secs(1));
    assert_eq!(t.deadline(), Some(t0 + secs(91)));
}

/// RFC 9147 §5.8.1 case 3 (and RFC 6347 §4.2.4): a retransmitted flight
/// from the peer triggers a resend, at most once per timer value
/// (docs/DESIGN.md §5.5), without moving the deadline or counting
/// towards the limit.
#[test]
fn peer_retransmissions_are_rate_limited() {
    let mut t = RetransmitTimer::new(TimerConfig::default()).unwrap();
    let t0 = Instant::now();
    t.arm(t0);
    assert!(t.on_peer_retransmit(t0 + ms(10)));
    assert!(!t.on_peer_retransmit(t0 + ms(20)));
    assert!(!t.on_peer_retransmit(t0 + ms(1009)));
    assert!(t.on_peer_retransmit(t0 + ms(1010)));
    assert_eq!(t.deadline(), Some(t0 + secs(1)));
    assert_eq!(t.retransmissions(), 0);
    // also when disarmed (DTLS 1.2 FINISHED: answer the peer's
    // retransmitted final flight, RFC 6347 §4.2.4)
    t.disarm(t0 + secs(2));
    assert!(t.on_peer_retransmit(t0 + secs(3)));
    assert!(!t.on_peer_retransmit(t0 + secs(3) + ms(500)));
}

/// RFC 9147 §5.8.2: "It is RECOMMENDED that for DTLS-SRTP [RFC5764], a
/// default timeout of 400 ms be used".
#[test]
fn a_shorter_profile() {
    let mut cfg = TimerConfig::default();
    cfg.initial = ms(400);
    cfg.max = secs(10);
    let mut t = RetransmitTimer::new(cfg).unwrap();
    let t0 = Instant::now();
    t.arm(t0);
    let mut waits = Vec::new();
    let mut now = t0;
    while let Some(d) = t.deadline() {
        waits.push(d - now);
        now = d;
        if t.on_timeout(now) == TimerAction::GiveUp {
            break;
        }
    }
    assert_eq!(
        waits,
        [400, 800, 1600, 3200, 6400, 10_000, 10_000, 10_000].map(ms)
    );
}

#[test]
fn bad_configurations() {
    let base = TimerConfig::default();
    let mut c = base;
    c.initial = ms(50); // below the floor
    assert!(RetransmitTimer::new(c).is_err());
    let mut c = base;
    c.max = ms(500); // below the initial value
    assert!(RetransmitTimer::new(c).is_err());
    let mut c = base;
    c.min = Duration::ZERO;
    assert!(RetransmitTimer::new(c).is_err());
    let mut c = base;
    c.max = secs(7200);
    assert!(RetransmitTimer::new(c).is_err());
    let mut c = base;
    c.max_retransmissions = 0;
    let mut t = RetransmitTimer::new(c).unwrap();
    let t0 = Instant::now();
    t.arm(t0);
    assert_eq!(t.on_timeout(t0 + secs(1)), TimerAction::GiveUp);
}

/// A peer-triggered resend in the previous flight does not hold back the
/// first one for the next flight (review of PR #7).
#[test]
fn peer_resend_limit_starts_again_with_each_flight() {
    let mut t = RetransmitTimer::new(TimerConfig::default()).unwrap();
    let t0 = Instant::now();
    t.arm(t0);
    assert!(t.on_peer_retransmit(t0 + ms(100)));
    t.disarm(t0 + ms(200));
    t.arm(t0 + ms(300));
    assert!(t.on_peer_retransmit(t0 + ms(400)));
    assert!(!t.on_peer_retransmit(t0 + ms(500)));
}
