//! The simulator's own behaviour: each impairment does what it says, time
//! and timers behave, and a seed replays exactly.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use dtls13_sim::{Endpoint, LinkConfig, Rng, RunOutcome, Sim, TraceKind};

/// Sends `count` numbered datagrams of `len` bytes to `to`, one per
/// `interval`, and records what it receives (with the arrival time).
struct Sender {
    to: usize,
    count: u32,
    sent: u32,
    len: usize,
    interval: Duration,
    next: Option<Instant>,
    got: Vec<(Instant, Vec<u8>)>,
}

impl Sender {
    fn new(to: usize, count: u32, len: usize, interval: Duration) -> Self {
        Self {
            to,
            count,
            sent: 0,
            len,
            interval,
            next: None,
            got: Vec::new(),
        }
    }

    fn sink() -> Self {
        Self::new(0, 0, 0, Duration::ZERO)
    }

    fn numbers(&self) -> Vec<u32> {
        self.got
            .iter()
            .map(|(_, d)| u32::from_be_bytes(d[..4].try_into().unwrap()))
            .collect()
    }
}

impl Endpoint for Sender {
    fn handle_datagram(&mut self, now: Instant, _from: usize, d: &mut [u8]) {
        self.got.push((now, d.to_vec()));
    }

    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<(usize, usize)> {
        if self.sent >= self.count || self.next.is_some_and(|t| now < t) {
            return None;
        }
        out[..4].copy_from_slice(&self.sent.to_be_bytes());
        out[4..self.len].fill(0xab);
        self.sent += 1;
        self.next = Some(now + self.interval);
        Some((self.len, self.to))
    }

    fn poll_timeout(&self) -> Option<Instant> {
        if self.sent < self.count {
            self.next
        } else {
            None
        }
    }

    fn handle_timeout(&mut self, _now: Instant) {}
}

fn run(sim: &mut Sim, a: &mut Sender, b: &mut Sender, d: Duration) {
    let mut eps: [&mut dyn Endpoint; 2] = [a, b];
    sim.run_for(&mut eps, d);
}

#[test]
fn a_perfect_link_delivers_everything_in_order() {
    let mut sim = Sim::new(1, 2);
    let (mut a, mut b) = (
        Sender::new(1, 100, 20, Duration::from_millis(1)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    assert_eq!(b.numbers(), (0..100).collect::<Vec<_>>());
    assert_eq!(sim.trace().count(TraceKind::Sent), 100);
    assert_eq!(sim.trace().count(TraceKind::Delivered), 100);
}

#[test]
fn delay_is_added_to_each_datagram() {
    let mut sim = Sim::new(1, 2);
    sim.set_link(
        0,
        1,
        LinkConfig::default().with_delay(Duration::from_millis(25)),
    );
    let (mut a, mut b) = (
        Sender::new(1, 3, 10, Duration::from_millis(10)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    let start = sim.start();
    let times: Vec<Duration> = b.got.iter().map(|(t, _)| *t - start).collect();
    assert_eq!(
        times,
        vec![
            Duration::from_millis(25),
            Duration::from_millis(35),
            Duration::from_millis(45)
        ]
    );
}

#[test]
fn loss_is_close_to_its_probability() {
    for p in [0.1, 0.3, 0.5] {
        let mut sim = Sim::new(7, 2);
        sim.set_link(0, 1, LinkConfig::default().with_loss(p));
        let (mut a, mut b) = (
            Sender::new(1, 10_000, 8, Duration::from_micros(10)),
            Sender::sink(),
        );
        run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
        let lost = sim.trace().count(TraceKind::Lost) as f64 / 10_000.0;
        assert!((lost - p).abs() < 0.02, "p {p}: lost {lost}");
        assert_eq!(b.got.len() + sim.trace().count(TraceKind::Lost), 10_000);
    }
}

#[test]
fn the_drop_list_drops_exactly_those() {
    let mut sim = Sim::new(1, 2);
    sim.set_link(0, 1, LinkConfig::default().with_drop_list(&[0, 2, 5]));
    let (mut a, mut b) = (
        Sender::new(1, 8, 8, Duration::from_millis(1)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    assert_eq!(b.numbers(), vec![1, 3, 4, 6, 7]);
}

#[test]
fn duplication_delivers_a_second_copy() {
    let mut sim = Sim::new(3, 2);
    sim.set_link(0, 1, LinkConfig::default().with_duplicate(1.0));
    let (mut a, mut b) = (
        Sender::new(1, 10, 8, Duration::from_millis(1)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    assert_eq!(b.got.len(), 20);
    assert_eq!(sim.trace().count(TraceKind::Duplicated), 10);
}

#[test]
fn jitter_reorders() {
    let mut sim = Sim::new(9, 2);
    sim.set_link(
        0,
        1,
        LinkConfig::default().with_jitter(Duration::from_millis(50)),
    );
    let (mut a, mut b) = (
        Sender::new(1, 200, 8, Duration::from_millis(1)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    let n = b.numbers();
    assert_eq!(n.len(), 200);
    assert_ne!(
        n,
        (0..200).collect::<Vec<_>>(),
        "some datagrams overtake others"
    );
    let mut sorted = n.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..200).collect::<Vec<_>>());
}

#[test]
fn the_mtu_drops_large_datagrams_and_can_change() {
    let mut sim = Sim::new(1, 2);
    sim.set_link(
        0,
        1,
        LinkConfig::default()
            .with_mtu(100)
            .with_mtu_change(Duration::from_millis(50), Some(40))
            .with_mtu_change(Duration::from_millis(80), None),
    );
    let link = sim.link(0, 1).clone();
    assert_eq!(link.mtu_at(Duration::ZERO), Some(100));
    assert_eq!(link.mtu_at(Duration::from_millis(60)), Some(40));
    assert_eq!(link.mtu_at(Duration::from_secs(9)), None);
    // 60-byte datagrams, one per 10 ms: through until 50 ms, dropped from
    // 50 to 80 ms, through again after
    let (mut a, mut b) = (
        Sender::new(1, 10, 60, Duration::from_millis(10)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    assert_eq!(b.numbers(), vec![0, 1, 2, 3, 4, 8, 9]);
    assert_eq!(sim.trace().count(TraceKind::TooBig), 3);
}

#[test]
fn corruption_flips_one_bit() {
    let mut sim = Sim::new(5, 2);
    sim.set_link(0, 1, LinkConfig::default().with_corruption(1.0));
    let (mut a, mut b) = (
        Sender::new(1, 50, 16, Duration::from_millis(1)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    for (i, (_, d)) in b.got.iter().enumerate() {
        let mut want = (i as u32).to_be_bytes().to_vec();
        want.extend([0xab; 12]);
        let diff: u32 = d.iter().zip(&want).map(|(x, y)| (x ^ y).count_ones()).sum();
        assert_eq!(diff, 1);
    }
}

#[test]
fn the_interceptor_and_inject_add_datagrams() {
    let mut sim = Sim::new(1, 2);
    sim.set_interceptor(Box::new(|_rng, _at, from, to, d| {
        if from == 0 && to == 1 && d[3] % 2 == 0 {
            vec![(Duration::from_millis(1), b"forged".to_vec())]
        } else {
            Vec::new()
        }
    }));
    sim.inject(0, 1, Duration::from_millis(500), b"late".to_vec());
    let (mut a, mut b) = (
        Sender::new(1, 4, 8, Duration::from_millis(10)),
        Sender::sink(),
    );
    run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
    let forged = b.got.iter().filter(|(_, d)| d == b"forged").count();
    assert_eq!(forged, 2);
    assert!(b.got.iter().any(|(_, d)| d == b"late"));
    assert_eq!(sim.trace().count(TraceKind::Injected), 3);
}

#[test]
fn a_seed_replays_and_another_does_not() {
    let trace = |seed| {
        let mut sim = Sim::new(seed, 2);
        sim.set_links(
            0,
            1,
            LinkConfig::default()
                .with_loss(0.3)
                .with_duplicate(0.2)
                .with_jitter(Duration::from_millis(20)),
        );
        let (mut a, mut b) = (
            Sender::new(1, 300, 8, Duration::from_millis(1)),
            Sender::sink(),
        );
        run(&mut sim, &mut a, &mut b, Duration::from_secs(1));
        (sim.trace().digest(), b.numbers())
    };
    assert_eq!(trace(42), trace(42));
    assert_ne!(trace(42).0, trace(43).0);
}

/// Wants a timeout at a fixed offset, once.
struct Alarm {
    at: Option<Instant>,
    fired: Vec<Instant>,
}

impl Endpoint for Alarm {
    fn handle_datagram(&mut self, _: Instant, _: usize, _: &mut [u8]) {}
    fn poll_transmit(&mut self, _: Instant, _: &mut [u8]) -> Option<(usize, usize)> {
        None
    }
    fn poll_timeout(&self) -> Option<Instant> {
        self.at
    }
    fn handle_timeout(&mut self, now: Instant) {
        self.fired.push(now);
        self.at = None;
    }
}

#[test]
fn timers_fire_at_their_instant_and_the_clock_follows() {
    let mut sim = Sim::new(1, 1);
    let clock = sim.clock();
    let mut alarm = Alarm {
        at: Some(sim.start() + Duration::from_secs(3)),
        fired: Vec::new(),
    };
    let unix0 = clock.unix_time();
    let mut eps: [&mut dyn Endpoint; 1] = [&mut alarm];
    let out = sim.run_until(&mut eps, Duration::from_secs(10), |_| false);
    assert_eq!(out, RunOutcome::Idle);
    assert_eq!(alarm.fired, vec![sim.start() + Duration::from_secs(3)]);
    assert_eq!(clock.elapsed(), Duration::from_secs(3));
    assert_eq!(clock.unix_time() - unix0, Duration::from_secs(3));
    assert_eq!(sim.trace().count(TraceKind::Timeout), 1);
}

#[test]
fn run_until_stops_on_its_condition_and_its_limit() {
    let mut sim = Sim::new(1, 2);
    sim.set_link(
        0,
        1,
        LinkConfig::default().with_delay(Duration::from_millis(5)),
    );
    let (mut a, mut b) = (
        Sender::new(1, 1000, 8, Duration::from_millis(10)),
        Sender::sink(),
    );
    let mut eps: [&mut dyn Endpoint; 2] = [&mut a, &mut b];
    let out = sim.run_until(&mut eps, Duration::from_secs(100), |_| false);
    assert_eq!(out, RunOutcome::Idle);
    let mut sim = Sim::new(1, 2);
    let (mut a, mut b) = (
        Sender::new(1, 1000, 8, Duration::from_millis(10)),
        Sender::sink(),
    );
    let mut eps: [&mut dyn Endpoint; 2] = [&mut a, &mut b];
    let out = sim.run_until(&mut eps, Duration::from_millis(100), |_| false);
    assert_eq!(out, RunOutcome::TimeLimit);
    let mut sim = Sim::new(1, 2);
    let (mut a, mut b) = (
        Sender::new(1, 1000, 8, Duration::from_millis(10)),
        Sender::sink(),
    );
    let mut eps: [&mut dyn Endpoint; 2] = [&mut a, &mut b];
    let mut steps = 0;
    let out = sim.run_until(&mut eps, Duration::from_secs(100), |_| {
        steps += 1;
        steps > 5
    });
    assert_eq!(out, RunOutcome::Done);
}

#[test]
fn rng_helpers_stay_in_range() {
    let mut r = Rng::new(0);
    for _ in 0..10_000 {
        assert!(r.below(7) < 7);
        let v = r.range_inclusive(3, 5);
        assert!((3..=5).contains(&v));
        let u = r.unit();
        assert!((0.0..1.0).contains(&u));
        assert!(r.duration_up_to(Duration::from_millis(5)) <= Duration::from_millis(5));
    }
    assert_eq!(r.below(0), 0);
    assert!(!r.chance(0.0));
    assert!(r.chance(1.0));
    let mut v: VecDeque<u8> = (0..10).collect();
    r.shuffle(v.make_contiguous());
    let mut s: Vec<u8> = v.into_iter().collect();
    s.sort_unstable();
    assert_eq!(s, (0..10).collect::<Vec<_>>());
    let mut buf = [0u8; 13];
    r.fill(&mut buf);
    assert_ne!(buf, [0u8; 13]);
}
