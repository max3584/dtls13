//! A deterministic network simulator for sans-I/O datagram protocols.
//!
//! The simulator carries datagrams between any number of endpoints on
//! simulated time, driven by one seeded random number generator. Per link
//! (one direction between two endpoints) it applies loss, an explicit drop
//! list, duplication, a fixed delay with random jitter (which reorders
//! datagrams), a path MTU that may change over time, and corruption. An
//! interceptor can inject forged datagrams. Everything that happens is
//! recorded in a [`Trace`]; the same seed and the same endpoints give the
//! same trace, so a failing seed can be replayed.
//!
//! The simulator knows nothing about DTLS: an endpoint is anything that
//! implements [`Endpoint`] (the shape of a sans-I/O connection:
//! `handle_datagram`, `poll_transmit`, `poll_timeout`,
//! `handle_timeout`). It was written to test the handshake of `dtls13`
//! (docs/DESIGN.md §9.2). It is not published (only `dtls13` is, decision
//! of 2026-12-13 in docs/DESIGN.md §11): it is a test tool of this
//! repository.
//!
//! Time is an [`Instant`] fixed when the simulator is made plus a
//! simulated offset; nothing sleeps. [`SimClock`] gives the same simulated
//! time to code that needs wall-clock time (for example a certificate
//! verifier or a cookie), as seconds since the Unix epoch from a chosen
//! start.
//!
//! # Example
//!
//! ```
//! use std::time::{Duration, Instant};
//! use dtls13_sim::{Endpoint, LinkConfig, Sim, TraceKind};
//!
//! /// Sends "ping" once; counts what it receives.
//! struct Pinger { sent: bool, got: usize }
//! impl Endpoint for Pinger {
//!     fn handle_datagram(&mut self, _now: Instant, _from: usize, _d: &mut [u8]) { self.got += 1; }
//!     fn poll_transmit(&mut self, _now: Instant, out: &mut [u8]) -> Option<(usize, usize)> {
//!         if self.sent { return None; }
//!         self.sent = true;
//!         out[..4].copy_from_slice(b"ping");
//!         Some((4, 1)) // 4 bytes to endpoint 1
//!     }
//!     fn poll_timeout(&self) -> Option<Instant> { None }
//!     fn handle_timeout(&mut self, _now: Instant) {}
//! }
//!
//! let mut sim = Sim::new(7, 2);
//! sim.set_link(0, 1, LinkConfig::default().with_delay(Duration::from_millis(20)));
//! let (mut a, mut b) = (Pinger { sent: false, got: 0 }, Pinger { sent: true, got: 0 });
//! sim.run_for(&mut [&mut a, &mut b], Duration::from_secs(1));
//! assert_eq!(b.got, 1);
//! let delivered = sim.trace().events().iter().find(|e| e.kind == TraceKind::Delivered).unwrap();
//! assert_eq!(delivered.at, Duration::from_millis(20));
//! assert_eq!(sim.elapsed(), Duration::from_secs(1));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod rng;

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};

pub use rng::Rng;

/// The largest datagram an endpoint may write in one `poll_transmit` (the
/// largest UDP payload over IPv4).
pub const MAX_DATAGRAM: usize = 65_507;

/// One endpoint on the simulated network, addressed by its index in the
/// slice passed to [`Sim::step`] or [`Sim::run_until`].
pub trait Endpoint {
    /// A datagram from endpoint `from` arrived at `now`. The buffer may be
    /// changed in place (for example decrypted).
    fn handle_datagram(&mut self, now: Instant, from: usize, datagram: &mut [u8]);

    /// The next datagram to send, written into `out`: its length and the
    /// index of the endpoint it goes to. `None` when there is nothing to
    /// send now.
    fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<(usize, usize)>;

    /// When [`handle_timeout`](Self::handle_timeout) should be called next.
    fn poll_timeout(&self) -> Option<Instant>;

    /// Time passed: called at or after the instant
    /// [`poll_timeout`](Self::poll_timeout) returned.
    fn handle_timeout(&mut self, now: Instant);
}

/// What a link does to the datagrams sent over it. One direction between
/// two endpoints.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct LinkConfig {
    /// Probability that a datagram is lost, 0.0 to 1.0.
    pub loss: f64,
    /// Indices (0-based, counted per link) of datagrams that are always
    /// lost, whatever `loss` says.
    pub drop_list: Vec<u64>,
    /// Probability that a datagram arrives twice (the copy with its own
    /// jitter).
    pub duplicate: f64,
    /// Fixed one-way delay.
    pub delay: Duration,
    /// Up to this much extra random delay per datagram, drawn uniformly;
    /// datagrams overtake each other when it is larger than the time
    /// between them.
    pub jitter: Duration,
    /// Datagrams longer than this are dropped (as with the DF bit set);
    /// `None` for no limit.
    pub mtu: Option<usize>,
    /// Changes of `mtu` over time: from each offset since the start of the
    /// simulation (in order), the new limit.
    pub mtu_changes: Vec<(Duration, Option<usize>)>,
    /// Probability that one random bit of a datagram is flipped.
    pub corrupt: f64,
}

impl Default for LinkConfig {
    /// A perfect link: no loss, no delay, no limit.
    fn default() -> Self {
        Self {
            loss: 0.0,
            drop_list: Vec::new(),
            duplicate: 0.0,
            delay: Duration::ZERO,
            jitter: Duration::ZERO,
            mtu: None,
            mtu_changes: Vec::new(),
            corrupt: 0.0,
        }
    }
}

impl LinkConfig {
    /// With loss probability `p`.
    pub fn with_loss(mut self, p: f64) -> Self {
        self.loss = p;
        self
    }

    /// With the datagrams at these per-link indices always lost.
    pub fn with_drop_list(mut self, indices: &[u64]) -> Self {
        self.drop_list = indices.to_vec();
        self
    }

    /// With duplication probability `p`.
    pub fn with_duplicate(mut self, p: f64) -> Self {
        self.duplicate = p;
        self
    }

    /// With a fixed one-way delay.
    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// With up to `jitter` of extra random delay per datagram.
    pub fn with_jitter(mut self, jitter: Duration) -> Self {
        self.jitter = jitter;
        self
    }

    /// With a path MTU.
    pub fn with_mtu(mut self, mtu: usize) -> Self {
        self.mtu = Some(mtu);
        self
    }

    /// With the path MTU changing to `mtu` at `at` after the start.
    pub fn with_mtu_change(mut self, at: Duration, mtu: Option<usize>) -> Self {
        self.mtu_changes.push((at, mtu));
        self.mtu_changes.sort_by_key(|&(t, _)| t);
        self
    }

    /// With corruption probability `p` (one bit flipped).
    pub fn with_corruption(mut self, p: f64) -> Self {
        self.corrupt = p;
        self
    }

    /// The MTU in force at `elapsed` after the start.
    pub fn mtu_at(&self, elapsed: Duration) -> Option<usize> {
        self.mtu_changes
            .iter()
            .rev()
            .find(|&&(t, _)| t <= elapsed)
            .map_or(self.mtu, |&(_, m)| m)
    }
}

/// What happened to a datagram, or which timer fired.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TraceKind {
    /// An endpoint sent a datagram.
    Sent,
    /// The datagram was lost (random loss or the drop list).
    Lost,
    /// The datagram was longer than the path MTU and dropped.
    TooBig,
    /// A second copy of the datagram was scheduled.
    Duplicated,
    /// A bit of the datagram was flipped.
    Corrupted,
    /// A datagram was injected (by [`Sim::inject`] or the interceptor).
    Injected,
    /// A datagram was delivered.
    Delivered,
    /// An endpoint's timer fired.
    Timeout,
}

/// One entry of the [`Trace`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TraceEvent {
    /// Simulated time since the start.
    pub at: Duration,
    /// What happened.
    pub kind: TraceKind,
    /// The sending endpoint (for a timeout, the endpoint whose timer
    /// fired).
    pub from: usize,
    /// The receiving endpoint (for a timeout, the same as `from`).
    pub to: usize,
    /// The datagram's length (0 for a timeout).
    pub len: usize,
}

/// Everything that happened in a run, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    events: Vec<TraceEvent>,
}

impl Trace {
    /// The events, in order.
    pub fn events(&self) -> &[TraceEvent] {
        &self.events
    }

    /// How many events of `kind` happened.
    pub fn count(&self, kind: TraceKind) -> usize {
        self.events.iter().filter(|e| e.kind == kind).count()
    }

    /// How many events of `kind` happened from `from` to `to`.
    pub fn count_between(&self, kind: TraceKind, from: usize, to: usize) -> usize {
        self.events
            .iter()
            .filter(|e| e.kind == kind && e.from == from && e.to == to)
            .count()
    }

    /// A 64-bit digest of the trace (FNV-1a over every field), to check
    /// that two runs with one seed did the same thing.
    pub fn digest(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut eat = |v: u64| {
            for b in v.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        for e in &self.events {
            eat(e.at.as_nanos() as u64);
            eat(e.kind as u64);
            eat(e.from as u64);
            eat(e.to as u64);
            eat(e.len as u64);
        }
        h
    }

    fn push(&mut self, e: TraceEvent) {
        self.events.push(e);
    }
}

/// Simulated time for code that cannot be handed an `Instant`: shared by
/// clones, moved forward by the simulator. Seconds since the Unix epoch
/// start at the value given to [`Sim::with_unix_start`] (by default
/// 2027-01-01T00:00:00Z).
#[derive(Clone, Debug)]
pub struct SimClock {
    unix_start: Duration,
    offset_nanos: Arc<AtomicU64>,
}

impl SimClock {
    /// Simulated time since the start.
    pub fn elapsed(&self) -> Duration {
        Duration::from_nanos(self.offset_nanos.load(AtomicOrdering::Relaxed))
    }

    /// Simulated wall-clock time: since the Unix epoch.
    pub fn unix_time(&self) -> Duration {
        self.unix_start.saturating_add(self.elapsed())
    }

    fn set(&self, elapsed: Duration) {
        let n = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.offset_nanos.store(n, AtomicOrdering::Relaxed);
    }
}

/// 2027-01-01T00:00:00Z.
pub const DEFAULT_UNIX_START: Duration = Duration::from_secs(1_798_761_600);

/// A datagram in flight.
#[derive(Debug)]
struct InFlight {
    at: Duration,
    /// Tie-breaker: the order of scheduling.
    order: u64,
    from: usize,
    to: usize,
    bytes: Vec<u8>,
}

impl PartialEq for InFlight {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.order == other.order
    }
}
impl Eq for InFlight {}
impl PartialOrd for InFlight {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for InFlight {
    /// Reversed, so that the `BinaryHeap` pops the earliest first.
    fn cmp(&self, other: &Self) -> Ordering {
        (other.at, other.order).cmp(&(self.at, self.order))
    }
}

/// A function that sees every datagram sent (from, to, bytes) and returns
/// datagrams to inject towards `to`, each with its delay: forgeries,
/// replays, or nothing.
pub type Interceptor =
    Box<dyn FnMut(&mut Rng, Duration, usize, usize, &[u8]) -> Vec<(Duration, Vec<u8>)>>;

/// Why [`Sim::run_until`] stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunOutcome {
    /// The stop condition became true.
    Done,
    /// Nothing was in flight and no endpoint had a timer: nothing can
    /// happen any more.
    Idle,
    /// The time limit passed.
    TimeLimit,
}

/// The simulator. See the [crate documentation](crate).
pub struct Sim {
    rng: Rng,
    start: Instant,
    elapsed: Duration,
    endpoints: usize,
    links: Vec<LinkConfig>,
    sent_per_link: Vec<u64>,
    queue: BinaryHeap<InFlight>,
    order: u64,
    trace: Trace,
    clock: SimClock,
    interceptor: Option<Interceptor>,
    buf: Vec<u8>,
}

impl fmt::Debug for Sim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sim")
            .field("elapsed", &self.elapsed)
            .field("endpoints", &self.endpoints)
            .field("in_flight", &self.queue.len())
            .finish_non_exhaustive()
    }
}

impl Sim {
    /// A simulator for `endpoints` endpoints with perfect links, seeded
    /// with `seed`.
    pub fn new(seed: u64, endpoints: usize) -> Self {
        Self::with_unix_start(seed, endpoints, DEFAULT_UNIX_START)
    }

    /// As [`Sim::new`], with simulated wall-clock time starting at
    /// `unix_start` since the Unix epoch.
    pub fn with_unix_start(seed: u64, endpoints: usize, unix_start: Duration) -> Self {
        let links = endpoints.saturating_mul(endpoints);
        Self {
            rng: Rng::new(seed),
            start: Instant::now(),
            elapsed: Duration::ZERO,
            endpoints,
            links: vec![LinkConfig::default(); links],
            sent_per_link: vec![0; links],
            queue: BinaryHeap::new(),
            order: 0,
            trace: Trace::default(),
            clock: SimClock {
                unix_start,
                offset_nanos: Arc::new(AtomicU64::new(0)),
            },
            interceptor: None,
            buf: vec![0; MAX_DATAGRAM],
        }
    }

    /// Sets the link from `from` to `to`.
    ///
    /// # Panics
    ///
    /// If either index is out of range.
    pub fn set_link(&mut self, from: usize, to: usize, config: LinkConfig) {
        let i = self.link_index(from, to);
        self.links[i] = config;
    }

    /// Sets both directions between `a` and `b`.
    pub fn set_links(&mut self, a: usize, b: usize, config: LinkConfig) {
        self.set_link(a, b, config.clone());
        self.set_link(b, a, config);
    }

    /// The link from `from` to `to`.
    pub fn link(&self, from: usize, to: usize) -> &LinkConfig {
        &self.links[self.link_index(from, to)]
    }

    /// Installs a function that sees every datagram sent and may inject
    /// others (see [`Interceptor`]).
    pub fn set_interceptor(&mut self, interceptor: Interceptor) {
        self.interceptor = Some(interceptor);
    }

    /// The simulator's random number generator (to draw test inputs from
    /// the same seed).
    pub fn rng(&mut self) -> &mut Rng {
        &mut self.rng
    }

    /// The simulated now.
    pub fn now(&self) -> Instant {
        self.start + self.elapsed
    }

    /// The instant the simulation started at.
    pub fn start(&self) -> Instant {
        self.start
    }

    /// Simulated time since the start.
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// The shared simulated clock.
    pub fn clock(&self) -> SimClock {
        self.clock.clone()
    }

    /// What happened so far.
    pub fn trace(&self) -> &Trace {
        &self.trace
    }

    /// Datagrams still in flight.
    pub fn in_flight(&self) -> usize {
        self.queue.len()
    }

    /// Delivers `bytes` to `to`, as if from `from`, after `delay`. The
    /// link's loss and MTU do not apply.
    pub fn inject(&mut self, from: usize, to: usize, delay: Duration, bytes: Vec<u8>) {
        self.trace.push(TraceEvent {
            at: self.elapsed,
            kind: TraceKind::Injected,
            from,
            to,
            len: bytes.len(),
        });
        let at = self.elapsed.saturating_add(delay);
        self.enqueue(at, from, to, bytes);
    }

    /// Collects every datagram the endpoints want to send now and puts
    /// them on their links.
    pub fn flush(&mut self, endpoints: &mut [&mut dyn Endpoint]) {
        let now = self.now();
        for (from, endpoint) in endpoints.iter_mut().enumerate() {
            // a bound on datagrams per poll, so that an endpoint that
            // never stops sending cannot hang the simulation
            for _ in 0..10_000 {
                let Some((len, to)) = endpoint.poll_transmit(now, &mut self.buf) else {
                    break;
                };
                let bytes = self.buf[..len.min(self.buf.len())].to_vec();
                self.send(from, to, bytes);
            }
        }
    }

    /// One step: sends what the endpoints have to send, then moves time to
    /// the next event (a delivery or a timer) and runs it, and every other
    /// event due at the same instant. Returns false if nothing is left to
    /// happen.
    pub fn step(&mut self, endpoints: &mut [&mut dyn Endpoint]) -> bool {
        self.flush(endpoints);
        let next_delivery = self.queue.peek().map(|d| d.at);
        let next_timer = endpoints
            .iter()
            .filter_map(|e| e.poll_timeout())
            .map(|t| t.saturating_duration_since(self.start))
            .min();
        let next = match (next_delivery, next_timer) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return false,
        };
        self.advance_to(next.max(self.elapsed));
        let now = self.now();
        while self.queue.peek().is_some_and(|d| d.at <= self.elapsed) {
            let Some(mut d) = self.queue.pop() else { break };
            self.trace.push(TraceEvent {
                at: self.elapsed,
                kind: TraceKind::Delivered,
                from: d.from,
                to: d.to,
                len: d.bytes.len(),
            });
            if let Some(e) = endpoints.get_mut(d.to) {
                e.handle_datagram(now, d.from, &mut d.bytes);
            }
        }
        for (i, e) in endpoints.iter_mut().enumerate() {
            if e.poll_timeout().is_some_and(|t| t <= now) {
                self.trace.push(TraceEvent {
                    at: self.elapsed,
                    kind: TraceKind::Timeout,
                    from: i,
                    to: i,
                    len: 0,
                });
                e.handle_timeout(now);
            }
        }
        self.flush(endpoints);
        true
    }

    /// Runs until `done` returns true, nothing is left to happen, or
    /// `limit` of simulated time has passed since the start.
    pub fn run_until(
        &mut self,
        endpoints: &mut [&mut dyn Endpoint],
        limit: Duration,
        mut done: impl FnMut(&mut [&mut dyn Endpoint]) -> bool,
    ) -> RunOutcome {
        loop {
            if done(endpoints) {
                return RunOutcome::Done;
            }
            if self.elapsed > limit {
                return RunOutcome::TimeLimit;
            }
            if !self.step(endpoints) {
                return if done(endpoints) {
                    RunOutcome::Done
                } else {
                    RunOutcome::Idle
                };
            }
        }
    }

    /// Runs for `duration` of simulated time (or until nothing is left to
    /// happen).
    pub fn run_for(&mut self, endpoints: &mut [&mut dyn Endpoint], duration: Duration) {
        let end = self.elapsed.saturating_add(duration);
        loop {
            self.flush(endpoints);
            let next_delivery = self.queue.peek().map(|d| d.at);
            let next_timer = endpoints
                .iter()
                .filter_map(|e| e.poll_timeout())
                .map(|t| t.saturating_duration_since(self.start))
                .min();
            let next = [next_delivery, next_timer].into_iter().flatten().min();
            match next {
                Some(t) if t <= end => {
                    if !self.step(endpoints) {
                        break;
                    }
                }
                _ => break,
            }
        }
        // nothing more happens before `end`; time still passes
        self.advance_to(end);
    }

    /// Moves simulated time forward to `elapsed` since the start (never
    /// back), without running anything.
    pub fn advance_to(&mut self, elapsed: Duration) {
        if elapsed > self.elapsed {
            self.elapsed = elapsed;
            self.clock.set(elapsed);
        }
    }

    fn link_index(&self, from: usize, to: usize) -> usize {
        assert!(
            from < self.endpoints && to < self.endpoints,
            "endpoint index out of range"
        );
        from * self.endpoints + to
    }

    fn enqueue(&mut self, at: Duration, from: usize, to: usize, bytes: Vec<u8>) {
        self.order += 1;
        self.queue.push(InFlight {
            at,
            order: self.order,
            from,
            to,
            bytes,
        });
    }

    fn send(&mut self, from: usize, to: usize, mut bytes: Vec<u8>) {
        let at = self.elapsed;
        let event = |kind, len| TraceEvent {
            at,
            kind,
            from,
            to,
            len,
        };
        self.trace.push(event(TraceKind::Sent, bytes.len()));
        if to >= self.endpoints {
            self.trace.push(event(TraceKind::Lost, bytes.len()));
            return;
        }
        if let Some(mut f) = self.interceptor.take() {
            let extra = f(&mut self.rng, at, from, to, &bytes);
            self.interceptor = Some(f);
            for (delay, forged) in extra {
                self.inject(from, to, delay, forged);
            }
        }
        let i = self.link_index(from, to);
        let n = self.sent_per_link[i];
        self.sent_per_link[i] += 1;
        let link = &self.links[i];
        let mtu = link.mtu_at(at);
        let (loss, dup, corrupt, delay, jitter) = (
            link.loss,
            link.duplicate,
            link.corrupt,
            link.delay,
            link.jitter,
        );
        let listed = link.drop_list.contains(&n);
        // draw every random value whatever happens, so that a change in one
        // probability does not shift the rest of the run
        let lost = self.rng.chance(loss);
        let duplicated = self.rng.chance(dup);
        let corrupted = self.rng.chance(corrupt);
        let j1 = self.rng.duration_up_to(jitter);
        let j2 = self.rng.duration_up_to(jitter);
        let bit = self.rng.next_u64();
        if mtu.is_some_and(|m| bytes.len() > m) {
            self.trace.push(event(TraceKind::TooBig, bytes.len()));
            return;
        }
        if listed || lost {
            self.trace.push(event(TraceKind::Lost, bytes.len()));
            return;
        }
        if corrupted && !bytes.is_empty() {
            let bits = bytes.len() as u64 * 8;
            let b = bit % bits;
            bytes[(b / 8) as usize] ^= 1 << (b % 8);
            self.trace.push(event(TraceKind::Corrupted, bytes.len()));
        }
        if duplicated {
            self.trace.push(event(TraceKind::Duplicated, bytes.len()));
            let copy = bytes.clone();
            self.enqueue(at + delay + j2, from, to, copy);
        }
        self.enqueue(at + delay + j1, from, to, bytes);
    }
}
