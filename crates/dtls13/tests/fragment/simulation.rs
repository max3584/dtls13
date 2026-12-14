//! A seeded simulation of a DTLS 1.3-style exchange over a network that
//! loses, duplicates and reorders datagrams, with a path MTU that changes
//! between transmissions (RFC 9147 §5.5, §5.8, §7).
//!
//! The server sends a flight of four messages; the client reassembles it
//! and answers with its final flight of three messages, which implicitly
//! acknowledges the server's flight; the server acknowledges the final
//! flight with an ACK and keeps answering retransmissions of it with ACKs
//! (RFC 9147 §5.8.1, FINISHED). Both sides use every piece of the crate:
//! `Flight`, `RetransmitTimer`, `Reassembler`, `AckTracker` and
//! `SendSequence`, on simulated time.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Rng, body};
use dtls13::codec::{
    Ack, Decode, Encode, HandshakeFragment, HandshakeType, Reader, RecordNumber,
    handshake_fragments,
};
use dtls13::fragment::{
    AckTracker, Flight, FlightConfig, Protection, Push, Reassembler, ReassemblyLimits,
    RetransmitTimer, SendSequence, TimerAction, TimerConfig,
};

#[derive(Clone, Debug)]
enum Kind {
    Handshake,
    Ack,
    /// A forged unprotected handshake record from an off-path attacker
    /// (review of PR #7): it must never end or stall the exchange.
    Forged,
}

#[derive(Clone, Debug)]
struct Record {
    rn: RecordNumber,
    kind: Kind,
    payload: Vec<u8>,
}

struct Endpoint {
    name: &'static str,
    flight: Flight,
    timer: RetransmitTimer,
    reassembler: Reassembler,
    acks: AckTracker,
    send_seq: SendSequence,
    record_seq: u64,
    epoch: u64,
    /// Messages the peer's flight must have.
    expect: usize,
    received: Vec<Vec<u8>>,
    /// The peer's flight is complete.
    got_peer_flight: bool,
    /// Our flight is acknowledged (explicitly or implicitly).
    done: bool,
    datagrams_sent: usize,
    /// Transmissions by cause: timeout, partial ACK, peer retransmission;
    /// and ACKs repeated in FINISHED.
    stats: [usize; 4],
    /// Fragments sent per transmission, to check the 10-record cap.
    max_records_in_a_transmission: usize,
}

impl Endpoint {
    fn new(name: &'static str, expect: usize) -> Self {
        let mut timer = TimerConfig::default();
        timer.max_retransmissions = 30;
        Self {
            name,
            flight: Flight::new(FlightConfig::default()).unwrap(),
            timer: RetransmitTimer::new(timer).unwrap(),
            reassembler: Reassembler::new(ReassemblyLimits::default()).unwrap(),
            acks: AckTracker::default(),
            send_seq: SendSequence::new(),
            record_seq: 0,
            epoch: 2,
            expect,
            received: Vec::new(),
            got_peer_flight: false,
            done: false,
            datagrams_sent: 0,
            stats: [0; 4],
            max_records_in_a_transmission: 0,
        }
    }

    fn next_rn(&mut self) -> RecordNumber {
        let rn = RecordNumber {
            epoch: self.epoch,
            sequence_number: self.record_seq,
        };
        self.record_seq += 1;
        rn
    }

    /// One transmission of the flight, records of at most `room` bytes.
    fn transmit(&mut self, now: Instant, room: usize, out: &mut Vec<Record>) {
        self.flight.begin_transmission(now);
        let mut n = 0;
        let mut buf = vec![0u8; room];
        while let Some(p) = self.flight.next_record(&mut buf).unwrap() {
            let rn = self.next_rn();
            assert_eq!(p.epoch, rn.epoch);
            self.flight.record_sent(rn);
            out.push(Record {
                rn,
                kind: Kind::Handshake,
                payload: buf[..p.len].to_vec(),
            });
            n += 1;
        }
        self.max_records_in_a_transmission = self.max_records_in_a_transmission.max(n);
    }

    fn send_ack(&mut self, out: &mut Vec<Record>) {
        let mut buf = [0u8; 512];
        let len = self.acks.write_ack(self.epoch, &mut buf).unwrap();
        let rn = self.next_rn();
        out.push(Record {
            rn,
            kind: Kind::Ack,
            payload: buf[..len].to_vec(),
        });
    }

    fn start_flight(
        &mut self,
        now: Instant,
        bodies: &[Vec<u8>],
        room: usize,
        out: &mut Vec<Record>,
    ) {
        self.flight.clear();
        for (i, b) in bodies.iter().enumerate() {
            let t = [
                HandshakeType::ENCRYPTED_EXTENSIONS,
                HandshakeType::CERTIFICATE,
                HandshakeType::CERTIFICATE_VERIFY,
                HandshakeType::FINISHED,
            ][i % 4];
            let seq = self.send_seq.next().unwrap();
            self.flight
                .push(self.epoch, t, seq, Arc::from(b.as_slice()))
                .unwrap();
        }
        self.transmit(now, room, out);
        self.timer.arm(now);
    }

    /// Handles one received record; returns true when the peer's flight
    /// just completed.
    fn receive(&mut self, now: Instant, rec: &Record, room: usize, out: &mut Vec<Record>) -> bool {
        match rec.kind {
            Kind::Ack => {
                let mut r = Reader::new(&rec.payload);
                let ack = Ack::decode(&mut r).unwrap();
                let o = self
                    .flight
                    .on_ack(now, rec.rn.epoch, ack.record_numbers.iter())
                    .unwrap();
                if let Some(rtt) = o.rtt_sample {
                    self.timer.on_rtt_sample(rtt);
                }
                if o.complete {
                    self.timer.disarm(now);
                    self.done = true;
                } else if o.newly_acked {
                    // RFC 9147 §5.8.1: retransmit the unacknowledged portion
                    self.stats[1] += 1;
                    self.transmit(now, room, out);
                }
                false
            }
            Kind::Forged => {
                for frag in handshake_fragments(&rec.payload) {
                    match self
                        .reassembler
                        .push(&frag.unwrap(), Protection::Unprotected)
                    {
                        Ok(_) => {}
                        Err(e) => assert!(e.is_drop(), "{}: forged {e}", self.name),
                    }
                }
                // never acknowledged
                false
            }
            Kind::Handshake => {
                let mut all_buffered = true;
                let mut any_old = false;
                let mut out_of_order = false;
                for frag in handshake_fragments(&rec.payload) {
                    match self.reassembler.push(&frag.unwrap(), Protection::Protected) {
                        Ok(Push::Buffered {
                            out_of_order: o, ..
                        }) => out_of_order |= o,
                        Ok(Push::Old { .. }) => any_old = true,
                        Ok(_) => unreachable!(),
                        Err(e) => {
                            assert!(e.is_drop(), "{}: {e}", self.name);
                            all_buffered = false;
                        }
                    }
                }
                if any_old && self.got_peer_flight {
                    // the peer retransmitted the flight we already have:
                    // our answer was lost. The final flight's ACK again
                    // (server, FINISHED), or our flight again (client).
                    if self.flight.is_empty() || self.flight.is_fully_acked() {
                        self.acks.record(rec.rn);
                        self.stats[3] += 1;
                        self.send_ack(out);
                    } else if self.timer.on_peer_retransmit(now) {
                        self.stats[2] += 1;
                        self.transmit(now, room, out);
                    }
                    return false;
                }
                // an old message of the flight being received (delivered
                // already, resent with a piece we still need) was
                // processed: the record may be acknowledged (RFC 9147 §7)
                if all_buffered {
                    self.acks.record(rec.rn);
                    let at = if out_of_order {
                        now
                    } else {
                        now + self.timer.ack_delay()
                    };
                    self.acks.schedule(at);
                }
                let before = self.received.len();
                while let Some(m) = self.reassembler.pop() {
                    self.received.push(m.body);
                }
                if before < self.expect && self.received.len() == self.expect {
                    self.got_peer_flight = true;
                    return true;
                }
                false
            }
        }
    }
}

struct Network {
    rng: Rng,
    loss: u64,
    dup: u64,
    forge: u64,
    queue: BTreeMap<(Instant, u64), (usize, Record)>,
    n: u64,
}

impl Network {
    fn send(&mut self, now: Instant, to: usize, recs: Vec<Record>) {
        for r in recs {
            let copies = if self.rng.chance(self.dup) { 2 } else { 1 };
            for _ in 0..copies {
                if self.rng.chance(self.loss) {
                    continue;
                }
                let delay = Duration::from_millis(20 + self.rng.below(80));
                self.n += 1;
                self.queue.insert((now + delay, self.n), (to, r.clone()));
            }
            if self.rng.chance(self.forge) {
                // a forged fragment of one of the next few messages
                let length = self.rng.below(6000) as u32;
                let offset = self.rng.below(u64::from(length) + 1) as u32;
                let data = vec![0x5a; (self.rng.below(200) as u32).min(length - offset) as usize];
                let frag = HandshakeFragment {
                    msg_type: HandshakeType(self.rng.below(25) as u8),
                    length,
                    message_seq: self.rng.below(6) as u16,
                    fragment_offset: offset,
                    fragment: &data,
                };
                let forged = Record {
                    rn: RecordNumber {
                        epoch: 0,
                        sequence_number: self.rng.below(1000),
                    },
                    kind: Kind::Forged,
                    payload: frag.encode_to_vec().unwrap(),
                };
                self.n += 1;
                let at = now + Duration::from_millis(self.rng.below(100));
                self.queue.insert((at, self.n), (to, forged));
            }
        }
    }
}

fn run(seed: u64) -> [usize; 4] {
    let mut rng = Rng::new(seed);
    let server_bodies: Vec<Vec<u8>> = (0..4).map(|i| body(rng.below(5000) as usize, i)).collect();
    let client_bodies: Vec<Vec<u8>> = (0..3)
        .map(|i| body(rng.below(3000) as usize, 10 + i))
        .collect();
    let mut net = Network {
        rng: Rng::new(seed ^ 0xabcdef),
        loss: rng.below(40),
        dup: rng.below(15),
        forge: if seed.is_multiple_of(2) {
            rng.below(30)
        } else {
            0
        },
        queue: BTreeMap::new(),
        n: 0,
    };
    let mut eps = [Endpoint::new("server", 3), Endpoint::new("client", 4)];
    // the test's messages are up to 5000 bytes, whatever their type
    for ep in &mut eps {
        ep.reassembler = Reassembler::new(
            ReassemblyLimits::default()
                .with_default_max_message_len(5000)
                .with_max_message_len(HandshakeType::ENCRYPTED_EXTENSIONS, 5000),
        )
        .unwrap();
    }
    if net.forge > 0 {
        // every message of this exchange is protected
        for ep in &mut eps {
            ep.reassembler.refuse_unprotected();
        }
    }
    let start = Instant::now();
    let mut now = start;
    let mut room = || 13 + net_room(&mut rng);
    let mut out = Vec::new();
    eps[0].start_flight(now, &server_bodies, room(), &mut out);
    let mut to_send = vec![(1usize, std::mem::take(&mut out))];
    let deadline = start + Duration::from_secs(3600);
    loop {
        for (to, recs) in to_send.drain(..) {
            eps[1 - to].datagrams_sent += recs.len();
            net.send(now, to, recs);
        }
        if eps[1].done && eps[0].got_peer_flight && net.queue.is_empty() {
            break;
        }
        // the next event: a datagram, a timer or an ACK deadline
        let mut next = net.queue.keys().next().map(|k| k.0);
        for ep in &eps {
            for t in [ep.timer.deadline(), ep.acks.deadline()]
                .into_iter()
                .flatten()
            {
                next = Some(next.map_or(t, |n: Instant| n.min(t)));
            }
        }
        let Some(t) = next else {
            panic!(
                "seed {seed}: stalled; server {:?} client {:?}",
                eps[0].done, eps[1].done
            );
        };
        assert!(t < deadline, "seed {seed}: no progress in an hour");
        now = now.max(t);
        // deliver everything due
        while let Some((&k, _)) = net.queue.iter().next() {
            if k.0 > now {
                break;
            }
            let (to, rec) = net.queue.remove(&k).unwrap();
            let mut out = Vec::new();
            let r = room();
            let completed = eps[to].receive(now, &rec, r, &mut out);
            if completed {
                let ep = &mut eps[to];
                // the peer's flight acknowledges ours (RFC 9147 §7.2)
                ep.flight.acknowledge_all();
                ep.timer.disarm(now);
                ep.done = true;
                if to == 1 {
                    // the client answers with its final flight
                    ep.acks.clear();
                    ep.start_flight(now, &client_bodies, r, &mut out);
                    ep.done = false;
                } else {
                    // the server ACKs the final flight at once (§7.1)
                    ep.send_ack(&mut out);
                }
            }
            to_send.push((1 - to, out));
        }
        for i in 0..2 {
            let mut out = Vec::new();
            match eps[i].timer.on_timeout(now) {
                TimerAction::Retransmit => {
                    let r = room();
                    eps[i].stats[0] += 1;
                    eps[i].transmit(now, r, &mut out);
                }
                TimerAction::GiveUp => panic!(
                    "seed {seed}: {} gave up; loss {} dup {}; server bodies {:?}; recv {:?}/{:?}; buffered {}/{}; flight {:?}",
                    eps[i].name,
                    net.loss,
                    net.dup,
                    server_bodies.iter().map(Vec::len).collect::<Vec<_>>(),
                    eps[0].received.len(),
                    eps[1].received.len(),
                    eps[0].reassembler.buffered_bytes(),
                    eps[1].reassembler.buffered_bytes(),
                    (0..4)
                        .map(|k| eps[i]
                            .flight
                            .unacked(k)
                            .map(|v| v.iter().map(|r| r.len()).sum::<usize>()))
                        .collect::<Vec<_>>()
                ),
                _ => {}
            }
            if eps[i].acks.is_due(now) {
                if eps[i].got_peer_flight && eps[i].name == "client" {
                    eps[i].acks.cancel(); // our flight answers instead
                } else {
                    eps[i].send_ack(&mut out);
                }
            }
            to_send.push((1 - i, out));
        }
    }
    assert_eq!(eps[1].received, server_bodies, "seed {seed}");
    assert_eq!(eps[0].received, client_bodies, "seed {seed}");
    for ep in &eps {
        assert!(ep.max_records_in_a_transmission <= 10, "seed {seed}");
        // only forged (unprotected) leftovers may remain
        assert!(!ep.reassembler.has_started());
    }
    let mut stats = [0; 4];
    for ep in &eps {
        for (a, b) in stats.iter_mut().zip(ep.stats) {
            *a += b;
        }
    }
    stats
}

fn net_room(rng: &mut Rng) -> usize {
    // path MTU estimates between 100 and 1400 bytes of handshake data
    if rng.chance(50) {
        1200
    } else {
        100 + rng.below(1300) as usize
    }
}

#[test]
fn many_seeds() {
    if let Ok(seed) = std::env::var("SIM_SEED") {
        run(seed.parse().unwrap());
        return;
    }
    let mut total = [0; 4];
    for seed in 0..1000 {
        for (a, b) in total.iter_mut().zip(run(seed)) {
            *a += b;
        }
    }
    // every recovery path was taken
    assert!(total.iter().all(|&n| n > 0), "{total:?}");
}

#[test]
fn lossless_network_needs_no_retransmission() {
    let mut eps = Endpoint::new("server", 0);
    let bodies = vec![body(3000, 1), body(40, 2)];
    let mut out = Vec::new();
    let now = Instant::now();
    eps.start_flight(now, &bodies, 1200, &mut out);
    assert_eq!(out.len(), 3);
    let rns: Vec<_> = out.iter().map(|r| r.rn).collect();
    let o = eps
        .flight
        .on_ack(now + Duration::from_millis(60), 2, rns)
        .unwrap();
    assert!(o.complete);
    assert_eq!(o.rtt_sample, Some(Duration::from_millis(60)));
    eps.timer.on_rtt_sample(o.rtt_sample.unwrap());
    assert_eq!(
        eps.timer.current(),
        Duration::from_millis(100),
        "1.5 x 60 ms, at the 100 ms floor"
    );
}
