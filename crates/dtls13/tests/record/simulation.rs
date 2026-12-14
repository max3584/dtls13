//! A small deterministic network simulation (the full simulator is
//! `dtls13-sim`, milestone M8): one DTLS 1.3 sender and one receiver, a
//! seeded network that loses, duplicates, delays (so reorders) and
//! sometimes forges datagrams, and KeyUpdates along the way:
//!
//! - the sender sends a KeyUpdate in epoch N, keeps sending in N, and
//!   retransmits the KeyUpdate until it is acknowledged; only then does it
//!   move to N + 1 (RFC 9147 §8);
//! - the receiver installs the read keys of N + 1 when the KeyUpdate
//!   arrives, acknowledges (over a lossy return path), and retires N - 1
//!   some time after N + 1 comes into use (the grace period, RFC 9147
//!   §4.2.1, §8).
//!
//! Checked: no record is accepted twice, every accepted record is one that
//! was sent with exactly that content, every forgery is discarded, and
//! every genuine record that is not lost is accepted (delays stay inside
//! the replay window, the 8-bit reconstruction range and the grace
//! period), with duplicates refused as replays.

mod common;

use std::collections::{BTreeMap, HashMap, HashSet};

use common::*;
use dtls13::codec::ContentType;
use dtls13::keys::TrafficSecret;
use dtls13::record::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// A datagram on the way: its bytes, the records it holds (none for a
/// forgery), and whether it is a very late copy.
type InFlight = (Vec<u8>, Vec<(u64, u64)>, bool);

const KEY_UPDATE: u8 = 24;
const MAX_DELAY: u64 = 40;
const GRACE: u64 = 120;
const RETRANSMIT: u64 = 25;

struct Stats {
    too_late: usize,
    retired: usize,
    sent: usize,
    accepted: usize,
    replays: usize,
    forged: usize,
    epochs: u64,
}

fn run(code: u16, seed: u64, records: usize, key_update_every: usize) -> Stats {
    let suite = suite13(code);
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut tx_secret: TrafficSecret = client_secret(suite, 11, true);
    let mut rx_secret: TrafficSecret = client_secret(suite, 11, true);
    let mut tx = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    let mut rx = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    tx.install_write(tx_secret.write_keys().unwrap()).unwrap();
    rx.install_read(rx_secret.read_keys().unwrap()).unwrap();
    let _ = (rx_secret.write_keys(), tx_secret.read_keys());

    // (epoch, seq) -> (content type, payload), as sent
    let mut sent: HashMap<(u64, u64), (ContentType, Vec<u8>)> = HashMap::new();
    // genuine records that reached the receiver at least once
    let mut delivered: HashSet<(u64, u64)> = HashSet::new();
    let mut accepted: HashSet<(u64, u64)> = HashSet::new();
    // in flight: arrival time -> datagrams, which records they hold, and
    // whether the copy is very late (past the grace period)
    let mut net: BTreeMap<u64, Vec<InFlight>> = BTreeMap::new();
    let mut acks: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut pending_update: Option<(u64, u64)> = None; // (epoch, last sent)
    let mut retire_at: Option<(u64, u64)> = None; // (time, epoch)
    let (mut replays, mut forged, mut n_sent, mut too_late, mut retired) = (0, 0, 0, 0, 0);
    let mut since_update = 0;
    let mut t = 0u64;

    while n_sent < records || !net.is_empty() {
        t += 1;
        // ---- sender ----
        if n_sent < records {
            let epoch = tx.current_write_epoch().unwrap();
            let mut datagram = Vec::new();
            let mut ids = Vec::new();
            let mut parts: Vec<(ContentType, Vec<u8>)> = Vec::new();
            since_update += 1;
            if pending_update.is_none() && since_update >= key_update_every {
                pending_update = Some((epoch, 0));
                since_update = 0;
            }
            if let Some((e, last)) = pending_update
                && (last == 0 || t - last >= RETRANSMIT)
            {
                parts.push((ContentType::HANDSHAKE, vec![KEY_UPDATE, e as u8]));
                pending_update = Some((e, t));
            }
            for _ in 0..1 + rng.below(2) {
                let payload: Vec<u8> = (0..rng.below(60)).map(|_| rng.next() as u8).collect();
                parts.push((ContentType::APPLICATION_DATA, payload));
            }
            let last = parts.len() - 1;
            for (i, (ct, payload)) in parts.into_iter().enumerate() {
                let mut opts = SealOptions::default().with_padding(rng.below(4) as usize);
                if rng.chance(50) {
                    opts = opts.with_short_sequence();
                }
                if i == last && rng.chance(30) {
                    opts = opts.without_length();
                }
                let mut out = vec![0u8; payload.len() + 64];
                let s = tx.seal(epoch, ct, &payload, &opts, &mut out).unwrap();
                datagram.extend_from_slice(&out[..s.len]);
                ids.push((s.epoch, s.seq));
                sent.insert((s.epoch, s.seq), (ct, payload));
                if ct == ContentType::APPLICATION_DATA {
                    n_sent += 1;
                }
            }
            if !rng.chance(10) {
                let copies = if rng.chance(10) { 2 } else { 1 };
                for _ in 0..copies {
                    let at = t + 1 + rng.below(MAX_DELAY);
                    net.entry(at)
                        .or_default()
                        .push((datagram.clone(), ids.clone(), false));
                }
            }
            // a copy that arrives long after its epoch was retired
            if rng.chance(2) {
                let at = t + 4 * GRACE + rng.below(GRACE);
                net.entry(at)
                    .or_default()
                    .push((datagram.clone(), ids.clone(), true));
            }
            // forgeries: a tampered copy, or random bytes
            if rng.chance(5) {
                let mut f = datagram.clone();
                let at = rng.below(f.len() as u64) as usize;
                f[at] ^= 1 + rng.below(255) as u8;
                net.entry(t + rng.below(MAX_DELAY) + 1)
                    .or_default()
                    .push((f, vec![], false));
            }
            if rng.chance(3) {
                let f: Vec<u8> = (0..rng.below(120)).map(|_| rng.next() as u8).collect();
                net.entry(t + 1).or_default().push((f, vec![], false));
            }
        }
        // ---- receiver ----
        if let Some(mut due) = net.remove(&t) {
            for (mut datagram, ids, late) in due.drain(..) {
                let genuine = !ids.is_empty();
                if !late {
                    for id in &ids {
                        delivered.insert(*id);
                    }
                }
                let mut cursor = DatagramCursor::new();
                while let Some(r) = rx.open_next(&mut datagram, &mut cursor) {
                    match r {
                        Ok(o) => {
                            let id = (o.epoch, o.seq);
                            let (ct, payload) = sent.get(&id).unwrap_or_else(|| {
                                panic!("seed {seed}: accepted a record never sent: {id:?}")
                            });
                            assert_eq!(
                                (*ct, &datagram[o.plaintext.clone()]),
                                (o.content_type, payload.as_slice()),
                                "seed {seed}: content of {id:?}"
                            );
                            assert!(accepted.insert(id), "seed {seed}: {id:?} accepted twice");
                            if o.content_type == ContentType::HANDSHAKE {
                                // a KeyUpdate in epoch e: install e + 1 once
                                let newest = rx.read_epochs().last().unwrap();
                                if newest == o.epoch {
                                    rx_secret = rx_secret.into_next().unwrap();
                                    rx.install_read(rx_secret.read_keys().unwrap()).unwrap();
                                }
                                if !rng.chance(20) {
                                    acks.entry(t + 1 + rng.below(MAX_DELAY))
                                        .or_default()
                                        .push(o.epoch);
                                }
                            }
                        }
                        Err(RecordError::Discarded(Discard::Replay)) if genuine => replays += 1,
                        // RFC 9147 §4.2.1: records of retired epochs are
                        // discarded; four epochs on, their two epoch bits
                        // name a newer epoch, whose keys refuse them
                        Err(RecordError::Discarded(
                            Discard::UnknownEpoch | Discard::AuthFailed,
                        )) if late => too_late += 1,
                        Err(e) if !genuine => {
                            assert!(e.is_discard(), "seed {seed}: forgery gave {e:?}");
                            forged += 1;
                        }
                        Err(e) => panic!("seed {seed} t {t}: a genuine record was refused: {e:?}"),
                    }
                }
                let in_use = rx.read_epoch_in_use();
                if let Some(u) = in_use
                    && retire_at.is_none_or(|(_, e)| e < u - 1)
                    && rx.read_epochs().next().is_some_and(|first| first < u)
                {
                    retire_at = Some((t + GRACE, u - 1));
                }
                assert!(rx.read_epochs().count() <= MAX_READ_EPOCHS);
            }
        }
        if let Some((when, epoch)) = retire_at
            && when <= t
        {
            if rx.retire_read(epoch).is_ok() {
                retired += 1;
            }
            retire_at = None;
        }
        // ---- acknowledgements ----
        if let Some(due) = acks.remove(&t) {
            for epoch in due {
                if pending_update.is_some_and(|(e, _)| e == epoch) {
                    tx_secret = tx_secret.into_next().unwrap();
                    tx.install_write(tx_secret.write_keys().unwrap()).unwrap();
                    pending_update = None;
                }
            }
        }
    }
    // every genuine record that arrived was accepted, exactly once
    let missing: Vec<_> = delivered.difference(&accepted).collect();
    assert!(
        missing.is_empty(),
        "seed {seed}: delivered but not accepted: {missing:?}"
    );
    Stats {
        too_late,
        retired,
        sent: sent.len(),
        accepted: accepted.len(),
        replays,
        forged,
        epochs: tx.current_write_epoch().unwrap(),
    }
}

#[test]
fn loss_reorder_duplication_and_key_updates() {
    let mut total = 0;
    for code in SUITES13 {
        for seed in 1..=4 {
            let s = run(code, seed, 1500, 200);
            assert!(
                s.epochs >= 6,
                "seed {seed}: only reached epoch {}",
                s.epochs
            );
            assert!(
                s.accepted * 100 >= s.sent * 80,
                "seed {seed}: {} of {}",
                s.accepted,
                s.sent
            );
            assert!(
                s.replays > 0 && s.forged > 0,
                "seed {seed}: the network did nothing"
            );
            assert!(
                s.retired >= 3 && s.too_late > 0,
                "seed {seed}: {} retired, {} too late",
                s.retired,
                s.too_late
            );
            total += s.sent;
            eprintln!(
                "suite {code:#06x} seed {seed}: {} records sent, {} accepted, {} replays refused, {} forgeries discarded, {} too late, epoch {} ({} retired)",
                s.sent, s.accepted, s.replays, s.forged, s.too_late, s.epochs, s.retired
            );
        }
    }
    assert!(total > 10_000);
}
