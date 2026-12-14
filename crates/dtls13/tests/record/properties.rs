//! Property tests: the replay window against a set-based model, sequence
//! number and epoch reconstruction against brute-force oracles written
//! here from the RFC text, and the record layer under duplicates,
//! reordering and forgeries.

mod common;

use std::collections::{BTreeSet, HashMap, HashSet};

use common::*;
use dtls13::codec::ContentType;
use dtls13::record::*;
use proptest::prelude::*;

// ---- replay window ----

/// The window as RFC 9147 §4.5.1 describes it, with a set: the right edge
/// is the highest accepted number; left of `right - size + 1` is too old.
#[derive(Default)]
struct Model {
    seen: BTreeSet<u64>,
}

impl Model {
    fn check(&self, size: u64, seq: u64) -> ReplayCheck {
        match self.seen.last() {
            None => ReplayCheck::New,
            Some(&right) if seq > right => ReplayCheck::New,
            Some(&right) if right - seq >= size => ReplayCheck::TooOld,
            Some(_) if self.seen.contains(&seq) => ReplayCheck::Duplicate,
            Some(_) => ReplayCheck::New,
        }
    }
}

/// Sequence numbers that move in small steps, jump far ahead, go back, and
/// sit near the top of the space.
fn seq_ops() -> impl Strategy<Value = (u64, Vec<(bool, i64)>)> {
    (
        prop_oneof![Just(0u64), Just(u64::MAX - 5000), 0u64..1 << 50],
        prop::collection::vec(
            (
                any::<bool>(),
                prop_oneof![
                    8 => -40i64..40,
                    2 => -2000i64..2000,
                    1 => Just(100_000i64),
                    1 => Just(-100_000i64),
                ],
            ),
            1..300,
        ),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Every answer and every state equals the model's; nothing is accepted
    /// twice; the right edge never moves left.
    #[test]
    fn window_matches_the_model(size in prop_oneof![Just(32usize), Just(64), Just(128), Just(1024), 32usize..1025], (start, ops) in seq_ops()) {
        let mut w = ReplayWindow::new(size).unwrap();
        let mut m = Model::default();
        let mut accepted = HashSet::new();
        let mut cur = start;
        let mut last_right = None;
        for (accept, step) in ops {
            cur = cur.saturating_add_signed(step);
            let want = m.check(size as u64, cur);
            prop_assert_eq!(w.check(cur), want);
            if accept {
                prop_assert_eq!(w.accept(cur), want);
                if want == ReplayCheck::New {
                    m.seen.insert(cur);
                    prop_assert!(accepted.insert(cur), "accepted twice: {}", cur);
                }
            }
            prop_assert_eq!(w.highest(), m.seen.last().copied());
            prop_assert!(w.highest() >= last_right);
            last_right = w.highest();
            prop_assert_eq!(w.next_expected(), m.seen.last().map_or(0, |r| r.saturating_add(1)));
        }
    }

    /// Arrival order inside the window does not matter: two orders of the
    /// same numbers give the same window.
    #[test]
    fn window_is_order_independent(base in prop_oneof![Just(0u64), any::<u64>().prop_map(|b| b.min(u64::MAX - 200))], offs in prop::collection::vec(0u64..128, 1..100), seed in any::<u64>()) {
        let seqs: Vec<u64> = offs.iter().map(|o| base + o).collect();
        let mut shuffled = seqs.clone();
        let mut s = seed | 1;
        for i in (1..shuffled.len()).rev() {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            shuffled.swap(i, (s % (i as u64 + 1)) as usize);
        }
        let mut a = ReplayWindow::new(128).unwrap();
        let mut b = ReplayWindow::new(128).unwrap();
        for &q in &seqs { a.accept(q); }
        for &q in &shuffled { b.accept(q); }
        prop_assert_eq!(a.highest(), b.highest());
        for q in base.saturating_sub(10)..=base.saturating_add(140) {
            prop_assert_eq!(a.check(q), b.check(q), "{}", q);
        }
    }
}

// ---- sequence number and epoch reconstruction ----

/// RFC 9147 §4.2.2 by brute force: every value with the right low bits
/// within one wire range of `expected`, the closest one, the larger on a
/// tie. Independent of the crate's arithmetic.
fn oracle_seq(expected: u64, wire: u16, sixteen: bool) -> u64 {
    let range: i128 = if sixteen { 1 << 16 } else { 1 << 8 };
    let low = i128::from(wire) & (range - 1);
    let e = i128::from(expected);
    let mut best: Option<i128> = None;
    let mut v = e - range;
    while v <= e + range {
        if (0..=i128::from(u64::MAX)).contains(&v) && v.rem_euclid(range) == low {
            best = match best {
                None => Some(v),
                Some(b) => {
                    let (dv, db) = ((v - e).abs(), (b - e).abs());
                    Some(if dv < db || (dv == db && v > b) { v } else { b })
                }
            };
        }
        v += 1;
    }
    best.unwrap() as u64
}

fn expected_values() -> impl Strategy<Value = u64> {
    prop_oneof![
        0u64..600,
        // around the wrap points of the 8- and 16-bit fields
        (0u64..8, 0u64..64).prop_map(|(k, d)| (k << 8) + 256 - 32 + d),
        (0u64..8, 0u64..512).prop_map(|(k, d)| (k << 16) + 65536 - 256 + d),
        // the top of the space
        (0u64..70000).prop_map(|d| u64::MAX - d),
        any::<u64>(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(384))]

    #[test]
    fn seq_reconstruction_matches_the_oracle(expected in expected_values(), wire in any::<u16>(), sixteen in any::<bool>()) {
        let wire = if sixteen { wire } else { wire & 0xff };
        prop_assert_eq!(reconstruct_seq(expected, wire, SeqLen::from_s_bit(sixteen)), oracle_seq(expected, wire, sixteen));
    }

    /// Any true sequence number less than half the wire range from the
    /// expected one is recovered exactly, across wraps of the field.
    #[test]
    fn seq_reconstruction_is_exact_within_half_the_range(expected in expected_values(), delta in -32767i64..32768, sixteen in any::<bool>()) {
        let half: i64 = if sixteen { 1 << 15 } else { 1 << 7 };
        let delta = delta % half;
        let Some(truth) = expected.checked_add_signed(delta) else { return Ok(()) };
        let mask = if sixteen { 0xffff } else { 0xff };
        prop_assert_eq!(reconstruct_seq(expected, (truth & mask) as u16, SeqLen::from_s_bit(sixteen)), truth);
    }

    /// Any set of held epochs, in any order, with gaps and repeated low
    /// bits: the result is what RFC 9147 §4.2.2 says, computed here by
    /// sorting candidates rather than by the crate's filters.
    #[test]
    fn epoch_reconstruction_any_set(
        base in prop_oneof![0u64..20, any::<u64>().prop_map(|b| b.saturating_sub(64))],
        offsets in prop::collection::vec(0u64..24, 0..8),
        cur in 0u64..24,
        bits in 0u8..4,
        seed in any::<u64>(),
    ) {
        let mut held: Vec<u64> = offsets.iter().filter_map(|o| base.checked_add(*o)).collect();
        // any order
        let n = held.len();
        if n > 1 {
            held.rotate_left((seed % n as u64) as usize);
            if seed & 1 == 1 { held.reverse(); }
        }
        let current = base.saturating_add(cur);
        let want = oracle_epoch(&held, current, bits);
        prop_assert_eq!(reconstruct_epoch(&held, current, bits), want);
    }

    /// With up to three consecutive epochs held (what the layer keeps), the
    /// two epoch bits always name the one held epoch with those bits.
    #[test]
    fn epoch_reconstruction(first in prop_oneof![0u64..10, any::<u64>()], n in 1usize..=3, cur in 0usize..3, bits in 0u8..4) {
        let held: Vec<u64> = (0..n as u64).filter_map(|i| first.checked_add(i)).collect();
        let current = held[cur.min(held.len() - 1)];
        let want = held.iter().copied().find(|e| e & 3 == u64::from(bits));
        prop_assert_eq!(reconstruct_epoch(&held, current, bits), want);
    }
}

/// RFC 9147 §4.2.2 as a ranking: the current epoch if held and matching;
/// else the matching past epochs, newest first; else the matching newer
/// ones, oldest first.
fn oracle_epoch(held: &[u64], current: u64, bits: u8) -> Option<u64> {
    let mut m: Vec<u64> = held
        .iter()
        .copied()
        .filter(|e| e % 4 == u64::from(bits))
        .collect();
    m.sort_by_key(|&e| {
        if e == current {
            (0, 0)
        } else if e < current {
            (1, current - e)
        } else {
            (2, e - current)
        }
    });
    m.first().copied()
}

// ---- the record layer ----

/// A delivery order with duplicates: indices into the sealed records.
fn delivery(n: usize) -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(0..n, 0..n * 3).prop_flat_map(move |extra| {
        let mut all: Vec<usize> = (0..n).collect();
        all.extend(extra);
        Just(all).prop_shuffle()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Any permutation with duplicates: each record is accepted at most
    /// once, with its own content; all are accepted when they fit in the
    /// window, whatever the order (RFC 9147 §4.5.1).
    #[test]
    fn duplicates_and_reordering_dtls13(code in prop::sample::select(SUITES13.to_vec()), order in delivery(48), short in any::<bool>()) {
        let mut link = Link13::new(code);
        let opts = if short { SealOptions::default().with_short_sequence() } else { SealOptions::default() };
        let recs: Vec<Vec<u8>> = (0..48u8).map(|i| link.seal(ContentType::APPLICATION_DATA, &[i; 3], &opts)).collect();
        let mut got = HashMap::new();
        for &i in &order {
            match open13_one(&mut link.rx, &recs[i]) {
                Ok((o, pt)) => {
                    prop_assert_eq!(pt, vec![i as u8; 3]);
                    prop_assert_eq!(o.seq, i as u64);
                    prop_assert!(got.insert(i, ()).is_none(), "{} accepted twice", i);
                }
                Err(e) => {
                    // only the window can refuse an authentic record here;
                    // with 8 bits, a record more than 128 behind the
                    // highest is reconstructed wrongly and fails
                    prop_assert!(e == RecordError::Discarded(Discard::Replay) || (short && e == RecordError::Discarded(Discard::AuthFailed)), "{:?}", e);
                }
            }
        }
        // 48 records < the 128-record window: every one gets in
        prop_assert_eq!(got.len(), 48);
    }

    #[test]
    fn duplicates_and_reordering_dtls12(code in prop::sample::select(SUITES12.to_vec()), order in delivery(48)) {
        let (mut c, mut s) = pair12(code, RecordConfig::default(), RecordConfig::default());
        let recs: Vec<Vec<u8>> = (0..48u8).map(|i| seal12(&mut c, ContentType::APPLICATION_DATA, &[i; 3])).collect();
        let mut got = HashSet::new();
        for &i in &order {
            match open12_one(&mut s, &recs[i]) {
                Ok((o, pt)) => {
                    prop_assert_eq!(pt, vec![i as u8; 3]);
                    prop_assert_eq!(o.seq, i as u64);
                    prop_assert!(got.insert(i));
                }
                Err(e) => prop_assert_eq!(e, RecordError::Discarded(Discard::Replay)),
            }
        }
        prop_assert_eq!(got.len(), 48);
    }

    /// Unauthenticated records never move the window: interleaving forged
    /// records (tampered genuine ones and random bytes) changes nothing
    /// about which genuine records are accepted (RFC 9147 §4.5.1).
    #[test]
    fn forgeries_do_not_move_the_window(order in delivery(40), forgeries in prop::collection::vec((0usize..40, 0usize..64, 1u8..=255, any::<bool>(), prop::collection::vec(any::<u8>(), 0..80)), 1..60), window in prop_oneof![Just(32usize), Just(128)]) {
        let suite = suite13(0x1301);
        let config = RecordConfig::default().with_replay_window(window);
        let mut a = Link13::with_secret(suite, client_secret(suite, 4, true), RecordConfig::default(), config.clone());
        let mut b = Link13::with_secret(suite, client_secret(suite, 4, true), RecordConfig::default(), config);
        // 40 records; a sends far-ahead sequence numbers too, so forgeries
        // could claim a high number
        let recs: Vec<Vec<u8>> = (0..40u8).map(|i| {
            if i == 20 { a.tx.advance_write_seq(3, 5000).unwrap(); }
            a.seal(ContentType::APPLICATION_DATA, &[i], &SealOptions::default())
        }).collect();
        let mut clean = Vec::new();
        for &i in &order {
            clean.push(open13_one(&mut a.rx, &recs[i]).map(|(o, _)| o.seq));
        }
        let mut fi = forgeries.into_iter().cycle();
        let mut dirty = Vec::new();
        for &i in &order {
            let (r, at, x, random, bytes) = fi.next().unwrap();
            let forged = if random {
                let mut f = vec![0x2f, 0x13, 0x88, 0, bytes.len() as u8];
                f.extend(&bytes);
                f
            } else {
                let mut f = recs[r].clone();
                let at = at % f.len();
                f[at] ^= x;
                f
            };
            for res in open13(&mut b.rx, &forged) {
                prop_assert!(res.as_ref().is_err_and(RecordError::is_discard), "{:?}", res);
            }
            dirty.push(open13_one(&mut b.rx, &recs[i]).map(|(o, _)| o.seq));
        }
        prop_assert_eq!(clean, dirty);
    }

    /// Round trip of any payload, padding and header form, per suite.
    #[test]
    fn roundtrip(code in prop::sample::select(SUITES13.to_vec()), payload in prop::collection::vec(any::<u8>(), 0..300), padding in 0usize..64, short in any::<bool>(), no_len in any::<bool>(), ct in 1u8..=255) {
        let mut link = Link13::new(code);
        let mut o = SealOptions::default().with_padding(padding);
        if short { o = o.with_short_sequence(); }
        if no_len { o = o.without_length(); }
        let rec = link.seal(ContentType(ct), &payload, &o);
        let (opened, pt) = open13_one(&mut link.rx, &rec).unwrap();
        prop_assert_eq!(pt, payload);
        prop_assert_eq!(opened.content_type, ContentType(ct));
        prop_assert_eq!(opened.padding, padding);
    }
}
