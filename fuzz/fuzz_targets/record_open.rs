//! Datagrams into the DTLS 1.3 and DTLS 1.2 record layers with fixed keys
//! (docs/DESIGN.md §9.3). Nothing may panic or be fatal, and nothing forged
//! may be accepted: every protected record the layer accepts must be one
//! the sealer made, with the same content type and payload, at most once
//! per input. The check is a table of what the sealer made, not the layer.
//!
//! The first byte picks the version and how the rest is read: as a raw
//! datagram, as operations on the sealer's records (append one, flip a
//! bit, cut the tail), so the fuzzer reaches records that almost
//! authenticate, or (mode 4, DTLS 1.3) as a session: a sequence of
//! datagrams and key events (install the next epoch, retire one, stop
//! accepting unprotected records) against a layer with a small integrity
//! limit and replay window, so that the epoch in use moves, three epochs
//! are held, keys are dropped at the integrity limit and the layer can
//! end. Invariants are checked after every step.
#![no_main]

#[path = "common/record.rs"]
mod fixture;

use std::collections::HashSet;

use dtls13::record::{DatagramCursor, MAX_READ_EPOCHS, Opened, RecordConfig, RecordError};
use fixture::{Known, fixture};
use libfuzzer_sys::fuzz_target;

fn build(ops: &[u8], sealed: &[Vec<u8>]) -> Vec<u8> {
    let mut d = Vec::new();
    for op in ops.chunks(2) {
        let (a, b) = (op[0], op.get(1).copied().unwrap_or(0));
        match a >> 6 {
            0 | 1 => d.extend_from_slice(&sealed[usize::from(a) % sealed.len()]),
            2 if !d.is_empty() => {
                let at = (usize::from(b) << 6 | usize::from(a & 0x3f)) % d.len();
                d[at] ^= 1 << (b & 7);
            }
            3 => {
                let cut = usize::from(b % 32).min(d.len());
                d.truncate(d.len() - cut);
            }
            _ => {}
        }
    }
    d
}

fn check(
    r: Result<Opened, RecordError>,
    d: &[u8],
    original: &[u8],
    known: &Known,
    seen: &mut HashSet<(u64, u64)>,
) {
    match r {
        Ok(o) => {
            assert!(o.record.end <= d.len());
            assert!(o.record.start <= o.plaintext.start && o.plaintext.end <= o.record.end);
            let content = &d[o.plaintext.clone()];
            if o.epoch == 0 {
                // unprotected: anyone may send it; it is passed through
                assert_eq!(content, &original[o.plaintext.clone()]);
            } else {
                let (ct, payload) = known
                    .get(&(o.epoch, o.seq))
                    .unwrap_or_else(|| panic!("accepted a record never sealed: {o:?}"));
                assert_eq!(
                    (o.content_type, content),
                    (*ct, payload.as_slice()),
                    "forged content"
                );
                assert!(seen.insert((o.epoch, o.seq)), "accepted twice: {o:?}");
            }
        }
        Err(e) => assert!(e.is_discard(), "{e:?}"),
    }
}

/// Mode 4: a session of datagrams and key events.
fn session(ops: &[u8]) {
    let f = fixture();
    let config = RecordConfig::default()
        .with_max_failed(3)
        .with_replay_window(32)
        .with_max_records_per_datagram(4);
    let mut layer = fixture::reader13_with(config);
    // the next epoch to install, as an index into read_keys13()
    let mut next_key = 1;
    let mut seen = HashSet::new();
    let mut last_in_use = None;
    let mut fatal: Option<RecordError> = None;
    let mut ops = ops;
    while let Some((&op, rest)) = ops.split_first() {
        ops = rest;
        match op >> 5 {
            // install the next epoch's read keys
            0 => {
                if let Some(k) = fixture::read_keys13().into_iter().nth(next_key) {
                    let waiting = layer.has_waiting_read_epoch();
                    let r = layer.install_read(k);
                    match fatal {
                        Some(e) => assert_eq!(r, Err(e)),
                        None => assert_eq!(r.is_ok(), !waiting, "{r:?}"),
                    }
                    if r.is_ok() {
                        next_key += 1;
                    }
                }
            }
            // retire the oldest epoch (refused unless older than the one in use)
            1 => {
                let first = layer.read_epochs().next();
                if let Some(old) = first {
                    let allowed = layer.read_epoch_in_use().is_some_and(|u| old < u);
                    let r = layer.retire_read(old);
                    if fatal.is_none() {
                        assert_eq!(r.is_ok(), allowed);
                    }
                }
            }
            2 => layer.refuse_unprotected(),
            // a datagram: up to 7 following bytes as build operations
            _ => {
                let take = usize::from(op & 7).min(ops.len());
                let (spec, rest) = ops.split_at(take);
                ops = rest;
                let original = build(spec, &f.sealed13);
                let mut d = original.clone();
                let mut cursor = DatagramCursor::new();
                while let Some(r) = layer.open_next(&mut d, &mut cursor) {
                    if let Some(e) = fatal {
                        assert_eq!(r.as_ref().unwrap_err(), &e, "spent layer");
                        continue;
                    }
                    match r {
                        Err(e) if e.is_fatal() => fatal = Some(e),
                        r => check(r, &d, &original, &f.known13, &mut seen),
                    }
                }
            }
        }
        // invariants
        let held: Vec<u64> = layer.read_epochs().collect();
        assert!(held.len() <= MAX_READ_EPOCHS);
        assert!(held.windows(2).all(|w| w[1] == w[0] + 1), "{held:?}");
        let in_use = layer.read_epoch_in_use();
        assert!(in_use >= last_in_use, "in use went back");
        last_in_use = in_use;
        if let Some(u) = in_use {
            assert!(held.iter().all(|&e| e + 1 >= u), "{held:?} {u}");
        }
        assert!(
            held.iter()
                .filter(|&&e| in_use.is_none_or(|u| e > u))
                .count()
                <= 1
        );
        assert_eq!(layer.fatal_error(), fatal);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode & 4 != 0 {
        session(rest);
        return;
    }
    let f = fixture();
    let v13 = mode & 1 == 0;
    let sealed = if v13 { &f.sealed13 } else { &f.sealed12 };
    let known = if v13 { &f.known13 } else { &f.known12 };
    let original = if mode & 2 == 0 {
        rest.to_vec()
    } else {
        build(rest, sealed)
    };
    let mut d = original.clone();
    let mut seen = HashSet::new();
    let mut cursor = DatagramCursor::new();
    if v13 {
        let mut layer = fixture::reader13();
        while let Some(r) = layer.open_next(&mut d, &mut cursor) {
            check(r, &d, &original, known, &mut seen);
        }
    } else {
        let mut layer = fixture::reader12();
        while let Some(r) = layer.open_next(&mut d, &mut cursor) {
            check(r, &d, &original, known, &mut seen);
        }
    }
    assert!(cursor.offset() <= d.len());
});
