//! Seal records with fuzzer-chosen payloads, padding and header forms
//! (with a KeyUpdate in the middle), then deliver them in a fuzzer-chosen
//! order with duplicates: every first delivery opens to exactly what was
//! sealed, every later one is a replay. DTLS 1.3 and DTLS 1.2.
#![no_main]

#[path = "common/record.rs"]
mod fixture;

use dtls13::record::{Discard, RecordError, SealOptions};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&count, rest)) = data.split_first() else {
        return;
    };
    let n = usize::from(count % 64) + 1;
    let (spec, order) = rest.split_at((n * 3).min(rest.len()));
    let v13 = count & 0x80 == 0;
    let mut sealed = Vec::new();
    let mut w13 = fixture::writer13();
    let mut w12 = fixture::writer12();
    for i in 0..n {
        let s = spec.get(i * 3..i * 3 + 3).unwrap_or(&[0, 0, 0]);
        let payload: Vec<u8> = (0..usize::from(s[0]) * 3)
            .map(|j| (j as u8) ^ s[2])
            .collect();
        let ct = fixture::TYPES[usize::from(s[1] & 3)];
        let mut out = vec![0u8; payload.len() + 128];
        let r = if v13 {
            let mut o = SealOptions::default().with_padding(usize::from(s[1] >> 4));
            if s[1] & 4 != 0 {
                o = o.with_short_sequence();
            }
            // the epoch changes halfway when bit 3 of the first spec says so
            let epoch = if spec.first().is_some_and(|b| b & 8 != 0) && i > 0 && i >= n / 2 {
                4
            } else {
                3
            };
            w13.seal(epoch, ct, &payload, &o, &mut out).unwrap()
        } else {
            w12.seal(ct, &payload, &mut out).unwrap()
        };
        sealed.push((out[..r.len].to_vec(), (r.epoch, r.seq), ct, payload));
    }
    let mut r13 = fixture::reader13();
    let mut r12 = fixture::reader12();
    let mut opened = vec![false; n];
    // epoch 3 first (in the fuzzer's order with duplicates, then the rest
    // in order); then the read keys of epoch 4, which the layer takes only
    // once epoch 3 is in use (RFC 9147 §8), and epoch 4 the same way
    for phase in [3u64, 4] {
        if phase == 4 {
            if !v13 || !sealed.iter().any(|s| s.1.0 == 4) {
                break;
            }
            let keys = fixture::read_keys13().swap_remove(1);
            r13.install_read(keys).unwrap();
        }
        let in_phase = |i: &usize| !v13 || sealed[*i].1.0 == phase;
        let deliveries: Vec<usize> = order
            .iter()
            .map(|&b| usize::from(b) % n)
            .chain(0..n)
            .filter(in_phase)
            .collect();
        for i in deliveries {
            let (rec, id, ct, payload) = &sealed[i];
            let mut d = rec.clone();
            let mut cursor = dtls13::record::DatagramCursor::new();
            let r = if v13 {
                r13.open_next(&mut d, &mut cursor)
            } else {
                r12.open_next(&mut d, &mut cursor)
            };
            match r.unwrap() {
                Ok(o) => {
                    assert!(!opened[i], "record {i} accepted twice");
                    opened[i] = true;
                    assert_eq!(((o.epoch, o.seq), o.content_type), (*id, *ct));
                    assert_eq!(&d[o.plaintext], payload.as_slice());
                }
                Err(RecordError::Discarded(Discard::Replay)) => {
                    assert!(opened[i], "record {i} refused as a replay")
                }
                Err(e) => panic!("record {i}: {e:?}"),
            }
        }
    }
    assert!(opened.iter().all(|&o| o));
});
