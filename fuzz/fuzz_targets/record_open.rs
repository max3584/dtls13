//! Datagrams into the DTLS 1.3 and DTLS 1.2 record layers with fixed keys
//! (docs/DESIGN.md §9.3). Nothing may panic or be fatal, and nothing forged
//! may be accepted: every protected record the layer accepts must be one
//! the sealer made, with the same content type and payload, at most once
//! per input. The check is a table of what the sealer made, not the layer.
//!
//! The first byte picks the version and how the rest is read: as a raw
//! datagram, or as operations on the sealer's records (append one, flip a
//! bit, cut the tail), so the fuzzer reaches records that almost
//! authenticate.
#![no_main]

#[path = "common/record.rs"]
mod fixture;

use std::collections::HashSet;

use dtls13_record::{DatagramCursor, Opened, RecordError};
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

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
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
