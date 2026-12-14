//! A sequence of fragments into a `Reassembler` with small limits
//! (docs/DESIGN.md §9.3). The memory bounds hold after every step.
//!
//! Honest mode (first byte even): the fragments are pieces of a few known
//! messages, in any order, duplicated and overlapping; no error may be
//! fatal, and every message that comes out is the original, in order.
//! Forged unprotected fragments are mixed in (for messages already started
//! in protected records, or past the genuine ones): they are never fatal
//! and never change what comes out. Raw mode: arbitrary fragments,
//! protected or not; the bounds are checked, and that an unprotected
//! fragment is never fatal.
#![no_main]

use dtls13::codec::{HandshakeFragment, HandshakeType};
use dtls13::fragment::{Protection, Push, Reassembler, ReassemblyLimits};
use libfuzzer_sys::fuzz_target;

const MAX_BUFFERED: usize = 4096;
const MAX_LEN: usize = 2048;
const MAX_AHEAD: usize = 1024;
const AHEAD: u16 = 3;

fn limits() -> ReassemblyLimits {
    let mut l = ReassemblyLimits::default()
        .with_default_max_message_len(MAX_LEN)
        .with_max_buffered_bytes(MAX_BUFFERED)
        .with_max_ahead_bytes(MAX_AHEAD)
        .with_max_messages_ahead(AHEAD);
    for t in [1, 2, 8, 11, 13, 4] {
        l = l.with_max_message_len(HandshakeType(t), MAX_LEN);
    }
    l
}

fn check(r: &Reassembler) {
    assert!(r.buffered_bytes() <= MAX_BUFFERED);
    assert!(r.ahead_bytes() <= MAX_AHEAD);
    assert!(r.messages() <= usize::from(AHEAD) + 1);
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let start = u16::from(mode >> 4);
    let mut r = Reassembler::starting_at(limits(), start).unwrap();
    if mode & 1 == 0 {
        honest(&mut r, start, rest);
    } else {
        raw(&mut r, rest);
    }
});

fn honest(r: &mut Reassembler, start: u16, data: &[u8]) {
    // four messages with lengths from the first bytes
    let Some((lens, ops)) = data.split_at_checked(4) else {
        return;
    };
    let msgs: Vec<Vec<u8>> = lens
        .iter()
        .enumerate()
        .map(|(i, &l)| {
            (0..usize::from(l) * 7)
                .map(|j| (j as u8).wrapping_mul(13) ^ i as u8)
                .collect()
        })
        .collect();
    let mut next = 0usize;
    let mut started = [false; 4];
    for op in ops.chunks(5) {
        let [m, a0, a1, b0, b1] = [0, 1, 2, 3, 4].map(|i| *op.get(i).unwrap_or(&0));
        if m & 0x80 != 0 {
            // a forged unprotected fragment, for a message already started
            // in protected records or one past the genuine ones
            let k = usize::from(m % 8);
            if k < 4 && !started[k] {
                continue;
            }
            let data = [b1; 40];
            let f = HandshakeFragment {
                msg_type: HandshakeType(a0 % 16),
                length: u32::from(a1) * 9,
                message_seq: start + k as u16,
                fragment_offset: u32::from(b0),
                fragment: &data[..usize::from(b1 % 40)],
            };
            if let Err(e) = r.push(&f, Protection::Unprotected) {
                assert!(e.is_drop(), "{e}");
            }
            check(r);
            continue;
        }
        let i = usize::from(m % 4);
        let body = &msgs[i];
        let a = usize::from(u16::from_be_bytes([a0, a1])) % (body.len() + 1);
        let b = a + usize::from(u16::from_be_bytes([b0, b1])) % (body.len() - a + 1);
        let f = HandshakeFragment {
            msg_type: HandshakeType::CERTIFICATE,
            length: body.len() as u32,
            message_seq: start + i as u16,
            fragment_offset: a as u32,
            fragment: &body[a..b],
        };
        match r.push(&f, Protection::Protected) {
            Ok(Push::Buffered { .. }) => {
                assert!(i >= next);
                // a protected slot exists now (an empty fragment of a
                // non-empty message creates none)
                started[i] |= b > a || body.is_empty();
            }
            Ok(Push::Old { .. }) => assert!(i < next),
            Ok(_) => {}
            Err(e) => assert!(e.is_drop(), "{e}"),
        }
        check(r);
        while let Some(msg) = r.pop() {
            if next >= 4 {
                break; // forged messages past the genuine ones
            }
            assert_eq!(usize::from(msg.message_seq - start), next);
            assert_eq!(msg.body, msgs[next]);
            next += 1;
        }
    }
}

fn raw(r: &mut Reassembler, data: &[u8]) {
    let mut rest = data;
    while rest.len() >= 8 {
        let (h, tail) = rest.split_at(8);
        let len = usize::from(h[7] % 64);
        let (frag, tail) = tail.split_at(len.min(tail.len()));
        rest = tail;
        let f = HandshakeFragment {
            msg_type: HandshakeType(h[0] % 8),
            length: u32::from(u16::from_be_bytes([h[1], h[2]])) * 4,
            message_seq: u16::from(h[3] % 8) + u16::from(h[6] % 2) * 1000,
            fragment_offset: u32::from(u16::from_be_bytes([h[4], h[5]])),
            fragment: frag,
        };
        let protection = if h[0] & 0x80 == 0 {
            Protection::Protected
        } else {
            Protection::Unprotected
        };
        let before = (r.buffered_bytes(), r.messages());
        match r.push(&f, protection) {
            Ok(_) => {}
            Err(e) => {
                // an unprotected fragment is never fatal
                assert!(protection == Protection::Protected || e.is_drop(), "{e}");
                // a refused fragment changes nothing
                assert_eq!((r.buffered_bytes(), r.messages()), before);
            }
        }
        check(r);
        while let Some(m) = r.pop() {
            assert!(m.body.len() <= MAX_LEN);
        }
    }
}
