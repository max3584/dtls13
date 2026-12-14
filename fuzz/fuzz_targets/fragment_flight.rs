//! Operations on a `Flight` (pushes, transmissions with fuzzer-chosen
//! record sizes, ACKs of fuzzer-chosen records, implicit ACKs), checked
//! against a model of which bytes the peer acknowledged (RFC 9147 §7.2):
//! acknowledged bytes are never sent again, every payload carries the
//! message's own bytes, a transmission has at most the configured number
//! of records, and the flight's view of what is unacknowledged matches
//! the model.
#![no_main]

use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use dtls13::codec::{ContentType, HandshakeType, RecordNumber, handshake_fragments};
use dtls13::fragment::{Flight, FlightConfig};
use libfuzzer_sys::fuzz_target;

const CAP: usize = 3;
const TRACKED: usize = 12;

struct Model {
    /// Per entry: the body (None for a ChangeCipherSpec) and the acked units.
    entries: Vec<(Option<Vec<u8>>, BTreeSet<usize>)>,
    /// What `Flight` remembers, oldest record first: (record, entry, start,
    /// end); usize::MAX for
    /// a ChangeCipherSpec, which the model does not follow.
    sent: VecDeque<(RecordNumber, usize, usize, usize)>,
    /// Record numbers sent, for choosing what to acknowledge.
    rns: Vec<RecordNumber>,
}

fn units(body: &[u8], start: usize, end: usize) -> std::ops::Range<usize> {
    if body.is_empty() { 0..1 } else { start..end }
}

fuzz_target!(|data: &[u8]| {
    let mut cfg = FlightConfig::default();
    cfg.max_records_per_transmission = CAP;
    cfg.max_tracked_fragments = TRACKED;
    cfg.max_messages = 8;
    let mut f = Flight::new(cfg).unwrap();
    let mut m = Model {
        entries: Vec::new(),
        sent: VecDeque::new(),
        rns: Vec::new(),
    };
    let now = Instant::now();
    let mut seq = 0u64;
    let mut in_transmission = 0usize;
    // fragments of the last payload, not yet given a record number
    let mut last: Vec<(usize, usize, usize)> = Vec::new();
    for op in data.chunks(3) {
        let [k, a, b] = [0, 1, 2].map(|i| *op.get(i).unwrap_or(&0));
        match k % 8 {
            0 => {
                let len = usize::from(a) + usize::from(b % 8);
                let body: Vec<u8> = (0..len).map(|i| (i as u8) ^ b).collect();
                let n = m.entries.len() as u16;
                if f.push(
                    u64::from(b >> 3) % 3,
                    HandshakeType::CERTIFICATE,
                    n,
                    Arc::from(body.as_slice()),
                )
                .is_ok()
                {
                    m.entries.push((Some(body), BTreeSet::new()));
                }
            }
            1 => {
                if f.push_change_cipher_spec(u64::from(b % 3)).is_ok() {
                    m.entries.push((None, BTreeSet::new()));
                }
            }
            2 => {
                f.begin_transmission(now);
                in_transmission = 0;
                last.clear();
            }
            3 => {
                let mut buf = vec![0u8; 12 + usize::from(a)];
                last.clear();
                match f.next_record(&mut buf) {
                    Ok(Some(p)) => {
                        in_transmission += 1;
                        assert!(in_transmission <= CAP);
                        assert!(p.len <= buf.len());
                        let payload = &buf[..p.len];
                        if p.content_type == ContentType::CHANGE_CIPHER_SPEC {
                            assert_eq!(payload, [1]);
                            last.push((usize::MAX, 0, 1));
                        } else {
                            assert_eq!(p.content_type, ContentType::HANDSHAKE);
                            for frag in handshake_fragments(payload) {
                                let frag = frag.unwrap();
                                let i = usize::from(frag.message_seq);
                                let (Some(body), acked) = &m.entries[i] else {
                                    panic!("a handshake fragment for a ChangeCipherSpec entry");
                                };
                                let o = frag.fragment_offset as usize;
                                let e = o + frag.fragment.len();
                                assert_eq!(frag.length as usize, body.len());
                                assert_eq!(frag.fragment, &body[o..e]);
                                for u in units(body, o, e) {
                                    assert!(
                                        !acked.contains(&u),
                                        "acknowledged unit {u} of {i} sent again"
                                    );
                                }
                                last.push((i, o, e));
                            }
                        }
                        if b & 1 == 0 {
                            let rn = RecordNumber {
                                epoch: p.epoch,
                                sequence_number: seq,
                            };
                            seq += 1;
                            f.record_sent(rn);
                            for &(i, o, e) in &last {
                                m.sent.push_back((rn, i, o, e));
                            }
                            // forgotten whole records, oldest first, past the limit
                            while m.sent.len() > TRACKED {
                                let Some(&(old, ..)) = m.sent.front() else {
                                    break;
                                };
                                while m.sent.front().is_some_and(|s| s.0 == old) {
                                    m.sent.pop_front();
                                }
                            }
                            m.rns.push(rn);
                            last.clear();
                        }
                    }
                    Ok(None) => {}
                    Err(_) => assert!(buf.len() < 13),
                }
            }
            4 | 7 => {
                let mut chosen: Vec<RecordNumber> = m
                    .rns
                    .iter()
                    .rev()
                    .take(8)
                    .enumerate()
                    .filter(|(j, _)| a >> j & 1 == 1)
                    .map(|(_, rn)| *rn)
                    .collect();
                if k % 8 == 7 {
                    chosen.push(RecordNumber {
                        epoch: u64::from(b % 4),
                        sequence_number: u64::from(a) + 10_000,
                    });
                }
                let ack_epoch = u64::from(b % 4);
                match f.on_ack(now, ack_epoch, chosen.clone()) {
                    Ok(_) => {
                        for rn in &chosen {
                            for &(r, i, o, e) in &m.sent {
                                if r == *rn && i != usize::MAX {
                                    let (Some(body), acked) = &mut m.entries[i] else {
                                        unreachable!()
                                    };
                                    acked.extend(units(body, o, e));
                                }
                            }
                        }
                    }
                    Err(_) => assert!(chosen.iter().any(|rn| rn.epoch > ack_epoch)),
                }
            }
            5 => {
                f.acknowledge_all();
                for (body, acked) in &mut m.entries {
                    let n = body.as_ref().map_or(1, |b| b.len().max(1));
                    acked.extend(0..n);
                }
            }
            _ => {
                if a == 0 {
                    f.clear();
                    m.entries.clear();
                    m.sent.clear();
                    m.rns.clear();
                    last.clear();
                }
            }
        }
        // the flight's view matches the model
        let mut all = true;
        for (i, (body, acked)) in m.entries.iter().enumerate() {
            let unacked = f.unacked(i).unwrap();
            let unacked: BTreeSet<usize> = unacked.into_iter().flatten().collect();
            match body {
                Some(body) => {
                    let n = body.len().max(1);
                    let want: BTreeSet<usize> = (0..n).filter(|u| !acked.contains(u)).collect();
                    assert_eq!(unacked, want, "entry {i}");
                    all &= want.is_empty();
                }
                None => all &= unacked.is_empty(),
            }
        }
        assert_eq!(f.is_fully_acked(), all);
        assert_eq!(f.len(), m.entries.len());
    }
});
