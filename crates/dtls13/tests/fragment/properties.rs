//! Property tests (docs/DESIGN.md §9.1, `dtls13::fragment`).

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Rng, piece};
use dtls13::codec::{
    Ack, Decode, Encode, HandshakeFragment, HandshakeType, Reader, RecordNumber,
    handshake_fragments,
};
use dtls13::fragment::{
    AckTracker, Flight, FlightConfig, FragmentError, Fragmenter, Protection, Push, Reassembler,
    ReassemblyLimits, RetransmitTimer, TimerAction, TimerConfig,
};
use proptest::prelude::*;

const CERT: HandshakeType = HandshakeType::CERTIFICATE;

/// Ranges that cover `0..len` exactly once, cut at the given points.
fn partition(len: usize, cuts: &[usize]) -> Vec<(usize, usize)> {
    let mut points: BTreeSet<usize> = cuts.iter().map(|c| c % (len + 1)).collect();
    points.insert(0);
    points.insert(len);
    let points: Vec<_> = points.into_iter().collect();
    let mut out: Vec<_> = points.windows(2).map(|w| (w[0], w[1])).collect();
    if out.is_empty() {
        out.push((0, 0)); // an empty message has one empty fragment
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Split a message into random fragments, add random overlapping
    /// fragments and duplicates, shuffle, feed: the popped message is the
    /// original (RFC 9147 §5.5).
    #[test]
    fn any_order_duplicates_and_overlaps(
        msg in proptest::collection::vec(any::<u8>(), 0..3000),
        cuts in proptest::collection::vec(any::<usize>(), 0..20),
        extra in proptest::collection::vec((any::<usize>(), any::<usize>()), 0..10),
        dups in 0usize..5,
        seed in any::<u64>(),
    ) {
        let len = msg.len();
        let mut ranges = partition(len, &cuts);
        for (a, b) in extra {
            let a = a % (len + 1);
            let b = a + b % (len - a + 1);
            ranges.push((a, b));
        }
        let mut rng = Rng::new(seed);
        for _ in 0..dups {
            let i = rng.below(ranges.len() as u64) as usize;
            ranges.push(ranges[i]);
        }
        rng.shuffle(&mut ranges);
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        for &(a, b) in &ranges {
            let p = r.push(&piece(CERT, 0, &msg, a, b - a), Protection::Protected).unwrap();
            prop_assert!(p.is_buffered());
        }
        let m = r.pop().unwrap();
        prop_assert_eq!(m.body, msg);
        prop_assert!(r.is_empty());
    }

    /// A missing fragment never produces a message.
    #[test]
    fn missing_fragments_never_complete(
        msg in proptest::collection::vec(any::<u8>(), 2..3000),
        cuts in proptest::collection::vec(any::<usize>(), 1..20),
        drop in any::<usize>(),
        seed in any::<u64>(),
    ) {
        let mut ranges = partition(msg.len(), &cuts);
        prop_assume!(ranges.len() > 1);
        ranges.remove(drop % ranges.len());
        Rng::new(seed).shuffle(&mut ranges);
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        for &(a, b) in &ranges {
            let p = r.push(&piece(CERT, 0, &msg, a, b - a), Protection::Protected).unwrap();
            let incomplete = matches!(p, Push::Buffered { complete: false, .. });
            prop_assert!(incomplete);
        }
        prop_assert!(r.pop().is_none());
        prop_assert!(!r.has_ready());
    }

    /// Fragments of several messages interleaved come out in message_seq
    /// order, each exactly once.
    #[test]
    fn interleaved_messages_come_out_in_order(
        msgs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..800), 1..7),
        cuts in proptest::collection::vec(any::<usize>(), 0..10),
        start in 0u16..100,
        seed in any::<u64>(),
    ) {
        let mut all = Vec::new();
        for (i, m) in msgs.iter().enumerate() {
            for (a, b) in partition(m.len(), &cuts) {
                all.push((i, a, b));
            }
        }
        let mut rng = Rng::new(seed);
        rng.shuffle(&mut all);
        let mut r = Reassembler::starting_at(ReassemblyLimits::default(), start).unwrap();
        let mut out = Vec::new();
        for &(i, a, b) in &all {
            let seq = start + i as u16;
            r.push(&piece(HandshakeType::FINISHED, seq, &msgs[i], a, b - a), Protection::Protected).unwrap();
            while let Some(m) = r.pop() {
                out.push(m);
            }
        }
        prop_assert_eq!(out.len(), msgs.len());
        for (i, m) in out.iter().enumerate() {
            prop_assert_eq!(m.message_seq, start + i as u16);
            prop_assert_eq!(&m.body, &msgs[i]);
        }
        prop_assert_eq!(r.next_seq(), u32::from(start) + msgs.len() as u32);
    }

    /// Forged unprotected fragments mixed into genuine protected ones
    /// (review of PR #7): nothing is fatal, the genuine pushes all succeed,
    /// the memory bounds hold, and the genuine messages come out unchanged.
    /// Forgeries target messages already started in protected records, or
    /// messages past the genuine ones (a forged message that completes
    /// before the genuine one starts is what `refuse_unprotected` is for).
    #[test]
    fn forged_unprotected_fragments_never_override_protected_ones(
        msgs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..800), 1..5),
        cuts in proptest::collection::vec(any::<usize>(), 0..8),
        forged in proptest::collection::vec((0u16..8, 0u32..20_000, 0u32..20_000, 0usize..300, any::<u8>()), 0..40),
        seed in any::<u64>(),
    ) {
        let mut genuine = Vec::new();
        for (i, m) in msgs.iter().enumerate() {
            for (a, b) in partition(m.len(), &cuts) {
                genuine.push((i, a, b));
            }
        }
        let mut rng = Rng::new(seed);
        rng.shuffle(&mut genuine);
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        let mut started = BTreeSet::new();
        let mut forged = forged.into_iter();
        let mut out = Vec::new();
        for &(i, a, b) in &genuine {
            let p = r.push(&piece(HandshakeType::FINISHED, i as u16, &msgs[i], a, b - a), Protection::Protected);
            prop_assert!(p.is_ok(), "{:?}", p);
            started.insert(i as u16);
            if rng.chance(50) && let Some((seq, length, offset, len, fill)) = forged.next() {
                let data = vec![fill; len];
                let target = if seq as usize >= msgs.len() || started.contains(&seq) { seq } else { msgs.len() as u16 + seq };
                let f = HandshakeFragment {
                    msg_type: HandshakeType(fill % 30),
                    length,
                    message_seq: target,
                    fragment_offset: offset,
                    fragment: &data,
                };
                match r.push(&f, Protection::Unprotected) {
                    Ok(_) => {}
                    Err(e) => prop_assert!(e.is_drop(), "{}", e),
                }
            }
            prop_assert!(r.buffered_bytes() <= 24 * 1024);
            while let Some(m) = r.pop() {
                if usize::from(m.message_seq) < msgs.len() {
                    out.push(m);
                }
            }
        }
        prop_assert_eq!(out.len(), msgs.len());
        for (i, m) in out.iter().enumerate() {
            prop_assert_eq!(&m.body, &msgs[i]);
        }
    }

    /// An overlap that changes a byte is refused with ConflictingBytes at
    /// that byte (RFC 9147 §5.5), and the reassembler stays usable.
    #[test]
    fn conflicting_overlaps_are_refused(
        msg in proptest::collection::vec(any::<u8>(), 2..2000),
        a in any::<usize>(),
        b in any::<usize>(),
        at in any::<usize>(),
        flip in 1u8..=255,
    ) {
        let len = msg.len();
        let a = a % len;
        let b = a + 1 + b % (len - a);
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        r.push(&piece(CERT, 0, &msg, a, b - a), Protection::Protected).unwrap();
        let at = a + at % (b - a);
        let mut forged = msg.clone();
        forged[at] ^= flip;
        prop_assert_eq!(
            r.push(&piece(CERT, 0, &forged, 0, len), Protection::Protected),
            Err(FragmentError::ConflictingBytes { message_seq: 0, offset: at })
        );
        r.push(&piece(CERT, 0, &msg, 0, len), Protection::Protected).unwrap();
        prop_assert_eq!(r.pop().unwrap().body, msg);
    }

    /// Whatever arrives, buffered bytes never exceed the limits, nothing
    /// panics, and a delivered message never has a gap.
    #[test]
    fn memory_bound_under_arbitrary_fragments(
        frags in proptest::collection::vec(
            (0u8..4, 0u32..20_000, 0u16..12, 0u32..20_000, 0usize..600, any::<u8>()),
            0..200,
        ),
        max_buffered in 2048usize..8192,
        ahead_share in 0usize..100,
    ) {
        let largest = max_buffered / 2;
        let ahead = (max_buffered - largest) * ahead_share / 100;
        let limits = ReassemblyLimits::default()
            .with_default_max_message_len(largest)
            .with_max_message_len(HandshakeType::CLIENT_HELLO, largest)
            .with_max_message_len(CERT, largest)
            .with_max_message_len(HandshakeType::SERVER_HELLO, largest)
            .with_max_message_len(HandshakeType::ENCRYPTED_EXTENSIONS, largest)
            .with_max_message_len(HandshakeType::CERTIFICATE_REQUEST, largest)
            .with_max_message_len(HandshakeType::NEW_SESSION_TICKET, largest)
            .with_max_buffered_bytes(max_buffered)
            .with_max_ahead_bytes(ahead)
            .with_max_messages_ahead(4);
        let mut r = Reassembler::new(limits).unwrap();
        let data = vec![0u8; 600];
        for (t, length, seq, offset, flen, fill) in frags {
            let fill_data: Vec<u8> = data[..flen].iter().map(|_| fill).collect();
            let f = HandshakeFragment {
                msg_type: HandshakeType(t + 10),
                length,
                message_seq: seq,
                fragment_offset: offset,
                fragment: &fill_data,
            };
            let _ = r.push(&f, Protection::Protected);
            prop_assert!(r.buffered_bytes() <= max_buffered);
            prop_assert!(r.ahead_bytes() <= ahead);
            prop_assert!(r.messages() <= 5);
            while let Some(m) = r.pop() {
                prop_assert!(m.body.len() <= largest);
            }
        }
    }

    /// Fragmenter: every fragment fits, and the fragments cover the message
    /// exactly once, in order, with no overlap (RFC 9147 §5.5 for senders).
    #[test]
    fn fragmenter_covers_exactly_once(
        msg in proptest::collection::vec(any::<u8>(), 0..5000),
        max_len in 13usize..2000,
        seq in any::<u16>(),
    ) {
        let f = Fragmenter::new(max_len).unwrap();
        let mut next = 0usize;
        let mut count = 0;
        let it = f.fragments(CERT, seq, &msg).unwrap();
        let expected = it.len();
        for frag in it {
            prop_assert!(frag.encoded_len().unwrap() <= max_len);
            prop_assert_eq!(frag.fragment_offset as usize, next);
            prop_assert_eq!(frag.length as usize, msg.len());
            prop_assert_eq!(frag.message_seq, seq);
            prop_assert_eq!(frag.fragment, &msg[next..next + frag.fragment.len()]);
            prop_assert!(!frag.fragment.is_empty() || msg.is_empty());
            next += frag.fragment.len();
            count += 1;
        }
        prop_assert_eq!(next, msg.len());
        prop_assert_eq!(count, expected);
        prop_assert_eq!(count, msg.len().div_ceil(max_len - 12).max(1));
    }

    /// Flight and ACKs: over random ACK subsets, a fully acknowledged flight
    /// is never retransmitted, and every unacknowledged byte is (RFC 9147
    /// §7.2). The retransmission carries exactly the unacknowledged bytes.
    #[test]
    fn acked_bytes_are_never_resent_and_unacked_ones_always_are(
        lens in proptest::collection::vec(0usize..3000, 1..6),
        room in 13usize..1500,
        room2 in 13usize..1500,
        acked in proptest::collection::vec(any::<bool>(), 0..400),
        tracked in prop_oneof![Just(usize::MAX), 1usize..64, 64usize..16_000],
    ) {
        acks_property(&lens, room, room2, &acked, tracked)?;
    }

    /// Timer: whatever happens, the value stays within its bounds and the
    /// deadline is never in the past of the event that set it.
    #[test]
    fn timer_value_within_bounds(
        events in proptest::collection::vec((0u8..6, 0u64..200_000), 0..100),
    ) {
        let cfg = TimerConfig::default();
        let mut t = RetransmitTimer::new(cfg).unwrap();
        let mut now = Instant::now();
        for (kind, n) in events {
            now += Duration::from_millis(n % 5_000);
            match kind {
                0 => t.arm(now),
                1 => t.disarm(now),
                2 => {
                    let before = t.current();
                    match t.on_timeout(now) {
                        TimerAction::Retransmit => {
                            prop_assert_eq!(t.current(), (before * 2).min(cfg.max));
                            prop_assert!(t.retransmissions() <= cfg.max_retransmissions);
                        }
                        TimerAction::GiveUp => prop_assert!(!t.is_armed()),
                        _ => {}
                    }
                }
                3 => t.on_rtt_sample(Duration::from_millis(n)),
                4 => { t.on_peer_retransmit(now); }
                _ => t.reset(),
            }
            prop_assert!(t.current() >= cfg.min && t.current() <= cfg.max);
            if let Some(d) = t.deadline() {
                prop_assert!(d <= now + cfg.max);
            }
        }
    }

    /// AckTracker: an ACK names only recorded records of an allowed epoch,
    /// in increasing order, without duplicates, within the room given.
    #[test]
    fn ack_contents(
        records in proptest::collection::vec((0u64..5, 0u64..50), 0..120),
        writes in proptest::collection::vec((0u64..5, 2usize..400), 1..6),
        max in 1usize..80,
    ) {
        let mut t = AckTracker::new(max).unwrap();
        for &(e, s) in &records {
            t.record(RecordNumber { epoch: e, sequence_number: s });
            prop_assert!(t.len() <= max);
        }
        let kept: BTreeSet<_> = t.records().collect();
        let mut seen = BTreeSet::new();
        for (epoch, room) in writes {
            let mut buf = vec![0u8; room];
            let n = t.write_ack(epoch, &mut buf).unwrap();
            prop_assert!(n <= room);
            let mut r = Reader::new(&buf[..n]);
            let ack = Ack::decode(&mut r).unwrap();
            r.finish().unwrap();
            let v: Vec<_> = ack.record_numbers.iter().collect();
            prop_assert!(v.windows(2).all(|w| w[0] < w[1]));
            for rn in &v {
                prop_assert!(rn.epoch <= epoch);
                prop_assert!(kept.contains(rn));
            }
            // with room for every eligible record, all of them are there
            let eligible = kept.iter().filter(|rn| rn.epoch <= epoch).count();
            if (room - 2) / 16 >= eligible {
                prop_assert_eq!(v.len(), eligible);
            }
            seen.extend(v);
        }
    }
}

/// Whole flights through the codec: what a Flight writes decodes as
/// handshake fragments and reassembles, for many seeds (with loss and a
/// changing record size), without ACKs (DTLS 1.2 style) and with them.
#[test]
fn flight_to_reassembler_with_loss() {
    for seed in 0..300u64 {
        let mut rng = Rng::new(seed);
        let n = 1 + rng.below(6) as usize;
        let bodies: Vec<Vec<u8>> = (0..n)
            .map(|i| common::body(rng.below(4000) as usize, i as u8))
            .collect();
        let mut f = Flight::new(FlightConfig::default()).unwrap();
        for (i, b) in bodies.iter().enumerate() {
            f.push(2, CERT, i as u16, Arc::from(b.as_slice())).unwrap();
        }
        let use_acks = seed % 2 == 0;
        let limits = ReassemblyLimits::default()
            .with_max_message_len(CERT, 4000)
            .with_max_buffered_bytes(64 * 1024)
            .with_max_ahead_bytes(32 * 1024);
        let mut r = Reassembler::new(limits).unwrap();
        let mut acks = AckTracker::default();
        let t = Instant::now();
        let mut seq = 0;
        let mut got = Vec::new();
        for round in 0..200 {
            f.begin_transmission(t);
            let room = 13 + rng.below(1400) as usize;
            let mut buf = vec![0u8; room];
            while let Some(p) = f.next_record(&mut buf).unwrap() {
                let rn = RecordNumber {
                    epoch: p.epoch,
                    sequence_number: seq,
                };
                seq += 1;
                f.record_sent(rn);
                if rng.chance(40) {
                    continue; // lost
                }
                for frag in handshake_fragments(&buf[..p.len]) {
                    // buffered, or old (delivered already, then resent)
                    r.push(&frag.unwrap(), Protection::Protected).unwrap();
                }
                acks.record(rn);
            }
            while let Some(m) = r.pop() {
                got.push(m.body);
            }
            if got.len() == n {
                break;
            }
            if use_acks && !rng.chance(30) {
                let mut ack = [0u8; 1024];
                let len = acks.write_ack(2, &mut ack).unwrap();
                let mut rd = Reader::new(&ack[..len]);
                let decoded = Ack::decode(&mut rd).unwrap();
                f.on_ack(t, 2, decoded.record_numbers.iter()).unwrap();
            }
            assert!(round < 199, "seed {seed}: no progress");
        }
        assert_eq!(got, bodies, "seed {seed}");
    }
}

#[test]
fn encoded_fragments_match_the_reassembled_header() {
    // the DTLS 1.2 transcript header of a reassembled message equals the
    // header of the unfragmented message (RFC 6347 §4.2.6)
    let msg = common::body(1000, 3);
    let whole = HandshakeFragment::unfragmented(CERT, 7, &msg)
        .encode_to_vec()
        .unwrap();
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 7).unwrap();
    for f in Fragmenter::new(100)
        .unwrap()
        .fragments(CERT, 7, &msg)
        .unwrap()
    {
        r.push(&f, Protection::Protected).unwrap();
    }
    let m = r.pop().unwrap();
    let mut rebuilt = m.dtls12_header().to_vec();
    rebuilt.extend(&m.body);
    assert_eq!(rebuilt, whole);
    let mut tls = m.tls_header().to_vec();
    tls.extend(&m.body);
    assert_eq!(tls[..4], [11, 0, 0x03, 0xe8]);
}

/// The body of `acked_bytes_are_never_resent_and_unacked_ones_always_are`:
/// send the flight in records of `room` bytes, acknowledge the records
/// `acked` names, send again in records of `room2` bytes. The flight
/// remembers at most `tracked` fragments ([`FlightConfig::max_tracked_fragments`]):
/// an ACK for a record it forgot has no effect, so that record's bytes count
/// as unacknowledged and must be sent again.
fn acks_property(
    lens: &[usize],
    room: usize,
    room2: usize,
    acked: &[bool],
    tracked: usize,
) -> Result<(), TestCaseError> {
    let mut cfg = FlightConfig::default();
    cfg.max_records_per_transmission = usize::MAX;
    cfg.max_tracked_fragments = tracked;
    let mut f = Flight::new(cfg).unwrap();
    let bodies: Vec<Vec<u8>> = lens
        .iter()
        .enumerate()
        .map(|(i, &l)| common::body(l, i as u8))
        .collect();
    for (i, b) in bodies.iter().enumerate() {
        f.push(2, CERT, i as u16, Arc::from(b.as_slice())).unwrap();
    }
    let t = Instant::now();
    let mut seq = 0u64;
    let send = |f: &mut Flight, room: usize, seq: &mut u64| {
        f.begin_transmission(t);
        let mut out = Vec::new();
        let mut buf = vec![0u8; room];
        while let Some(p) = f.next_record(&mut buf).unwrap() {
            let rn = RecordNumber {
                epoch: 2,
                sequence_number: *seq,
            };
            *seq += 1;
            f.record_sent(rn);
            out.push((rn, buf[..p.len].to_vec()));
        }
        out
    };
    let first = send(&mut f, room, &mut seq);
    // the records still remembered: after each record, the oldest ones are
    // forgotten whole while more than `tracked` fragments are remembered
    let mut remembered = std::collections::VecDeque::new();
    let mut fragments = 0usize;
    for (rn, payload) in &first {
        let n = handshake_fragments(payload).count();
        remembered.push_back((*rn, n));
        fragments += n;
        while fragments > tracked {
            let (_, old) = remembered.pop_front().unwrap();
            fragments -= old;
        }
    }
    let remembered: BTreeSet<RecordNumber> = remembered.into_iter().map(|(rn, _)| rn).collect();
    // per message, the set of acknowledged units (an empty message is one unit)
    let mut acked_units: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); bodies.len()];
    let mut ack = Vec::new();
    for (i, (rn, payload)) in first.iter().enumerate() {
        if *acked.get(i).unwrap_or(&false) {
            ack.push(*rn);
            if !remembered.contains(rn) {
                continue;
            }
            for frag in handshake_fragments(payload) {
                let frag = frag.unwrap();
                let s = usize::from(frag.message_seq);
                let o = frag.fragment_offset as usize;
                if bodies[s].is_empty() {
                    acked_units[s].insert(0);
                }
                acked_units[s].extend(o..o + frag.fragment.len());
            }
        }
    }
    let outcome = f.on_ack(t, 2, ack).unwrap();
    let all_acked = acked_units
        .iter()
        .zip(&bodies)
        .all(|(a, b)| a.len() == b.len().max(1));
    prop_assert_eq!(outcome.complete, all_acked);
    let again = send(&mut f, room2, &mut seq);
    if all_acked {
        prop_assert!(again.is_empty());
    }
    let mut sent_units: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); bodies.len()];
    for (_, payload) in &again {
        for frag in handshake_fragments(payload) {
            let frag = frag.unwrap();
            let s = usize::from(frag.message_seq);
            let o = frag.fragment_offset as usize;
            prop_assert_eq!(frag.fragment, &bodies[s][o..o + frag.fragment.len()]);
            if bodies[s].is_empty() {
                prop_assert!(sent_units[s].insert(0), "sent twice");
            }
            for u in o..o + frag.fragment.len() {
                prop_assert!(sent_units[s].insert(u), "sent twice");
            }
        }
    }
    for (s, b) in bodies.iter().enumerate() {
        let unacked: BTreeSet<usize> = (0..b.len().max(1))
            .filter(|u| !acked_units[s].contains(u))
            .collect();
        prop_assert_eq!(&sent_units[s], &unacked);
    }
    Ok(())
}

/// The case CI found (run 49225330422) when the property fixed the limit at
/// 10 000 fragments and assumed every record remembered: records of 13
/// bytes carry one byte each, so the flight of 10 001 bytes takes 10 001
/// records, and the first one (the only one acknowledged) is forgotten
/// before the ACK. Its byte is sent again, as documented.
#[test]
fn acks_property_regression_one_byte_records() {
    let lens = [1319, 1936, 2518, 1776, 2452];
    acks_property(&lens, 13, 13, &[true], 10_000).unwrap();
    acks_property(&lens, 13, 13, &[true], 10_001).unwrap();
    acks_property(&lens, 13, 13, &[true], usize::MAX).unwrap();
}
