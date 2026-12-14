//! The outgoing flight: transmissions, the record cap, ACKs, epochs and
//! DTLS 1.2 flights (RFC 9147 §4.2.1, §5.5, §5.8, §7.2; RFC 6347 §4.2.4).

mod common;

use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::body;
use dtls13::codec::{
    AlertDescription, ContentType, HandshakeType, RecordNumber, handshake_fragments,
};
use dtls13::fragment::{
    Flight, FlightConfig, FragmentError, Protection, Reassembler, ReassemblyLimits, RecordPayload,
};

const EE: HandshakeType = HandshakeType::ENCRYPTED_EXTENSIONS;
const CERT: HandshakeType = HandshakeType::CERTIFICATE;
const CV: HandshakeType = HandshakeType::CERTIFICATE_VERIFY;
const FIN: HandshakeType = HandshakeType::FINISHED;

fn rn(epoch: u64, seq: u64) -> RecordNumber {
    RecordNumber {
        epoch,
        sequence_number: seq,
    }
}

/// A fragment as `(msg_type, message_seq, offset, len)`.
type Piece = (HandshakeType, u16, usize, usize);

fn pieces(payload: &[u8]) -> Vec<Piece> {
    handshake_fragments(payload)
        .map(|f| {
            let f = f.unwrap();
            (
                f.msg_type,
                f.message_seq,
                f.fragment_offset as usize,
                f.fragment.len(),
            )
        })
        .collect()
}

/// Every record of one transmission, `room` bytes each, numbered from
/// `*seq` in their epoch.
fn transmit(
    flight: &mut Flight,
    now: Instant,
    room: usize,
    seq: &mut u64,
) -> Vec<(RecordNumber, RecordPayload, Vec<u8>)> {
    flight.begin_transmission(now);
    let mut out = Vec::new();
    loop {
        let mut buf = vec![0u8; room];
        let Some(p) = flight.next_record(&mut buf).unwrap() else {
            break;
        };
        assert!(p.len <= room);
        let n = rn(p.epoch, *seq);
        *seq += 1;
        flight.record_sent(n);
        buf.truncate(p.len);
        out.push((n, p, buf));
    }
    out
}

fn server_flight() -> (Flight, Vec<Vec<u8>>) {
    let bodies = vec![body(80, 1), body(2500, 2), body(72, 3), body(32, 4)];
    let mut f = Flight::new(FlightConfig::default()).unwrap();
    for (i, t) in [EE, CERT, CV, FIN].into_iter().enumerate() {
        f.push(2, t, i as u16 + 1, Arc::from(bodies[i].as_slice()))
            .unwrap();
    }
    (f, bodies)
}

#[test]
fn first_transmission_packs_messages_and_covers_every_byte_once() {
    let (mut f, bodies) = server_flight();
    let t0 = Instant::now();
    let records = transmit(&mut f, t0, 1000, &mut 0);
    assert_eq!(records.len(), 3);
    let mut covered = vec![0usize; 4];
    for (_, p, payload) in &records {
        assert_eq!((p.epoch, p.content_type), (2, ContentType::HANDSHAKE));
        for (t, seq, off, len) in pieces(payload) {
            let i = usize::from(seq) - 1;
            assert_eq!(t, [EE, CERT, CV, FIN][i]);
            assert_eq!(off, covered[i], "contiguous, no overlap (RFC 9147 §5.5)");
            covered[i] += len;
        }
    }
    let lens: Vec<_> = bodies.iter().map(Vec::len).collect();
    assert_eq!(covered, lens);
    // the round is done: nothing more in this transmission
    let mut buf = [0u8; 1000];
    assert_eq!(f.next_record(&mut buf), Ok(None));
    assert!(!f.has_pending());
}

#[test]
fn everything_reassembles() {
    let (mut f, bodies) = server_flight();
    let records = transmit(&mut f, Instant::now(), 300, &mut 0);
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    for (_, _, payload) in records.iter().rev() {
        for frag in handshake_fragments(payload) {
            r.push(&frag.unwrap(), Protection::Protected).unwrap();
        }
    }
    for b in &bodies {
        assert_eq!(&r.pop().unwrap().body, b);
    }
}

/// RFC 9147 §5.8.3: "DTLS stacks SHOULD NOT send more than 10 records in a
/// single transmission." The rest goes in the next transmission, and with
/// no ACKs every byte is sent again within two.
#[test]
fn at_most_ten_records_per_transmission() {
    let mut f = Flight::new(FlightConfig::default()).unwrap();
    let big = body(15 * 88, 1); // 15 records of 100 bytes (12-byte header, 88 of data)
    f.push(2, CERT, 0, Arc::from(big.as_slice())).unwrap();
    let t = Instant::now();
    let mut seq = 0;
    let first = transmit(&mut f, t, 100, &mut seq);
    assert_eq!(first.len(), 10);
    assert!(!f.has_pending());
    let second = transmit(&mut f, t, 100, &mut seq);
    assert_eq!(
        second.len(),
        5,
        "the round goes on where the cap stopped it"
    );
    let offsets = |rs: &[(RecordNumber, RecordPayload, Vec<u8>)]| -> Vec<usize> {
        rs.iter().map(|(_, _, p)| pieces(p)[0].2).collect()
    };
    assert_eq!(offsets(&second)[0], 10 * 88);
    let third = transmit(&mut f, t, 100, &mut seq);
    assert_eq!(third.len(), 10, "a new round starts from the beginning");
    assert_eq!(offsets(&third)[0], 0);
    let mut cfg = FlightConfig::default();
    cfg.max_records_per_transmission = 20;
    let mut g = Flight::new(cfg).unwrap();
    g.push(2, CERT, 0, Arc::from(big.as_slice())).unwrap();
    assert_eq!(transmit(&mut g, t, 100, &mut 0).len(), 15);
}

/// RFC 9147 §7.2: "When an implementation receives an ACK, it SHOULD
/// record that the messages or message fragments sent in the records
/// being ACKed were received and omit them from any future
/// retransmissions."
#[test]
fn partial_ack_leaves_only_the_rest() {
    let (mut f, _) = server_flight();
    let t0 = Instant::now();
    let mut seq = 0;
    let records = transmit(&mut f, t0, 500, &mut seq);
    assert!(records.len() >= 6);
    // ACK every other record
    let acked: Vec<_> = records.iter().step_by(2).map(|r| r.0).collect();
    let o = f
        .on_ack(t0 + Duration::from_millis(80), 2, acked.clone())
        .unwrap();
    assert!(o.newly_acked && !o.complete);
    assert_eq!(o.rtt_sample, Some(Duration::from_millis(80)));
    // the retransmission holds exactly the fragments of the other records
    let again = transmit(&mut f, t0, 500, &mut seq);
    let mut want: Vec<Piece> = records
        .iter()
        .skip(1)
        .step_by(2)
        .flat_map(|r| pieces(&r.2))
        .collect();
    let mut got: Vec<Piece> = again.iter().flat_map(|r| pieces(&r.2)).collect();
    want.sort();
    got.sort();
    // the same bytes; the records may pack them differently
    let bytes = |v: &[Piece]| -> Vec<(u16, usize, usize)> {
        let mut out: Vec<(u16, usize, usize)> = Vec::new();
        for &(_, s, o, l) in v {
            match out.last_mut() {
                Some(last) if last.0 == s && last.1 + last.2 == o => last.2 += l,
                _ => out.push((s, o, l)),
            }
        }
        out
    };
    assert_eq!(bytes(&got), bytes(&want));
    // an ACK of the retransmission completes it; no RTT sample after a retransmission
    let o = f
        .on_ack(t0, 2, again.iter().map(|r| r.0).collect::<Vec<_>>())
        .unwrap();
    assert!(o.complete);
    assert_eq!(o.rtt_sample, None);
    assert!(transmit(&mut f, t0, 500, &mut seq).is_empty());
}

/// RFC 9147 §7.2: "Implementations MUST treat a record as having been
/// acknowledged if it appears in any ACK"; repeated and unknown record
/// numbers do nothing more.
#[test]
fn repeated_and_unknown_acks() {
    let (mut f, _) = server_flight();
    let t = Instant::now();
    let records = transmit(&mut f, t, 1000, &mut 0);
    let first = vec![records[0].0];
    assert!(f.on_ack(t, 2, first.clone()).unwrap().newly_acked);
    let o = f.on_ack(t, 2, first).unwrap();
    assert!(!o.newly_acked);
    assert_eq!(o.rtt_sample, None);
    let o = f.on_ack(t, 2, vec![rn(2, 999), rn(0, 0)]).unwrap();
    assert!(!o.newly_acked && !o.complete);
    let o = f
        .on_ack(t, 3, records.iter().map(|r| r.0).collect::<Vec<_>>())
        .unwrap();
    assert!(o.complete && f.is_fully_acked());
}

/// RFC 9147 §7: "ACK records MUST be sent with an epoch which is equal to
/// or higher than the record which is being acknowledged" (and erratum
/// 8108: the receiver terminates with illegal_parameter).
#[test]
fn ack_naming_a_higher_epoch_is_refused_and_changes_nothing() {
    let (mut f, _) = server_flight();
    let t = Instant::now();
    let records = transmit(&mut f, t, 1000, &mut 0);
    let all: Vec<_> = records.iter().map(|r| r.0).collect();
    let e = f.on_ack(t, 0, all.clone()).unwrap_err();
    assert_eq!(
        e,
        FragmentError::AckEpochTooHigh {
            ack_epoch: 0,
            acked_epoch: 2
        }
    );
    assert!(e.is_fatal());
    assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
    assert!(!f.is_fully_acked());
    assert!(f.on_ack(t, 2, all).unwrap().complete);
}

/// RFC 9147 §7.2: "the receipt of any record responding to a given flight
/// MUST be taken as an implicit acknowledgement for the entire flight".
#[test]
fn implicit_acknowledgement() {
    let (mut f, _) = server_flight();
    let t = Instant::now();
    transmit(&mut f, t, 1000, &mut 0);
    f.acknowledge_all();
    assert!(f.is_fully_acked());
    assert!(transmit(&mut f, t, 1000, &mut 0).is_empty());
    assert_eq!(f.unacked(1), Some(vec![]));
}

/// RFC 9147 §4.2.1: "Implementations MUST send retransmissions of lost
/// messages using the same epoch and keying material as the original
/// transmission." Messages of different epochs never share a record.
#[test]
fn epochs_are_kept_per_message() {
    let mut f = Flight::new(FlightConfig::default()).unwrap();
    f.push(
        0,
        HandshakeType::SERVER_HELLO,
        1,
        Arc::from(&body(90, 0)[..]),
    )
    .unwrap();
    f.push(2, EE, 2, Arc::from(&body(20, 1)[..])).unwrap();
    f.push(2, FIN, 3, Arc::from(&body(32, 2)[..])).unwrap();
    let t = Instant::now();
    for _ in 0..3 {
        let records = transmit(&mut f, t, 1000, &mut 0);
        let shape: Vec<_> = records
            .iter()
            .map(|(_, p, payload)| (p.epoch, pieces(payload).len()))
            .collect();
        assert_eq!(shape, [(0, 1), (2, 2)]);
    }
}

/// A smaller path MTU on retransmission: smaller fragments, overlapping
/// the earlier ones (RFC 9147 §5.5).
#[test]
fn retransmission_with_smaller_records() {
    let (mut f, bodies) = server_flight();
    let t = Instant::now();
    let mut seq = 0;
    let big = transmit(&mut f, t, 1200, &mut seq);
    let small = transmit(&mut f, t, 200, &mut seq);
    assert!(small.len() == 10, "capped");
    let rest = transmit(&mut f, t, 200, &mut seq);
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    // the first record of the big transmission, then all small ones
    for (_, _, payload) in big.iter().take(1).chain(&small).chain(&rest) {
        for frag in handshake_fragments(payload) {
            r.push(&frag.unwrap(), Protection::Protected).unwrap();
        }
    }
    for b in &bodies {
        assert_eq!(&r.pop().unwrap().body, b);
    }
}

/// DTLS 1.2 flight 5 (RFC 6347 §4.2.4): Certificate, ClientKeyExchange,
/// CertificateVerify, ChangeCipherSpec, Finished; the ChangeCipherSpec is
/// its own record and Finished is in the next epoch. With no ACKs, every
/// retransmission resends the whole flight.
#[test]
fn dtls12_flight_with_change_cipher_spec() {
    let mut f = Flight::new(FlightConfig::dtls12()).unwrap();
    f.push(0, CERT, 2, Arc::from(&body(400, 0)[..])).unwrap();
    f.push(
        0,
        HandshakeType::CLIENT_KEY_EXCHANGE,
        3,
        Arc::from(&body(66, 1)[..]),
    )
    .unwrap();
    f.push(0, CV, 4, Arc::from(&body(72, 2)[..])).unwrap();
    f.push_change_cipher_spec(0).unwrap();
    f.push(1, FIN, 5, Arc::from(&body(12, 3)[..])).unwrap();
    assert_eq!(f.len(), 5);
    let t = Instant::now();
    let mut first = None;
    for _ in 0..3 {
        let records = transmit(&mut f, t, 1200, &mut 0);
        let shape: Vec<_> = records
            .iter()
            .map(|(_, p, payload)| (p.epoch, p.content_type, payload.clone()))
            .collect();
        assert_eq!(shape.len(), 3);
        assert_eq!((shape[0].0, shape[0].1), (0, ContentType::HANDSHAKE));
        assert_eq!(pieces(&shape[0].2).len(), 3);
        assert_eq!(shape[1], (0, ContentType::CHANGE_CIPHER_SPEC, vec![1]));
        assert_eq!((shape[2].0, shape[2].1), (1, ContentType::HANDSHAKE));
        // the bytes never change (RFC 9147 §5.5)
        match &first {
            None => first = Some(shape),
            Some(s) => assert_eq!(s, &shape),
        }
    }
    assert!(!f.is_fully_acked());
    f.acknowledge_all();
    assert!(f.is_fully_acked());
}

#[test]
fn empty_messages_take_one_header() {
    let mut f = Flight::new(FlightConfig::default()).unwrap();
    f.push(0, HandshakeType::SERVER_HELLO_DONE, 4, Arc::from(&[][..]))
        .unwrap();
    f.begin_transmission(Instant::now());
    let mut buf = [0u8; 12];
    let p = f.next_record(&mut buf).unwrap().unwrap();
    assert_eq!(p.len, 12);
    assert_eq!(pieces(&buf), [(HandshakeType::SERVER_HELLO_DONE, 4, 0, 0)]);
    f.record_sent(rn(0, 7));
    assert_eq!(f.unacked(0), Some(vec![Range { start: 0, end: 1 }]));
    assert!(f.on_ack(Instant::now(), 0, [rn(0, 7)]).unwrap().complete);
}

#[test]
fn small_buffers_are_refused_without_change() {
    let (mut f, _) = server_flight();
    f.begin_transmission(Instant::now());
    let mut buf = [0u8; 12];
    assert_eq!(
        f.next_record(&mut buf),
        Err(FragmentError::BufferTooSmall { needed: 13 })
    );
    let mut buf = [0u8; 13];
    let p = f.next_record(&mut buf).unwrap().unwrap();
    assert_eq!(pieces(&buf[..p.len]), [(EE, 1, 0, 1)]);
    let mut c = Flight::new(FlightConfig::default()).unwrap();
    c.push_change_cipher_spec(0).unwrap();
    c.begin_transmission(Instant::now());
    assert_eq!(
        c.next_record(&mut []),
        Err(FragmentError::BufferTooSmall { needed: 1 })
    );
    assert!(c.next_record(&mut [0]).unwrap().is_some());
}

#[test]
fn flight_bounds() {
    let mut cfg = FlightConfig::default();
    cfg.max_messages = 2;
    cfg.max_bytes = 100;
    let mut f = Flight::new(cfg).unwrap();
    f.push(0, FIN, 0, Arc::from(&[0u8; 60][..])).unwrap();
    assert_eq!(
        f.push(0, FIN, 1, Arc::from(&[0u8; 41][..])),
        Err(FragmentError::FlightFull)
    );
    f.push(0, FIN, 1, Arc::from(&[0u8; 40][..])).unwrap();
    assert_eq!(f.push_change_cipher_spec(0), Err(FragmentError::FlightFull));
    assert_eq!(f.bytes(), 100);
    f.clear();
    assert!(f.is_empty() && f.bytes() == 0);
    let mut zero = FlightConfig::default();
    zero.max_records_per_transmission = 0;
    assert!(Flight::new(zero).is_err());
}

/// The oldest sent fragments are forgotten past the limit; an ACK for
/// them then has no effect, so those bytes are sent again (never lost).
#[test]
fn forgotten_records() {
    let mut cfg = FlightConfig::default();
    cfg.max_tracked_fragments = 2;
    let mut f = Flight::new(cfg).unwrap();
    f.push(2, CERT, 0, Arc::from(&body(300, 0)[..])).unwrap();
    let t = Instant::now();
    let records = transmit(&mut f, t, 112, &mut 0); // 3 records of 100 bytes
    assert_eq!(records.len(), 3);
    let o = f
        .on_ack(t, 2, records.iter().map(|r| r.0).collect::<Vec<_>>())
        .unwrap();
    assert!(!o.complete);
    assert_eq!(f.unacked(0), Some(vec![Range { start: 0, end: 100 }]));
}

/// A message pushed during a round is sent in that round.
#[test]
fn messages_added_later() {
    let mut f = Flight::new(FlightConfig::default()).unwrap();
    f.push(2, EE, 0, Arc::from(&body(10, 0)[..])).unwrap();
    let t = Instant::now();
    assert_eq!(transmit(&mut f, t, 100, &mut 0).len(), 1);
    f.push(2, FIN, 1, Arc::from(&body(10, 1)[..])).unwrap();
    f.begin_transmission(t);
    let mut buf = [0u8; 100];
    let p = f.next_record(&mut buf).unwrap().unwrap();
    assert_eq!(pieces(&buf[..p.len]), [(FIN, 1, 0, 10)]);
}

/// One Certificate body shared by many flights (docs/DESIGN.md §5.4).
#[test]
fn shared_bodies() {
    let cert: Arc<[u8]> = Arc::from(&body(2000, 7)[..]);
    let mut flights: Vec<Flight> = (0..3)
        .map(|_| {
            let mut f = Flight::new(FlightConfig::default()).unwrap();
            f.push(2, CERT, 3, cert.clone()).unwrap();
            f
        })
        .collect();
    assert_eq!(Arc::strong_count(&cert), 4);
    let t = Instant::now();
    let a = transmit(&mut flights[0], t, 600, &mut 0);
    let b = transmit(&mut flights[2], t, 600, &mut 0);
    assert_eq!(
        a.iter().map(|r| &r.2).collect::<Vec<_>>(),
        b.iter().map(|r| &r.2).collect::<Vec<_>>()
    );
}

/// `record_sent` without a payload, or twice, does nothing.
#[test]
fn record_sent_is_tied_to_the_last_payload() {
    let (mut f, _) = server_flight();
    f.record_sent(rn(2, 0));
    let t = Instant::now();
    f.begin_transmission(t);
    let mut buf = [0u8; 1000];
    f.next_record(&mut buf).unwrap().unwrap();
    f.record_sent(rn(2, 5));
    f.record_sent(rn(2, 6));
    assert!(!f.on_ack(t, 2, [rn(2, 0), rn(2, 6)]).unwrap().newly_acked);
    assert!(f.on_ack(t, 2, [rn(2, 5)]).unwrap().newly_acked);
}

/// DTLS 1.2 has no ACKs: with `FlightConfig::dtls12` every transmission
/// sends the whole flight, however many records it takes (RFC 6347
/// §4.2.4; review of PR #7).
#[test]
fn dtls12_flights_are_sent_whole() {
    let mut f = Flight::new(FlightConfig::dtls12()).unwrap();
    let big = body(30 * 88, 1);
    f.push(0, CERT, 1, Arc::from(big.as_slice())).unwrap();
    let t = Instant::now();
    for _ in 0..3 {
        assert_eq!(transmit(&mut f, t, 100, &mut 0).len(), 30);
        assert!(!f.round_pending());
    }
}

/// `FlightConfig::dtls12`: a fragment that is not a whole message ends
/// its record (webrtc-rs `dtls` 0.17 slices a record's fragments by their
/// message length), whole messages still share records, and the bytes are
/// the same. `FlightConfig::dtls13` packs as before.
#[test]
fn dtls12_partial_fragments_end_their_records() {
    let bodies = [body(40, 1), body(700, 2), body(60, 3), body(0, 4)];
    let types = [
        HandshakeType::SERVER_HELLO,
        CERT,
        CV,
        HandshakeType::SERVER_HELLO_DONE,
    ];
    let run = |config: FlightConfig| {
        let mut f = Flight::new(config).unwrap();
        for (i, t) in types.into_iter().enumerate() {
            f.push(0, t, i as u16 + 1, Arc::from(bodies[i].as_slice()))
                .unwrap();
        }
        transmit(&mut f, Instant::now(), 300, &mut 0)
            .into_iter()
            .map(|(_, _, payload)| pieces(&payload))
            .collect::<Vec<_>>()
    };
    let whole = |p: &Piece| p.2 == 0 && p.3 == bodies[usize::from(p.1) - 1].len();
    let records = run(FlightConfig::dtls12());
    for r in &records {
        for p in &r[..r.len() - 1] {
            assert!(whole(p), "{p:?} is followed by more in {r:?}");
        }
    }
    // the ServerHello and the first piece of the Certificate share a
    // record; the last piece of the Certificate is alone, then
    // CertificateVerify and ServerHelloDone together
    assert_eq!(records[0].len(), 2);
    assert_eq!(records.last().unwrap().len(), 2);
    let flat = |rs: &[Vec<Piece>]| {
        let mut covered: Vec<(u16, usize, usize)> =
            rs.iter().flatten().map(|p| (p.1, p.2, p.3)).collect();
        covered.sort();
        covered
    };
    let dtls13 = run(FlightConfig::dtls13());
    assert!(
        dtls13.iter().any(|r| r.len() > 1 && !whole(&r[0])),
        "DTLS 1.3 still packs after a partial fragment: {dtls13:?}"
    );
    // every byte once in both
    for rs in [&records, &dtls13] {
        let mut next = [0usize; 4];
        for (seq, off, len) in flat(rs) {
            let i = usize::from(seq) - 1;
            assert_eq!(off, next[i]);
            next[i] = off + len;
        }
        for i in 0..4 {
            assert_eq!(next[i], bodies[i].len());
        }
    }
}

/// With the DTLS 1.3 cap, `round_pending` says the rest of the round is
/// unsent, and an early transmission sends it.
#[test]
fn round_pending_after_the_cap() {
    let mut f = Flight::new(FlightConfig::dtls13()).unwrap();
    f.push(2, CERT, 1, Arc::from(&body(15 * 88, 1)[..]))
        .unwrap();
    let t = Instant::now();
    assert!(!f.round_pending());
    let mut seq = 0;
    assert_eq!(transmit(&mut f, t, 100, &mut seq).len(), 10);
    assert!(f.round_pending());
    assert!(!f.has_pending());
    assert_eq!(transmit(&mut f, t, 100, &mut seq).len(), 5);
    assert!(!f.round_pending());
}

/// A flight over the cap still gives an RTT sample, measured from the
/// transmission that carried the acknowledged records; none once a byte
/// was sent twice (RFC 9147 §5.8.2; review of PR #7).
#[test]
fn rtt_sample_for_a_flight_over_the_cap() {
    let mut f = Flight::new(FlightConfig::dtls13()).unwrap();
    f.push(2, CERT, 1, Arc::from(&body(15 * 88, 1)[..]))
        .unwrap();
    let t0 = Instant::now();
    let mut seq = 0;
    let first = transmit(&mut f, t0, 100, &mut seq);
    let t1 = t0 + Duration::from_millis(500);
    let second = transmit(&mut f, t1, 100, &mut seq);
    let o = f
        .on_ack(t1 + Duration::from_millis(70), 2, [second[0].0])
        .unwrap();
    assert_eq!(o.rtt_sample, Some(Duration::from_millis(70)));
    let o = f
        .on_ack(t1 + Duration::from_millis(80), 2, [first[0].0, second[1].0])
        .unwrap();
    assert_eq!(
        o.rtt_sample,
        Some(Duration::from_millis(80)),
        "the shortest"
    );
    // a new round resends bytes: no more samples
    transmit(&mut f, t1, 100, &mut seq);
    let rest: Vec<_> = first.iter().chain(&second).map(|r| r.0).collect();
    let o = f.on_ack(t1 + Duration::from_secs(2), 2, rest).unwrap();
    assert!(o.complete);
    assert_eq!(o.rtt_sample, None);
}

/// Forgotten records go whole, oldest first, once the remembered fragments
/// pass the limit.
#[test]
fn forgetting_is_per_record() {
    let mut cfg = FlightConfig::default();
    cfg.max_tracked_fragments = 3;
    let mut f = Flight::new(cfg).unwrap();
    for i in 0..4u16 {
        f.push(2, FIN, i, Arc::from(&body(10, i as u8)[..]))
            .unwrap();
    }
    let t = Instant::now();
    // two records of two messages each
    let records = transmit(&mut f, t, 44, &mut 0);
    assert_eq!(records.len(), 2);
    assert_eq!(pieces(&records[0].2).len(), 2);
    // 4 fragments > 3: the first record was forgotten whole
    let o = f.on_ack(t, 2, [records[0].0]).unwrap();
    assert!(!o.newly_acked);
    let o = f.on_ack(t, 2, [records[1].0]).unwrap();
    assert!(o.newly_acked);
    assert_eq!(f.unacked(2), Some(vec![]));
    assert_eq!(f.unacked(0), Some(vec![Range { start: 0, end: 10 }]));
}
