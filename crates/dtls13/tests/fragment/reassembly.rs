//! Reassembly rules, each test with the RFC sentence it checks (RFC 9147
//! §5.2, §5.5; RFC 6347 §4.2.3).

mod common;

use common::{body, piece};
use dtls13::codec::{AlertDescription, HandshakeFragment, HandshakeType};
use dtls13::fragment::{
    DEFAULT_MAX_AHEAD_BYTES, DEFAULT_MAX_BUFFERED_BYTES, DEFAULT_MAX_MESSAGES_AHEAD, Disposition,
    FragmentError, MAX_HANDSHAKE_LEN, Protection, Push, Reassembler, ReassemblyLimits,
};

const CERT: HandshakeType = HandshakeType::CERTIFICATE;
const FIN: HandshakeType = HandshakeType::FINISHED;

fn reassembler() -> Reassembler {
    Reassembler::new(ReassemblyLimits::default()).unwrap()
}

fn buffered(new_bytes: bool, complete: bool, out_of_order: bool) -> Push {
    Push::Buffered {
        new_bytes,
        complete,
        out_of_order,
    }
}

/// RFC 9147 §5.5: "An unfragmented message is a degenerate case with
/// fragment_offset=0 and fragment_length=length."
#[test]
fn unfragmented_messages_in_order() {
    let mut r = reassembler();
    let a = body(40, 1);
    let b = body(0, 2);
    assert_eq!(
        r.push(&piece(CERT, 0, &a, 0, 40), Protection::Protected),
        Ok(buffered(true, true, false))
    );
    assert_eq!(
        r.push(
            &HandshakeFragment::unfragmented(HandshakeType::SERVER_HELLO_DONE, 1, &b),
            Protection::Protected
        ),
        Ok(buffered(true, true, true))
    );
    let m = r.pop().unwrap();
    assert_eq!((m.msg_type, m.message_seq, m.body), (CERT, 0, a));
    let m = r.pop().unwrap();
    assert_eq!(
        (m.msg_type, m.message_seq, m.body.len()),
        (HandshakeType::SERVER_HELLO_DONE, 1, 0)
    );
    assert_eq!(r.pop(), None);
    assert_eq!(r.next_seq(), 2);
    assert!(r.is_empty());
}

/// RFC 9147 §5.2: "If the sequence number is greater than
/// next_receive_seq, the implementation SHOULD queue the message"; the
/// messages come out in message_seq order.
#[test]
fn later_messages_wait_for_the_earlier_ones() {
    let mut r = reassembler();
    let bodies: Vec<_> = (0..4).map(|i| body(10 + i, i as u8)).collect();
    for seq in [3u16, 1, 2] {
        let b = &bodies[usize::from(seq)];
        assert_eq!(
            r.push(&piece(FIN, seq, b, 0, b.len()), Protection::Protected),
            Ok(buffered(true, true, true))
        );
        assert_eq!(r.pop(), None);
    }
    assert_eq!(r.messages(), 3);
    r.push(
        &piece(FIN, 0, &bodies[0], 0, bodies[0].len()),
        Protection::Protected,
    )
    .unwrap();
    for (seq, b) in bodies.iter().enumerate() {
        let m = r.pop().unwrap();
        assert_eq!(m.message_seq as usize, seq);
        assert_eq!(&m.body, b);
    }
}

/// RFC 9147 §5.2: "If the sequence number is less than next_receive_seq,
/// the message MUST be discarded."
#[test]
fn delivered_messages_are_old() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 5).unwrap();
    let b = body(10, 0);
    for seq in [0, 4] {
        assert_eq!(
            r.push(&piece(FIN, seq, &b, 0, 10), Protection::Protected),
            Ok(Push::Old { message_seq: seq })
        );
    }
    // even a fragment that would be an error for a live message
    let bad = HandshakeFragment {
        msg_type: FIN,
        length: 1,
        message_seq: 3,
        fragment_offset: 7,
        fragment: b"zz",
    };
    assert_eq!(
        r.push(&bad, Protection::Protected),
        Ok(Push::Old { message_seq: 3 })
    );
    assert!(r.is_empty());
    r.push(&piece(FIN, 5, &b, 0, 10), Protection::Protected)
        .unwrap();
    r.pop().unwrap();
    assert_eq!(
        r.push(&piece(FIN, 5, &b, 0, 10), Protection::Protected),
        Ok(Push::Old { message_seq: 5 })
    );
}

/// RFC 9147 §5.5: "DTLS implementations MUST be able to handle
/// overlapping fragment ranges. This allows senders to retransmit
/// handshake messages with smaller fragment sizes if the PMTU estimate
/// changes."
#[test]
fn retransmission_with_smaller_fragments_overlaps() {
    let mut r = reassembler();
    let b = body(3000, 9);
    // first transmission: 1200-byte fragments, the second one lost
    r.push(&piece(CERT, 0, &b, 0, 1200), Protection::Protected)
        .unwrap();
    r.push(&piece(CERT, 0, &b, 2400, 600), Protection::Protected)
        .unwrap();
    // retransmission with 500-byte fragments
    let mut off = 0;
    while off < 3000 {
        let len = 500.min(3000 - off);
        let p = r
            .push(&piece(CERT, 0, &b, off, len), Protection::Protected)
            .unwrap();
        let fresh = (1200..2400).contains(&off) || (off < 1200 && off + len > 1200);
        assert!(p.is_buffered());
        if let Push::Buffered { new_bytes, .. } = p {
            assert_eq!(new_bytes, fresh, "offset {off}");
        }
        off += len;
    }
    assert_eq!(r.pop().unwrap().body, b);
}

/// Every byte already buffered: a duplicate, still `Buffered` (the record
/// may be acknowledged, RFC 9147 §7).
#[test]
fn duplicates() {
    let mut r = reassembler();
    let b = body(100, 3);
    r.push(&piece(CERT, 0, &b, 0, 60), Protection::Protected)
        .unwrap();
    assert_eq!(
        r.push(&piece(CERT, 0, &b, 0, 60), Protection::Protected),
        Ok(buffered(false, false, false))
    );
    assert_eq!(
        r.push(&piece(CERT, 0, &b, 10, 20), Protection::Protected),
        Ok(buffered(false, false, false))
    );
    assert_eq!(r.buffered_bytes(), 100);
    r.push(&piece(CERT, 0, &b, 60, 40), Protection::Protected)
        .unwrap();
    // duplicates of a complete message waiting to be popped
    assert_eq!(
        r.push(&piece(CERT, 0, &b, 0, 100), Protection::Protected),
        Ok(buffered(false, true, false))
    );
    assert_eq!(r.pop().unwrap().body, b);
}

/// RFC 9147 §7.1: an ACK is recommended for a fragment "which is out of
/// order, either because it is not the next expected message or because
/// it is not the next piece of the current message".
#[test]
fn out_of_order_flag() {
    let mut r = reassembler();
    let b = body(100, 4);
    let ooo = |p: Push| match p {
        Push::Buffered { out_of_order, .. } => out_of_order,
        Push::Old { .. } => panic!(),
        _ => panic!(),
    };
    assert!(ooo(r
        .push(&piece(CERT, 0, &b, 50, 10), Protection::Protected)
        .unwrap())); // a gap before it
    assert!(!ooo(r
        .push(&piece(CERT, 0, &b, 0, 20), Protection::Protected)
        .unwrap())); // the next piece
    assert!(!ooo(r
        .push(&piece(CERT, 0, &b, 20, 10), Protection::Protected)
        .unwrap())); // the next piece
    assert!(!ooo(r
        .push(&piece(CERT, 0, &b, 25, 10), Protection::Protected)
        .unwrap())); // overlaps the prefix
    assert!(ooo(r
        .push(&piece(CERT, 0, &b, 70, 10), Protection::Protected)
        .unwrap())); // after a gap
    assert!(ooo(r
        .push(&piece(CERT, 1, &b, 0, 10), Protection::Protected)
        .unwrap())); // the next message
}

/// RFC 9147 §5.5: "Senders MUST NOT change handshake message bytes upon
/// retransmission. Receivers MAY check that retransmitted bytes are
/// identical and SHOULD abort the handshake with an "illegal_parameter"
/// alert if the value of a byte changes."
#[test]
fn changed_bytes_are_refused() {
    let mut r = reassembler();
    let b = body(100, 5);
    r.push(&piece(CERT, 0, &b, 20, 30), Protection::Protected)
        .unwrap();
    let mut forged = b.clone();
    forged[33] ^= 1;
    let e = r
        .push(&piece(CERT, 0, &forged, 0, 40), Protection::Protected)
        .unwrap_err();
    assert_eq!(
        e,
        FragmentError::ConflictingBytes {
            message_seq: 0,
            offset: 33
        }
    );
    assert_eq!(e.disposition(), Disposition::Fatal);
    assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
    // nothing of the refused fragment was taken
    r.push(&piece(CERT, 0, &b, 0, 100), Protection::Protected)
        .unwrap();
    assert_eq!(r.pop().unwrap().body, b);
}

/// A change in a byte of a message that is complete but not yet popped.
#[test]
fn changed_bytes_after_completion() {
    let mut r = reassembler();
    let b = body(10, 6);
    r.push(&piece(FIN, 0, &b, 0, 10), Protection::Protected)
        .unwrap();
    let mut forged = b.clone();
    forged[9] ^= 0x80;
    assert_eq!(
        r.push(&piece(FIN, 0, &forged, 9, 1), Protection::Protected),
        Err(FragmentError::ConflictingBytes {
            message_seq: 0,
            offset: 9
        })
    );
}

/// RFC 9147 §5.5: "The length field in all messages is the same as the
/// length field of the original message."
#[test]
fn inconsistent_length_and_type() {
    let mut r = reassembler();
    let b = body(100, 7);
    r.push(&piece(CERT, 0, &b, 0, 10), Protection::Protected)
        .unwrap();
    let other = HandshakeFragment {
        length: 101,
        ..piece(CERT, 0, &b, 10, 10)
    };
    let e = r.push(&other, Protection::Protected).unwrap_err();
    assert_eq!(e, FragmentError::InconsistentLength { message_seq: 0 });
    assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
    let e = r
        .push(&piece(FIN, 0, &b, 10, 10), Protection::Protected)
        .unwrap_err();
    assert_eq!(e, FragmentError::InconsistentType { message_seq: 0 });
    assert!(e.is_fatal());
    assert_eq!(r.buffered_bytes(), 100);
}

/// A hand-built fragment past the end of its message (the codec never
/// decodes one).
#[test]
fn fragment_past_the_end() {
    let mut r = reassembler();
    let f = HandshakeFragment {
        msg_type: FIN,
        length: 4,
        message_seq: 0,
        fragment_offset: 2,
        fragment: b"abc",
    };
    let e = r.push(&f, Protection::Protected).unwrap_err();
    assert_eq!(e, FragmentError::FragmentOutOfRange { message_seq: 0 });
    assert_eq!(e.alert(), Some(AlertDescription::DECODE_ERROR));
    let f = HandshakeFragment {
        fragment_offset: u32::MAX,
        ..f
    };
    assert!(r.push(&f, Protection::Protected).unwrap_err().is_fatal());
    assert!(r.is_empty());
}

/// The per-type limits of docs/DESIGN.md §5.4 (Q2), at and past the
/// boundary.
#[test]
fn message_length_limits_by_type() {
    for (t, max) in [
        (HandshakeType::CLIENT_HELLO, 8192),
        (HandshakeType::CERTIFICATE, 16384),
        (HandshakeType::SERVER_HELLO, 4096),
        (HandshakeType::FINISHED, 1024),
        (HandshakeType::CLIENT_KEY_EXCHANGE, 1024),
    ] {
        let mut r = reassembler();
        let at = HandshakeFragment {
            msg_type: t,
            length: max,
            message_seq: 0,
            fragment_offset: 0,
            fragment: &[1],
        };
        assert!(r.push(&at, Protection::Protected).is_ok(), "{t:?}");
        let mut r = reassembler();
        let past = HandshakeFragment {
            length: max + 1,
            ..at
        };
        let e = r.push(&past, Protection::Protected).unwrap_err();
        assert_eq!(
            e,
            FragmentError::MessageTooLarge {
                msg_type: t,
                len: max as usize + 1,
                max: max as usize
            }
        );
        assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
        assert!(r.is_empty(), "nothing allocated for a refused message");
    }
}

/// RFC 9147 §5.2: a message far ahead "MAY" be discarded; past the limit
/// it is dropped and must not be acknowledged.
#[test]
fn too_far_ahead() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 10).unwrap();
    let b = body(5, 8);
    let last = 10 + DEFAULT_MAX_MESSAGES_AHEAD;
    assert!(
        r.push(&piece(FIN, last, &b, 0, 5), Protection::Protected)
            .is_ok()
    );
    let e = r
        .push(&piece(FIN, last + 1, &b, 0, 5), Protection::Protected)
        .unwrap_err();
    assert_eq!(
        e,
        FragmentError::TooFarAhead {
            message_seq: last + 1,
            next: 10
        }
    );
    assert_eq!(e.disposition(), Disposition::Drop);
    assert_eq!(e.alert(), None);
    assert_eq!(
        r.push(&piece(FIN, u16::MAX, &b, 0, 5), Protection::Protected)
            .unwrap_err()
            .disposition(),
        Disposition::Drop
    );
    let only_next = ReassemblyLimits::default().with_max_messages_ahead(0);
    let mut r = Reassembler::new(only_next).unwrap();
    assert!(
        r.push(&piece(FIN, 1, &b, 0, 5), Protection::Protected)
            .unwrap_err()
            .is_drop()
    );
    assert!(
        r.push(&piece(FIN, 0, &b, 0, 5), Protection::Protected)
            .is_ok()
    );
}

/// Messages ahead of the next one share a smaller budget, so the next
/// message (up to the largest limit) always fits beside them.
#[test]
fn messages_ahead_cannot_crowd_out_the_next_one() {
    let mut r = reassembler();
    // fill the ahead budget with 3000-byte ServerHellos (claimed length,
    // one byte sent)
    let mut seq = 1;
    loop {
        let f = HandshakeFragment {
            msg_type: HandshakeType::SERVER_HELLO,
            length: 3000,
            message_seq: seq,
            fragment_offset: 0,
            fragment: &[0],
        };
        match r.push(&f, Protection::Protected) {
            Ok(_) => seq += 1,
            Err(FragmentError::BufferLimit { needed, available }) => {
                assert_eq!(needed, 3000);
                assert_eq!(available, DEFAULT_MAX_AHEAD_BYTES - 6000);
                break;
            }
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(seq, 3);
    assert_eq!(r.ahead_bytes(), 6000);
    // a 16 KiB Certificate as the next message still fits
    let cert = body(16384, 1);
    r.push(&piece(CERT, 0, &cert, 0, 16384), Protection::Protected)
        .unwrap();
    assert_eq!(r.buffered_bytes(), 16384 + 6000);
    assert!(r.buffered_bytes() <= DEFAULT_MAX_BUFFERED_BYTES);
    assert_eq!(r.pop().unwrap().body, cert);
    // the messages ahead move up; message 1 is the next one now
    assert_eq!(r.ahead_bytes(), 3000);
}

/// The total bound applies to the next message too when the caller does
/// not pop complete messages.
#[test]
fn total_bound() {
    let limits = ReassemblyLimits::default()
        .with_max_buffered_bytes(2048)
        .with_max_ahead_bytes(0)
        .with_default_max_message_len(1024)
        .with_max_message_len(HandshakeType::CLIENT_HELLO, 1024)
        .with_max_message_len(CERT, 1024)
        .with_max_message_len(HandshakeType::SERVER_HELLO, 1024)
        .with_max_message_len(HandshakeType::ENCRYPTED_EXTENSIONS, 1024)
        .with_max_message_len(HandshakeType::CERTIFICATE_REQUEST, 1024)
        .with_max_message_len(HandshakeType::NEW_SESSION_TICKET, 1024);
    let mut r = Reassembler::new(limits).unwrap();
    let b = body(1024, 0);
    r.push(&piece(FIN, 0, &b, 0, 1024), Protection::Protected)
        .unwrap();
    // message 1 is ahead and the ahead budget is 0
    assert!(
        r.push(&piece(FIN, 1, &b, 0, 1), Protection::Protected)
            .unwrap_err()
            .is_drop()
    );
    r.pop().unwrap();
    r.push(&piece(FIN, 1, &b, 0, 1024), Protection::Protected)
        .unwrap();
}

#[test]
fn limits_are_validated() {
    let too_long = ReassemblyLimits::default()
        .with_max_message_len(CERT, MAX_HANDSHAKE_LEN + 1)
        .with_max_buffered_bytes(usize::MAX);
    assert!(matches!(
        Reassembler::new(too_long),
        Err(FragmentError::InvalidConfig(_))
    ));
    let no_room = ReassemblyLimits::default().with_max_buffered_bytes(16384);
    assert!(matches!(
        Reassembler::new(no_room),
        Err(FragmentError::InvalidConfig(_))
    ));
    let defaults = ReassemblyLimits::default();
    assert_eq!(defaults.largest_message_len(), 16384);
    assert_eq!(defaults.max_message_len(HandshakeType(200)), 1024);
    assert!(defaults.validate().is_ok());
}

/// RFC 9147 erratum 8048: message_seq never wraps. After message 65535
/// every fragment is old.
#[test]
fn the_last_message_seq() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), u16::MAX).unwrap();
    let b = body(3, 0);
    r.push(&piece(FIN, u16::MAX, &b, 0, 3), Protection::Protected)
        .unwrap();
    assert_eq!(r.pop().unwrap().message_seq, u16::MAX);
    assert_eq!(r.next_seq(), 65536);
    assert_eq!(
        r.push(&piece(FIN, 0, &b, 0, 3), Protection::Protected),
        Ok(Push::Old { message_seq: 0 })
    );
    assert_eq!(
        r.push(&piece(FIN, u16::MAX, &b, 0, 3), Protection::Protected),
        Ok(Push::Old {
            message_seq: u16::MAX
        })
    );
}

/// A zero-length fragment of a non-empty message carries nothing and
/// allocates nothing.
#[test]
fn empty_fragment_of_a_message() {
    let mut r = reassembler();
    let f = HandshakeFragment {
        msg_type: CERT,
        length: 16384,
        message_seq: 0,
        fragment_offset: 100,
        fragment: &[],
    };
    assert_eq!(
        r.push(&f, Protection::Protected),
        Ok(buffered(false, false, true))
    );
    assert!(r.is_empty());
    assert_eq!(r.buffered_bytes(), 0);
}

/// Several messages in one record, the way the codec hands them out
/// (RFC 9147 §5.5: "multiple handshake messages may be placed in the same
/// DTLS record").
#[test]
fn several_fragments_in_one_record() {
    use dtls13::codec::{Encode, handshake_fragments};
    let a = body(30, 1);
    let c = body(500, 2);
    let mut record = Vec::new();
    for f in [
        HandshakeFragment::unfragmented(HandshakeType::ENCRYPTED_EXTENSIONS, 1, &a),
        piece(CERT, 2, &c, 0, 200),
    ] {
        record.extend(f.encode_to_vec().unwrap());
    }
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    for f in handshake_fragments(&record) {
        r.push(&f.unwrap(), Protection::Protected).unwrap();
    }
    assert_eq!(r.pop().unwrap().body, a);
    assert_eq!(r.pop(), None);
    r.push(&piece(CERT, 2, &c, 200, 300), Protection::Protected)
        .unwrap();
    assert_eq!(r.pop().unwrap().body, c);
}

#[test]
fn errors_change_nothing() {
    let mut r = reassembler();
    let b = body(200, 3);
    r.push(&piece(CERT, 0, &b, 0, 50), Protection::Protected)
        .unwrap();
    r.push(&piece(CERT, 2, &b, 0, 50), Protection::Protected)
        .unwrap();
    let snapshot = format!("{r:?}");
    let mut forged = b.clone();
    forged[10] ^= 1;
    let attempts = [
        piece(CERT, 0, &forged, 0, 20),
        piece(FIN, 0, &b, 60, 20),
        HandshakeFragment {
            length: 199,
            ..piece(CERT, 2, &b, 60, 20)
        },
        piece(CERT, 100, &b, 0, 10),
    ];
    for f in attempts {
        assert!(r.push(&f, Protection::Protected).is_err());
        assert_eq!(format!("{r:?}"), snapshot);
    }
}

/// `received_bytes` counts the bytes held: overlaps once, a message that
/// an unprotected conflicting fragment replaced only for what it brought,
/// a complete message whole.
#[test]
fn received_bytes() {
    let mut r = reassembler();
    let b = body(300, 1);
    assert_eq!(r.received_bytes(), 0);
    r.push(&piece(CERT, 0, &b, 0, 100), Protection::Unprotected)
        .unwrap();
    r.push(&piece(CERT, 0, &b, 50, 100), Protection::Unprotected)
        .unwrap();
    r.push(&piece(CERT, 0, &b, 200, 50), Protection::Unprotected)
        .unwrap();
    assert_eq!(r.received_bytes(), 200);
    assert_eq!(r.buffered_bytes(), 300);
    // a conflicting unprotected fragment replaces the message
    let other = body(300, 9);
    r.push(&piece(CERT, 0, &other, 0, 30), Protection::Unprotected)
        .unwrap();
    assert_eq!(r.received_bytes(), 30);
    r.push(&piece(CERT, 0, &other, 0, 300), Protection::Unprotected)
        .unwrap();
    assert_eq!(r.received_bytes(), 300);
    let m = r.pop().unwrap();
    assert_eq!(m.body, other);
    assert_eq!(r.received_bytes(), 0);
}

/// `next_ready_protection` (for DTLS 1.2, docs/DESIGN.md §3.12, "As
/// implemented (M11)"): the protection of the message `pop` would return,
/// so that a protected Finished that came before the ChangeCipherSpec can
/// wait in place.
#[test]
fn the_protection_of_the_next_ready_message() {
    let mut r = reassembler();
    assert_eq!(r.next_ready_protection(), None);
    let a = body(20, 3);
    let b = body(12, 4);
    // message 1 (protected) is complete, message 0 is not there yet
    r.push(&piece(FIN, 1, &b, 0, 12), Protection::Protected)
        .unwrap();
    assert_eq!(r.next_ready_protection(), None);
    // message 0, unprotected, half of it
    r.push(&piece(CERT, 0, &a, 0, 10), Protection::Unprotected)
        .unwrap();
    assert_eq!(r.next_ready_protection(), None);
    r.push(&piece(CERT, 0, &a, 10, 10), Protection::Unprotected)
        .unwrap();
    assert_eq!(r.next_ready_protection(), Some(Protection::Unprotected));
    assert_eq!(r.pop().unwrap().message_seq, 0);
    assert_eq!(r.next_ready_protection(), Some(Protection::Protected));
    // peeking takes nothing
    assert_eq!(r.next_ready_protection(), Some(Protection::Protected));
    assert_eq!(r.pop().unwrap().message_seq, 1);
    assert_eq!(r.next_ready_protection(), None);
}
