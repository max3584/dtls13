//! Forged unprotected fragments (DTLS 1.3 epoch 0, DTLS 1.2 before
//! Finished) must not end the connection, pin a message, crowd out
//! authenticated data or count as the start of the peer's next flight.
//! Regression tests for the review of PR #7.

mod common;

use common::{body, piece};
use dtls13::codec::{HandshakeFragment, HandshakeType};
use dtls13::fragment::{
    FragmentError, Protection, Push, Reassembler, ReassemblyLimits, UnprotectedReject,
};

const CERT: HandshakeType = HandshakeType::CERTIFICATE;
const U: Protection = Protection::Unprotected;
const P: Protection = Protection::Protected;

fn forged(seq: u16, length: u32) -> HandshakeFragment<'static> {
    HandshakeFragment {
        msg_type: CERT,
        length,
        message_seq: seq,
        fragment_offset: 0,
        fragment: &[0x41],
    }
}

/// The first review's probe: a forged first fragment fixed the length,
/// and the genuine message then ended the connection with
/// InconsistentLength. Now the genuine message replaces the forgery.
#[test]
fn forged_first_fragment_does_not_kill_an_unprotected_message() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    let genuine = body(500, 1);
    r.push(&forged(1, 1), U).unwrap();
    assert_eq!(
        r.push(&piece(CERT, 1, &genuine, 0, 500), U),
        Ok(Push::Buffered {
            new_bytes: true,
            complete: true,
            out_of_order: false
        })
    );
    assert_eq!(r.pop().unwrap().body, genuine);
}

/// The second review's probe: a forger sending one forgery before every
/// genuine copy of an unfragmented ServerHello kept it from ever being
/// delivered when a conflict discarded both. Last writer wins: the first
/// genuine copy is delivered.
#[test]
fn a_forgery_before_every_copy_does_not_block_a_single_fragment_message() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    let sh = body(120, 3);
    let mut delivered = None;
    for round in 0..8 {
        r.push(&forged(1, 900), U).unwrap();
        let f = HandshakeFragment::unfragmented(HandshakeType::SERVER_HELLO, 1, &sh);
        r.push(&f, U).unwrap();
        if let Some(m) = r.pop() {
            delivered = Some((round, m));
            break;
        }
    }
    let (round, m) = delivered.expect("delivered");
    assert_eq!(round, 0);
    assert_eq!((m.msg_type, m.body), (HandshakeType::SERVER_HELLO, sh));
}

/// The same probe when the genuine message is protected: it replaces the
/// forged bytes at once.
#[test]
fn protected_fragment_replaces_unprotected_bytes() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    let genuine = body(500, 1);
    r.push(&forged(1, 1), U).unwrap();
    assert!(
        r.push(&piece(CERT, 1, &genuine, 0, 200), P)
            .unwrap()
            .is_buffered()
    );
    r.push(&piece(CERT, 1, &genuine, 200, 300), P).unwrap();
    assert_eq!(r.pop().unwrap().body, genuine);
}

/// A disagreeing unprotected fragment replaces an unprotected message
/// (either may be forged; the newer wins); one that is out of range or
/// too long is dropped and the message stays.
#[test]
fn unprotected_conflicts_replace_and_bad_ones_are_drops() {
    let b = body(100, 2);
    let mut changed = b.clone();
    changed[10] ^= 1;
    for f in [
        piece(CERT, 0, &changed, 0, 20),
        piece(HandshakeType::FINISHED, 0, &b, 0, 20),
        HandshakeFragment {
            length: 300,
            ..piece(CERT, 0, &b, 0, 20)
        },
    ] {
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        r.push(&piece(CERT, 0, &b, 0, 50), U).unwrap();
        assert!(r.push(&f, U).unwrap().is_buffered());
        assert_eq!(r.buffered_bytes(), f.length as usize, "replaced");
    }
    let drops: [(HandshakeFragment<'_>, UnprotectedReject); 3] = [
        (
            HandshakeFragment {
                fragment_offset: 99,
                ..piece(CERT, 0, &b, 0, 20)
            },
            UnprotectedReject::OutOfRange,
        ),
        (
            HandshakeFragment {
                length: 1 << 20,
                ..piece(CERT, 0, &b, 0, 20)
            },
            UnprotectedReject::TooLarge,
        ),
        (
            HandshakeFragment {
                length: 7,
                fragment: &[],
                ..piece(CERT, 0, &b, 0, 20)
            },
            UnprotectedReject::Inconsistent,
        ),
    ];
    for (f, reason) in drops {
        let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
        r.push(&piece(CERT, 0, &b, 0, 50), U).unwrap();
        let snapshot = format!("{r:?}");
        let e = r.push(&f, U).unwrap_err();
        assert!(e.is_drop(), "{e}");
        assert_eq!(
            e,
            FragmentError::UnprotectedRejected {
                message_seq: 0,
                reason
            }
        );
        assert_eq!(format!("{r:?}"), snapshot, "a drop changes nothing");
    }
    // the same conflicts between protected fragments stay fatal (RFC 9147 §5.5)
    let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
    r.push(&piece(CERT, 0, &b, 0, 50), P).unwrap();
    assert!(
        r.push(&piece(CERT, 0, &changed, 0, 20), P)
            .unwrap_err()
            .is_fatal()
    );
    assert!(r.push(&forged(0, 1), P).unwrap_err().is_fatal());
}

/// Unprotected fragments never touch a message with protected bytes, even
/// when they agree with them.
#[test]
fn unprotected_fragments_do_not_touch_protected_messages() {
    let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
    let b = body(100, 3);
    r.push(&piece(CERT, 0, &b, 0, 50), P).unwrap();
    for f in [piece(CERT, 0, &b, 50, 50), forged(0, 7)] {
        assert_eq!(
            r.push(&f, U),
            Err(FragmentError::UnprotectedRejected {
                message_seq: 0,
                reason: UnprotectedReject::ProtectedMessage,
            })
        );
    }
    assert!(r.pop().is_none());
    r.push(&piece(CERT, 0, &b, 50, 50), P).unwrap();
    assert_eq!(r.pop().unwrap().body, b);
}

/// A forged fragment must not count as the start of the peer's next
/// flight: that would stop our retransmissions (implicit ACK) and hang.
#[test]
fn has_started_counts_protected_fragments_only() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    r.push(&forged(1, 10), U).unwrap();
    r.push(&forged(3, 10), U).unwrap();
    assert!(!r.has_started());
    r.push(&forged(2, 10), P).unwrap();
    assert!(r.has_started());
}

/// Forged unprotected messages claiming long lengths fill the buffers; a
/// protected message evicts them (farthest ahead first) rather than being
/// refused.
#[test]
fn protected_messages_evict_unprotected_ones() {
    let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
    // the next message (16 KiB claimed) and 8 KiB ahead, all forged
    r.push(&forged(0, 16384), U).unwrap();
    r.push(&forged(1, 4096), U).unwrap();
    r.push(&forged(2, 4096), U).unwrap();
    assert!(r.push(&forged(3, 10), U).unwrap_err().is_drop());
    assert_eq!(r.buffered_bytes(), 24 * 1024);
    // a protected message 3 needs ahead room: message 2 goes
    let m3 = body(3000, 4);
    assert!(
        r.push(&piece(CERT, 3, &m3, 0, 3000), P)
            .unwrap()
            .is_buffered()
    );
    assert_eq!(r.messages(), 3);
    // a protected message 0 replaces the forged one
    let m0 = body(16000, 5);
    r.push(&piece(CERT, 0, &m0, 0, 16000), P).unwrap();
    assert_eq!(r.pop().unwrap().body, m0);
    assert!(r.buffered_bytes() <= 24 * 1024);
}

/// Eviction is all or nothing: if dropping every unprotected message is
/// not enough, nothing is dropped.
#[test]
fn eviction_that_cannot_help_changes_nothing() {
    let limits = ReassemblyLimits::default();
    let mut r = Reassembler::new(limits).unwrap();
    let a = body(4096, 6);
    let c = body(2000, 7);
    r.push(&piece(HandshakeType::SERVER_HELLO, 1, &a, 0, 4096), P)
        .unwrap();
    r.push(&piece(CERT, 2, &c, 0, 2000), P).unwrap();
    r.push(&forged(3, 1000), U).unwrap();
    let before = r.messages();
    // 6096 protected + 1000 forged ahead of message 0; a protected 4000
    // more does not fit in the 8192 ahead budget even without the forgery
    let big = HandshakeFragment {
        msg_type: HandshakeType::SERVER_HELLO,
        length: 4000,
        message_seq: 4,
        fragment_offset: 0,
        fragment: &[1],
    };
    let e = r.push(&big, P).unwrap_err();
    assert!(matches!(e, FragmentError::BufferLimit { .. }), "{e}");
    assert_eq!(r.messages(), before);
}

/// Once every expected message is protected, unprotected fragments are
/// refused, and unprotected messages already buffered are discarded (a
/// forged complete message must not be delivered in place of the genuine
/// protected one).
#[test]
fn refuse_unprotected() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    let forged_msg = body(10, 9);
    r.push(&piece(CERT, 2, &forged_msg, 0, 10), U).unwrap();
    r.refuse_unprotected();
    assert!(r.refuses_unprotected());
    assert!(r.is_empty());
    assert_eq!(
        r.push(&piece(CERT, 1, &forged_msg, 0, 10), U),
        Err(FragmentError::UnprotectedRejected {
            message_seq: 1,
            reason: UnprotectedReject::Refused,
        })
    );
    let genuine = body(20, 1);
    r.push(&piece(CERT, 1, &genuine, 0, 20), P).unwrap();
    assert_eq!(r.pop().unwrap().body, genuine);
}

/// Unprotected fragments of delivered messages are old, like protected
/// ones.
#[test]
fn old_unprotected() {
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), 4).unwrap();
    assert_eq!(r.push(&forged(2, 99), U), Ok(Push::Old { message_seq: 2 }));
}

/// The residual risk for an all-unprotected exchange (DTLS 1.2 before
/// ChangeCipherSpec): a forger that slips a forgery between every two
/// genuine fragments of a multi-fragment message can delay it until the
/// handshake deadline, but never end the connection, and the message
/// completes as soon as its fragments arrive without a forgery between
/// them.
#[test]
fn racing_forgeries_only_delay() {
    let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
    let genuine = body(300, 7);
    for _ in 0..5 {
        r.push(&piece(CERT, 0, &genuine, 0, 150), U).unwrap();
        r.push(&forged(0, 1), U).unwrap();
        r.push(&piece(CERT, 0, &genuine, 150, 150), U).unwrap();
        assert!(r.pop().is_none());
    }
    r.push(&piece(CERT, 0, &genuine, 0, 150), U).unwrap();
    assert_eq!(r.pop().unwrap().body, genuine);
}

/// DTLS 1.2: forged messages far ahead fill the ahead budget; a genuine
/// unprotected message closer to the next one evicts them (farthest
/// first), and one farther ahead cannot evict closer ones. Nothing changes
/// on a refusal.
#[test]
fn closer_unprotected_messages_evict_farther_ones() {
    let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
    let sh = HandshakeType::SERVER_HELLO;
    let big = |seq| HandshakeFragment {
        msg_type: sh,
        length: 4096,
        message_seq: seq,
        fragment_offset: 0,
        fragment: &[9],
    };
    r.push(&big(7), U).unwrap();
    r.push(&big(8), U).unwrap();
    assert_eq!(r.ahead_bytes(), 8192);
    let m2 = body(3000, 4);
    assert!(
        r.push(&piece(sh, 2, &m2, 0, 3000), U)
            .unwrap()
            .is_buffered()
    );
    assert_eq!(r.messages(), 2, "message 8 was evicted, 7 kept");
    assert_eq!(r.ahead_bytes(), 4096 + 3000);
    // message 8 again: only messages farther than 8 may go, and there are none
    let before = format!("{r:?}");
    assert!(matches!(
        r.push(&big(8), U),
        Err(FragmentError::BufferLimit { .. })
    ));
    assert_eq!(format!("{r:?}"), before);
}

/// Errors leave everything as it was (third review): a protected fragment
/// that does not fit does not remove the unprotected message it would have
/// replaced, and an empty protected fragment erases nothing.
#[test]
fn refused_protected_fragments_change_nothing() {
    let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
    let a = body(4096, 1);
    let c = body(4000, 2);
    r.push(&piece(HandshakeType::SERVER_HELLO, 1, &a, 0, 4096), P)
        .unwrap();
    r.push(&piece(HandshakeType::SERVER_HELLO, 2, &c, 0, 4000), P)
        .unwrap();
    r.push(&forged(3, 10), U).unwrap();
    let before = format!("{r:?}");
    // a protected message 3 of 200 bytes: 8096 + 200 > 8192 even without the forgery
    let p3 = body(200, 3);
    assert!(matches!(
        r.push(&piece(CERT, 3, &p3, 0, 200), P),
        Err(FragmentError::BufferLimit { .. })
    ));
    assert_eq!(format!("{r:?}"), before);
    let empty = HandshakeFragment {
        fragment: &[],
        ..piece(CERT, 3, &p3, 0, 200)
    };
    assert!(r.push(&empty, P).is_ok());
    assert_eq!(format!("{r:?}"), before);
}
