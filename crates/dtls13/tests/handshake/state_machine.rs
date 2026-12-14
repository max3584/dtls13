//! The server's state machine against a client that breaks the rules:
//! unexpected messages and record types, a bad Finished, broken fragments,
//! bad ACKs and alerts, forged unprotected records, early data, and the
//! retransmission paths (RFC 9147 §5.8, §7) on simulated time. Each test
//! quotes the rule it checks (docs/DESIGN.md §9.1, "State-machine negative
//! tests").

mod common;

use std::time::Duration;

use common::*;
use dtls13::codec::{AlertDescription, ContentType, HandshakeFragment, HandshakeType};
use dtls13::server::{Error, Event};

/// The client's Finished is message 2: ClientHello1 was 0, ClientHello2 1.
const FIN_SEQ: u16 = 2;

/// A pair whose client has the server's flight and has not sent its own.
fn waiting() -> (Pair, Vec<Vec<u8>>) {
    let mut p = Pair::new(server_config(), ClientConfig::new());
    let fin = p.until_final_flight();
    assert!(p.conn().is_handshaking());
    (p, fin)
}

/// Sends one protected handshake record (epoch 2) with one message.
fn send_message(p: &mut Pair, t: HandshakeType, seq: u16, body: &[u8]) {
    let frag = HandshakeFragment::unfragmented(t, seq, body);
    send_fragments(p, &[frag]);
}

fn send_fragments(p: &mut Pair, frags: &[HandshakeFragment<'_>]) {
    let mut out = vec![0u8; 4096];
    let n = p.client.seal_fragments(2, frags, &mut out);
    out.truncate(n);
    p.deliver(out);
}

/// The alert the server ended with: from its error, and as the client
/// received it (protected, epoch 2).
fn ended_with(p: &mut Pair) -> AlertDescription {
    let err = p.failed().cloned().expect("the server failed");
    let alert = err.alert().expect("an alert");
    assert!(p.conn().is_closed());
    p.server_to_client();
    let (_, got, received) = p.client.failure().expect("the client got the alert");
    assert!(received);
    assert_eq!(got, Some(alert));
    // sent once (RFC 9147 §5.10)
    assert!(p.server_output().is_empty());
    alert
}

#[test]
fn a_bad_finished_ends_with_decrypt_error() {
    // RFC 8446 §4.4.4: "Recipients of Finished messages MUST verify that
    // the contents are correct and if incorrect MUST terminate the
    // connection with a "decrypt_error" alert."
    let mut cfg = ClientConfig::new();
    cfg.misbehave.bad_finished = true;
    let mut p = Pair::new(server_config(), cfg);
    for d in p.until_final_flight() {
        p.deliver(d);
    }
    assert_eq!(ended_with(&mut p), AlertDescription::DECRYPT_ERROR);
    assert!(!p.complete());
}

#[test]
fn a_finished_of_the_wrong_length_ends_with_decrypt_error() {
    for len in [0usize, 31, 33, 48] {
        let (mut p, _) = waiting();
        send_message(&mut p, HandshakeType::FINISHED, FIN_SEQ, &vec![0u8; len]);
        assert_eq!(
            ended_with(&mut p),
            AlertDescription::DECRYPT_ERROR,
            "len {len}"
        );
    }
}

#[test]
fn messages_out_of_order_end_with_unexpected_message() {
    // RFC 8446 §4: "a peer which receives a handshake message in an
    // unexpected order MUST abort the handshake with an
    // "unexpected_message" alert". Without a CertificateRequest the client
    // sends Finished only (RFC 8446 §4.4.2: a client sends a Certificate
    // only when asked).
    let cases: [(HandshakeType, &[u8]); 9] = [
        (HandshakeType::CERTIFICATE, &[0, 0, 0, 0]),
        (HandshakeType::CERTIFICATE_VERIFY, &[4, 3, 0, 0]),
        (HandshakeType::ENCRYPTED_EXTENSIONS, &[0, 0]),
        (HandshakeType::CERTIFICATE_REQUEST, &[0, 0, 0]),
        (
            HandshakeType::NEW_SESSION_TICKET,
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
        ),
        (HandshakeType::KEY_UPDATE, &[0]),
        (HandshakeType::END_OF_EARLY_DATA, &[]),
        (HandshakeType(99), &[1, 2, 3]),
        (HandshakeType::HELLO_REQUEST, &[]),
    ];
    for (t, body) in cases {
        let (mut p, _) = waiting();
        send_message(&mut p, t, FIN_SEQ, body);
        assert_eq!(
            ended_with(&mut p),
            AlertDescription::UNEXPECTED_MESSAGE,
            "{t:?}"
        );
    }
    // a protected ClientHello or ServerHello
    for t in [HandshakeType::CLIENT_HELLO, HandshakeType::SERVER_HELLO] {
        let (mut p, _) = waiting();
        let (_, ch) = client_hello1(ClientConfig::new());
        let body = plain_handshake(&ch).unwrap().3;
        send_message(&mut p, t, FIN_SEQ, &body);
        // unexpected by its type: a ClientHello body that does not decode
        // as a ServerHello changes nothing
        assert_eq!(
            ended_with(&mut p),
            AlertDescription::UNEXPECTED_MESSAGE,
            "{t:?}"
        );
    }
}

/// A DTLS ClientHello body offering TLS_AES_128_GCM_SHA256 with the
/// cookie extension twice (RFC 8446 §4.2: "There MUST NOT be more than
/// one extension of the same type in a given extension block").
fn client_hello_with_two_cookies() -> Vec<u8> {
    let mut b = vec![0xfe, 0xfd];
    b.extend([7u8; 32]); // random
    b.push(0); // legacy_session_id
    b.push(0); // legacy_cookie
    b.extend([0, 2, 0x13, 0x01]); // cipher_suites
    b.extend([1, 0]); // legacy_compression_methods
    let cookie = [0u8, 44, 0, 3, 0, 1, 0x55];
    let ext = [cookie, cookie].concat();
    b.extend((ext.len() as u16).to_be_bytes());
    b.extend(ext);
    b
}

#[test]
fn an_unexpected_message_is_refused_before_its_body_is_parsed() {
    // Found by state-machine learning (state-learning/, docs/DESIGN.md
    // §9.6): TLS-Attacker's third ClientHello, sent under the handshake
    // keys with its cookie extension twice, was answered with
    // illegal_parameter, the alert of the body's decoding. The message is
    // out of order whatever its body holds: RFC 8446 §4, "a peer which
    // receives a handshake message in an unexpected order MUST abort the
    // handshake with an "unexpected_message" alert".
    let body = client_hello_with_two_cookies();
    let bodies: [&[u8]; 3] = [&body, &body[..10], &[0xff; 3]];
    for body in bodies {
        let (mut p, _) = waiting();
        send_message(&mut p, HandshakeType::CLIENT_HELLO, FIN_SEQ, body);
        assert_eq!(ended_with(&mut p), AlertDescription::UNEXPECTED_MESSAGE);
    }
    // the expected type with a body that does not decode is still a
    // decoding error (RFC 8446 §6.2)
    let (mut p, _) = waiting();
    send_message(&mut p, HandshakeType::FINISHED, FIN_SEQ, &[]);
    assert_ne!(ended_with(&mut p), AlertDescription::UNEXPECTED_MESSAGE);
}

#[test]
fn a_message_after_finished_in_its_record_is_refused() {
    // RFC 8446 §5.1: "Implementations MUST verify that all messages
    // immediately preceding a key change align with a record boundary; if
    // not, then they MUST terminate the connection with an
    // "unexpected_message" alert."
    let (mut p, _) = waiting();
    let fin = HandshakeFragment::unfragmented(HandshakeType::FINISHED, FIN_SEQ, &[0; 32]);
    let more = HandshakeFragment::unfragmented(HandshakeType::KEY_UPDATE, FIN_SEQ + 1, &[0]);
    send_fragments(&mut p, &[fin, more]);
    assert_eq!(ended_with(&mut p), AlertDescription::UNEXPECTED_MESSAGE);
}

#[test]
fn broken_protected_fragments_are_fatal() {
    // a fragment that does not decode (RFC 8446 §6.2: decode_error)
    let (mut p, _) = waiting();
    let mut out = vec![0u8; 256];
    let n = p.client.seal_in(
        2,
        ContentType::HANDSHAKE,
        &[20, 0, 0, 32, 0, 2, 0, 0],
        &mut out,
    );
    out.truncate(n);
    p.deliver(out);
    assert_eq!(ended_with(&mut p), AlertDescription::DECODE_ERROR);

    // RFC 9147 §5.5: "Receivers ... SHOULD abort the handshake with an
    // "illegal_parameter" alert if the value of a byte changes"
    let (mut p, _) = waiting();
    let body = [7u8; 32];
    let first = HandshakeFragment {
        msg_type: HandshakeType::FINISHED,
        length: 40,
        message_seq: FIN_SEQ,
        fragment_offset: 0,
        fragment: &body[..20],
    };
    let changed = [8u8; 32];
    let overlap = HandshakeFragment {
        msg_type: HandshakeType::FINISHED,
        length: 40,
        message_seq: FIN_SEQ,
        fragment_offset: 10,
        fragment: &changed[..20],
    };
    send_fragments(&mut p, &[first]);
    send_fragments(&mut p, &[overlap]);
    assert_eq!(ended_with(&mut p), AlertDescription::ILLEGAL_PARAMETER);

    // fragments that disagree on the length
    let (mut p, _) = waiting();
    let a = HandshakeFragment {
        msg_type: HandshakeType::FINISHED,
        length: 40,
        message_seq: FIN_SEQ,
        fragment_offset: 0,
        fragment: &body[..10],
    };
    let b = HandshakeFragment {
        msg_type: HandshakeType::FINISHED,
        length: 41,
        message_seq: FIN_SEQ,
        fragment_offset: 20,
        fragment: &body[..10],
    };
    send_fragments(&mut p, &[a]);
    send_fragments(&mut p, &[b]);
    assert_eq!(ended_with(&mut p), AlertDescription::ILLEGAL_PARAMETER);

    // a message longer than its limit (1 KiB for Finished, docs/DESIGN.md
    // §5.4)
    let (mut p, _) = waiting();
    let big = HandshakeFragment {
        msg_type: HandshakeType::FINISHED,
        length: 5000,
        message_seq: FIN_SEQ,
        fragment_offset: 0,
        fragment: &body[..10],
    };
    send_fragments(&mut p, &[big]);
    assert_eq!(ended_with(&mut p), AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn application_data_in_the_handshake_epoch_is_refused() {
    // RFC 8446 §2: application data is protected with the application
    // traffic keys only; the record is authentic, so it is the peer's
    // error (RFC 8446 §5: "unexpected_message")
    let (mut p, _) = waiting();
    let mut out = vec![0u8; 256];
    let n = p
        .client
        .seal_in(2, ContentType::APPLICATION_DATA, b"too early", &mut out);
    out.truncate(n);
    p.deliver(out);
    assert_eq!(ended_with(&mut p), AlertDescription::UNEXPECTED_MESSAGE);
}

#[test]
fn unknown_protected_content_types_are_refused() {
    // RFC 8446 §5: "If a TLS implementation receives an unexpected record
    // type, it MUST terminate the connection with an "unexpected_message"
    // alert." DTLS 1.3 has no ChangeCipherSpec.
    for ct in [
        ContentType::CHANGE_CIPHER_SPEC,
        ContentType::HEARTBEAT,
        ContentType(99),
    ] {
        let (mut p, _) = waiting();
        let mut out = vec![0u8; 256];
        let n = p.client.seal_in(2, ct, &[1], &mut out);
        out.truncate(n);
        p.deliver(out);
        assert_eq!(
            ended_with(&mut p),
            AlertDescription::UNEXPECTED_MESSAGE,
            "{ct:?}"
        );
    }
}

#[test]
fn an_ack_naming_a_higher_epoch_is_refused() {
    // RFC 9147 §7: "ACK records MUST be sent with an epoch which is equal
    // to or higher than the record which is being acknowledged"; erratum
    // 8108: illegal_parameter
    let (mut p, _) = waiting();
    let ack = dtls13::codec::Ack {
        record_numbers: dtls13::codec::List::from_items(&[dtls13::codec::RecordNumber {
            epoch: 3,
            sequence_number: 0,
        }]),
    };
    let body = dtls13::codec::Encode::encode_to_vec(&ack).unwrap();
    let mut out = vec![0u8; 256];
    let n = p.client.seal_in(2, ContentType::ACK, &body, &mut out);
    out.truncate(n);
    p.deliver(out);
    assert_eq!(ended_with(&mut p), AlertDescription::ILLEGAL_PARAMETER);

    // a malformed ACK: decode_error
    let (mut p, _) = waiting();
    let mut out = vec![0u8; 256];
    let n = p.client.seal_in(2, ContentType::ACK, &[0, 5, 1], &mut out);
    out.truncate(n);
    p.deliver(out);
    assert_eq!(ended_with(&mut p), AlertDescription::DECODE_ERROR);
}

#[test]
fn a_fatal_alert_ends_the_connection_without_an_answer() {
    // RFC 8446 §6.2: "Upon receiving an error alert ... MUST NOT allow any
    // further data to be sent or received"; RFC 8446 §6: in TLS 1.3 every
    // alert but close_notify and user_canceled is fatal, whatever its
    // level
    for (level, desc) in [(2u8, 40u8), (1, 42), (2, 255)] {
        let (mut p, _) = waiting();
        let mut out = vec![0u8; 256];
        let n = p
            .client
            .seal_in(2, ContentType::ALERT, &[level, desc], &mut out);
        out.truncate(n);
        p.deliver(out);
        assert_eq!(
            p.failed(),
            Some(&Error::AlertReceived(AlertDescription(desc)))
        );
        assert!(p.conn().is_closed());
        assert!(p.server_output().is_empty(), "no alert in return");
    }
    // a malformed alert is the peer's error
    let (mut p, _) = waiting();
    let mut out = vec![0u8; 256];
    let n = p
        .client
        .seal_in(2, ContentType::ALERT, &[2, 40, 0], &mut out);
    out.truncate(n);
    p.deliver(out);
    assert_eq!(ended_with(&mut p), AlertDescription::DECODE_ERROR);
}

#[test]
fn user_canceled_is_not_fatal() {
    // RFC 8446 §6.1: user_canceled "is generally a warning" and is followed
    // by close_notify
    let (mut p, fin) = waiting();
    let mut out = vec![0u8; 256];
    let n = p.client.seal_in(2, ContentType::ALERT, &[1, 90], &mut out);
    out.truncate(n);
    p.deliver(out);
    assert!(p.failed().is_none());
    for d in fin {
        p.deliver(d);
    }
    assert!(p.complete());
}

#[test]
fn unprotected_alerts_and_acks_are_ignored() {
    // An epoch-0 alert or ACK is not authenticated (RFC 9147 §4.5.2;
    // docs/DESIGN.md §3.12, "As implemented (M8)"): forged ones change
    // nothing.
    let (mut p, fin) = waiting();
    let mut out = vec![0u8; 64];
    let n = client::plaintext(ContentType::ALERT, 77, &[2, 40], &mut out);
    p.deliver(out[..n].to_vec());
    let ack = [0u8, 16, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    let n = client::plaintext(ContentType::ACK, 78, &ack, &mut out);
    p.deliver(out[..n].to_vec());
    assert!(p.failed().is_none());
    assert_eq!(p.conn().stats().unprotected_ignored, 2);
    for d in fin {
        p.deliver(d);
    }
    assert!(p.complete());
}

#[test]
fn forged_unprotected_handshake_records_change_nothing() {
    // `dtls13::fragment`, refuse_unprotected: once the server has the last
    // ClientHello, every message the client may send is protected
    let (mut p, fin) = waiting();
    for seq in [0u16, 1, 2, 3, 9, 65535] {
        for t in [
            HandshakeType::FINISHED,
            HandshakeType::CLIENT_HELLO,
            HandshakeType::CERTIFICATE,
        ] {
            let d = client::plaintext_handshake(t, seq, u64::from(seq) + 100, &[0xee; 32]);
            p.deliver(d);
        }
    }
    assert!(p.failed().is_none());
    assert!(p.conn().stats().fragments_dropped > 0);
    for d in fin {
        p.deliver(d);
    }
    assert!(p.complete());
    // and after the handshake every unprotected record is discarded
    let before = p.conn().stats().records_discarded;
    let d = client::plaintext_handshake(HandshakeType::FINISHED, 9, 500, &[0; 32]);
    p.deliver(d);
    assert_eq!(p.conn().stats().records_discarded, before + 1);
}

#[test]
fn early_data_records_are_discarded() {
    // docs/DESIGN.md §2: no 0-RTT; records of epoch 1 have no keys and are
    // dropped like records that fail deprotection (RFC 9147 §6.1, §4.5.2)
    let mut p = connected(server_config(), ClientConfig::new());
    let before = p.conn().stats().records_discarded;
    // a unified header with epoch bits 01, a 16-bit sequence number and a
    // length, then 32 bytes of ciphertext
    let mut d = vec![0x2d, 0x00, 0x05, 0x00, 0x20];
    d.extend([0x5a; 32]);
    p.deliver(d);
    assert_eq!(p.conn().stats().records_discarded, before + 1);
    assert!(p.failed().is_none());
}

#[test]
fn application_data_before_finished_is_discarded() {
    // RFC 9147 §5.8.1: "Implementations MUST either discard or buffer all
    // application data records for epoch 3 and above until they have
    // received the Finished message from the peer."
    let (mut p, fin) = waiting();
    p.client.finish_handshake();
    let mut out = vec![0u8; 256];
    let n = p.client.send(b"early", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert!(p.server_received.is_empty());
    assert_eq!(p.conn().stats().records_discarded, 1);
    for d in fin {
        p.deliver(d);
    }
    assert!(p.complete());
    let n = p.client.send(b"after", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert_eq!(p.server_received, vec![b"after".to_vec()]);
}

#[test]
fn records_that_fail_deprotection_are_dropped_silently() {
    // RFC 9147 §4.5.2: "Invalid records SHOULD be silently discarded"
    let (mut p, fin) = waiting();
    for mut d in fin.clone() {
        let last = d.len() - 1;
        d[last] ^= 0x01;
        p.deliver(d);
    }
    assert!(p.failed().is_none());
    assert!(p.server_output().is_empty(), "no alert, no ACK");
    assert!(p.conn().stats().records_discarded >= 1);
    for d in fin {
        p.deliver(d);
    }
    assert!(p.complete());
}

#[test]
fn send_and_export_need_a_complete_handshake() {
    let (mut p, _) = waiting();
    let now = p.now;
    let mut out = [0u8; 256];
    assert!(matches!(
        p.conn().send(now, b"x", &mut out),
        Err(Error::NotEstablished)
    ));
    assert!(matches!(
        p.conn()
            .export_keying_material(&mut out[..16], b"label", None),
        Err(Error::NotEstablished)
    ));
    assert!(!Error::NotEstablished.is_fatal());
}

#[test]
fn data_after_close_notify_in_the_same_datagram_is_ignored() {
    // RFC 9147 §5.10: "Any data received with an epoch/sequence number
    // pair after that of a valid received closure alert MUST be ignored."
    let mut p = connected(server_config(), ClientConfig::new());
    let mut d = Vec::new();
    let mut out = vec![0u8; 256];
    let n = p.client.send(b"before", &mut out).unwrap();
    d.extend_from_slice(&out[..n]);
    let n = p.client.seal_raw(ContentType::ALERT, &[1, 0], &mut out);
    d.extend_from_slice(&out[..n]);
    let n = p.client.send(b"after", &mut out).unwrap();
    d.extend_from_slice(&out[..n]);
    p.deliver(d);
    assert_eq!(p.server_received, vec![b"before".to_vec()]);
    assert!(p.events.contains(&Event::PeerClosed));
}

// ------------------------------------------------------------------ timers

#[test]
fn the_flight_is_retransmitted_on_timeout() {
    // RFC 9147 §5.8.1: "The retransmit timer expires: the implementation
    // transitions to the SENDING state, where it retransmits the flight";
    // §5.8.2: "an initial timer value of 1000 ms and double the value at
    // each retransmission"
    let (mut p, _fin) = waiting();
    let start = p.now;
    let t0 = p.conn().poll_timeout().unwrap();
    assert_eq!(t0 - start, Duration::from_secs(1));
    p.now = t0;
    let now = p.now;
    p.conn().handle_timeout(now);
    let again = p.server_output();
    assert_eq!(again.len(), 2, "the whole flight again");
    assert_eq!(p.conn().stats().retransmissions, 1);
    let t1 = p.conn().poll_timeout().unwrap();
    assert_eq!(t1 - now, Duration::from_secs(2));
    // the retransmission is still a valid flight for a fresh copy of the
    // client state: the client ignores the duplicate and its final flight
    // completes the handshake
    for mut d in again {
        p.client.handle_datagram(now, &mut d);
    }
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(p.complete());
    p.server_to_client();
    // the client acknowledges the NewSessionTicket that came with the ACK
    for d in p.client_output() {
        p.deliver(d);
    }
    // the timer is off once the client's flight arrived (implicit ACK,
    // RFC 9147 §7.2); only the grace period of the handshake keys is left
    assert!(p.conn().poll_timeout().unwrap() - p.now >= Duration::from_secs(200));
}

#[test]
fn a_silent_client_ends_the_handshake_at_the_deadline() {
    // docs/DESIGN.md §5.5: an overall handshake deadline (30 s)
    let (mut p, _) = waiting();
    let start = p.now;
    let mut n = 0;
    while let Some(t) = p.conn().poll_timeout() {
        p.now = t;
        let now = p.now;
        p.conn().handle_timeout(now);
        p.server_output();
        n += 1;
        assert!(n < 100);
        if p.conn().is_closed() {
            break;
        }
    }
    assert_eq!(p.failed(), Some(&Error::HandshakeTimeout));
    assert_eq!(p.now - start, Duration::from_secs(30));
    // 1 + 2 + 4 + 8 + 16 = 31 > 30: four retransmissions before
    assert_eq!(p.conn().stats().retransmissions, 4);
    // no alert for a timeout
    assert!(p.server_output().is_empty());
}

#[test]
fn the_retransmission_limit_ends_the_handshake() {
    // RFC 9147 §5.8.1 / docs/DESIGN.md §5.5: at most 7 retransmissions
    let config = std::sync::Arc::new(
        server_builder("server-p256")
            .with_handshake_timeout(Duration::from_secs(3600))
            .build()
            .unwrap(),
    );
    let mut p = Pair::new(config, ClientConfig::new());
    p.until_final_flight();
    while let Some(t) = p.conn().poll_timeout() {
        p.now = t;
        let now = p.now;
        p.conn().handle_timeout(now);
        p.server_output();
        if p.conn().is_closed() {
            break;
        }
    }
    assert_eq!(p.failed(), Some(&Error::HandshakeTimeout));
    assert_eq!(p.conn().stats().retransmissions, 7);
}

#[test]
fn a_retransmitted_client_hello_resends_the_flight_at_most_once_per_timer() {
    // RFC 9147 §5.8.1 case 3: "The implementation reads a retransmitted
    // flight from the peer ... it retransmits the flight"; docs/DESIGN.md
    // §5.5: at most once per timer period, since anyone can replay it
    let mut p = Pair::new(server_config(), ClientConfig::new());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    let ch2 = p.client_output();
    for d in ch2.clone() {
        p.deliver(d);
    }
    let first = p.server_output();
    assert_eq!(first.len(), 2);
    for _ in 0..5 {
        for d in ch2.clone() {
            p.deliver(d);
        }
    }
    let resent = p.server_output();
    assert_eq!(resent.len(), 2, "one resend");
    assert_eq!(p.conn().stats().retransmissions, 1);
    p.now += Duration::from_millis(500);
    for d in ch2.clone() {
        p.deliver(d);
    }
    assert!(p.server_output().is_empty(), "rate-limited");
}

#[test]
fn a_new_client_hello_on_the_connection_is_reported() {
    // RFC 9147 §5.11: a new epoch-0 ClientHello on an existing association
    // is a new association; the old one stays until the new one is
    // validated
    let mut p = connected(server_config(), ClientConfig::new());
    let (_, other) = client_hello1(ClientConfig::new());
    let now = p.now;
    let mut d = other.clone();
    let got: Vec<_> = p.conn().handle_datagram(now, &mut d).collect();
    assert!(got.is_empty());
    assert_eq!(p.conn().poll_event(), Some(Event::NewAssociationRequested));
    let mut d = other;
    let _ = p.conn().handle_datagram(now, &mut d).count();
    assert_eq!(p.conn().poll_event(), None, "reported once");
    assert!(!p.conn().is_closed());
}

#[test]
fn a_partial_ack_resends_only_the_rest() {
    // RFC 9147 §7.2: "Upon receipt of an ACK that leaves it with only some
    // messages from a flight having been acknowledged, an implementation
    // SHOULD retransmit the unacknowledged messages or fragments."
    let config = std::sync::Arc::new(server_builder("server-p384").with_mtu(400).build().unwrap());
    let mut p = Pair::new(config, ClientConfig::new());
    for d in p.client_output() {
        p.deliver(d);
    }
    p.server_to_client();
    for d in p.client_output() {
        p.deliver(d);
    }
    let flight = p.server_output();
    assert!(flight.len() >= 4, "{}", flight.len());
    let full: usize = flight.iter().map(Vec::len).sum();
    // lose the second datagram: the client gets a gap and ACKs what it has
    for (i, mut d) in flight.into_iter().enumerate() {
        if i != 1 {
            p.client.handle_datagram(p.now, &mut d);
        }
    }
    p.now += Duration::from_millis(300);
    let acks = p.client_output();
    assert!(!acks.is_empty(), "an ACK of the records received");
    for d in acks {
        p.deliver(d);
    }
    let rest = p.server_output();
    let resent: usize = rest.iter().map(Vec::len).sum();
    assert!(resent > 0 && resent < full / 2, "{resent} of {full}");
    for mut d in rest {
        p.client.handle_datagram(p.now, &mut d);
    }
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(p.complete());
}

#[test]
fn a_lost_final_ack_is_sent_again_on_the_clients_retransmission() {
    // RFC 9147 §5.8.1: "when in the FINISHED state, the server MUST
    // respond to retransmission of the client's final flight with a
    // retransmit of its ACK"
    let (mut p, fin) = waiting();
    for d in fin.clone() {
        p.deliver(d);
    }
    assert!(p.complete());
    let ack = p.server_output();
    assert_eq!(ack.len(), 1);
    // the ACK is lost; the client retransmits
    p.now += Duration::from_secs(1);
    p.advance(Duration::ZERO);
    let again = p.client_output();
    assert!(!again.is_empty());
    for d in again {
        p.deliver(d);
    }
    let ack2 = p.server_output();
    assert_eq!(ack2.len(), 1, "a new ACK");
    for mut d in ack2 {
        p.client.handle_datagram(p.now, &mut d);
    }
    assert!(p.client.is_done());
    assert_eq!(p.conn().stats().acks_sent, 2);
}

#[test]
fn the_handshake_keys_are_retired_after_the_grace_period() {
    // RFC 9147 §5.8.1: at least twice the MSL; `dtls13::record` retire_read
    let (mut p, fin) = waiting();
    for d in fin.clone() {
        p.deliver(d);
    }
    p.server_to_client();
    // the client uses epoch 3 (and acknowledges the NewSessionTicket)
    for d in p.client_output() {
        p.deliver(d);
    }
    let mut out = vec![0u8; 256];
    let n = p.client.send(b"x", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    p.now += Duration::from_secs(241);
    let now = p.now;
    p.conn().handle_timeout(now);
    let before = p.conn().stats().records_discarded;
    for d in fin {
        p.deliver(d);
    }
    assert_eq!(
        p.conn().stats().records_discarded,
        before + 1,
        "epoch 2 is gone"
    );
    assert!(p.server_output().is_empty());
}

#[test]
fn memory_stays_bounded_under_hostile_fragments() {
    // docs/DESIGN.md §5.4: every buffer that grows with peer input is
    // bounded; far-ahead messages and many fragments cannot grow the
    // connection past the reassembly limit
    let (mut p, fin) = waiting();
    let base = p.conn().memory_usage();
    let filler = vec![0x42u8; 900];
    for seq in FIN_SEQ + 1..FIN_SEQ + 40 {
        for off in (0..900u32).step_by(30) {
            let f = HandshakeFragment {
                msg_type: HandshakeType::CERTIFICATE,
                length: 16 * 1024,
                message_seq: seq,
                fragment_offset: off * 17,
                fragment: &filler[..20],
            };
            send_fragments(&mut p, &[f]);
            if p.failed().is_some() {
                break;
            }
            let m = p.conn().memory_usage();
            assert!(m <= base + 24 * 1024 + 4096, "{m}");
        }
    }
    assert!(p.failed().is_none());
    // the client's Finished, sent before all this, is now left of the
    // replay window; its retransmission gets through
    drop(fin);
    p.now += Duration::from_secs(1);
    p.advance(Duration::ZERO);
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(p.complete());
}

#[test]
fn memory_usage_is_small_once_established() {
    // docs/DESIGN.md §5.4: under 32 KiB at the peak of a handshake; the
    // flight is dropped once acknowledged
    let mut p = Pair::new(server_config(), ClientConfig::new());
    let fin = p.until_final_flight();
    let peak = p.conn().memory_usage();
    assert!(peak < 32 * 1024, "{peak}");
    for d in fin {
        p.deliver(d);
    }
    p.server_to_client();
    let established = p.conn().memory_usage();
    assert!(established <= peak, "{established} > {peak}");
}

#[test]
fn an_idle_connection_ends_after_the_idle_timeout() {
    // docs/DESIGN.md §3.13, "As implemented (M9)": off by default; when
    // set, only the client's authentic records keep the connection alive
    let config = std::sync::Arc::new(
        server_builder("server-p256")
            .with_idle_timeout(Some(Duration::from_secs(10)))
            .build()
            .unwrap(),
    );
    assert_eq!(config.idle_timeout(), Some(Duration::from_secs(10)));
    let mut p = connected(config, ClientConfig::new());
    let start = p.now;
    // the client's data at 6 s moves the deadline
    p.now += Duration::from_secs(6);
    let mut out = vec![0u8; 2048];
    let n = p.client.send(b"alive", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert_eq!(
        p.server_received.last().map(Vec::as_slice),
        Some(&b"alive"[..])
    );
    // the server's own data does not
    p.now += Duration::from_secs(3);
    let now = p.now;
    let m = p.conn().send(now, b"from the server", &mut out).unwrap();
    assert!(m > 0);
    // a forged unprotected record does not either
    p.deliver(vec![0x15, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 1, 0]);
    assert!(
        p.conn().poll_timeout().unwrap() <= start + Duration::from_secs(16),
        "the deadline is 10 s after the client's last record"
    );
    p.advance(Duration::from_secs(6));
    assert!(p.events.is_empty() || p.failed().is_none());
    p.advance(Duration::from_millis(1100));
    let sent = p.server_output();
    assert_eq!(p.failed(), Some(&dtls13::server::Error::IdleTimeout));
    assert!(p.conn().is_closed());
    assert_eq!(sent.len(), 1, "a close_notify");
    for mut d in sent {
        p.client.handle_datagram(p.now, &mut d);
    }
}

#[test]
fn without_an_idle_timeout_a_quiet_connection_stays() {
    let mut p = connected(server_config(), ClientConfig::new());
    for _ in 0..10 {
        p.advance(Duration::from_secs(3600));
    }
    assert!(p.failed().is_none());
    assert!(!p.conn().is_closed());
}
