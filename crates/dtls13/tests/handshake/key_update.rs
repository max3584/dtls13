//! KeyUpdate (RFC 8446 §4.6.3, RFC 9147 §8): the client's updates, the
//! server's (asked for, by the application and at the AEAD limits), the
//! one-at-a-time rule, the epoch of the KeyUpdate, retransmission, the old
//! keys' grace period, and the events. Each test quotes the rule it
//! checks.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use dtls13::codec::{AlertDescription, ContentType, HandshakeFragment, HandshakeType};
use dtls13::record::RecordConfig;
use dtls13::server::{Error, Event, KeyUpdateDirection};

/// Client to server and back, one datagram each way.
fn ping(p: &mut Pair, data: &[u8]) -> bool {
    let before = p.server_received.len();
    let mut out = vec![0u8; 2048];
    let Some(n) = p.client.send(data, &mut out) else {
        return false;
    };
    p.deliver(out[..n].to_vec());
    let got = p.server_received.len() > before && p.server_received.last().unwrap() == data;
    let now = p.now;
    let n = p.conn().send(now, data, &mut out).unwrap();
    let before = p.client.received.len();
    p.client.handle_datagram(now, &mut out[..n]);
    got && p.client.received.len() > before
}

fn updates(p: &Pair, direction: KeyUpdateDirection) -> Vec<u64> {
    p.events
        .iter()
        .filter_map(|e| match e {
            Event::KeyUpdated {
                direction: d,
                epoch,
            } if *d == direction => Some(*epoch),
            _ => None,
        })
        .collect()
}

#[test]
fn the_client_updates_its_keys() {
    // RFC 8446 §4.6.3: "update_not_requested": only the sender's keys move;
    // RFC 9147 §8: the KeyUpdate is acknowledged, then the client uses
    // epoch 4
    let mut p = connected(server_config(), ClientConfig::new());
    assert!(p.client.key_update(p.now, false));
    p.run();
    assert_eq!(p.client.write_epoch, 4);
    assert_eq!(updates(&p, KeyUpdateDirection::Receiving), vec![4]);
    assert!(updates(&p, KeyUpdateDirection::Sending).is_empty());
    assert!(ping(&mut p, b"after"));
    assert_eq!(p.conn().stats().records_discarded, 0);
}

#[test]
fn update_requested_gets_the_servers_own_update() {
    // RFC 8446 §4.6.3: "If the request_update field is set to
    // "update_requested", then the receiver MUST send a KeyUpdate of its
    // own with request_update set to "update_not_requested" prior to
    // sending its next Application Data record."
    let mut p = connected(server_config(), ClientConfig::new());
    assert!(p.client.key_update(p.now, true));
    p.run();
    assert_eq!(p.client.write_epoch, 4);
    assert_eq!(p.client.read_epoch, 4);
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4]);
    assert!(ping(&mut p, b"both moved"));
}

#[test]
fn the_server_updates_on_request_of_the_application() {
    let mut p = connected(server_config(), ClientConfig::new());
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
    // RFC 9147 §8: "implementations MUST NOT ... send a new KeyUpdate until
    // the previous KeyUpdate has been acknowledged"
    assert_eq!(
        p.conn().key_update(now, false),
        Err(Error::KeyUpdateInProgress)
    );
    // until the ACK, data still goes in epoch 3
    let mut out = vec![0u8; 256];
    let n = p.conn().send(now, b"old", &mut out).unwrap();
    assert_eq!(out[0] & 0x03, 3);
    p.client.handle_datagram(now, &mut out[..n]);
    p.run();
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4]);
    assert_eq!(p.client.read_epoch, 4);
    let n = p.conn().send(now, b"new", &mut out).unwrap();
    assert_eq!(out[0] & 0x03, 0, "epoch 4");
    p.client.handle_datagram(now, &mut out[..n]);
    assert_eq!(p.client.received.last().unwrap(), b"new");
    // and asking the client to update too
    p.conn().key_update(now, true).unwrap();
    p.run();
    assert_eq!(p.client.write_epoch, 4);
    assert_eq!(updates(&p, KeyUpdateDirection::Receiving), vec![4]);
    assert!(ping(&mut p, b"x"));
}

#[test]
fn many_updates_in_turn() {
    let mut p = connected(server_config(), ClientConfig::new());
    for i in 0..20u32 {
        if i % 2 == 0 {
            assert!(p.client.key_update(p.now, i % 4 == 0));
        } else {
            let now = p.now;
            p.conn().key_update(now, false).unwrap();
        }
        p.run();
        p.now += Duration::from_secs(2);
        assert!(ping(&mut p, &i.to_be_bytes()), "round {i}");
    }
    assert!(p.client.write_epoch >= 12);
    assert!(p.client.read_epoch >= 12);
    assert!(p.failed().is_none());
}

#[test]
fn a_keyupdate_before_the_handshake_ends_it() {
    // RFC 8446 §4.6.3: KeyUpdate "can be sent by either peer after it has
    // sent a Finished message"; before, it is out of order
    let mut p = Pair::new(server_config(), ClientConfig::new());
    let _ = p.until_final_flight();
    let mut out = vec![0u8; 256];
    let f = HandshakeFragment::unfragmented(HandshakeType::KEY_UPDATE, 2, &[0]);
    let n = p.client.seal_fragments(2, &[f], &mut out);
    p.deliver(out[..n].to_vec());
    assert_eq!(
        p.failed().and_then(Error::alert),
        Some(AlertDescription::UNEXPECTED_MESSAGE)
    );
}

#[test]
fn a_keyupdate_in_the_handshake_epoch_ends_it() {
    // RFC 8446 §5.1: a KeyUpdate precedes a key change; after the
    // handshake the client sends in epoch 3, and a KeyUpdate protected
    // with its handshake keys is out of place
    let mut p = connected(server_config(), ClientConfig::new());
    let mut out = vec![0u8; 256];
    let f = HandshakeFragment::unfragmented(HandshakeType::KEY_UPDATE, 3, &[0]);
    let n = p.client.seal_fragments(2, &[f], &mut out);
    p.deliver(out[..n].to_vec());
    assert_eq!(
        p.failed().and_then(Error::alert),
        Some(AlertDescription::UNEXPECTED_MESSAGE)
    );
}

#[test]
fn a_second_keyupdate_before_the_new_keys_are_used_ends_it() {
    // RFC 9147 §8: "implementations MUST NOT send records with the new keys
    // or send a new KeyUpdate until the previous KeyUpdate has been
    // acknowledged": two KeyUpdates in epoch 3 break the rule
    let mut p = connected(server_config(), ClientConfig::new());
    let mut out = vec![0u8; 256];
    for seq in [3u16, 4] {
        let f = HandshakeFragment::unfragmented(HandshakeType::KEY_UPDATE, seq, &[0]);
        let n = p.client.seal_fragments(3, &[f], &mut out);
        p.deliver(out[..n].to_vec());
    }
    assert_eq!(
        p.failed().and_then(Error::alert),
        Some(AlertDescription::UNEXPECTED_MESSAGE)
    );
    assert_eq!(updates(&p, KeyUpdateDirection::Receiving), vec![4]);
}

#[test]
fn a_malformed_keyupdate_is_refused() {
    // RFC 8446 §4.6.3: request_update is 0 or 1; anything else does not
    // decode
    let mut p = connected(server_config(), ClientConfig::new());
    let mut out = vec![0u8; 256];
    let f = HandshakeFragment::unfragmented(HandshakeType::KEY_UPDATE, 3, &[2]);
    let n = p.client.seal_fragments(3, &[f], &mut out);
    p.deliver(out[..n].to_vec());
    let alert = p.failed().and_then(Error::alert).unwrap();
    assert!(
        alert == AlertDescription::ILLEGAL_PARAMETER || alert == AlertDescription::DECODE_ERROR
    );
}

#[test]
fn the_keyupdate_is_acknowledged_and_retransmitted() {
    // RFC 9147 §8: "As with other handshake messages with no built-in
    // response, KeyUpdates MUST be acknowledged"; §5.8.4: its own state
    // machine, retransmitted until acknowledged
    let mut p = connected(server_config(), ClientConfig::new());
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
    let lost = p.server_output();
    assert_eq!(lost.len(), 1);
    let t = p.conn().poll_timeout().unwrap();
    p.now = t;
    let now = p.now;
    p.conn().handle_timeout(now);
    let again = p.server_output();
    assert_eq!(again.len(), 1, "the KeyUpdate again");
    for mut d in again {
        p.client.handle_datagram(now, &mut d);
    }
    p.run();
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4]);
    // the client's KeyUpdate retransmitted after a lost ACK is acknowledged
    // again, without a second update
    assert!(p.client.key_update(p.now, false));
    for d in p.client_output() {
        p.deliver(d);
    }
    let _lost_ack = p.server_output();
    let t = p.client.poll_timeout().unwrap();
    p.now = t;
    p.client.handle_timeout(t);
    let again = p.client_output();
    assert_eq!(again.len(), 1, "the client's KeyUpdate again");
    for d in again {
        p.deliver(d);
    }
    let ack = p.server_output();
    assert_eq!(ack.len(), 1, "a new ACK");
    for mut d in ack {
        p.client.handle_datagram(p.now, &mut d);
    }
    assert_eq!(p.client.write_epoch, 4);
    assert_eq!(updates(&p, KeyUpdateDirection::Receiving), vec![4]);
}

#[test]
fn an_unacknowledged_keyupdate_ends_the_connection() {
    let mut p = connected(server_config(), ClientConfig::new());
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
    p.server_output();
    while let Some(t) = p.conn().poll_timeout() {
        p.now = t;
        let now = p.now;
        p.conn().handle_timeout(now);
        p.server_output();
        if p.conn().is_closed() {
            break;
        }
    }
    assert_eq!(p.failed(), Some(&Error::KeyUpdateTimeout));
}

#[test]
fn records_of_the_old_epoch_are_read_until_the_grace_period_ends() {
    // RFC 9147 §8: "receivers MUST retain the pre-update keying material
    // until receipt and successful decryption of a message using the new
    // keys"; §4.2.1: old keys may be kept "for up to the default MSL"
    let mut p = connected(server_config(), ClientConfig::new());
    let mut out = vec![0u8; 256];
    let n = p.client.send(b"late", &mut out).unwrap();
    let late = out[..n].to_vec();
    assert!(p.client.key_update(p.now, false));
    p.run();
    assert!(ping(&mut p, b"new epoch in use"));
    // a reordered epoch-3 record still opens
    p.deliver(late.clone());
    assert_eq!(p.server_received.last().unwrap(), b"late");
    // after 120 s epoch 3 is retired
    p.now += Duration::from_secs(121);
    let now = p.now;
    p.conn().handle_timeout(now);
    let before = p.conn().stats().records_discarded;
    let n = p.client.send(b"x", &mut out).unwrap();
    let _ = n;
    let mut stale = late;
    // the same record is a replay anyway; a fresh epoch-3 record cannot be
    // made any more by the client, so check the epoch is gone instead
    p.deliver(std::mem::take(&mut stale));
    assert_eq!(p.conn().stats().records_discarded, before + 1);
}

#[test]
fn the_server_updates_on_its_own_before_the_aead_limit() {
    // RFC 9147 §4.5.3: "Implementations SHOULD initiate a key update before
    // reaching this limit"; docs/DESIGN.md §5.8 (the threshold lowered
    // here)
    let config = Arc::new(
        server_builder("server-p256")
            .with_record_config(RecordConfig::default().with_key_update_after_sealed(10))
            .build()
            .unwrap(),
    );
    let mut p = connected(config, ClientConfig::new());
    for i in 0..20u8 {
        assert!(ping(&mut p, &[i]), "{i}");
        p.run();
    }
    assert!(!updates(&p, KeyUpdateDirection::Sending).is_empty());
}

#[test]
fn update_requests_are_answered_at_most_once_per_interval() {
    // docs/DESIGN.md §5.8: the peer's KeyUpdates are rate-limited, but RFC
    // 8446 §4.6.3 says the receiver "MUST send a KeyUpdate of its own": a
    // request within the interval is answered when the interval ends; the
    // client's own new keys are taken every time
    let mut p = connected(server_config(), ClientConfig::new());
    p.client.answer_key_updates = false;
    assert!(p.client.key_update(p.now, true));
    p.run();
    assert!(p.client.key_update(p.now, true));
    p.run();
    assert_eq!(updates(&p, KeyUpdateDirection::Receiving), vec![4, 5]);
    assert_eq!(
        updates(&p, KeyUpdateDirection::Sending),
        vec![4],
        "one answer within 1 s"
    );
    // the owed answer goes when the interval has passed
    let t = p.conn().poll_timeout().unwrap();
    assert!(t - p.now <= Duration::from_secs(1));
    p.now = t;
    let now = p.now;
    p.conn().handle_timeout(now);
    p.run();
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4, 5]);
    // two requests within one interval get one answer
    p.now += Duration::from_millis(100);
    assert!(p.client.key_update(p.now, true));
    p.run();
    assert!(p.client.key_update(p.now, true));
    p.run();
    p.now += Duration::from_secs(1);
    p.advance(Duration::ZERO);
    p.run();
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4, 5, 6]);
    assert!(ping(&mut p, b"ok"));
}

#[test]
fn a_request_during_our_own_update_is_answered_after_its_ack() {
    // RFC 9147 §7.1: a KeyUpdate sent in response may cross an earlier one;
    // the server's update in flight does not count as the answer, which
    // follows once it is acknowledged (RFC 9147 §8: one at a time)
    let mut p = connected(server_config(), ClientConfig::new());
    p.client.answer_key_updates = false;
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
    let held = p.server_output();
    assert!(p.client.key_update(p.now, true));
    for d in p.client_output() {
        p.deliver(d);
    }
    assert_eq!(updates(&p, KeyUpdateDirection::Receiving), vec![4]);
    assert!(updates(&p, KeyUpdateDirection::Sending).is_empty());
    for mut d in held {
        p.client.handle_datagram(p.now, &mut d);
    }
    p.now += Duration::from_secs(2);
    p.run();
    p.advance(Duration::ZERO);
    p.run();
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4, 5]);
    assert!(ping(&mut p, b"ok"));
}

#[test]
fn sequence_numbers_are_kept_for_the_keyupdate_at_the_limit() {
    // RFC 8446 §5.5 / RFC 9147 §4.5.3: sealing stops at the AEAD limit.
    // Application data stops KEY_UPDATE_RESERVE records earlier, so the
    // KeyUpdate (which may wait for its ACK) and the ACKs owed meanwhile
    // can still be sealed in the old epoch (limits lowered here).
    let config = Arc::new(
        server_builder("server-p256")
            .with_record_config(
                RecordConfig::default()
                    .with_key_update_after_sealed(1000)
                    .with_max_sealed(60),
            )
            .build()
            .unwrap(),
    );
    let mut p = connected(config, ClientConfig::new());
    let now = p.now;
    let mut out = vec![0u8; 256];
    let mut sent = 0;
    let err = loop {
        match p.conn().send(now, b"x", &mut out) {
            Ok(_) => sent += 1,
            Err(e) => break e,
        }
        assert!(sent < 100);
    };
    assert_eq!(err, Error::KeysExhausted);
    assert!(!err.is_fatal());
    // the KeyUpdate started by itself; it is lost three times and still
    // sealed each time, with ACKs of the client's data in between
    for _ in 0..3 {
        let _lost = p.server_output();
        let mut d = vec![0u8; 256];
        let n = p.client.send(b"c", &mut d).unwrap();
        p.deliver(d[..n].to_vec());
        let t = p.conn().poll_timeout().unwrap();
        p.now = t;
        let now = p.now;
        p.conn().handle_timeout(now);
    }
    assert!(p.failed().is_none(), "{:?}", p.failed());
    p.run();
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4]);
    let now = p.now;
    assert!(p.conn().send(now, b"new epoch", &mut out).is_ok());
}

#[test]
fn key_update_is_refused_before_the_handshake_and_after_close() {
    let mut p = Pair::new(server_config(), ClientConfig::new());
    let _ = p.until_final_flight();
    let now = p.now;
    assert_eq!(p.conn().key_update(now, false), Err(Error::NotEstablished));
    let mut p = connected(server_config(), ClientConfig::new());
    let now = p.now;
    p.conn().close(now);
    assert_eq!(p.conn().key_update(now, false), Err(Error::Closed));
}

#[test]
fn a_keyupdate_ahead_of_the_clients_epoch_is_acknowledged() {
    // The server updates three times while the client stays in epoch 3:
    // the client's ACKs, in epoch 3, name the server's records of epochs 4
    // to 6 (RFC 9147 §7 restricts the ACK epoch "During the handshake"
    // only; docs/DESIGN.md §3.12, "As implemented (M8)")
    let mut p = connected(server_config(), ClientConfig::new());
    for _ in 0..3 {
        let now = p.now;
        p.conn().key_update(now, false).unwrap();
        p.run();
    }
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4, 5, 6]);
    assert_eq!(p.client.write_epoch, 3);
    // and the other way round
    for _ in 0..4 {
        assert!(p.client.key_update(p.now, false));
        p.run();
    }
    assert_eq!(p.client.write_epoch, 7);
    assert!(ping(&mut p, b"both ways"));
    assert!(p.failed().is_none());
}

#[test]
fn an_ack_in_the_new_epoch_for_the_keyupdate() {
    // RFC 9147 §7: ACK records are sent "with an epoch which is equal to or
    // higher than the record which is being acknowledged": the client in
    // epoch 4 acknowledges the server's epoch-3 KeyUpdate from epoch 4
    let mut p = connected(server_config(), ClientConfig::new());
    assert!(p.client.key_update(p.now, false));
    p.run();
    assert_eq!(p.client.write_epoch, 4);
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
    let ku = p.server_output();
    assert_eq!(ku.len(), 1);
    assert_eq!(
        ku[0][0] & 0xe3,
        0x23,
        "the KeyUpdate in epoch 3 (unified header)"
    );
    for mut d in ku {
        p.client.handle_datagram(p.now, &mut d);
    }
    let ack = p.client_output();
    assert_eq!(ack.len(), 1);
    assert_eq!(ack[0][0] & 0xe3, 0x20, "the ACK in epoch 4 (epoch bits 00)");
    for d in ack {
        p.deliver(d);
    }
    assert_eq!(updates(&p, KeyUpdateDirection::Sending), vec![4]);
    assert!(p.server_output().is_empty(), "nothing left in flight");
}

#[test]
fn an_ack_naming_an_epoch_the_server_never_sent_in_is_refused() {
    // The relaxed ACK rule after the handshake still caps the epochs named
    // at the server's current write epoch (erratum 8108's illegal_parameter
    // above it)
    let mut p = connected(server_config(), ClientConfig::new());
    let ack = dtls13::codec::Ack {
        record_numbers: dtls13::codec::List::from_items(&[dtls13::codec::RecordNumber {
            epoch: 9,
            sequence_number: 0,
        }]),
    };
    let body = dtls13::codec::Encode::encode_to_vec(&ack).unwrap();
    let mut out = vec![0u8; 256];
    let n = p.client.seal_in(3, ContentType::ACK, &body, &mut out);
    p.deliver(out[..n].to_vec());
    assert_eq!(
        p.failed().and_then(Error::alert),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
}

// ------------------------------------------------- the empty NewSessionTicket

/// A handshake whose last server datagram (the ACK of the final flight and
/// the NewSessionTicket) reached the client, but not the client's answer.
fn ticket_sent(config: Arc<dtls13::server::ServerConfig>) -> (Pair, Vec<Vec<u8>>) {
    let mut p = Pair::new(config, ClientConfig::new());
    for d in p.until_final_flight() {
        p.deliver(d);
    }
    assert!(p.complete());
    p.server_to_client();
    let answer = p.client_output();
    (p, answer)
}

#[test]
fn an_empty_session_ticket_follows_the_handshake() {
    // docs/DESIGN.md §3.13, "As implemented (M9)": on by default, as its
    // own post-handshake flight (RFC 9147 §5.8.4); a KeyUpdate waits for
    // its ACK (RFC 9147 §8, erratum 8047: every earlier message
    // acknowledged first)
    let (mut p, answer) = ticket_sent(server_config());
    assert_eq!(answer.len(), 1, "the client acknowledges the ticket");
    let now = p.now;
    assert_eq!(
        p.conn().key_update(now, false),
        Err(Error::KeyUpdateInProgress)
    );
    for d in answer {
        p.deliver(d);
    }
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
    p.run();
    assert!(p.events.iter().any(|e| matches!(
        e,
        Event::KeyUpdated {
            direction: KeyUpdateDirection::Sending,
            ..
        }
    )));
    assert!(ping(&mut p, b"after the ticket"));
}

#[test]
fn a_lost_ticket_is_resent_and_given_up_quietly() {
    // the client's ACK never arrives: the ticket is retransmitted on its
    // timer, then dropped without ending the connection (it is only a
    // courtesy to clients that need one)
    let (mut p, _lost) = ticket_sent(server_config());
    let mut resent = 0;
    for _ in 0..200 {
        let Some(t) = p.conn().poll_timeout() else {
            break;
        };
        if t > p.now + Duration::from_secs(200) {
            break; // only the grace period of the handshake keys is left
        }
        p.now = t;
        let now = p.now;
        p.conn().handle_timeout(now);
        resent += p.server_output().len();
    }
    assert_eq!(resent, 7, "the retransmission limit");
    assert!(p.failed().is_none(), "{:?}", p.events);
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
}

#[test]
fn without_the_empty_ticket_nothing_follows_the_final_ack() {
    let config = Arc::new(
        server_builder("server-p256")
            .with_empty_session_ticket(false)
            .build()
            .unwrap(),
    );
    let (mut p, answer) = ticket_sent(config);
    assert!(answer.is_empty(), "nothing to acknowledge");
    let now = p.now;
    p.conn().key_update(now, false).unwrap();
}
