//! The DTLS 1.2 state machine (RFC 6347 §4.2.4, RFC 5246 §7.4): client
//! certificates; the ChangeCipherSpec and Finished in and out of order;
//! unexpected messages; forged unprotected records (anyone can send them
//! during a DTLS 1.2 handshake: none ends the connection or stalls it);
//! retransmission of every flight; renegotiation refused; timeouts;
//! memory; small MTUs; `CookiePolicy::WhenNeeded`. Each test quotes the
//! rule it checks.

// the DTLS 1.2 server is behind the `dtls12` feature (on by default)
#![cfg(feature = "dtls12")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use dtls13::cert::{CertError, CertifiedKey, ClientCertVerifier, WebPkiClientVerifier};
use dtls13::codec::{
    AlertDescription, ContentType, Encode, HandshakeFragment, HandshakeType, SignatureScheme,
};
use dtls13::crypto::PrivateKeyDer;
use dtls13::server::{
    Accept, Acceptor, CookiePolicy, DropReason, Error, Event, ServerConfig, ServerConnection,
};

fn config(key: &str) -> Arc<ServerConfig> {
    Arc::new(server_builder(key).build().unwrap())
}

fn client_key(name: &str) -> Arc<CertifiedKey> {
    let key = fixture(&format!("{name}.key.der"));
    let mut chain = vec![cert(name)];
    if name == "client-p384" {
        chain.push(cert("inter-p384"));
    }
    Arc::new(CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider()).unwrap())
}

fn verifier(mandatory: bool) -> Arc<dyn ClientCertVerifier> {
    let roots = vec![cert("root-p256"), cert("root-p384"), cert("root-ed25519")];
    let b = WebPkiClientVerifier::builder(roots, provider());
    let b = if mandatory {
        b
    } else {
        b.allow_unauthenticated()
    };
    Arc::new(b.build().unwrap())
}

fn auth_config(mandatory: bool) -> Arc<ServerConfig> {
    Arc::new(
        server_builder("server-p256")
            .with_client_cert_verifier(verifier(mandatory))
            .build()
            .unwrap(),
    )
}

fn with_cert(name: Option<&str>) -> Client12Config {
    let mut c = Client12Config::new();
    c.client_cert = name.map(client_key);
    c
}

/// Runs until the client's flight 5 is ready; returns it undelivered.
fn until_flight5(p: &mut Pair<TestClient12>) -> Vec<Vec<u8>> {
    for _ in 0..4 {
        for d in p.client_output() {
            p.deliver(d);
        }
        for mut d in p.server_output() {
            p.client.handle_datagram(p.now, &mut d);
        }
        if p.client.state == Client12State::WaitChangeCipherSpec {
            return p.client_output();
        }
    }
    panic!("client {:?}, server {:?}", p.client.state, p.events);
}

/// Delivers what the server sends to the client.
fn to_client(p: &mut Pair<TestClient12>) -> usize {
    let out = p.server_output();
    let n = out.len();
    for mut d in out {
        p.client.handle_datagram(p.now, &mut d);
    }
    n
}

/// Moves time on by `step` until `done` or `limit`, exchanging datagrams.
fn run_for(p: &mut Pair<TestClient12>, limit: Duration, step: Duration) {
    let end = p.now + limit;
    while p.now < end {
        p.advance(step);
        for d in p.client_output() {
            p.deliver(d);
        }
        to_client(p);
        if p.complete() && p.client.is_done() {
            return;
        }
        if p.failed().is_some() {
            return;
        }
    }
}

/// The alert the server ended with, and that the client got it.
fn server_alert(p: &mut Pair<TestClient12>) -> AlertDescription {
    let (_, got, received) = p
        .client
        .failure()
        .unwrap_or_else(|| panic!("client {:?}", p.client.state));
    assert!(received, "{:?}", p.client.state);
    got.unwrap()
}

/// One unprotected record with the given handshake fragment.
fn forged_fragment(t: HandshakeType, seq: u16, record_seq: u64, body: &[u8]) -> Vec<u8> {
    let frag = HandshakeFragment::unfragmented(t, seq, body)
        .encode_to_vec()
        .unwrap();
    client12::forged_plaintext(ContentType::HANDSHAKE, record_seq, &frag)
}

// ------------------------------------------------------------ client certificates

#[test]
fn the_certificate_request() {
    // RFC 5246 §7.4.4 and RFC 8422 §5.5: certificate_types ecdsa_sign(64)
    // (which covers Ed25519 too), the verifier's schemes, its CA names
    let p = {
        let mut p = Pair::new12(auth_config(true), with_cert(Some("client-p256")));
        p.run();
        p
    };
    let (types, schemes, cas) = p.client.certificate_request.clone().unwrap();
    assert_eq!(types, vec![64]);
    assert!(schemes.contains(&SignatureScheme::ECDSA_SECP256R1_SHA256));
    assert!(schemes.contains(&SignatureScheme::ED25519));
    assert_eq!(cas.len(), 3);
    // no verifier, no CertificateRequest
    let p = connected12(config("server-p256"), with_cert(Some("client-p256")));
    assert!(p.client.certificate_request.is_none());
}

#[test]
fn client_certificates_of_every_key_type() {
    // RFC 5246 §7.4.8, RFC 8422 §5.8: the CertificateVerify signs the
    // handshake messages (RFC 6347 §4.2.6: as if unfragmented)
    for name in ["client-p256", "client-p384", "client-ed25519"] {
        let mut p = connected12(auth_config(true), with_cert(Some(name)));
        let chain = p
            .conn()
            .peer_certificates()
            .expect("authenticated")
            .to_vec();
        assert_eq!(chain, client_key(name).chain(), "{name}");
    }
}

#[test]
fn a_missing_certificate_when_mandatory() {
    // RFC 5246 §7.4.6: without a certificate "the server MAY ... respond with
    // a fatal handshake_failure alert" (DTLS 1.2 has no
    // certificate_required); held until the client's Finished verifies
    let mut p = Pair::new12(auth_config(true), with_cert(None));
    p.run();
    assert_eq!(server_alert(&mut p), AlertDescription::HANDSHAKE_FAILURE);
    assert_eq!(
        p.failed(),
        Some(&Error::Certificate(CertError::CertificateRequired))
    );
    // an empty Certificate even with a certificate
    let mut c = with_cert(Some("client-p256"));
    c.misbehave.empty_certificate = true;
    let mut p = Pair::new12(auth_config(true), c);
    p.run();
    assert_eq!(server_alert(&mut p), AlertDescription::HANDSHAKE_FAILURE);
}

#[test]
fn optional_authentication_without_a_certificate() {
    // RFC 5246 §7.4.6: "the server MAY at its discretion either continue the
    // handshake without client authentication"
    let mut p = connected12(auth_config(false), with_cert(None));
    assert!(p.conn().peer_certificates().is_none());
    // a refused chain with optional authentication: unauthenticated
    let mut p = connected12(auth_config(false), with_cert(Some("client-untrusted")));
    assert!(p.conn().peer_certificates().is_none());
}

#[test]
fn a_refused_chain_when_mandatory() {
    // the verifier's alert (unknown_ca), held until the Finished
    let mut p = Pair::new12(auth_config(true), with_cert(Some("client-untrusted")));
    p.run();
    assert_eq!(server_alert(&mut p), AlertDescription::UNKNOWN_CA);
    assert!(matches!(p.failed(), Some(Error::Certificate(_))));
}

#[test]
fn a_bad_certificate_verify_ends_the_handshake() {
    // RFC 5246 §7.4.8 / RFC 8446 §4.4.3: a signature that fails ends the
    // handshake (decrypt_error), also when authentication is optional
    for mandatory in [true, false] {
        let mut c = with_cert(Some("client-p256"));
        c.misbehave.bad_certificate_verify = true;
        let mut p = Pair::new12(auth_config(mandatory), c);
        p.run();
        assert_eq!(server_alert(&mut p), AlertDescription::DECRYPT_ERROR);
        assert_eq!(
            p.failed(),
            Some(&Error::Certificate(CertError::BadSignature))
        );
    }
}

#[test]
fn a_client_key_exchange_without_certificate() {
    // RFC 5246 §7.4.6: the client "MUST send a certificate message
    // containing no certificates" when asked; skipping it is
    // unexpected_message, once the Finished shows the client sent it so
    let mut c = with_cert(None);
    c.misbehave.skip_certificate = true;
    let mut p = Pair::new12(auth_config(false), c);
    p.run();
    assert_eq!(server_alert(&mut p), AlertDescription::UNEXPECTED_MESSAGE);
}

#[test]
fn a_certificate_without_certificate_verify_never_completes() {
    // RFC 5246 §7.4.8: a client with a certificate sends CertificateVerify;
    // without it the Finished waits for one, and the handshake times out
    let mut c = with_cert(Some("client-p256"));
    c.misbehave.skip_certificate_verify = true;
    let mut p = Pair::new12(auth_config(true), c);
    p.run();
    assert!(!p.complete());
    run_for(&mut p, Duration::from_secs(40), Duration::from_secs(1));
    assert!(!p.complete());
    assert_eq!(p.failed(), Some(&Error::HandshakeTimeout));
}

// ------------------------------------------------------------ ChangeCipherSpec and Finished

#[test]
fn a_bad_finished_is_decrypt_error() {
    // RFC 5246 §7.4.9: "Recipients of Finished messages MUST verify that the
    // contents are correct"; a protected Finished is the client's own, and
    // without unprotected messages after the ClientKeyExchange (which the
    // keys cover) its transcript is proven, so the alert goes at once
    let mut c = Client12Config::new();
    c.misbehave.bad_finished = true;
    let mut p = Pair::new12(config("server-p256"), c);
    p.run();
    assert_eq!(server_alert(&mut p), AlertDescription::DECRYPT_ERROR);
    assert!(matches!(
        p.failed(),
        Some(Error::PeerMisbehaved {
            alert: AlertDescription::DECRYPT_ERROR,
            ..
        })
    ));
}

#[test]
fn a_finished_before_the_change_cipher_spec_waits_for_it() {
    // RFC 6347 §4.1: records of the next epoch may arrive before the
    // ChangeCipherSpec; the Finished is kept until the ChangeCipherSpec is
    // taken
    let mut c = Client12Config::new();
    c.misbehave.change_cipher_spec_after_finished = true;
    connected12(config("server-p256"), c);
    // the ChangeCipherSpec in a datagram after the Finished's
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let mut flight = until_flight5(&mut p);
    // flight 5 in one datagram: split the ChangeCipherSpec record off and
    // deliver it last
    assert_eq!(flight.len(), 1);
    let d = flight.remove(0);
    let recs = record_spans(&d);
    let ccs = recs
        .iter()
        .position(|&(ct, _)| ct == ContentType::CHANGE_CIPHER_SPEC)
        .unwrap();
    let mut without = Vec::new();
    for (i, (_, r)) in recs.iter().enumerate() {
        if i != ccs {
            without.extend_from_slice(&d[r.clone()]);
        }
    }
    p.deliver(without);
    assert!(!p.complete());
    p.deliver(d[recs[ccs].1.clone()].to_vec());
    assert!(p.complete(), "{:?}", p.events);
}

/// The records of a datagram: content type and byte range.
fn record_spans(d: &[u8]) -> Vec<(ContentType, core::ops::Range<usize>)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 13 <= d.len() {
        let len = usize::from(u16::from_be_bytes([d[at + 11], d[at + 12]]));
        out.push((ContentType(d[at]), at..at + 13 + len));
        at += 13 + len;
    }
    out
}

#[test]
fn an_early_change_cipher_spec_is_taken_in_its_place() {
    // RFC 6347 §4.1: the ChangeCipherSpec may arrive before the messages
    // that precede it (reordering); it is taken once they are, never
    // before (`dtls13::fragment` `refuse_unprotected`)
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    let d = &flight[0];
    let recs = record_spans(d);
    let ccs = recs
        .iter()
        .position(|&(ct, _)| ct == ContentType::CHANGE_CIPHER_SPEC)
        .unwrap();
    p.deliver(d[recs[ccs].1.clone()].to_vec());
    assert!(!p.complete());
    for (i, (_, r)) in recs.iter().enumerate() {
        if i != ccs {
            p.deliver(d[r.clone()].to_vec());
        }
    }
    assert!(p.complete(), "{:?}", p.events);
}

#[test]
fn no_change_cipher_spec_no_finished() {
    // RFC 6347 §4.1, RFC 5246 §7.1: the Finished follows the
    // ChangeCipherSpec. Without it the Finished is never taken, and the
    // handshake times out (nothing unprotected is proof enough to end it
    // earlier)
    let mut c = Client12Config::new();
    c.misbehave.skip_change_cipher_spec = true;
    let mut p = Pair::new12(config("server-p256"), c);
    p.run();
    assert!(!p.complete());
    assert!(p.failed().is_none());
    run_for(&mut p, Duration::from_secs(40), Duration::from_secs(1));
    assert_eq!(p.failed(), Some(&Error::HandshakeTimeout));
}

#[test]
fn an_unprotected_finished_is_never_taken() {
    // the Finished is the first protected message (RFC 5246 §7.4.9); an
    // unprotected one may be forged and is dropped once the
    // ChangeCipherSpec is taken (`dtls13::fragment` `refuse_unprotected`)
    let mut c = Client12Config::new();
    c.misbehave.unprotected_finished = true;
    let mut p = Pair::new12(config("server-p256"), c);
    p.run();
    assert!(!p.complete());
    assert!(p.failed().is_none());
}

#[test]
fn a_protected_change_cipher_spec_is_unexpected() {
    // RFC 5246 §7.1: the ChangeCipherSpec is sent in the epoch it ends;
    // one in epoch 1 is authentic and wrong (no renegotiation)
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let mut out = vec![0u8; 256];
    let n = p
        .client
        .seal_protected(ContentType::CHANGE_CIPHER_SPEC, &[1], &mut out);
    p.deliver(out[..n].to_vec());
    assert!(matches!(
        p.failed(),
        Some(Error::PeerMisbehaved {
            alert: AlertDescription::UNEXPECTED_MESSAGE,
            ..
        })
    ));
}

#[test]
fn unexpected_protected_messages_after_the_handshake() {
    // RFC 5246 §7.4: a handshake message out of order is unexpected_message
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let seq = p.client.next_message_seq();
    let mut out = vec![0u8; 256];
    let n = p
        .client
        .seal_handshake(HandshakeType::CLIENT_KEY_EXCHANGE, seq, &[1, 4], &mut out);
    p.deliver(out[..n].to_vec());
    assert!(
        matches!(
            p.failed(),
            Some(Error::PeerMisbehaved {
                alert: AlertDescription::UNEXPECTED_MESSAGE,
                ..
            })
        ),
        "{:?}",
        p.events
    );
    // a content type that was not negotiated (heartbeat, RFC 6520; ACK, a
    // DTLS 1.3 type), protected (RFC 5246 §6: "If a TLS implementation
    // receives an unexpected record type, it MUST send an
    // unexpected_message alert")
    for ct in [24u8, 26] {
        let mut p = connected12(config("server-p256"), Client12Config::new());
        let n = p.client.seal_protected(ContentType(ct), &[0], &mut out);
        assert!(n > 0);
        p.deliver(out[..n].to_vec());
        assert!(
            matches!(
                p.failed(),
                Some(Error::PeerMisbehaved {
                    alert: AlertDescription::UNEXPECTED_MESSAGE,
                    ..
                })
            ),
            "{ct}: {:?}",
            p.events
        );
    }
    // a first byte that is no record type is not even a record (RFC 9147
    // §4.1): dropped
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let n = p.client.seal_protected(ContentType(99), &[0], &mut out);
    p.deliver(out[..n].to_vec());
    assert!(p.failed().is_none());
}

#[test]
fn renegotiation_is_refused_with_a_warning() {
    // docs/DESIGN.md §2: "A ClientHello or HelloRequest on an established
    // 1.2 connection is refused with a no_renegotiation warning alert and
    // otherwise ignored" (RFC 5746 §4.4, RFC 5246 §7.2.2)
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let mut out = vec![0u8; 512];
    // a renegotiating ClientHello starts at message_seq 0 (RFC 6347 §4.2.2)
    let n = p
        .client
        .seal_handshake(HandshakeType::CLIENT_HELLO, 0, &[0xfe, 0xfd, 0], &mut out);
    p.deliver(out[..n].to_vec());
    // a HelloRequest with the next message_seq
    let seq = p.client.next_message_seq();
    let n = p
        .client
        .seal_handshake(HandshakeType::HELLO_REQUEST, seq, &[], &mut out);
    p.deliver(out[..n].to_vec());
    assert!(p.failed().is_none(), "{:?}", p.events);
    to_client(&mut p);
    let warnings: Vec<_> = p
        .client
        .alerts_received
        .iter()
        .map(|a| (a.level, a.description))
        .collect();
    assert_eq!(
        warnings,
        vec![
            (
                dtls13::codec::AlertLevel::WARNING,
                AlertDescription::NO_RENEGOTIATION
            );
            2
        ]
    );
    // the connection goes on
    let n = p.client.send(b"still here", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert_eq!(p.server_received.last().unwrap(), b"still here");
}

#[test]
fn alerts() {
    // docs/DESIGN.md §5.7: "Received warning-level alerts in 1.2 other than
    // close_notify and no_renegotiation are ignored"; a fatal alert ends
    // the connection (RFC 5246 §7.2)
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let mut out = vec![0u8; 256];
    let n = p
        .client
        .seal_protected(ContentType::ALERT, &[1, 90], &mut out);
    p.deliver(out[..n].to_vec());
    assert!(p.failed().is_none());
    let n = p
        .client
        .seal_protected(ContentType::ALERT, &[2, 40], &mut out);
    p.deliver(out[..n].to_vec());
    assert_eq!(
        p.failed(),
        Some(&Error::AlertReceived(AlertDescription::HANDSHAKE_FAILURE))
    );
    // an unprotected alert is not authenticated: ignored (docs/DESIGN.md
    // §3.12)
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    p.deliver(client12::forged_plaintext(ContentType::ALERT, 77, &[2, 40]));
    for d in flight {
        p.deliver(d);
    }
    assert!(p.complete());
    assert!(p.conn().stats().unprotected_ignored >= 1);
}

#[test]
fn application_data_before_the_handshake_is_discarded() {
    // RFC 6347 §4.1: application data of epoch 1 before the handshake
    // completes may be discarded
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    let mut out = vec![0u8; 256];
    let n = p
        .client
        .seal_protected(ContentType::APPLICATION_DATA, b"early", &mut out);
    p.deliver(out[..n].to_vec());
    assert!(p.server_received.is_empty());
    // unprotected application data is never taken
    p.deliver(client12::forged_plaintext(
        ContentType::APPLICATION_DATA,
        9,
        b"forged",
    ));
    for d in flight {
        p.deliver(d);
    }
    assert!(p.complete());
    assert!(p.server_received.is_empty());
}

#[test]
fn send_and_export_before_the_handshake() {
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    until_flight5(&mut p);
    let now = p.now;
    let mut out = vec![0u8; 256];
    assert_eq!(
        p.conn().send(now, b"x", &mut out),
        Err(Error::NotEstablished)
    );
    assert_eq!(
        p.conn()
            .export_keying_material(&mut out[..8], b"label", None),
        Err(Error::NotEstablished)
    );
    assert!(p.conn().is_handshaking());
}

// ------------------------------------------------------------ forgeries

#[test]
fn a_forged_client_key_exchange_before_the_genuine_flight() {
    // An off-path attacker who knows the addresses forges the unprotected
    // ClientKeyExchange (a valid point of its own) before the client's
    // flight arrives. The server takes it, derives keys the client does
    // not have, and the client's Finished does not decrypt. The client's
    // flight differs from what was taken, so the server starts the flight
    // again (docs/DESIGN.md §3.12, "As implemented (M11)"): no fatal
    // error, no stall.
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    let seq = p.client.next_message_seq() - 2; // the ClientKeyExchange
    let kx = provider()
        .kx_group(dtls13::codec::NamedGroup::X25519)
        .unwrap()
        .start()
        .unwrap();
    let cke = dtls13::codec::ClientKeyExchange { public: kx.share() }
        .encode_to_vec()
        .unwrap();
    p.deliver(forged_fragment(
        HandshakeType::CLIENT_KEY_EXCHANGE,
        seq,
        100,
        &cke,
    ));
    assert!(p.failed().is_none());
    for d in flight {
        p.deliver(d);
    }
    assert!(p.failed().is_none(), "{:?}", p.events);
    // the genuine flight replaced the forgery at once
    assert!(p.complete(), "{:?}", p.events);
    assert!(p.conn().stats().flight_restarts >= 1);
    to_client(&mut p);
    assert!(p.client.is_done());
}

#[test]
fn forged_garbage_in_every_unprotected_slot() {
    // Forged unprotected messages of every kind, at every message_seq of
    // the client's flight, before and between the genuine records: the
    // handshake completes and nothing is fatal
    let kinds = [
        (HandshakeType::CLIENT_KEY_EXCHANGE, vec![1, 4]),
        (HandshakeType::CLIENT_KEY_EXCHANGE, vec![0xff; 3]),
        (HandshakeType::CERTIFICATE, vec![0, 0, 3, 0, 0, 1]),
        (HandshakeType::CERTIFICATE_VERIFY, vec![4, 3, 0, 1, 0]),
        (HandshakeType::FINISHED, vec![0; 12]),
        (HandshakeType::CLIENT_HELLO, vec![0xfe, 0xfd]),
        (HandshakeType(77), vec![1, 2, 3]),
    ];
    for auth in [false, true] {
        for (t, body) in &kinds {
            for offset in 0..3u16 {
                let (config, c) = if auth {
                    (auth_config(true), with_cert(Some("client-p256")))
                } else {
                    (config("server-p256"), Client12Config::new())
                };
                let mut p = Pair::new12(config, c);
                let flight = until_flight5(&mut p);
                // the client's flight starts at message_seq 2
                let seq = 2 + offset;
                p.deliver(forged_fragment(*t, seq, 50, body));
                // a forged ChangeCipherSpec too
                p.deliver(client12::forged_plaintext(
                    ContentType::CHANGE_CIPHER_SPEC,
                    51,
                    &[1],
                ));
                assert!(p.failed().is_none(), "{t:?} at {seq}: {:?}", p.events);
                for d in flight {
                    p.deliver(d);
                }
                if !p.complete() {
                    // the forgery cost the client one retransmission
                    run_for(&mut p, Duration::from_secs(10), Duration::from_millis(500));
                }
                assert!(p.failed().is_none(), "{t:?} at {seq}: {:?}", p.events);
                assert!(p.complete(), "{t:?} at {seq} (auth {auth}): {:?}", p.events);
                to_client(&mut p);
                assert!(p.client.is_done(), "{t:?} at {seq}");
            }
        }
    }
}

/// Unprotected handshake fragments, each in a record of its own, with its
/// message type.
type Pieces = Vec<(HandshakeType, Vec<u8>)>;

/// The client's flight 5 taken apart: each unprotected handshake fragment
/// as its own record, and the other records (ChangeCipherSpec, the
/// protected Finished) as they are.
fn flight5_pieces(flight: &[Vec<u8>]) -> (Pieces, Vec<Vec<u8>>) {
    let mut frags = Vec::new();
    let mut rest = Vec::new();
    let mut seq = 200;
    for d in flight {
        for (ct, r) in record_spans(d) {
            let rec = &d[r];
            let epoch = u16::from_be_bytes([rec[3], rec[4]]);
            if ct == ContentType::HANDSHAKE && epoch == 0 {
                for f in dtls13::codec::handshake_fragments(&rec[13..]) {
                    let f = f.unwrap();
                    let bytes = f.encode_to_vec().unwrap();
                    frags.push((
                        f.msg_type,
                        client12::forged_plaintext(ContentType::HANDSHAKE, seq, &bytes),
                    ));
                    seq += 1;
                }
            } else {
                rest.push(rec.to_vec());
            }
        }
    }
    (frags, rest)
}

#[test]
fn a_forged_certificate_verify_before_the_genuine_one() {
    // The keys cover the client's flight only through the
    // ClientKeyExchange (RFC 7627 §3), so a forged message taken where the
    // CertificateVerify belongs spoils only the transcript the genuine
    // Finished is checked against. With the genuine CertificateVerify lost
    // or behind the Finished (a flight 5 in several datagrams), the
    // forgery is taken first: the Finished then decrypts but does not
    // verify, and the flight starts again instead of failing (found in
    // review: it ended the handshake with decrypt_error). Every kind of
    // forgery, a bad signature first.
    let forged = [
        (
            HandshakeType::CERTIFICATE_VERIFY,
            vec![4, 3, 0, 2, 0xaa, 0xbb],
        ),
        (HandshakeType::CERTIFICATE_VERIFY, vec![4, 3, 0, 1, 0]),
        (HandshakeType::CLIENT_KEY_EXCHANGE, vec![1, 4]),
        (HandshakeType::CERTIFICATE, vec![0, 0, 3, 0, 0, 1]),
        (HandshakeType::FINISHED, vec![0; 12]),
        (HandshakeType(77), vec![1, 2, 3]),
    ];
    for (t, body) in &forged {
        for cv_after_finished in [false, true] {
            let mut p = Pair::new12(auth_config(true), with_cert(Some("client-p256")));
            let flight = until_flight5(&mut p);
            let (frags, rest) = flight5_pieces(&flight);
            let mut cv = Vec::new();
            for (msg_type, rec) in frags {
                if msg_type == HandshakeType::CERTIFICATE_VERIFY {
                    cv.push(rec);
                } else {
                    p.deliver(rec);
                }
            }
            assert!(!cv.is_empty());
            // the client's flight starts at message_seq 2: Certificate,
            // ClientKeyExchange, then the CertificateVerify at 4
            p.deliver(forged_fragment(*t, 4, 99, body));
            for r in rest {
                p.deliver(r);
            }
            assert!(p.failed().is_none(), "{t:?}: {:?}", p.events);
            if cv_after_finished {
                for r in cv {
                    p.deliver(r);
                }
                assert!(p.failed().is_none(), "{t:?}: {:?}", p.events);
            }
            assert!(!p.complete());
            // the client's retransmission completes the handshake
            run_for(&mut p, Duration::from_secs(10), Duration::from_millis(250));
            assert!(p.failed().is_none(), "{t:?}: {:?}", p.events);
            assert!(
                p.complete(),
                "{t:?} (after {cv_after_finished}): {:?}",
                p.events
            );
            to_client(&mut p);
            assert!(p.client.is_done(), "{t:?}");
            assert!(p.conn().stats().flight_restarts >= 1);
        }
    }
}

#[test]
fn a_bad_finished_after_the_certificate_verify_times_out_with_decrypt_error() {
    // A protected Finished that does not verify after a CertificateVerify
    // may come from a forged CertificateVerify (above), so the flight
    // starts again; a client whose Finished really is wrong never
    // completes, and the handshake ends at its deadline with decrypt_error
    let mut c = with_cert(Some("client-p256"));
    c.misbehave.bad_finished = true;
    let mut p = Pair::new12(auth_config(true), c);
    p.run();
    assert!(!p.complete());
    assert!(p.failed().is_none(), "{:?}", p.events);
    run_for(&mut p, Duration::from_secs(40), Duration::from_secs(1));
    assert!(
        matches!(
            p.failed(),
            Some(Error::PeerMisbehaved {
                alert: AlertDescription::DECRYPT_ERROR,
                ..
            })
        ),
        "{:?}",
        p.events
    );
}

#[test]
fn a_forged_copy_between_the_genuine_records() {
    // The genuine ClientKeyExchange is taken, then a differing copy
    // arrives before the Finished: the flight starts again with the copy
    // (it may be the genuine one), the Finished does not decrypt, and the
    // client's retransmission completes the handshake. One retransmission
    // per forgery, never a failure.
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    let d = &flight[0];
    let recs = record_spans(d);
    // records: ClientKeyExchange, ChangeCipherSpec, Finished
    assert_eq!(recs.len(), 3);
    p.deliver(d[recs[0].1.clone()].to_vec());
    let kx = provider()
        .kx_group(dtls13::codec::NamedGroup::X25519)
        .unwrap()
        .start()
        .unwrap();
    let cke = dtls13::codec::ClientKeyExchange { public: kx.share() }
        .encode_to_vec()
        .unwrap();
    p.deliver(forged_fragment(
        HandshakeType::CLIENT_KEY_EXCHANGE,
        2,
        99,
        &cke,
    ));
    let restarts = p.conn().stats().flight_restarts;
    assert_eq!(restarts, 1);
    p.deliver(d[recs[1].1.start..].to_vec());
    assert!(!p.complete());
    assert!(p.failed().is_none());
    run_for(&mut p, Duration::from_secs(5), Duration::from_millis(250));
    assert!(p.complete(), "{:?}", p.events);
    assert!(p.client.retransmissions >= 1);
}

#[test]
fn once_the_finished_decrypts_nothing_unprotected_matters() {
    // A protected record of the client proves its ClientKeyExchange: after
    // it, differing unprotected copies are ignored
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    for d in flight {
        p.deliver(d);
    }
    assert!(p.complete());
    p.deliver(forged_fragment(
        HandshakeType::CLIENT_KEY_EXCHANGE,
        2,
        99,
        &[1, 4],
    ));
    p.deliver(client12::forged_plaintext(ContentType::ALERT, 98, &[2, 10]));
    assert!(p.failed().is_none());
    assert_eq!(p.conn().stats().flight_restarts, 0);
    to_client(&mut p);
    let mut out = vec![0u8; 256];
    let n = p.client.send(b"fine", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert_eq!(p.server_received.last().unwrap(), b"fine");
}

#[test]
fn an_invalid_key_exchange_from_the_client_times_out_with_its_alert() {
    // A ClientKeyExchange that is not a point on the curve may be forged,
    // so it starts the flight again instead of ending the connection; if
    // nothing better comes, the handshake ends at its deadline with the
    // refusal (illegal_parameter)
    let mut c = Client12Config::new();
    c.misbehave.bad_key_exchange = true;
    let mut p = Pair::new12(config("server-p256"), c);
    p.run();
    assert!(p.failed().is_none());
    run_for(&mut p, Duration::from_secs(40), Duration::from_secs(1));
    assert!(matches!(
        p.failed(),
        Some(Error::PeerMisbehaved {
            alert: AlertDescription::ILLEGAL_PARAMETER,
            ..
        })
    ));
    assert!(p.conn().stats().flight_restarts >= 1);
}

// ------------------------------------------------------------ retransmission

#[test]
fn a_lost_flight_4_is_resent_on_the_timer() {
    // RFC 6347 §4.2.4: "the implementation transitions to the WAITING
    // state" and retransmits when the timer expires (1 s, RFC 6347
    // §4.2.4.1)
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    for d in p.client_output() {
        p.deliver(d); // ClientHello1
    }
    to_client(&mut p); // HelloVerifyRequest
    for d in p.client_output() {
        p.deliver(d); // ClientHello2
    }
    let lost = p.server_output();
    assert!(!lost.is_empty());
    p.advance(Duration::from_millis(999));
    assert!(p.server_output().is_empty());
    p.advance(Duration::from_millis(1));
    assert_eq!(to_client(&mut p), lost.len());
    p.run();
    assert!(p.complete());
    assert_eq!(p.conn().stats().retransmissions, 1);
}

#[test]
fn a_retransmitted_client_hello2_resends_flight_4_once_per_timer_value() {
    // RFC 6347 §4.2.4: a retransmission of the peer's flight means ours may
    // be lost; rate-limited (docs/DESIGN.md §5.5)
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    for d in p.client_output() {
        p.deliver(d);
    }
    to_client(&mut p);
    let ch2 = p.client_output();
    for d in ch2.clone() {
        p.deliver(d);
    }
    let first = p.server_output().len();
    for _ in 0..3 {
        for d in ch2.clone() {
            p.deliver(d);
        }
    }
    assert_eq!(p.server_output().len(), first);
    assert_eq!(p.conn().stats().retransmissions, 1);
}

#[test]
fn a_lost_flight_5_is_resent_by_the_client() {
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let _lost = until_flight5(&mut p);
    run_for(&mut p, Duration::from_secs(3), Duration::from_millis(250));
    assert!(p.complete());
    assert!(p.client.is_done());
}

#[test]
fn a_lost_flight_6_is_resent_when_flight_5_comes_again() {
    // RFC 6347 §4.2.4: the server "MUST respond to a retransmit of the
    // peer's last flight with a retransmit of the last flight"
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    for d in flight {
        p.deliver(d);
    }
    assert!(p.complete());
    let lost = p.server_output();
    assert!(!lost.is_empty());
    // the client times out and sends flight 5 again
    p.advance(Duration::from_secs(1));
    let again = p.client_output();
    assert!(!again.is_empty());
    for d in again.clone() {
        p.deliver(d);
    }
    assert_eq!(to_client(&mut p), lost.len());
    assert!(p.client.is_done());
    assert_eq!(p.conn().stats().retransmissions, 1);
    // a replay right after is not answered again (one resend per timer value)
    for d in again {
        p.deliver(d);
    }
    assert!(p.server_output().is_empty());
}

#[test]
fn flight_6_is_kept_for_twice_the_msl() {
    // RFC 6347 §4.2.4: "for at least twice the default MSL"
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    for d in flight.clone() {
        p.deliver(d);
    }
    p.server_output();
    // the client's retransmitted Finished: a new record (RFC 6347 §4.2.4:
    // retransmissions are new records) with the Finished's message_seq; the
    // same datagram again would be a replay (RFC 6347 §4.1.2.6)
    let fin_seq = p.client.next_message_seq() - 1;
    let mut out = vec![0u8; 256];
    p.advance(Duration::from_secs(239));
    let n = p
        .client
        .seal_handshake(HandshakeType::FINISHED, fin_seq, &[0; 12], &mut out);
    p.deliver(out[..n].to_vec());
    assert!(!p.server_output().is_empty());
    p.advance(Duration::from_secs(2));
    let n = p
        .client
        .seal_handshake(HandshakeType::FINISHED, fin_seq, &[0; 12], &mut out);
    p.deliver(out[..n].to_vec());
    assert!(p.server_output().is_empty());
    assert!(!p.conn().is_closed());
    // the replayed datagram is dropped by the replay window
    for d in flight {
        p.deliver(d);
    }
    assert!(p.server_output().is_empty());
}

#[test]
fn a_client_that_never_answers_times_out() {
    // docs/DESIGN.md §5.5: the retransmission limit and the handshake
    // deadline
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    for d in p.client_output() {
        p.deliver(d);
    }
    to_client(&mut p);
    for d in p.client_output() {
        p.deliver(d);
    }
    let mut sends = 0;
    for _ in 0..200 {
        p.advance(Duration::from_millis(500));
        sends += p.server_output().len();
        if p.failed().is_some() {
            break;
        }
    }
    assert_eq!(p.failed(), Some(&Error::HandshakeTimeout));
    assert!(sends > 0);
}

// ------------------------------------------------------------ sizes

#[test]
fn small_mtus_fragment_every_flight() {
    // RFC 6347 §4.2.3: handshake messages are fragmented to fit the PMTU
    for mtu in [200usize, 300, 576] {
        let config = Arc::new(
            server_builder("server-p384")
                .with_mtu(mtu)
                .with_client_cert_verifier(verifier(true))
                .build()
                .unwrap(),
        );
        let mut c = with_cert(Some("client-p384"));
        c.mtu = mtu;
        let mut p = Pair::new12(config, c);
        let mut biggest = 0;
        for _ in 0..10 {
            for d in p.client_output() {
                assert!(d.len() <= mtu);
                p.deliver(d);
            }
            for mut d in p.server_output() {
                biggest = biggest.max(d.len());
                p.client.handle_datagram(p.now, &mut d);
            }
        }
        assert!(p.complete(), "{mtu}: {:?}", p.events);
        assert!(biggest <= mtu, "{mtu}: {biggest}");
        assert!(p.conn().peer_certificates().is_some());
    }
}

#[test]
fn memory_stays_bounded() {
    // docs/DESIGN.md §5.4: hostile fragments far ahead never grow a
    // connection past its limits
    let mut p = Pair::new12(config("server-p256"), Client12Config::new());
    let flight = until_flight5(&mut p);
    let limit = p.conn().memory_usage() + 64 * 1024;
    for i in 0..2000u32 {
        let seq = 3 + (i % 20) as u16;
        let frag = HandshakeFragment {
            msg_type: HandshakeType::CERTIFICATE,
            length: 16 * 1024,
            message_seq: seq,
            fragment_offset: (i * 7) % 16000,
            fragment: &[0xaa; 64],
        }
        .encode_to_vec()
        .unwrap();
        p.deliver(client12::forged_plaintext(
            ContentType::HANDSHAKE,
            u64::from(i),
            &frag,
        ));
        assert!(p.conn().memory_usage() <= limit);
    }
    for d in flight {
        p.deliver(d);
    }
    assert!(p.complete());
    // established: the handshake state is gone
    assert!(
        p.conn().memory_usage() < 8 * 1024,
        "{}",
        p.conn().memory_usage()
    );
}

// ------------------------------------------------------------ WhenNeeded

#[test]
fn when_needed_skips_the_hello_verify_request_for_a_large_hello() {
    // RFC 6347 §4.2.1 (the cookie exchange is the default) and
    // docs/DESIGN.md §3.13: under CookiePolicy::WhenNeeded a connection is
    // made at once only when two transmissions of flight 4 fit in three
    // times the ClientHello
    let config = config("server-ed25519");
    let mut a = Acceptor::with_config(Arc::clone(&config), CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    // a small hello: the HelloVerifyRequest
    let mut c = TestClient12::new(provider(), Client12Config::new());
    let mut out = vec![0u8; 4096];
    let n = c
        .poll_transmit(std::time::Instant::now(), &mut out)
        .unwrap();
    let mut reply = vec![0u8; 4096];
    let r = a.accept(
        std::time::Instant::now(),
        &client_address(),
        &out[..n],
        &mut reply,
    );
    let Accept::Reply(m) = r else { panic!("{r:?}") };
    assert_eq!(
        plain_handshake(&reply[..m]).unwrap().2,
        HandshakeType::HELLO_VERIFY_REQUEST
    );
    // a large hello (padding, RFC 7685): a connection without a cookie,
    // whose ServerHello is message 0 and which sends at most three times
    // what it received until the handshake completes
    let mut cfg = Client12Config::new();
    cfg.extra_extensions = vec![(21, vec![0; 900])];
    let mut c = TestClient12::new(provider(), cfg);
    let now = std::time::Instant::now();
    let n = c.poll_transmit(now, &mut out).unwrap();
    let hello_len = n;
    let r = a.accept(now, &client_address(), &out[..n], &mut reply);
    let Accept::New { mut conn, hello } = r else {
        panic!("{r:?}")
    };
    assert!(!hello.address_validated);
    let mut sent = 0;
    let mut first = true;
    while let Some(m) = conn.poll_transmit(now, &mut reply) {
        if first {
            assert_eq!(plain_handshake(&reply[..m]).unwrap().1, 0);
            first = false;
        }
        sent += m;
        c.handle_datagram(now, &mut reply[..m]);
    }
    assert!(sent <= 3 * hello_len, "{sent} > 3 x {hello_len}");
    // the rest of the handshake
    let mut conn: Box<ServerConnection> = conn;
    for _ in 0..4 {
        while let Some(m) = c.poll_transmit(now, &mut out) {
            let _ = conn.handle_datagram(now, &mut out[..m]).count();
        }
        while let Some(m) = conn.poll_transmit(now, &mut reply) {
            c.handle_datagram(now, &mut reply[..m]);
        }
    }
    assert!(c.is_done(), "{:?}", c.state);
    let mut events = Vec::new();
    while let Some(e) = conn.poll_event() {
        events.push(e);
    }
    assert!(events.contains(&Event::HandshakeComplete));
    // under WhenNeeded a hello that cannot be served gets its alert at once
    let mut cfg = Client12Config::new();
    cfg.extended_master_secret = false;
    let mut c = TestClient12::new(provider(), cfg);
    let n = c.poll_transmit(now, &mut out).unwrap();
    let r = a.accept(now, &client_address(), &out[..n], &mut reply);
    let Accept::Reply(m) = r else { panic!("{r:?}") };
    assert_eq!(
        plain_alert(&reply[..m]),
        Some(AlertDescription::HANDSHAKE_FAILURE)
    );
    // but accept_requiring_cookie always asks for the cookie
    let mut cfg = Client12Config::new();
    cfg.extra_extensions = vec![(21, vec![0; 900])];
    let mut c = TestClient12::new(provider(), cfg);
    let n = c.poll_transmit(now, &mut out).unwrap();
    let r = a.accept_requiring_cookie(now, &client_address(), &out[..n], &mut reply);
    let Accept::Reply(m) = r else { panic!("{r:?}") };
    assert_eq!(
        plain_handshake(&reply[..m]).unwrap().2,
        HandshakeType::HELLO_VERIFY_REQUEST
    );
    let _ = DropReason::Amplification;
}
