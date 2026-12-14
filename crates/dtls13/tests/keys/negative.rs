//! Refusals and edge cases with the default API (no feature): every length
//! limit at and past its boundary, mismatched hashes and suites, calls in
//! the wrong state, sealing keys given out once, the HelloRetryRequest
//! paths, Finished mismatches, and secrets kept out of `Debug`.
//! tests/keylog.rs has the cases that need `dangerous-keylog`.

mod common;

use common::*;
use dtls13::codec::{AlertDescription, CipherSuite, HELLO_RETRY_REQUEST_RANDOM, HandshakeType};
use dtls13::crypto::aws_lc_rs::{
    AES_128_GCM, CHACHA20_POLY1305, HKDF_SHA256, HKDF_SHA384, HMAC_SHA256, HMAC_SHA384, SHA256,
    SHA384, SN_MASK_AES_128, TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use dtls13::crypto::{
    CryptoError, Hash, HashOutput, Hkdf, Secret, SharedSecret, Tls12Suite, Tls13Suite,
};
use dtls13::keys::*;

const P: LabelPrefix = LabelPrefix::DTLS13;

fn secret(len: usize) -> Secret {
    Secret::new(&vec![0x42; len]).unwrap()
}

fn expand(hkdf: &dyn Hkdf, label: &[u8], context: &[u8], len: usize) -> Result<Vec<u8>, KeyError> {
    let mut out = vec![0u8; len];
    hkdf_expand_label(hkdf, P, &secret(48), label, context, &mut out).map(|()| out)
}

fn shared() -> SharedSecret {
    SharedSecret::new(&[1; 32]).unwrap()
}

/// The handshake stage of `suite` from fixed inputs.
fn handshake(suite: &'static Tls13Suite) -> (HandshakeSchedule, TrafficSecrets) {
    let h = suite.hash().hash(b"hello");
    KeySchedule::new(suite, P)
        .unwrap()
        .into_handshake(&shared(), &h)
        .unwrap()
}

/// The application stage of `suite` from fixed inputs.
fn application(suite: &'static Tls13Suite) -> (TrafficSecrets, Exporter) {
    let (hs, _) = handshake(suite);
    hs.into_application(&suite.hash().hash(b"handshake"))
        .unwrap()
}

/// A ServerHello body with the HelloRetryRequest random (RFC 8446 §4.1.3).
fn hrr_body() -> Vec<u8> {
    let mut b = vec![0xfe, 0xfd];
    b.extend_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
    b.extend_from_slice(b"rest of the HelloRetryRequest");
    b
}

#[test]
fn label_lengths() {
    let hkdf = &HKDF_SHA256;
    assert_eq!(
        expand(hkdf, b"", b"", 16),
        Err(KeyError::InvalidLabel { len: 0 })
    );
    assert!(expand(hkdf, b"k", b"", 16).is_ok());
    // 255 bytes with the six-byte prefix
    assert!(expand(hkdf, &[b'x'; 249], b"", 16).is_ok());
    assert_eq!(
        expand(hkdf, &[b'x'; 250], b"", 16),
        Err(KeyError::InvalidLabel { len: 250 })
    );
    assert_eq!(
        expand(hkdf, &[b'x'; 1000], b"", 16),
        Err(KeyError::InvalidLabel { len: 1000 })
    );
    // the same limits through Derive-Secret and the exporter
    let h = SHA256.hash(b"");
    assert!(derive_secret(hkdf, P, &secret(32), &[b'x'; 249], &h).is_ok());
    assert_eq!(
        derive_secret(hkdf, P, &secret(32), &[b'x'; 250], &h).unwrap_err(),
        KeyError::InvalidLabel { len: 250 }
    );
}

#[test]
fn context_lengths() {
    let hkdf = &HKDF_SHA256;
    assert!(expand(hkdf, b"k", &[0; 255], 16).is_ok());
    assert_eq!(
        expand(hkdf, b"k", &[0; 256], 16),
        Err(KeyError::ContextTooLong { len: 256 })
    );
}

#[test]
fn output_lengths() {
    // RFC 5869 §2.3: at most 255 * HashLen
    for (hkdf, hash_len) in [(&HKDF_SHA256 as &dyn Hkdf, 32), (&HKDF_SHA384, 48)] {
        assert_eq!(expand(hkdf, b"k", b"", 0).unwrap().len(), 0);
        assert_eq!(
            expand(hkdf, b"k", b"", 255 * hash_len).unwrap().len(),
            255 * hash_len
        );
        assert_eq!(
            expand(hkdf, b"k", b"", 255 * hash_len + 1),
            Err(KeyError::OutputTooLong {
                max: 255 * hash_len,
                requested: 255 * hash_len + 1
            })
        );
    }
    // the uint16 length of HkdfLabel
    assert_eq!(
        expand(&HKDF_SHA256, b"k", b"", 65536),
        Err(KeyError::OutputTooLong {
            max: 65535,
            requested: 65536
        })
    );
    // secrets are 1 to MAX_HASH_LEN bytes
    for len in [0, 65] {
        assert_eq!(
            hkdf_expand_label_secret(&HKDF_SHA256, P, &secret(32), b"k", b"", len).unwrap_err(),
            KeyError::InvalidLength {
                what: Input::DerivedSecret,
                len
            }
        );
    }
}

#[test]
fn short_prk_is_refused() {
    let mut out = [0u8; 16];
    // RFC 5869 §2.3: the PRK is at least HashLen bytes
    assert_eq!(
        hkdf_expand_label(&HKDF_SHA256, P, &secret(31), b"k", b"", &mut out),
        Err(KeyError::InvalidLength {
            what: Input::Prk,
            len: 31
        })
    );
    assert_eq!(
        hkdf_expand_label(&HKDF_SHA384, P, &secret(47), b"k", b"", &mut out),
        Err(KeyError::InvalidLength {
            what: Input::Prk,
            len: 47
        })
    );
    assert!(hkdf_expand_label(&HKDF_SHA384, P, &secret(48), b"k", b"", &mut out).is_ok());
}

#[test]
fn transcript_hash_of_the_wrong_function() {
    let sha384 = SHA384.hash(b"x");
    assert_eq!(
        derive_secret(&HKDF_SHA256, P, &secret(32), b"c hs traffic", &sha384).unwrap_err(),
        KeyError::InvalidLength {
            what: Input::TranscriptHash,
            len: 48
        }
    );
    let suite = &TLS13_AES_128_GCM_SHA256;
    assert_eq!(
        KeySchedule::new(suite, P)
            .unwrap()
            .into_handshake(&shared(), &sha384)
            .unwrap_err(),
        KeyError::InvalidLength {
            what: Input::TranscriptHash,
            len: 48
        }
    );
    let (hs, secrets) = handshake(suite);
    assert!(matches!(
        secrets.server.finished_verify_data(&sha384),
        Err(KeyError::InvalidLength { len: 48, .. })
    ));
    assert!(matches!(
        hs.into_application(&sha384),
        Err(KeyError::InvalidLength { len: 48, .. })
    ));
    // and the other way round for a SHA-384 suite
    let (_, s) = handshake(&TLS13_AES_256_GCM_SHA384);
    assert!(matches!(
        s.client.finished_verify_data(&SHA256.hash(b"x")),
        Err(KeyError::InvalidLength { len: 32, .. })
    ));
}

/// A suite whose parts do not match its code point (a SHA-384 HKDF in a
/// SHA-256 suite) is refused everywhere a suite enters.
static MISMATCHED_13: Tls13Suite = Tls13Suite::new(
    CipherSuite::TLS_AES_128_GCM_SHA256,
    &SHA384,
    &HKDF_SHA384,
    &HMAC_SHA384,
    &AES_128_GCM,
    &SN_MASK_AES_128,
);

static HALF_MISMATCHED_13: Tls13Suite = Tls13Suite::new(
    CipherSuite::TLS_AES_128_GCM_SHA256,
    &SHA256,
    &HKDF_SHA384,
    &HMAC_SHA256,
    &AES_128_GCM,
    &SN_MASK_AES_128,
);

static UNKNOWN_13: Tls13Suite = Tls13Suite::new(
    CipherSuite(0x1304), // TLS_AES_128_CCM_SHA256: not supported
    &SHA256,
    &HKDF_SHA256,
    &HMAC_SHA256,
    &AES_128_GCM,
    &SN_MASK_AES_128,
);

static MISMATCHED_12: Tls12Suite = Tls12Suite::new(
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    &SHA384,
    &HMAC_SHA384,
    &CHACHA20_POLY1305,
);

#[test]
fn wrong_hash_for_a_suite() {
    for suite in [&MISMATCHED_13, &HALF_MISMATCHED_13, &UNKNOWN_13] {
        assert_eq!(
            KeySchedule::new(suite, P).unwrap_err(),
            KeyError::InvalidSuite
        );
        assert_eq!(
            ClientHello1Hash::new(suite, &[0; 32]).unwrap_err(),
            KeyError::InvalidSuite
        );
    }
    assert_eq!(
        MasterSecret12::extended(&MISMATCHED_12, &shared(), &SHA384.hash(b"")).unwrap_err(),
        KeyError::InvalidSuite
    );
}

/// Review finding: a second `keys()` call gave a second sealing key whose
/// sequence number check started afresh, so seq 5 could be sealed twice.
/// The sealing keys now come out once; the read keys cannot seal.
#[test]
fn write_keys_come_out_once() {
    let (mut app, _) = application(&TLS13_AES_128_GCM_SHA256);
    let k1 = app.client.write_keys().unwrap();
    seal(k1.aead.as_ref(), 5, b"", b"attack at dawn");
    assert_eq!(
        app.client.write_keys().unwrap_err(),
        KeyError::WrongState(Misuse::WriteKeysTaken)
    );
    // the one key refuses seq 5 again
    let mut buf = vec![0u8; 1 + 16];
    assert_eq!(
        k1.aead.seal_in_place(5, b"", &mut buf, 1),
        Err(CryptoError::SequenceReused)
    );
    // read keys, as often as needed, open but have no seal method (the type
    // is `OpenKey`); they open what the write key sealed
    for seq in 6..9u64 {
        let r = app.client.read_keys().unwrap();
        assert_eq!(r.epoch(), 3);
        let mut ct = seal(k1.aead.as_ref(), seq, b"a", b"retransmission");
        assert_eq!(
            r.aead.open_in_place(seq, b"a", &mut ct).unwrap(),
            b"retransmission"
        );
    }
    // after a KeyUpdate the new epoch has its own one sealing key
    let mut next = app.client.into_next().unwrap();
    assert_eq!(next.write_keys().unwrap().epoch(), 4);
    assert!(next.write_keys().is_err());
}

#[test]
fn key_update_of_a_handshake_secret() {
    // KeyUpdate comes after the handshake (RFC 8446 §4.6.3)
    let (_, s) = handshake(&TLS13_AES_128_GCM_SHA256);
    assert!(s.client.is_handshake());
    assert_eq!(
        s.client.into_next().unwrap_err(),
        KeyError::WrongState(Misuse::KeyUpdateOfHandshakeSecret)
    );
}

#[test]
fn finished_only_from_handshake_secrets() {
    let (app, _) = application(&TLS13_AES_128_GCM_SHA256);
    let h = SHA256.hash(b"transcript");
    let want = Err(KeyError::WrongState(Misuse::FinishedFromApplicationSecret));
    assert_eq!(app.client.finished_verify_data(&h).map(|_| ()), want);
    assert_eq!(app.client.verify_finished(provider(), &h, &[0; 32]), want);
}

#[test]
fn finished_mismatch() {
    let (_, s) = handshake(&TLS13_AES_128_GCM_SHA256);
    let hs = s.server;
    let h = SHA256.hash(b"transcript");
    let good = hs.finished_verify_data(&h).unwrap();
    assert_eq!(good.len(), 32);
    hs.verify_finished(provider(), &h, good.as_bytes()).unwrap();
    // every single bit flip, a truncation, an extension, empty
    for i in 0..good.len() * 8 {
        let mut bad = good.as_bytes().to_vec();
        bad[i / 8] ^= 1 << (i % 8);
        assert_eq!(
            hs.verify_finished(provider(), &h, &bad),
            Err(KeyError::BadFinished)
        );
    }
    let mut long = good.as_bytes().to_vec();
    long.push(0);
    for bad in [&good.as_bytes()[..31], &long[..], &[][..]] {
        assert_eq!(
            hs.verify_finished(provider(), &h, bad),
            Err(KeyError::BadFinished)
        );
    }
    // another transcript gives another value
    assert_eq!(
        hs.verify_finished(provider(), &SHA256.hash(b"other"), good.as_bytes()),
        Err(KeyError::BadFinished)
    );
    assert_eq!(
        KeyError::BadFinished.alert(),
        AlertDescription::DECRYPT_ERROR
    );
}

#[test]
fn transcript_misuse() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let ch = [1u8; 10];
    let wrong = |m| Err(KeyError::WrongState(m));
    // the transcript starts with a ClientHello
    let mut t = Transcript::new(suite);
    assert_eq!(
        t.add(HandshakeType::SERVER_HELLO, b"sh"),
        wrong(Misuse::TranscriptStart)
    );
    // message_hash is synthetic
    assert_eq!(
        t.add(HandshakeType::MESSAGE_HASH, &[0; 32]),
        wrong(Misuse::MessageHash)
    );
    // nothing to hash or retry yet
    assert_eq!(
        t.client_hello1_hash().map(|_| ()),
        wrong(Misuse::NotAfterClientHello1)
    );
    assert_eq!(
        t.add_hello_retry_request(&hrr_body()),
        wrong(Misuse::NotAfterClientHello1)
    );
    t.add(HandshakeType::CLIENT_HELLO, &ch).unwrap();
    let before = t.current();
    assert_eq!(
        t.add(HandshakeType::MESSAGE_HASH, &[0; 32]),
        wrong(Misuse::MessageHash)
    );
    // review finding: a HelloRetryRequest through plain add skipped the
    // message_hash replacement; it is refused now
    assert_eq!(
        t.add(HandshakeType::SERVER_HELLO, &hrr_body()),
        wrong(Misuse::HelloRetryRequestViaAdd)
    );
    // a ServerHello without the HelloRetryRequest random is not one
    let mut sh = hrr_body();
    sh[2] ^= 1;
    assert_eq!(
        t.add_hello_retry_request(&sh),
        wrong(Misuse::NotHelloRetryRequest)
    );
    assert_eq!(
        t.add_hello_retry_request(&[0; 33]),
        Err(KeyError::InvalidLength {
            what: Input::ServerHello,
            len: 33
        })
    );
    // refused calls change nothing
    assert_eq!(t.current(), before);
    t.add_hello_retry_request(&hrr_body()).unwrap();
    // only once
    assert_eq!(
        t.add_hello_retry_request(&hrr_body()),
        wrong(Misuse::NotAfterClientHello1)
    );
    assert_eq!(
        t.client_hello1_hash().map(|_| ()),
        wrong(Misuse::NotAfterClientHello1)
    );
    t.add(HandshakeType::CLIENT_HELLO, &ch).unwrap();
    assert_eq!(
        t.add_hello_retry_request(&hrr_body()),
        wrong(Misuse::NotAfterClientHello1)
    );
    // a real ServerHello goes through add
    t.add(HandshakeType::SERVER_HELLO, &sh).unwrap();

    // two messages: too late for a HelloRetryRequest
    let mut t = Transcript::new(suite);
    t.add(HandshakeType::CLIENT_HELLO, &ch).unwrap();
    t.add(HandshakeType::SERVER_HELLO, &sh).unwrap();
    assert_eq!(
        t.add_hello_retry_request(&hrr_body()),
        wrong(Misuse::NotAfterClientHello1)
    );
}

/// Review finding: the stateless restart took raw bytes, so a ClientHello1
/// hash made for one suite was accepted for another with the same hash
/// function. The hash now carries its suite.
#[test]
fn stateless_retry_binds_the_suite() {
    let aes = &TLS13_AES_128_GCM_SHA256;
    let chacha = &TLS13_CHACHA20_POLY1305_SHA256;
    let mut t = Transcript::new(aes);
    t.add(HandshakeType::CLIENT_HELLO, b"ch1").unwrap();
    let h = t.client_hello1_hash().unwrap();
    assert_eq!(h.suite(), aes.suite());
    assert_eq!(
        Transcript::after_hello_retry(chacha, &h, &hrr_body()).unwrap_err(),
        KeyError::WrongState(Misuse::SuiteMismatch)
    );
    // restored from a cookie, it must name the suite it was made for
    let from_cookie = ClientHello1Hash::new(chacha, h.as_bytes()).unwrap();
    assert!(Transcript::after_hello_retry(aes, &from_cookie, &hrr_body()).is_err());
    let from_cookie = ClientHello1Hash::new(aes, h.as_bytes()).unwrap();
    assert_eq!(from_cookie, h);
    // the stateless and stateful transcripts agree
    let mut st = Transcript::after_hello_retry(aes, &from_cookie, &hrr_body()).unwrap();
    t.add_hello_retry_request(&hrr_body()).unwrap();
    assert_eq!(st.current(), t.current());
    st.add(HandshakeType::CLIENT_HELLO, b"ch2").unwrap();
    // the restart needs a HelloRetryRequest
    assert_eq!(
        Transcript::after_hello_retry(aes, &from_cookie, &[0; 40]).unwrap_err(),
        KeyError::WrongState(Misuse::NotHelloRetryRequest)
    );
    // and a hash of the suite's length
    for len in [0, 31, 33, 48] {
        assert_eq!(
            ClientHello1Hash::new(aes, &vec![0; len]).unwrap_err(),
            KeyError::InvalidLength {
                what: Input::ClientHello1Hash,
                len
            }
        );
    }
    assert!(ClientHello1Hash::new(&TLS13_AES_256_GCM_SHA384, &[0; 48]).is_ok());
}

#[test]
fn transcript_message_lengths() {
    let mut t = Transcript::new(&TLS13_AES_128_GCM_SHA256);
    // headers that do not match their bodies
    for bad in [
        &[][..],
        &[1, 0, 0][..],
        &[1, 0, 0, 1][..],
        &[1, 0, 0, 0, 9][..],
    ] {
        assert!(matches!(
            t.add_message(bad),
            Err(KeyError::InvalidLength {
                what: Input::HandshakeMessage,
                ..
            })
        ));
    }
    // a DTLS message with its 12-byte header (RFC 9147 §5.2) is refused:
    // the DTLS fields are not part of the DTLS 1.3 transcript
    let body = b"client hello body";
    let mut dtls = vec![
        1,
        0,
        0,
        body.len() as u8,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        body.len() as u8,
    ];
    dtls.extend_from_slice(body);
    assert!(matches!(
        t.add_message(&dtls),
        Err(KeyError::InvalidLength {
            what: Input::HandshakeMessage,
            ..
        })
    ));
    t.add_message(&[1, 0, 0, 0]).unwrap();
    t.add_message(&[2, 0, 0, 2, 7, 7]).unwrap();
    // the body length is a uint24
    let max = vec![0u8; MAX_MESSAGE_LEN];
    let mut big = Transcript::new(&TLS13_AES_128_GCM_SHA256);
    big.add(HandshakeType::CLIENT_HELLO, &max).unwrap();
    let over = vec![0u8; MAX_MESSAGE_LEN + 1];
    assert_eq!(
        big.add(HandshakeType::CERTIFICATE, &over),
        Err(KeyError::InvalidLength {
            what: Input::HandshakeMessage,
            len: MAX_MESSAGE_LEN + 1
        })
    );
    let mut t12 = Transcript12::new(&TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
    t12.add(Side::Client, HandshakeType::CLIENT_HELLO, 1, b"ch")
        .unwrap();
    assert!(
        t12.add(Side::Server, HandshakeType::CERTIFICATE, 2, &over)
            .is_err()
    );
}

/// Review finding: the DTLS 1.2 transcript accepted any first message, a
/// repeated ClientHello and any message_seq.
#[test]
fn transcript12_order() {
    let suite = &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    let wrong = |m| Err(KeyError::WrongState(m));
    let mut t = Transcript12::new(suite);
    // the client's ClientHello first
    assert_eq!(
        t.add(Side::Client, HandshakeType::FINISHED, 0, b"x"),
        wrong(Misuse::TranscriptStart)
    );
    assert_eq!(
        t.add(Side::Server, HandshakeType::CLIENT_HELLO, 0, b"x"),
        wrong(Misuse::TranscriptStart)
    );
    assert_eq!(
        t.add(Side::Server, HandshakeType::SERVER_HELLO, 1, b"x"),
        wrong(Misuse::TranscriptStart)
    );
    t.add(Side::Client, HandshakeType::CLIENT_HELLO, 1, b"ch2")
        .unwrap();
    // not a second ClientHello (renegotiation, or ClientHello1 twice)
    assert_eq!(
        t.add(Side::Client, HandshakeType::CLIENT_HELLO, 2, b"x"),
        wrong(Misuse::RepeatedClientHello)
    );
    // message_seq increases per sender; the two senders count apart
    t.add(Side::Server, HandshakeType::SERVER_HELLO, 1, b"sh")
        .unwrap();
    t.add(Side::Server, HandshakeType::CERTIFICATE, 2, b"c")
        .unwrap();
    let before = t.current();
    for seq in [0, 1, 2] {
        assert_eq!(
            t.add(Side::Server, HandshakeType::SERVER_HELLO_DONE, seq, b""),
            wrong(Misuse::SequenceNotIncreasing)
        );
    }
    assert_eq!(
        t.add(Side::Client, HandshakeType::CLIENT_KEY_EXCHANGE, 1, b"x"),
        wrong(Misuse::SequenceNotIncreasing)
    );
    // not part of the DTLS 1.2 transcript (RFC 6347 §4.2.6, RFC 5246 §7.4.1.1)
    for msg_type in [
        HandshakeType::HELLO_VERIFY_REQUEST,
        HandshakeType::HELLO_REQUEST,
        HandshakeType::MESSAGE_HASH,
    ] {
        assert_eq!(
            t.add(Side::Server, msg_type, 9, b"x"),
            wrong(Misuse::NotInTranscript12)
        );
    }
    // refused calls change nothing
    assert_eq!(t.current(), before);
    t.add(Side::Server, HandshakeType::SERVER_HELLO_DONE, 3, b"")
        .unwrap();
    t.add(Side::Client, HandshakeType::CLIENT_KEY_EXCHANGE, 2, b"x")
        .unwrap();
}

#[test]
fn exporter_limits() {
    let (_, e) = application(&TLS13_AES_128_GCM_SHA256);
    let mut out = [0u8; 32];
    assert_eq!(
        e.export(b"", b"", &mut out),
        Err(KeyError::InvalidLabel { len: 0 })
    );
    assert!(e.export(&[b'E'; 249], b"", &mut out).is_ok());
    assert_eq!(
        e.export(&[b'E'; 250], b"", &mut out),
        Err(KeyError::InvalidLabel { len: 250 })
    );
    // any context length: only its hash enters HkdfLabel
    assert!(e.export(b"EXPORTER-x", &[0; 100_000], &mut out).is_ok());
    let mut big = vec![0u8; 255 * 32 + 1];
    assert!(matches!(
        e.export(b"EXPORTER-x", b"", &mut big),
        Err(KeyError::OutputTooLong { .. })
    ));
    // different labels and contexts give different keys
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    e.export(b"EXPORTER-a", b"", &mut a).unwrap();
    e.export(b"EXPORTER-b", b"", &mut b).unwrap();
    assert_ne!(a, b);
    e.export(b"EXPORTER-a", b"c", &mut b).unwrap();
    assert_ne!(a, b);
}

#[test]
fn tls12_limits() {
    let suite = &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    // session_hash of the wrong function
    assert_eq!(
        MasterSecret12::extended(suite, &shared(), &SHA384.hash(b"")).unwrap_err(),
        KeyError::InvalidLength {
            what: Input::TranscriptHash,
            len: 48
        }
    );
    let mut ms = MasterSecret12::extended(suite, &shared(), &SHA256.hash(b"")).unwrap();
    assert!(matches!(
        ms.finished_verify_data(Side::Client, &SHA384.hash(b"")),
        Err(KeyError::InvalidLength { .. })
    ));
    let (cr, sr) = ([1u8; 32], [2u8; 32]);
    let mut out = [0u8; 32];
    assert_eq!(
        ms.export(b"", &cr, &sr, None, &mut out),
        Err(KeyError::InvalidLabel { len: 0 })
    );
    for label in [
        &b"client finished"[..],
        b"server finished",
        b"master secret",
        b"key expansion",
        b"extended master secret",
    ] {
        assert_eq!(
            ms.export(label, &cr, &sr, None, &mut out),
            Err(KeyError::ReservedLabel),
            "{:?}",
            String::from_utf8_lossy(label)
        );
    }
    assert!(
        ms.export(b"EXTRACTOR-dtls_srtp", &cr, &sr, None, &mut out)
            .is_ok()
    );
    assert!(
        ms.export(b"EXPORTER-x", &cr, &sr, Some(&vec![0; 65535]), &mut out)
            .is_ok()
    );
    assert_eq!(
        ms.export(b"EXPORTER-x", &cr, &sr, Some(&vec![0; 65536]), &mut out),
        Err(KeyError::ContextTooLong { len: 65536 })
    );
    let mut big = vec![0u8; 65536];
    assert_eq!(
        ms.export(b"EXPORTER-x", &cr, &sr, None, &mut big),
        Err(KeyError::OutputTooLong {
            max: 65535,
            requested: 65536
        })
    );
    assert!(prf_tls12(&HMAC_SHA256, b"s", b"l", &[], &mut big[..65535]).is_ok());
    assert!(matches!(
        prf_tls12(&HMAC_SHA256, b"s", b"l", &[], &mut big),
        Err(KeyError::OutputTooLong { .. })
    ));
    // the Finished values of the two sides differ
    let h = SHA256.hash(b"t");
    let c = ms.finished_verify_data(Side::Client, &h).unwrap();
    let s = ms.finished_verify_data(Side::Server, &h).unwrap();
    assert_eq!(c.len(), VERIFY_DATA_LEN);
    assert_ne!(c.as_bytes(), s.as_bytes());
    assert_eq!(
        ms.verify_finished(provider(), Side::Server, &h, c.as_bytes()),
        Err(KeyError::BadFinished)
    );
    // the keys come out once, whichever side asks
    let keys = ms.key_block(Side::Server, &cr, &sr).unwrap();
    for side in [Side::Server, Side::Client] {
        assert_eq!(
            ms.key_block(side, &cr, &sr).unwrap_err(),
            KeyError::WrongState(Misuse::WriteKeysTaken)
        );
    }
    // the server's write key is the client's read key: a client with the
    // same master secret opens what the server sealed
    let mut client = MasterSecret12::extended(suite, &shared(), &SHA256.hash(b"")).unwrap();
    let client_keys = client.key_block(Side::Client, &cr, &sr).unwrap();
    let mut ct = seal(keys.write.as_ref(), 1 << 48, b"aad", b"from the server");
    assert_eq!(
        client_keys
            .read
            .open_in_place(1 << 48, b"aad", &mut ct)
            .unwrap(),
        b"from the server"
    );
}

#[test]
fn write_read_and_sides() {
    assert_eq!(Side::Client.peer(), Side::Server);
    assert_eq!(Side::Server.peer(), Side::Client);
    let suite = &TLS13_AES_128_GCM_SHA256;
    // a server and a client with the same inputs: what the server's write
    // keys seal, the client's read keys open, and the other way round
    let (_, server) = handshake(suite);
    let (_, client) = handshake(suite);
    let (mut s_write, s_read) = server.into_write_read(Side::Server);
    let (mut c_write, c_read) = client.into_write_read(Side::Client);
    let sw = s_write.write_keys().unwrap();
    let cw = c_write.write_keys().unwrap();
    let mut ct = seal(sw.aead.as_ref(), 1, b"", b"to the client");
    assert_eq!(
        c_read
            .read_keys()
            .unwrap()
            .aead
            .open_in_place(1, b"", &mut ct)
            .unwrap(),
        b"to the client"
    );
    let mut ct = seal(cw.aead.as_ref(), 1, b"", b"to the server");
    assert_eq!(
        s_read
            .read_keys()
            .unwrap()
            .aead
            .open_in_place(1, b"", &mut ct)
            .unwrap(),
        b"to the server"
    );
    // the server's own read keys do not open its own records
    let mut ct = seal(sw.aead.as_ref(), 2, b"", b"x");
    assert!(
        s_read
            .read_keys()
            .unwrap()
            .aead
            .open_in_place(2, b"", &mut ct)
            .is_err()
    );
}

#[test]
fn the_byte_detector_catches_hex_and_decimal() {
    // review finding: the old check looked for lowercase hex only, but a
    // byte slice's Debug is decimal
    let bytes = [0x33u8, 0xad, 0x0a, 0x1c, 0x60, 0x7e];
    assert!(shows_bytes(&format!("{:?}", &bytes[..])));
    assert!(shows_bytes(&format!("{bytes:?}")));
    assert!(shows_bytes(&to_hex(&[0xab; 8])));
    assert!(shows_bytes(&to_hex(&[0xab; 8]).to_uppercase()));
    assert!(!shows_bytes("TrafficSecret { suite: x, epoch: 2, .. }"));
}

/// No type of this crate that holds a secret prints bytes in `Debug`, and
/// the exact output is pinned. tests/keylog.rs also checks the outputs
/// against the secrets' own bytes.
#[test]
fn debug_never_prints_secrets() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let ks = KeySchedule::new(suite, P).unwrap();
    let ks_dbg = format!("{ks:?}");
    let (hs, mut secrets) = ks.into_handshake(&shared(), &SHA256.hash(b"x")).unwrap();
    let mut outputs = vec![
        ks_dbg.clone(),
        format!("{hs:?}"),
        format!("{secrets:?}"),
        format!("{:?}", secrets.client.write_keys().unwrap()),
        format!("{:?}", secrets.client.read_keys().unwrap()),
    ];
    let (app, exporter) = hs.into_application(&SHA256.hash(b"y")).unwrap();
    outputs.push(format!("{app:?}"));
    outputs.push(format!("{exporter:?}"));
    let mut ms = MasterSecret12::extended(
        &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        &shared(),
        &SHA256.hash(b"x"),
    )
    .unwrap();
    outputs.push(format!("{ms:?}"));
    outputs.push(format!(
        "{:?}",
        ms.key_block(Side::Client, &[0; 32], &[1; 32]).unwrap()
    ));
    for o in &outputs {
        assert!(!shows_bytes(o), "{o}");
        assert!(!o.is_empty());
    }
    let tls13 = "suite: CipherSuite(TLS_AES_128_GCM_SHA256), prefix: LabelPrefix(\"dtls13\")";
    assert_eq!(ks_dbg, format!("KeySchedule {{ {tls13}, .. }}"));
    assert_eq!(outputs[1], format!("HandshakeSchedule {{ {tls13}, .. }}"));
    assert_eq!(
        format!("{:?}", app.client),
        format!("TrafficSecret {{ {tls13}, epoch: 3, .. }}")
    );
    assert_eq!(outputs[6], format!("Exporter {{ {tls13}, .. }}"));
    assert_eq!(
        outputs[7],
        "MasterSecret12 { suite: CipherSuite(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), .. }"
    );
    // a ClientHello1 hash is public and prints its hash
    let mut t = Transcript::new(suite);
    t.add(HandshakeType::CLIENT_HELLO, b"ch1").unwrap();
    let h = t.client_hello1_hash().unwrap();
    assert!(format!("{h:?}").contains(&to_hex(h.as_bytes())));
    let _ = HashOutput::new(h.as_bytes()).unwrap();
}

#[test]
fn errors_display_and_source() {
    use std::error::Error;
    let errors = [
        KeyError::InvalidLabel { len: 0 },
        KeyError::ReservedLabel,
        KeyError::ContextTooLong { len: 256 },
        KeyError::OutputTooLong {
            max: 1,
            requested: 2,
        },
        KeyError::InvalidLength {
            what: Input::Secret,
            len: 1,
        },
        KeyError::InvalidSuite,
        KeyError::WrongState(Misuse::WriteKeysTaken),
        KeyError::EpochExhausted,
        KeyError::BadFinished,
        KeyError::Crypto(CryptoError::Unspecified),
    ];
    for e in errors {
        assert!(!e.to_string().is_empty());
        let want = if e == KeyError::BadFinished {
            AlertDescription::DECRYPT_ERROR
        } else {
            AlertDescription::INTERNAL_ERROR
        };
        assert_eq!(e.alert(), want, "{e}");
        assert_eq!(e.source().is_some(), matches!(e, KeyError::Crypto(_)));
    }
    let inputs = [
        Input::TranscriptHash,
        Input::Prk,
        Input::DerivedSecret,
        Input::Secret,
        Input::ClientHello1Hash,
        Input::HandshakeMessage,
        Input::ServerHello,
        Input::KeyMaterial,
        Input::HmacOutput,
    ];
    let misuses = [
        Misuse::TranscriptStart,
        Misuse::MessageHash,
        Misuse::HelloRetryRequestViaAdd,
        Misuse::NotAfterClientHello1,
        Misuse::NotHelloRetryRequest,
        Misuse::SuiteMismatch,
        Misuse::KeyUpdateOfHandshakeSecret,
        Misuse::FinishedFromApplicationSecret,
        Misuse::EpochBeforeHandshake,
        Misuse::WriteKeysTaken,
        Misuse::NotInTranscript12,
        Misuse::RepeatedClientHello,
        Misuse::SequenceNotIncreasing,
    ];
    let mut seen = std::collections::HashSet::new();
    for t in inputs
        .iter()
        .map(|i| i.to_string())
        .chain(misuses.iter().map(|m| m.to_string()))
    {
        assert!(!t.is_empty());
        assert!(seen.insert(t.clone()), "duplicate text {t}");
    }
    // the provider's own output limit keeps its numbers
    assert_eq!(
        KeyError::from(CryptoError::OutputTooLong {
            max: 3,
            requested: 4
        }),
        KeyError::OutputTooLong {
            max: 3,
            requested: 4
        }
    );
}
