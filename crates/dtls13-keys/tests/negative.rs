//! Refusals and edge cases: every length limit at and past its boundary,
//! mismatched hashes and suites, calls in the wrong state, epoch
//! exhaustion, Finished mismatches, and secrets kept out of `Debug`.

mod common;

use common::*;
use dtls13_codec::{AlertDescription, CipherSuite, HandshakeType};
use dtls13_crypto::aws_lc_rs::{
    AES_128_GCM, CHACHA20_POLY1305, HKDF_SHA256, HKDF_SHA384, HMAC_SHA256, HMAC_SHA384, SHA256,
    SHA384, SN_MASK_AES_128, TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS13_AES_128_GCM_SHA256,
    TLS13_AES_256_GCM_SHA384,
};
use dtls13_crypto::{CryptoError, Hash, Hkdf, Secret, SharedSecret, Tls12Suite, Tls13Suite};
use dtls13_keys::*;

const P: LabelPrefix = LabelPrefix::DTLS13;

fn secret(len: usize) -> Secret {
    Secret::new(&vec![0x42; len]).unwrap()
}

fn expand(hkdf: &dyn Hkdf, label: &[u8], context: &[u8], len: usize) -> Result<Vec<u8>, KeyError> {
    let mut out = vec![0u8; len];
    hkdf_expand_label(hkdf, P, &secret(48), label, context, &mut out).map(|()| out)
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
                what: "derived secret",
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
            what: "HKDF PRK",
            len: 31
        })
    );
    assert_eq!(
        hkdf_expand_label(&HKDF_SHA384, P, &secret(47), b"k", b"", &mut out),
        Err(KeyError::InvalidLength {
            what: "HKDF PRK",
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
            what: "transcript hash",
            len: 48
        }
    );
    let suite = &TLS13_AES_128_GCM_SHA256;
    let shared = SharedSecret::new(&[1; 32]).unwrap();
    let err = KeySchedule::new(suite, P)
        .unwrap()
        .into_handshake(&shared, &sha384)
        .unwrap_err();
    assert!(
        matches!(err, KeyError::InvalidLength { len: 48, .. }),
        "{err:?}"
    );
    let (hs, secrets) = KeySchedule::new(suite, P)
        .unwrap()
        .into_handshake(&shared, &SHA256.hash(b"x"))
        .unwrap();
    assert!(matches!(
        secrets.server.finished_verify_data(&sha384),
        Err(KeyError::InvalidLength { len: 48, .. })
    ));
    assert!(matches!(
        hs.into_application(&sha384),
        Err(KeyError::InvalidLength { len: 48, .. })
    ));
    // and the other way round for a SHA-384 suite
    let (_, s) = KeySchedule::new(&TLS13_AES_256_GCM_SHA384, P)
        .unwrap()
        .into_handshake(&shared, &SHA384.hash(b"x"))
        .unwrap();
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
            TrafficSecret::from_secret(suite, P, secret(32), 3).unwrap_err(),
            KeyError::InvalidSuite
        );
        assert_eq!(
            Exporter::from_secret(suite, P, secret(32)).unwrap_err(),
            KeyError::InvalidSuite
        );
    }
    let shared = SharedSecret::new(&[1; 32]).unwrap();
    assert_eq!(
        MasterSecret12::extended(&MISMATCHED_12, &shared, &SHA384.hash(b"")).unwrap_err(),
        KeyError::InvalidSuite
    );
    assert_eq!(
        MasterSecret12::from_secret(&MISMATCHED_12, secret(48)).unwrap_err(),
        KeyError::InvalidSuite
    );
}

#[test]
fn traffic_secret_lengths_and_epochs() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    for len in [31, 33, 48] {
        assert_eq!(
            TrafficSecret::from_secret(suite, P, secret(len), 3).unwrap_err(),
            KeyError::InvalidLength {
                what: "traffic secret",
                len
            }
        );
        assert!(Exporter::from_secret(suite, P, secret(len)).is_err());
    }
    // epoch 0 has no keys, epoch 1 is early data (not supported)
    for epoch in [0, 1] {
        assert!(matches!(
            TrafficSecret::from_secret(suite, P, secret(32), epoch),
            Err(KeyError::WrongState(_))
        ));
    }
    let hs = TrafficSecret::from_secret(suite, P, secret(32), 2).unwrap();
    assert!(hs.is_handshake());
    assert_eq!(hs.keys().unwrap().epoch, 2);
    let app = TrafficSecret::from_secret(suite, P, secret(32), u64::MAX).unwrap();
    assert!(!app.is_handshake());
}

#[test]
fn key_update_rules() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    // KeyUpdate comes after the handshake (RFC 8446 §4.6.3)
    let hs = TrafficSecret::from_secret(suite, P, secret(32), 2).unwrap();
    assert!(matches!(hs.into_next(), Err(KeyError::WrongState(_))));
    // epochs must not wrap (RFC 9147 §4.2.1, §6.1)
    let last = TrafficSecret::from_secret(suite, P, secret(32), u64::MAX - 1)
        .unwrap()
        .into_next()
        .unwrap();
    assert_eq!(last.epoch(), u64::MAX);
    assert_eq!(last.into_next().unwrap_err(), KeyError::EpochExhausted);
    assert_eq!(
        KeyError::EpochExhausted.alert(),
        AlertDescription::INTERNAL_ERROR
    );
}

#[test]
fn finished_only_from_handshake_secrets() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let app = TrafficSecret::from_secret(suite, P, secret(32), 3).unwrap();
    let h = SHA256.hash(b"transcript");
    assert!(matches!(
        app.finished_verify_data(&h),
        Err(KeyError::WrongState(_))
    ));
    assert!(matches!(
        app.verify_finished(provider(), &h, &[0; 32]),
        Err(KeyError::WrongState(_))
    ));
}

#[test]
fn finished_mismatch() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let hs = TrafficSecret::from_secret(suite, P, secret(32), 2).unwrap();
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
    let ch = [1u8; 10];
    // the transcript starts with a ClientHello
    let mut t = Transcript::new(&SHA256);
    assert!(matches!(
        t.add(HandshakeType::SERVER_HELLO, b"sh"),
        Err(KeyError::WrongState(_))
    ));
    // message_hash is synthetic
    assert!(matches!(
        t.add(HandshakeType::MESSAGE_HASH, &[0; 32]),
        Err(KeyError::WrongState(_))
    ));
    // nothing to replace or hash yet
    assert!(matches!(
        t.client_hello1_hash(),
        Err(KeyError::WrongState(_))
    ));
    assert!(matches!(
        t.replace_with_message_hash(),
        Err(KeyError::WrongState(_))
    ));
    t.add(HandshakeType::CLIENT_HELLO, &ch).unwrap();
    let before = t.current();
    assert!(matches!(
        t.add(HandshakeType::MESSAGE_HASH, &[0; 32]),
        Err(KeyError::WrongState(_))
    ));
    // a refused call changes nothing
    assert_eq!(t.current(), before);
    t.replace_with_message_hash().unwrap();
    // only once, and only for ClientHello1
    assert!(matches!(
        t.replace_with_message_hash(),
        Err(KeyError::WrongState(_))
    ));
    assert!(matches!(
        t.client_hello1_hash(),
        Err(KeyError::WrongState(_))
    ));
    t.add(HandshakeType::SERVER_HELLO, b"hrr").unwrap();
    t.add(HandshakeType::CLIENT_HELLO, &ch).unwrap();
    assert!(matches!(
        t.replace_with_message_hash(),
        Err(KeyError::WrongState(_))
    ));

    // two messages: too late for the replacement
    let mut t = Transcript::new(&SHA256);
    t.add(HandshakeType::CLIENT_HELLO, &ch).unwrap();
    t.add(HandshakeType::SERVER_HELLO, b"sh").unwrap();
    assert!(matches!(
        t.replace_with_message_hash(),
        Err(KeyError::WrongState(_))
    ));
    assert!(matches!(
        t.client_hello1_hash(),
        Err(KeyError::WrongState(_))
    ));

    // the ClientHello1 hash must have the hash's length
    for len in [0, 31, 33, 48] {
        assert_eq!(
            Transcript::from_client_hello1_hash(&SHA256, &vec![0; len]).unwrap_err(),
            KeyError::InvalidLength {
                what: "ClientHello1 hash",
                len
            }
        );
    }
    assert!(Transcript::from_client_hello1_hash(&SHA384, &[0; 48]).is_ok());
}

#[test]
fn transcript_message_lengths() {
    let mut t = Transcript::new(&SHA256);
    // headers that do not match their bodies
    for bad in [
        &[][..],
        &[1, 0, 0][..],
        &[1, 0, 0, 1][..],
        &[1, 0, 0, 0, 9][..],
    ] {
        assert!(matches!(
            t.add_message(bad),
            Err(KeyError::InvalidLength { .. })
        ));
    }
    t.add_message(&[1, 0, 0, 0]).unwrap();
    t.add_message(&[2, 0, 0, 2, 7, 7]).unwrap();
    // the body length is a uint24
    let max = vec![0u8; MAX_MESSAGE_LEN];
    let mut big = Transcript::new(&SHA256);
    big.add(HandshakeType::CLIENT_HELLO, &max).unwrap();
    let over = vec![0u8; MAX_MESSAGE_LEN + 1];
    assert_eq!(
        big.add(HandshakeType::CERTIFICATE, &over),
        Err(KeyError::InvalidLength {
            what: "handshake message",
            len: MAX_MESSAGE_LEN + 1
        })
    );
    let mut t12 = Transcript12::new(&SHA256);
    assert!(t12.add(HandshakeType::CERTIFICATE, 1, &over).is_err());
    // not part of the DTLS 1.2 transcript (RFC 6347 §4.2.6, RFC 5246 §7.4.1.1)
    for msg_type in [
        HandshakeType::HELLO_VERIFY_REQUEST,
        HandshakeType::HELLO_REQUEST,
        HandshakeType::MESSAGE_HASH,
    ] {
        let before = t12.current();
        assert!(matches!(
            t12.add(msg_type, 0, b"x"),
            Err(KeyError::WrongState(_))
        ));
        assert_eq!(t12.current(), before);
    }
}

#[test]
fn exporter_limits() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let e = Exporter::from_secret(suite, P, secret(32)).unwrap();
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
    let shared = SharedSecret::new(&[1; 32]).unwrap();
    // session_hash of the wrong function
    assert_eq!(
        MasterSecret12::extended(suite, &shared, &SHA384.hash(b"")).unwrap_err(),
        KeyError::InvalidLength {
            what: "session_hash",
            len: 48
        }
    );
    for len in [32, 47, 49, 64] {
        assert!(matches!(
            MasterSecret12::from_secret(suite, secret(len)),
            Err(KeyError::InvalidLength { .. })
        ));
    }
    let ms = MasterSecret12::extended(suite, &shared, &SHA256.hash(b"")).unwrap();
    assert_eq!(ms.secret().len(), MASTER_SECRET_LEN);
    assert!(matches!(
        ms.finished_verify_data(Side::Client, &SHA384.hash(b"")),
        Err(KeyError::InvalidLength { .. })
    ));
    let (cr, sr) = ([1u8; 32], [2u8; 32]);
    let mut out = [0u8; 32];
    for label in [
        &b""[..],
        b"client finished",
        b"server finished",
        b"master secret",
        b"key expansion",
        b"extended master secret",
    ] {
        assert_eq!(
            ms.export(label, &cr, &sr, None, &mut out),
            Err(KeyError::InvalidLabel { len: label.len() }),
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
}

#[test]
fn write_read_and_sides() {
    assert_eq!(Side::Client.peer(), Side::Server);
    assert_eq!(Side::Server.peer(), Side::Client);
    let suite = &TLS13_AES_128_GCM_SHA256;
    let shared = SharedSecret::new(&[1; 32]).unwrap();
    let h = SHA256.hash(b"x");
    let (_, s) = KeySchedule::new(suite, P)
        .unwrap()
        .into_handshake(&shared, &h)
        .unwrap();
    let client = s.client.secret().secret_bytes().to_vec();
    let server = s.server.secret().secret_bytes().to_vec();
    assert_ne!(client, server);
    let (w, r) = s.into_write_read(Side::Server);
    assert_eq!(w.secret().secret_bytes(), server);
    assert_eq!(r.secret().secret_bytes(), client);
}

/// No type of this crate prints secret bytes in `Debug`.
#[test]
fn debug_never_prints_secrets() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let shared = SharedSecret::new(&[1; 32]).unwrap();
    let h = SHA256.hash(b"x");
    let ks = KeySchedule::new(suite, P).unwrap();
    let ks_dbg = format!("{ks:?}");
    let (hs, secrets) = ks.into_handshake(&shared, &h).unwrap();
    let mut forbidden: Vec<String> = vec![
        to_hex(secrets.client.secret().secret_bytes())[..8].to_string(),
        to_hex(secrets.server.secret().secret_bytes())[..8].to_string(),
    ];
    let mut outputs = vec![
        ks_dbg,
        format!("{hs:?}"),
        format!("{secrets:?}"),
        format!("{:?}", secrets.client.keys().unwrap()),
    ];
    let (app, exporter) = hs.into_application(&h).unwrap();
    forbidden.push(to_hex(exporter.secret().secret_bytes())[..8].to_string());
    forbidden.push(to_hex(app.client.secret().secret_bytes())[..8].to_string());
    outputs.push(format!("{app:?}"));
    outputs.push(format!("{exporter:?}"));
    let ms =
        MasterSecret12::extended(&TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, &shared, &h).unwrap();
    forbidden.push(to_hex(ms.secret().secret_bytes())[..8].to_string());
    outputs.push(format!("{ms:?}"));
    outputs.push(format!("{:?}", ms.key_block(&[0; 32], &[1; 32]).unwrap()));
    for o in &outputs {
        for f in &forbidden {
            assert!(!o.contains(f.as_str()), "{o} shows {f}");
        }
        assert!(!o.is_empty());
    }
    assert!(outputs[2].contains("epoch: 2"), "{}", outputs[2]);
}

#[test]
fn errors_display_and_source() {
    use std::error::Error;
    let errors = [
        KeyError::InvalidLabel { len: 0 },
        KeyError::ContextTooLong { len: 256 },
        KeyError::OutputTooLong {
            max: 1,
            requested: 2,
        },
        KeyError::InvalidLength { what: "x", len: 1 },
        KeyError::InvalidSuite,
        KeyError::WrongState("x"),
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
