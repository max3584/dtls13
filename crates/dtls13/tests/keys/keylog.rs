//! The `dangerous-keylog` API: reading and injecting secret bytes, for key
//! logs and tests. Its checks, what it allows (and why it is not in the
//! default API), and `Debug` against the secrets' own bytes.

mod common;

use common::*;
use dtls13::crypto::aws_lc_rs::{
    SHA256, TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS13_AES_128_GCM_SHA256,
};
use dtls13::crypto::{Hash, Secret, SharedSecret};
use dtls13::keys::*;

const P: LabelPrefix = LabelPrefix::DTLS13;

fn secret(len: usize) -> Secret {
    Secret::new(&vec![0x42; len]).unwrap()
}

#[test]
fn from_secret_checks() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    for len in [31, 33, 48] {
        let want = KeyError::InvalidLength {
            what: Input::Secret,
            len,
        };
        assert_eq!(
            TrafficSecret::dangerous_from_secret(suite, P, secret(len), 3).unwrap_err(),
            want
        );
        assert_eq!(
            Exporter::dangerous_from_secret(suite, P, secret(len)).unwrap_err(),
            want
        );
    }
    // epoch 0 has no keys, epoch 1 is early data (not supported)
    for epoch in [0, 1] {
        assert_eq!(
            TrafficSecret::dangerous_from_secret(suite, P, secret(32), epoch).unwrap_err(),
            KeyError::WrongState(Misuse::EpochBeforeHandshake)
        );
    }
    let hs = TrafficSecret::dangerous_from_secret(suite, P, secret(32), 2).unwrap();
    assert!(hs.is_handshake());
    let tls12 = &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    for len in [32, 47, 49, 64] {
        assert_eq!(
            MasterSecret12::dangerous_from_secret(tls12, secret(len)).unwrap_err(),
            KeyError::InvalidLength {
                what: Input::Secret,
                len
            }
        );
    }
    let ms = MasterSecret12::dangerous_from_secret(tls12, secret(48)).unwrap();
    assert_eq!(ms.dangerous_secret().len(), MASTER_SECRET_LEN);
}

#[test]
fn epochs_do_not_wrap() {
    // RFC 9147 §4.2.1, §6.1
    let suite = &TLS13_AES_128_GCM_SHA256;
    let last = TrafficSecret::dangerous_from_secret(suite, P, secret(32), u64::MAX - 1)
        .unwrap()
        .into_next()
        .unwrap();
    assert_eq!(last.epoch(), u64::MAX);
    assert_eq!(last.into_next().unwrap_err(), KeyError::EpochExhausted);
}

/// What the feature allows, and why it is not in the default API (review
/// finding): from the bytes of an old secret, the secret comes back after
/// `into_next`, under any epoch, and gives sealing keys again.
#[test]
fn rebuilding_a_secret_is_what_the_feature_allows() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let ts = TrafficSecret::dangerous_from_secret(suite, P, secret(32), 3).unwrap();
    let copy = ts.dangerous_secret().clone();
    let _next = ts.into_next().unwrap();
    let mut back = TrafficSecret::dangerous_from_secret(suite, P, copy, 2).unwrap();
    assert!(back.is_handshake());
    back.finished_verify_data(&SHA256.hash(b"t")).unwrap();
    assert!(back.write_keys().is_ok());
}

/// `Debug` of every type holding a secret shows none of its bytes, in hex
/// (either case) or decimal.
#[test]
fn debug_against_the_secret_bytes() {
    let suite = &TLS13_AES_128_GCM_SHA256;
    let shared = SharedSecret::new(&[1; 32]).unwrap();
    let (hs, mut secrets) = KeySchedule::new(suite, P)
        .unwrap()
        .into_handshake(&shared, &SHA256.hash(b"x"))
        .unwrap();
    let mut pairs: Vec<(String, Vec<u8>)> = vec![
        (
            format!("{:?}", secrets.client),
            secrets.client.dangerous_secret().secret_bytes().to_vec(),
        ),
        (
            format!("{secrets:?}"),
            secrets.server.dangerous_secret().secret_bytes().to_vec(),
        ),
    ];
    let client = secrets.client.dangerous_secret().secret_bytes().to_vec();
    pairs.push((
        format!("{:?}", secrets.client.write_keys().unwrap()),
        client.clone(),
    ));
    pairs.push((format!("{:?}", secrets.client.read_keys().unwrap()), client));
    let (app, exporter) = hs.into_application(&SHA256.hash(b"y")).unwrap();
    pairs.push((
        format!("{app:?}"),
        app.client.dangerous_secret().secret_bytes().to_vec(),
    ));
    pairs.push((
        format!("{exporter:?}"),
        exporter.dangerous_secret().secret_bytes().to_vec(),
    ));
    let ms = MasterSecret12::extended(
        &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        &shared,
        &SHA256.hash(b"x"),
    )
    .unwrap();
    pairs.push((
        format!("{ms:?}"),
        ms.dangerous_secret().secret_bytes().to_vec(),
    ));
    for (text, bytes) in &pairs {
        assert!(!shows_secret(text, bytes), "{text}");
        assert!(!shows_bytes(text), "{text}");
    }
    // the detector itself sees the bytes when they are there
    let (text, bytes) = &pairs[0];
    assert!(shows_secret(&format!("{text} {bytes:?}"), bytes));
    assert!(shows_secret(&to_hex(bytes).to_uppercase(), bytes));
}
