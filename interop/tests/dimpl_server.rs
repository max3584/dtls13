//! Our client (`dtls13::client`, M13) against dimpl 0.9's DTLS 1.3 server,
//! in memory on a virtual clock: dimpl's stateless cookie
//! HelloRetryRequest (on by default) and without it, each suite and group
//! dimpl offers, ECDSA P-256 and P-384 server keys, a client certificate
//! (dimpl asks for one by default), small MTUs, lost flights and random
//! loss, records of up to 2^14 bytes.

use std::time::Duration;

use dimpl::Config;
use dtls13::codec::{CipherSuite, NamedGroup, SignatureScheme};
use dtls13_interop::dimpl_server::{DimplServerCase, run};
use dtls13_interop::{ClientKey, Drop, Loss, ServerKey};

fn config() -> dimpl::ConfigBuilder {
    Config::builder().require_client_certificate(false)
}

#[test]
fn defaults() {
    let o = run(DimplServerCase::new());
    o.assert_ok();
    let n = o.negotiated.unwrap();
    assert_eq!(n.signature_scheme, SignatureScheme::ECDSA_SECP256R1_SHA256);
    // dimpl's cookie exchange
    assert_eq!(o.stats.hello_retry_requests, 1, "{o:#?}");
    assert_eq!(o.dimpl_version, Some(dimpl::ProtocolVersion::DTLS1_3));
    eprintln!("defaults: {n:?}");
}

#[test]
fn without_the_cookie_exchange() {
    let mut case = DimplServerCase::new();
    case.config = config().use_server_cookie(false).build().unwrap();
    let o = run(case);
    o.assert_ok();
    eprintln!(
        "no cookie: {:?}, hrr {}",
        o.negotiated, o.stats.hello_retry_requests
    );
}

#[test]
fn suites() {
    for suite in [
        CipherSuite::TLS_AES_128_GCM_SHA256,
        CipherSuite::TLS_AES_256_GCM_SHA384,
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
    ] {
        let mut case = DimplServerCase::new();
        case.client = match suite {
            CipherSuite::TLS_AES_128_GCM_SHA256 => {
                |b| b.with_cipher_suites(&[CipherSuite::TLS_AES_128_GCM_SHA256])
            }
            CipherSuite::TLS_AES_256_GCM_SHA384 => {
                |b| b.with_cipher_suites(&[CipherSuite::TLS_AES_256_GCM_SHA384])
            }
            _ => |b| b.with_cipher_suites(&[CipherSuite::TLS_CHACHA20_POLY1305_SHA256]),
        };
        let o = run(case);
        if o.failure().is_some() || o.dimpl_error.is_some() {
            // a suite dimpl does not have ends cleanly, not in a stall
            eprintln!("{suite:?}: {:?} / {:?}", o.failure(), o.dimpl_error);
            assert!(!o.events.contains(&dtls13::client::Event::HandshakeComplete));
            continue;
        }
        o.assert_ok();
        assert_eq!(o.negotiated.unwrap().cipher_suite, suite);
    }
}

#[test]
fn groups() {
    for group in [
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ] {
        let mut case = DimplServerCase::new();
        case.client = match group {
            NamedGroup::X25519 => |b| b.with_groups(&[NamedGroup::X25519]),
            NamedGroup::SECP256R1 => |b| b.with_groups(&[NamedGroup::SECP256R1]),
            _ => |b| b.with_groups(&[NamedGroup::SECP384R1]),
        };
        let o = run(case);
        o.assert_ok();
        assert_eq!(o.negotiated.unwrap().group, group);
    }
    // the hybrid share first and an X25519 share: dimpl takes X25519
    let o = run(DimplServerCase::new());
    o.assert_ok();
    eprintln!("hybrid offered: {:?}", o.negotiated);
    // only a P-256 share listed after X25519 in supported_groups: a
    // HelloRetryRequest may ask for another group
    let mut case = DimplServerCase::new();
    case.client = |b| {
        b.with_groups(&[NamedGroup::SECP384R1, NamedGroup::X25519])
            .with_key_shares(&[NamedGroup::SECP384R1])
    };
    let o = run(case);
    o.assert_ok();
}

#[test]
fn server_keys() {
    let mut case = DimplServerCase::new();
    case.key = ServerKey::P384;
    let o = run(case);
    o.assert_ok();
    assert_eq!(
        o.negotiated.unwrap().signature_scheme,
        SignatureScheme::ECDSA_SECP384R1_SHA384
    );
}

#[test]
fn client_certificate() {
    let mut case = DimplServerCase::new();
    case.config = Config::default();
    case.client_key = Some(ClientKey::P256);
    let o = run(case);
    o.assert_ok();
    assert_eq!(
        o.dimpl_peer_cert.as_deref(),
        Some(&ClientKey::P256.cert()[..])
    );
}

#[test]
fn small_mtus() {
    let mut case = DimplServerCase::new();
    case.config = config().mtu(300).build().unwrap();
    case.client = |b| b.with_mtu(300);
    case.key = ServerKey::P384;
    let o = run(case);
    o.assert_ok();
}

#[test]
fn lost_flights() {
    // (the flight-5 rules of the DTLS 1.2 cases recognise DTLS 1.2 records
    // only; random loss covers the client's protected final flight)
    for rule in [Drop::FirstClientHello, Drop::FirstServerHello] {
        let mut case = DimplServerCase::new();
        case.loss = Loss::new(&[rule]);
        let o = run(case);
        o.assert_ok();
        assert!(o.dropped.0 + o.dropped.1 > 0, "{rule:?}: {o:#?}");
    }
}

#[test]
fn random_loss() {
    for seed in 1..=30 {
        let mut case = DimplServerCase::new();
        case.loss = Loss::new(&[Drop::Random { percent: 20, seed }]);
        case.limit = Duration::from_secs(300);
        let o = run(case);
        o.assert_ok();
    }
}

#[test]
fn large_records() {
    let mut case = DimplServerCase::new();
    case.config = config().mtu(400).build().unwrap();
    case.client = |b| b.with_mtu(400).with_record_size_limit(Some(u16::MAX));
    case.extra = vec![vec![1u8; 4000], vec![2u8; 16383]];
    let o = run(case);
    o.assert_ok();
}
