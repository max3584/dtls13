//! Our client (`dtls13::client`, M13) as a DTLS 1.2 client against dimpl
//! 0.9's DTLS 1.2 server (`Dtls::new_12`) and its either-version server
//! (`Dtls::new_auto`), in memory on a virtual clock: dimpl's
//! HelloVerifyRequest, each suite, ECDSA P-256 and P-384 server keys, a
//! client certificate, a small MTU, lost flights (the first ClientHello,
//! flight 4, flight 5, flight 6) and random loss, and the version choice
//! of the either-version server (DTLS 1.3 for our default client, DTLS
//! 1.2 for a client with DTLS 1.2 only).

use std::time::Duration;

use dimpl::Config;
use dtls13::codec::{CipherSuite, DtlsVersion, SignatureScheme};
use dtls13_interop::dimpl_server::{DimplServerCase, ServerMode, run};
use dtls13_interop::{ClientKey, Drop, Loss, ServerKey};

fn config() -> dimpl::ConfigBuilder {
    Config::builder().require_client_certificate(false)
}

fn case12() -> DimplServerCase {
    let mut case = DimplServerCase::new();
    case.mode = ServerMode::Dtls12;
    case
}

fn assert_dtls12(o: &dtls13_interop::dimpl_server::DimplServerOutcome) {
    o.assert_ok();
    assert_eq!(o.version, Some(DtlsVersion::Dtls12), "{o:#?}");
    assert_eq!(o.negotiated.unwrap().version, DtlsVersion::Dtls12);
    assert_eq!(o.dimpl_version, Some(dimpl::ProtocolVersion::DTLS1_2));
}

#[test]
fn defaults() {
    // our default client (both versions): DTLS 1.2, after dimpl's
    // HelloVerifyRequest
    let o = run(case12());
    assert_dtls12(&o);
    assert_eq!(o.stats.hello_verify_requests, 1, "{o:#?}");
    eprintln!("dtls12 defaults: {:?}", o.negotiated);
    // DTLS 1.2 only
    let mut case = case12();
    case.client = |b| b.with_versions(&[DtlsVersion::Dtls12]);
    assert_dtls12(&run(case));
}

#[test]
fn suites() {
    for suite in [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ] {
        let mut case = case12();
        case.client = match suite {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => |b| {
                b.with_dtls12_cipher_suites(&[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256])
            },
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => |b| {
                b.with_dtls12_cipher_suites(&[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384])
            },
            _ => |b| {
                b.with_dtls12_cipher_suites(&[
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                ])
            },
        };
        let o = run(case);
        assert_dtls12(&o);
        assert_eq!(o.negotiated.unwrap().cipher_suite, suite);
    }
}

#[test]
fn server_keys() {
    let mut case = case12();
    case.key = ServerKey::P384;
    let o = run(case);
    assert_dtls12(&o);
    assert_eq!(
        o.negotiated.unwrap().signature_scheme,
        SignatureScheme::ECDSA_SECP384R1_SHA384
    );
}

#[test]
fn client_certificate() {
    let mut case = case12();
    case.config = Config::default();
    case.client_key = Some(ClientKey::P256);
    let o = run(case);
    assert_dtls12(&o);
    assert_eq!(
        o.dimpl_peer_cert.as_deref(),
        Some(&ClientKey::P256.cert()[..])
    );
}

#[test]
fn small_mtu() {
    let mut case = case12();
    case.config = config().mtu(300).build().unwrap();
    case.client = |b| b.with_mtu(300).with_versions(&[DtlsVersion::Dtls12]);
    case.key = ServerKey::P384;
    assert_dtls12(&run(case));
}

#[test]
fn lost_flights() {
    for rule in [
        Drop::FirstClientHello,
        Drop::FirstServerHello,
        Drop::ClientFlight5,
        Drop::ServerFlight6,
    ] {
        let mut case = case12();
        case.loss = Loss::new(&[rule]);
        let o = run(case);
        assert_dtls12(&o);
        assert!(o.dropped.0 + o.dropped.1 > 0, "{rule:?}: {o:#?}");
    }
}

#[test]
fn random_loss() {
    for seed in 1..=30 {
        let mut case = case12();
        case.loss = Loss::new(&[Drop::Random { percent: 20, seed }]);
        case.limit = Duration::from_secs(300);
        assert_dtls12(&run(case));
    }
}

#[test]
fn either_version_server() {
    // dimpl's new_auto: our default client gets DTLS 1.3
    let mut case = DimplServerCase::new();
    case.mode = ServerMode::Auto;
    let o = run(case);
    o.assert_ok();
    assert_eq!(o.version, Some(DtlsVersion::Dtls13), "{o:#?}");
    // a client with DTLS 1.2 only gets DTLS 1.2
    let mut case = DimplServerCase::new();
    case.mode = ServerMode::Auto;
    case.client = |b| b.with_versions(&[DtlsVersion::Dtls12]);
    assert_dtls12(&run(case));
}
