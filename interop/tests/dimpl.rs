//! dimpl 0.9 (MIT OR Apache-2.0) as a DTLS 1.2 client of our server, in
//! memory on a virtual clock (`dtls13_interop::dimpl_peer`). Each case: the
//! cookie exchange, the handshake, data both ways, the negotiated
//! parameters, close_notify.
//!
//! dimpl's DTLS 1.2 client: suites 0xC02B, 0xC02C, 0xCCA9; groups X25519,
//! P-256, P-384; it verifies ECDSA P-256/SHA-256 and P-384/SHA-384
//! signatures only (no Ed25519); it always has a certificate and sends it
//! whenever a CertificateRequest comes; it exports keying material only as
//! DTLS-SRTP keys after a negotiated use_srtp, which our server does not
//! negotiate.

use std::time::Duration;

use dimpl::crypto::Dtls12CipherSuite;
use dimpl::{Config, ProtocolVersion};
use dtls13::codec::{CipherSuite, DtlsVersion, NamedGroup};
use dtls13_interop::dimpl_peer::{DimplCase, DimplOutcome, Mode, run};
use dtls13_interop::{
    ClientAuth, ClientKey, Drop, Loss, ServerKey, ServerOptions, check_dtls12, msg,
};

const AES128: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256;

/// dimpl's configuration: these suites and groups (all when `None`), this
/// MTU (its default 1150 when `None`).
fn config(
    suites: Option<&[CipherSuite]>,
    groups: Option<&[NamedGroup]>,
    mtu: Option<usize>,
) -> Config {
    let mut b = Config::builder();
    if let Some(s) = suites {
        let s: Vec<_> = s.iter().map(|s| Dtls12CipherSuite::from_u16(s.0)).collect();
        b = b.dtls12_cipher_suites(&s);
    }
    if let Some(g) = groups {
        let g: Vec<_> = g.iter().map(|g| dimpl::NamedGroup::from_u16(g.0)).collect();
        b = b.kx_groups(&g);
    }
    if let Some(m) = mtu {
        b = b.mtu(m);
    }
    b.build().expect("dimpl config")
}

/// Runs a case that must succeed and checks both sides.
fn ok(case: DimplCase, suite: CipherSuite, group: NamedGroup) -> DimplOutcome {
    let options = case.server.clone();
    let o = run(case);
    o.assert_ok();
    check_dtls12(&o.server, &options, suite, group);
    assert_eq!(o.version, Some(ProtocolVersion::DTLS1_2));
    // dimpl saw our leaf
    assert_eq!(o.peer_cert.as_deref(), Some(&options.key.chain()[0][..]));
    // our server does not negotiate use_srtp, so dimpl exports nothing
    assert!(o.keying_material.is_none());
    assert!(o.server.peer_closed(), "the client's close_notify: {o:#?}");
    o
}

fn dtls12(server: ServerOptions, config: Config) -> DimplCase {
    let mut c = DimplCase::new(server);
    c.config = config;
    c
}

// ------------------------------------------------------------ suites

#[test]
fn defaults() {
    // dimpl's defaults against ours: the server's first suite and group
    let o = ok(
        DimplCase::new(ServerOptions::default()),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.server.hello_verify_requests, 1);
}

#[test]
fn suite_aes128_gcm() {
    let c = dtls12(
        ServerOptions::default(),
        config(Some(&[AES128]), None, None),
    );
    ok(c, AES128, NamedGroup::X25519);
}

#[test]
fn suite_aes256_gcm() {
    let c = dtls12(
        ServerOptions::default(),
        config(Some(&[AES256]), None, None),
    );
    ok(c, AES256, NamedGroup::X25519);
}

#[test]
fn suite_chacha20_poly1305() {
    let c = dtls12(
        ServerOptions::default(),
        config(Some(&[CHACHA]), None, None),
    );
    ok(c, CHACHA, NamedGroup::X25519);
}

#[test]
fn suite_chosen_by_the_server() {
    // dimpl offers all three; the server allows only ChaCha20
    let server = ServerOptions {
        suites12: Some(vec![CHACHA]),
        ..ServerOptions::default()
    };
    ok(DimplCase::new(server), CHACHA, NamedGroup::X25519);
}

// ------------------------------------------------------------ groups

/// dimpl offers X25519 and P-256 (the curve of our P-256 certificate must
/// be listed, see `group_x25519_only_refused_cleanly`); the server prefers
/// X25519.
#[test]
fn group_x25519() {
    let groups = [NamedGroup::X25519, NamedGroup::SECP256R1];
    let c = dtls12(ServerOptions::default(), config(None, Some(&groups), None));
    ok(c, AES128, NamedGroup::X25519);
}

#[test]
fn group_p256() {
    let c = dtls12(
        ServerOptions::default(),
        config(None, Some(&[NamedGroup::SECP256R1]), None),
    );
    ok(c, AES128, NamedGroup::SECP256R1);
}

/// P-384 alone, with the P-384 certificate.
#[test]
fn group_p384() {
    let server = ServerOptions {
        key: ServerKey::P384,
        ..ServerOptions::default()
    };
    let c = dtls12(server, config(None, Some(&[NamedGroup::SECP384R1]), None));
    ok(c, AES128, NamedGroup::SECP384R1);
}

/// dimpl's supported_groups lists only what `kx_groups` allows. With
/// X25519 alone it lists no curve for our ECDSA P-256 certificate, and RFC
/// 8422 §5.3 says "If the client has used a Supported Elliptic Curves
/// Extension, the public key in the server's certificate MUST respect the
/// client's choice of elliptic curves": the server refuses at once with
/// handshake_failure (as intended), and dimpl does not hang.
#[test]
fn group_x25519_only_refused_cleanly() {
    let c = dtls12(
        ServerOptions::default(),
        config(None, Some(&[NamedGroup::X25519]), None),
    );
    refused(run(c));
}

/// The same with P-384 alone and the P-256 certificate.
#[test]
fn group_p384_only_with_p256_cert_refused_cleanly() {
    let c = dtls12(
        ServerOptions::default(),
        config(None, Some(&[NamedGroup::SECP384R1]), None),
    );
    refused(run(c));
}

/// A handshake the server refuses: dimpl fails at once with the server's
/// fatal handshake_failure alert (40), after one HelloVerifyRequest, and
/// the server made no connection (the acceptor's stateless alert).
fn refused(o: DimplOutcome) {
    assert!(!o.connected);
    let err = o.error.as_deref().expect("dimpl fails");
    assert!(err.contains("FatalAlert { description: 40 }"), "{o:#?}");
    assert!(
        o.elapsed < Duration::from_secs(1),
        "refused at once: {o:#?}"
    );
    assert!(!o.server.complete());
    assert_eq!(o.server.hello_verify_requests, 1);
    assert_eq!(o.server.other_replies.len(), 1, "one alert: {o:#?}");
}

#[test]
fn group_chosen_by_the_server() {
    let server = ServerOptions {
        groups: Some(vec![NamedGroup::SECP384R1]),
        ..ServerOptions::default()
    };
    ok(DimplCase::new(server), AES128, NamedGroup::SECP384R1);
}

// ------------------------------------------------------------ server keys

#[test]
fn key_p256() {
    let server = ServerOptions {
        key: ServerKey::P256,
        ..ServerOptions::default()
    };
    ok(DimplCase::new(server), AES128, NamedGroup::X25519);
}

#[test]
fn key_p384() {
    let server = ServerOptions {
        key: ServerKey::P384,
        ..ServerOptions::default()
    };
    ok(DimplCase::new(server), AES128, NamedGroup::X25519);
}

#[test]
fn key_p384_with_aes256() {
    let server = ServerOptions {
        key: ServerKey::P384,
        ..ServerOptions::default()
    };
    let c = dtls12(
        server,
        config(Some(&[AES256]), Some(&[NamedGroup::SECP384R1]), None),
    );
    ok(c, AES256, NamedGroup::SECP384R1);
}

/// dimpl does not offer ed25519 in signature_algorithms (it verifies ECDSA
/// only), so an Ed25519 server has nothing to sign with: the server must
/// refuse at once with handshake_failure, not leave dimpl waiting.
#[test]
fn key_ed25519_refused_cleanly() {
    let server = ServerOptions {
        key: ServerKey::Ed25519,
        ..ServerOptions::default()
    };
    refused(run(DimplCase::new(server)));
}

// ------------------------------------------------------------ cookie

/// The HelloVerifyRequest round trip (RFC 6347 §4.2.1): the server's first
/// datagram is the HelloVerifyRequest, the connection exists only after the
/// second ClientHello, and exactly one HelloVerifyRequest was needed.
#[test]
fn hello_verify_request_round_trip() {
    let o = ok(
        DimplCase::new(ServerOptions::default()),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.server.hello_verify_requests, 1);
    assert_eq!(o.server.fragments_out[0].0, msg::HELLO_VERIFY_REQUEST);
    assert_eq!(o.server.fragments_out[1].0, msg::SERVER_HELLO);
    assert_eq!(o.server.connections, 1);
}

// ------------------------------------------------------------ client certificates

#[test]
fn client_cert_required_p256() {
    let server = ServerOptions {
        client_auth: ClientAuth::Required,
        ..ServerOptions::default()
    };
    let o = ok(DimplCase::new(server), AES128, NamedGroup::X25519);
    let certs = o.server.peer_certificates.expect("a client certificate");
    assert_eq!(certs[0], ClientKey::P256.cert());
}

/// dimpl always sends its certificate when asked, so "optional" means
/// "optional and sent" with dimpl.
#[test]
fn client_cert_optional_sent() {
    let server = ServerOptions {
        client_auth: ClientAuth::Optional,
        ..ServerOptions::default()
    };
    let o = ok(DimplCase::new(server), AES128, NamedGroup::X25519);
    let certs = o.server.peer_certificates.expect("a client certificate");
    assert_eq!(certs[0], ClientKey::P256.cert());
}

#[test]
fn client_cert_required_with_p384_server_and_aes256() {
    let server = ServerOptions {
        key: ServerKey::P384,
        client_auth: ClientAuth::Required,
        ..ServerOptions::default()
    };
    let c = dtls12(server, config(Some(&[AES256]), None, None));
    let o = ok(c, AES256, NamedGroup::X25519);
    assert!(o.server.peer_certificates.is_some());
}

// ------------------------------------------------------------ MTU

/// Flight 4 (with a CertificateRequest) in fragments of 300-byte datagrams.
#[test]
fn server_mtu_300() {
    let server = ServerOptions {
        mtu: Some(300),
        client_auth: ClientAuth::Required,
        ..ServerOptions::default()
    };
    let o = ok(DimplCase::new(server), AES128, NamedGroup::X25519);
    assert!(o.server.fragmented(), "{:?}", o.server.fragments_out);
    assert!(o.server.max_datagram_out <= 300);
}

/// Both sides at 300 bytes: dimpl fragments its flight 5 (certificate
/// included) too.
#[test]
fn both_mtu_300() {
    let server = ServerOptions {
        mtu: Some(300),
        client_auth: ClientAuth::Required,
        key: ServerKey::P384,
        ..ServerOptions::default()
    };
    let c = dtls12(server, config(None, None, Some(300)));
    let o = ok(c, AES128, NamedGroup::X25519);
    assert!(o.server.fragmented());
    assert!(o.server.max_datagram_out <= 300);
    assert!(o.server.client_fragmented(), "{:?}", o.server.fragments_in);
    assert!(o.server.max_datagram_in <= 300);
}

// ------------------------------------------------------------ loss

fn lossy(server: ServerOptions, drops: &[Drop]) -> DimplCase {
    let mut c = DimplCase::new(server);
    c.loss = Loss::new(drops);
    c
}

#[test]
fn lost_first_client_hello() {
    let o = ok(
        lossy(ServerOptions::default(), &[Drop::FirstClientHello]),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.dropped, (1, 0));
}

#[test]
fn lost_server_hello_datagram() {
    let server = ServerOptions {
        mtu: Some(300),
        ..ServerOptions::default()
    };
    let o = ok(
        lossy(server, &[Drop::FirstServerHello]),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.dropped, (0, 1));
}

#[test]
fn lost_client_flight5() {
    let server = ServerOptions {
        client_auth: ClientAuth::Required,
        ..ServerOptions::default()
    };
    let o = ok(
        lossy(server, &[Drop::ClientFlight5]),
        AES128,
        NamedGroup::X25519,
    );
    assert!(o.dropped.0 >= 1);
}

#[test]
fn lost_server_flight6() {
    let o = ok(
        lossy(ServerOptions::default(), &[Drop::ServerFlight6]),
        AES128,
        NamedGroup::X25519,
    );
    assert!(o.dropped.1 >= 1);
}

#[test]
fn lost_everything_once() {
    let server = ServerOptions {
        client_auth: ClientAuth::Required,
        mtu: Some(300),
        ..ServerOptions::default()
    };
    let drops = [
        Drop::FirstClientHello,
        Drop::FirstServerHello,
        Drop::ClientFlight5,
        Drop::ServerFlight6,
    ];
    ok(lossy(server, &drops), AES128, NamedGroup::X25519);
}

/// One handshake datagram in five lost at random, both ways, with 50
/// seeds; 400-byte datagrams both ways so the flights have several.
///
/// The deadlines are raised: at this rate a datagram is sometimes lost
/// four or five times in a row, and with both sides backing off from 1 s
/// (1, 2, 4, 8, 16 s; RFC 6347 §4.2.4.1) the handshake can then outlast
/// the server's default 30 s deadline and dimpl's four retries; that is
/// the loss, not a fault. (The datagrams differ from run to run, ECDSA
/// signatures vary in length, so a seed does not fix which datagrams are
/// lost.)
#[test]
fn random_loss_20_percent() {
    let mut dropped = 0;
    for seed in 1..=50 {
        let server = ServerOptions {
            client_auth: ClientAuth::Required,
            mtu: Some(400),
            handshake_timeout: Some(Duration::from_secs(600)),
            ..ServerOptions::default()
        };
        let config = Config::builder()
            .mtu(400)
            .flight_retries(12)
            .handshake_timeout(Duration::from_secs(600))
            .build()
            .expect("dimpl config");
        let mut c = dtls12(server, config);
        c.limit = Duration::from_secs(600);
        c.loss = Loss::new(&[Drop::Random { percent: 20, seed }]);
        let o = ok(c, AES128, NamedGroup::X25519);
        eprintln!(
            "seed {seed}: dropped {:?} in {:?} (virtual)",
            o.dropped, o.elapsed
        );
        dropped += o.dropped.0 + o.dropped.1;
    }
    assert!(dropped > 50, "{dropped} datagrams dropped in all");
}

// ------------------------------------------------------------ versions and close

/// A DTLS 1.2-only server: no downgrade sentinel (checked by check_dtls12).
#[test]
fn server_dtls12_only() {
    let server = ServerOptions {
        versions: vec![DtlsVersion::Dtls12],
        ..ServerOptions::default()
    };
    ok(DimplCase::new(server), AES128, NamedGroup::X25519);
}

/// dimpl's auto mode (a ClientHello for both versions) against our default
/// server (DTLS 1.3 and 1.2) gets DTLS 1.3, through the cookie
/// HelloRetryRequest.
#[test]
fn auto_mode_gets_dtls13() {
    let mut c = DimplCase::new(ServerOptions::default());
    c.mode = Mode::Auto;
    let o = run(c);
    o.assert_ok();
    assert_eq!(o.version, Some(ProtocolVersion::DTLS1_3));
    let n = o.server.negotiated.expect("negotiated");
    assert_eq!(n.version, DtlsVersion::Dtls13);
    assert_eq!(o.server.hello_verify_requests, 0);
    assert_eq!(o.server.hello_retry_requests, 1);
}

/// dimpl's auto mode against a DTLS 1.2-only server: DTLS 1.2 through the
/// HelloVerifyRequest.
#[test]
fn auto_mode_against_dtls12_only() {
    let server = ServerOptions {
        versions: vec![DtlsVersion::Dtls12],
        ..ServerOptions::default()
    };
    let mut c = DimplCase::new(server.clone());
    c.mode = Mode::Auto;
    let o = run(c);
    o.assert_ok();
    check_dtls12(&o.server, &server, AES128, NamedGroup::X25519);
    assert_eq!(o.version, Some(ProtocolVersion::DTLS1_2));
}

#[test]
fn closed_by_the_server() {
    let mut c = DimplCase::new(ServerOptions::default());
    c.server_closes = true;
    let o = run(c);
    o.assert_ok();
    assert!(
        o.close_notify,
        "dimpl saw the server's close_notify: {o:#?}"
    );
}

// ------------------------------------------------------------ record sizes

/// Application data of these lengths, distinguishable.
fn payloads(sizes: &[usize]) -> Vec<Vec<u8>> {
    sizes
        .iter()
        .enumerate()
        .map(|(i, &n)| (0..n).map(|j| (i * 13 + j) as u8).collect())
        .collect()
}

/// Records longer than the MTU both ways, up to 2^14 bytes of data: one
/// record per datagram on each side (dimpl, like our server, never splits
/// application data; the MTU only packs its handshake flights).
fn large_records(mode: Mode, version: ProtocolVersion) {
    let server = ServerOptions {
        mtu: Some(400),
        ..ServerOptions::default()
    };
    let mut c = DimplCase::new(server);
    c.mode = mode;
    c.config = config(None, None, Some(400));
    c.extra = payloads(&[399, 1200, 4000, 8000, 16383, 1 << 14]);
    let o = run(c);
    o.assert_ok();
    assert_eq!(o.version, Some(version));
    assert!(
        o.server.max_datagram_in > 1 << 14,
        "{}",
        o.server.max_datagram_in
    );
    assert!(
        o.server.max_datagram_out > 1 << 14,
        "{}",
        o.server.max_datagram_out
    );
}

#[test]
fn large_records_dtls12() {
    large_records(Mode::Dtls12, ProtocolVersion::DTLS1_2);
}

#[test]
fn large_records_dtls13() {
    large_records(Mode::Auto, ProtocolVersion::DTLS1_3);
}
