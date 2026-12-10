//! webrtc-rs `dtls` 0.17 (MIT OR Apache-2.0, the DTLS 1.2 client rproxy-api
//! uses) against our server over UDP on the loopback
//! (`dtls13_interop::webrtc_peer`). Each case: the cookie exchange, the
//! handshake, data both ways, the negotiated parameters, the DTLS-SRTP
//! exporter compared on both sides, close_notify.
//!
//! webrtc-rs's DTLS 1.2 client: of our suites, 0xC02B and 0xCCA9 (not
//! 0xC02C); supported_groups always P-256, X25519, P-384 (not
//! configurable); it verifies ECDSA P-256/SHA-256, P-384/SHA-384 and
//! Ed25519; client keys P-256 and Ed25519; extended_master_secret Request
//! (its default), Require (rproxy-api's choice) or Disable.
//!
//! The cases run in real time on the loopback (most take a few
//! milliseconds, the lossy ones a few seconds).
//!
//! **webrtc-rs's record parsing (see interop/README.md):** webrtc-rs
//! cannot read a record that holds a fragment of a handshake message
//! followed by another fragment. Its `FragmentBuffer::push`
//! (`src/fragment_buffer/mod.rs`) takes each fragment's end as the
//! handshake header plus the *message* length (capped at the record), not
//! plus `fragment_length`, so a partial fragment swallows the rest of the
//! record. RFC 6347 §4.2.3 allows several fragments per record, so this
//! is webrtc-rs's bug; our server's DTLS 1.2 flights end a record after
//! every fragment that is not a whole message
//! (`FlightConfig::partial_fragment_ends_record`), so a fragmented
//! flight 4 (an ECDSA P-384 chain with its intermediate at the default
//! MTU, or any small MTU: `key_p384`, `server_mtu_300`, `both_mtu_300`,
//! the lossy cases at 300 and 400 bytes) completes with webrtc-rs.

use std::time::Duration;

use dtls::cipher_suite::CipherSuiteId;
use dtls::config::ExtendedMasterSecretType;
use dtls13::codec::{CipherSuite, DtlsVersion, NamedGroup};
use dtls13_interop::webrtc_peer::{WebrtcCase, WebrtcOutcome, run};
use dtls13_interop::{
    ClientAuth, ClientKey, Drop, Loss, ServerKey, ServerOptions, check_dtls12, msg,
};

const AES128: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
const AES256: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384;
const CHACHA: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256;

/// Runs a case that must succeed and checks both sides.
fn ok(case: WebrtcCase, suite: CipherSuite, group: NamedGroup) -> WebrtcOutcome {
    let options = case.server.clone();
    let o = run(case);
    o.assert_ok();
    check_dtls12(&o.udp.server, &options, suite, group);
    o
}

/// A handshake the server refuses: webrtc-rs fails quickly (no hang until
/// its retransmissions give up) and the server completed nothing.
fn refused(o: &WebrtcOutcome) {
    let err = o.handshake.as_ref().expect_err("refused");
    assert!(
        o.handshake_time < Duration::from_secs(5),
        "refused at once, not a timeout: {err} after {:?}",
        o.handshake_time
    );
    assert!(!o.udp.server.complete(), "{o:#?}");
    assert!(o.udp.server.hello_verify_requests >= 1);
}

fn with(server: ServerOptions, f: impl FnOnce(&mut WebrtcCase)) -> WebrtcCase {
    let mut c = WebrtcCase::new(server);
    f(&mut c);
    c
}

// ------------------------------------------------------------ suites

#[test]
fn defaults() {
    let o = ok(
        WebrtcCase::new(ServerOptions::default()),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.udp.server.hello_verify_requests, 1);
}

#[test]
fn suite_aes128_gcm() {
    let c = with(ServerOptions::default(), |c| {
        c.suites = vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256];
    });
    ok(c, AES128, NamedGroup::X25519);
}

#[test]
fn suite_chacha20_poly1305() {
    let c = with(ServerOptions::default(), |c| {
        c.suites = vec![CipherSuiteId::Tls_Ecdhe_Ecdsa_With_ChaCha20_Poly1305_Sha256];
    });
    ok(c, CHACHA, NamedGroup::X25519);
}

#[test]
fn suite_chosen_by_the_server() {
    let server = ServerOptions {
        suites12: Some(vec![CHACHA]),
        ..ServerOptions::default()
    };
    ok(WebrtcCase::new(server), CHACHA, NamedGroup::X25519);
}

/// webrtc-rs has no AES-256-GCM suite: a server with only 0xC02C has
/// nothing in common with it and refuses with handshake_failure.
#[test]
fn suite_aes256_gcm_not_in_webrtc_refused_cleanly() {
    let server = ServerOptions {
        suites12: Some(vec![AES256]),
        ..ServerOptions::default()
    };
    let o = run(WebrtcCase::new(server));
    refused(&o);
    assert_eq!(o.udp.server.other_replies.len(), 1, "one alert: {o:#?}");
}

// ------------------------------------------------------------ groups

fn group(g: NamedGroup) -> WebrtcCase {
    WebrtcCase::new(ServerOptions {
        groups: Some(vec![g]),
        ..ServerOptions::default()
    })
}

#[test]
fn group_x25519() {
    ok(group(NamedGroup::X25519), AES128, NamedGroup::X25519);
}

#[test]
fn group_p256() {
    ok(group(NamedGroup::SECP256R1), AES128, NamedGroup::SECP256R1);
}

#[test]
fn group_p384() {
    ok(group(NamedGroup::SECP384R1), AES128, NamedGroup::SECP384R1);
}

// ------------------------------------------------------------ server keys

fn key(k: ServerKey) -> WebrtcCase {
    WebrtcCase::new(ServerOptions {
        key: k,
        ..ServerOptions::default()
    })
}

#[test]
fn key_p256() {
    ok(key(ServerKey::P256), AES128, NamedGroup::X25519);
}

#[test]
fn key_p384() {
    ok(key(ServerKey::P384), AES128, NamedGroup::X25519);
}

#[test]
fn key_ed25519() {
    ok(key(ServerKey::Ed25519), AES128, NamedGroup::X25519);
}

#[test]
fn key_ed25519_with_chacha20_and_p384() {
    let server = ServerOptions {
        key: ServerKey::Ed25519,
        suites12: Some(vec![CHACHA]),
        groups: Some(vec![NamedGroup::SECP384R1]),
        ..ServerOptions::default()
    };
    ok(WebrtcCase::new(server), CHACHA, NamedGroup::SECP384R1);
}

// ------------------------------------------------------------ extended master secret

/// rproxy-api's setting (`Require`) is the default of these cases; this is
/// webrtc-rs's own default.
#[test]
fn ems_request() {
    let c = with(ServerOptions::default(), |c| {
        c.ems = ExtendedMasterSecretType::Request
    });
    ok(c, AES128, NamedGroup::X25519);
}

#[test]
fn ems_require() {
    let c = with(ServerOptions::default(), |c| {
        c.ems = ExtendedMasterSecretType::Require
    });
    ok(c, AES128, NamedGroup::X25519);
}

/// Our server requires extended_master_secret (RFC 7627 §5.2,
/// docs/DESIGN.md §2): a client that does not send it is refused with
/// handshake_failure.
#[test]
fn ems_disabled_refused_cleanly() {
    let c = with(ServerOptions::default(), |c| {
        c.ems = ExtendedMasterSecretType::Disable
    });
    let o = run(c);
    refused(&o);
    assert_eq!(o.udp.server.other_replies.len(), 1, "one alert: {o:#?}");
}

// ------------------------------------------------------------ cookie

#[test]
fn hello_verify_request_round_trip() {
    let o = ok(
        WebrtcCase::new(ServerOptions::default()),
        AES128,
        NamedGroup::X25519,
    );
    let s = &o.udp.server;
    assert_eq!(s.hello_verify_requests, 1);
    assert_eq!(s.fragments_out[0].0, msg::HELLO_VERIFY_REQUEST);
    assert_eq!(s.fragments_out[1].0, msg::SERVER_HELLO);
    // two ClientHellos: without and with the cookie
    let hellos = s
        .fragments_in
        .iter()
        .filter(|f| f.0 == msg::CLIENT_HELLO)
        .count();
    assert_eq!(hellos, 2);
}

// ------------------------------------------------------------ client certificates

fn client_auth(auth: ClientAuth, k: Option<ClientKey>) -> WebrtcCase {
    with(
        ServerOptions {
            client_auth: auth,
            ..ServerOptions::default()
        },
        |c| c.client_key = k,
    )
}

#[test]
fn client_cert_required_p256() {
    let o = ok(
        client_auth(ClientAuth::Required, Some(ClientKey::P256)),
        AES128,
        NamedGroup::X25519,
    );
    let certs = o
        .udp
        .server
        .peer_certificates
        .clone()
        .expect("a client certificate");
    assert_eq!(certs[0], ClientKey::P256.cert());
}

#[test]
fn client_cert_required_ed25519() {
    let o = ok(
        client_auth(ClientAuth::Required, Some(ClientKey::Ed25519)),
        AES128,
        NamedGroup::X25519,
    );
    let certs = o
        .udp
        .server
        .peer_certificates
        .clone()
        .expect("a client certificate");
    assert_eq!(certs[0], ClientKey::Ed25519.cert());
}

#[test]
fn client_cert_optional_sent() {
    let o = ok(
        client_auth(ClientAuth::Optional, Some(ClientKey::P256)),
        AES128,
        NamedGroup::X25519,
    );
    assert!(o.udp.server.peer_certificates.is_some());
}

#[test]
fn client_cert_optional_not_sent() {
    let o = ok(
        client_auth(ClientAuth::Optional, None),
        AES128,
        NamedGroup::X25519,
    );
    assert!(o.udp.server.peer_certificates.is_none());
}

/// Required but not sent: the server ends the handshake with an alert
/// after the client's Finished verifies; the client must notice.
#[test]
fn client_cert_required_not_sent_refused() {
    let o = run(client_auth(ClientAuth::Required, None));
    refused(&o);
    assert!(o.udp.server.failed.is_some(), "{o:#?}");
}

// ------------------------------------------------------------ MTU

#[test]
fn server_mtu_300() {
    let server = ServerOptions {
        mtu: Some(300),
        client_auth: ClientAuth::Required,
        ..ServerOptions::default()
    };
    let c = with(server, |c| c.client_key = Some(ClientKey::P256));
    let o = ok(c, AES128, NamedGroup::X25519);
    assert!(o.udp.server.fragmented());
    assert!(o.udp.server.max_datagram_out <= 300);
}

#[test]
fn both_mtu_300() {
    let server = ServerOptions {
        mtu: Some(300),
        key: ServerKey::P384,
        client_auth: ClientAuth::Required,
        ..ServerOptions::default()
    };
    let c = with(server, |c| {
        c.client_key = Some(ClientKey::P256);
        c.mtu = 300;
    });
    let o = ok(c, AES128, NamedGroup::X25519);
    assert!(o.udp.server.fragmented());
    assert!(o.udp.server.max_datagram_out <= 300);
    assert!(
        o.udp.server.client_fragmented(),
        "{:?}",
        o.udp.server.fragments_in
    );
    assert!(o.udp.server.max_datagram_in <= 300 + 13 + 12);
}

// ------------------------------------------------------------ loss

fn lossy(server: ServerOptions, drops: &[Drop]) -> WebrtcCase {
    with(server, |c| {
        c.loss = Loss::new(drops);
        // retransmit sooner than the default second
        c.flight_interval = Duration::from_millis(300);
        c.client_key = Some(ClientKey::P256);
    })
}

#[test]
fn lost_first_client_hello() {
    let o = ok(
        lossy(ServerOptions::default(), &[Drop::FirstClientHello]),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.udp.dropped, (1, 0));
}

/// Flight 4 fits in one datagram: dropping it drops the whole flight.
#[test]
fn lost_server_hello_datagram() {
    let o = ok(
        lossy(ServerOptions::default(), &[Drop::FirstServerHello]),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.udp.dropped, (0, 1));
}

/// Flight 4 in 300-byte datagrams, the first lost.
#[test]
fn lost_server_hello_datagram_mtu_300() {
    let server = ServerOptions {
        mtu: Some(300),
        ..ServerOptions::default()
    };
    let o = ok(
        lossy(server, &[Drop::FirstServerHello]),
        AES128,
        NamedGroup::X25519,
    );
    assert_eq!(o.udp.dropped, (0, 1));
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
    assert!(o.udp.dropped.0 >= 1);
}

#[test]
fn lost_server_flight6() {
    let o = ok(
        lossy(ServerOptions::default(), &[Drop::ServerFlight6]),
        AES128,
        NamedGroup::X25519,
    );
    assert!(o.udp.dropped.1 >= 1);
}

#[test]
fn lost_everything_once() {
    let server = ServerOptions {
        client_auth: ClientAuth::Required,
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

/// One handshake datagram in five lost at random, both ways, several
/// seeds.
#[test]
fn random_loss_20_percent() {
    random_loss(None);
}

/// The same with 400-byte datagrams both ways.
#[test]
fn random_loss_20_percent_mtu_400() {
    random_loss(Some(400));
}

fn random_loss(mtu: Option<usize>) {
    let mut dropped = 0;
    for seed in 1..=8 {
        let server = ServerOptions {
            client_auth: ClientAuth::Required,
            mtu,
            ..ServerOptions::default()
        };
        let mut c = lossy(server, &[Drop::Random { percent: 20, seed }]);
        c.mtu = mtu.unwrap_or(0);
        let o = ok(c, AES128, NamedGroup::X25519);
        eprintln!(
            "seed {seed}: dropped {:?}, handshake {:?}",
            o.udp.dropped, o.handshake_time
        );
        dropped += o.udp.dropped.0 + o.udp.dropped.1;
    }
    assert!(dropped >= 4, "{dropped} datagrams dropped in all");
}

// ------------------------------------------------------------ versions

/// A DTLS 1.2-only server: no downgrade sentinel (checked by check_dtls12;
/// the other cases check that our default server, DTLS 1.3 and 1.2, sets
/// it).
#[test]
fn server_dtls12_only() {
    let server = ServerOptions {
        versions: vec![DtlsVersion::Dtls12],
        ..ServerOptions::default()
    };
    ok(WebrtcCase::new(server), AES128, NamedGroup::X25519);
}

// ------------------------------------------------------------ record sizes

/// Records longer than the MTU both ways: webrtc-rs writes one record per
/// `write` whatever its MTU (the MTU only cuts its handshake messages), up
/// to 2^14 bytes, and our server sends its echoes the same way. The echoes
/// that do not fit webrtc-rs's 8192-byte receive buffer are lost on its
/// side (`WEBRTC_RECEIVE_BUFFER`), so only those are not waited for.
#[test]
fn large_records() {
    use dtls13_interop::webrtc_peer::fits_webrtc;
    let sizes = [399usize, 1200, 4000, 8000, 8155, 16383, 1 << 14];
    let extra: Vec<Vec<u8>> = sizes
        .iter()
        .enumerate()
        .map(|(i, &n)| (0..n).map(|j| (i * 13 + j) as u8).collect())
        .collect();
    let server = ServerOptions {
        mtu: Some(400),
        ..ServerOptions::default()
    };
    let o = ok(
        with(server, |c| {
            c.mtu = 400;
            c.extra = extra.clone();
        }),
        AES128,
        NamedGroup::X25519,
    );
    for e in &extra {
        assert!(o.udp.server.received.contains(e), "{} bytes", e.len());
        if fits_webrtc(e.len()) {
            assert!(o.received.contains(e), "echo of {} bytes", e.len());
        }
    }
    assert!(o.udp.server.max_datagram_in > 1 << 14);
    assert!(fits_webrtc(8155) && !fits_webrtc(8156));
}
