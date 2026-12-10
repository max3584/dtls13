//! The DTLS 1.2 server (RFC 6347, RFC 5246, RFC 8422, RFC 7627) against the
//! test DTLS 1.2 client, in memory: every suite, group and key type;
//! version negotiation and the downgrade sentinel; the HelloVerifyRequest
//! and its cookie; the rules a ClientHello must follow, each with its
//! alert once the address is validated; the ServerHello extensions;
//! application data, close and exporters. Each test quotes the rule it
//! checks.

// the DTLS 1.2 server is behind the `dtls12` feature (on by default)
#![cfg(feature = "dtls12")]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use dtls13_codec::{
    AlertDescription, CipherSuite, Decode, DtlsVersion, ExtensionType, HandshakeType,
    HelloVerifyRequest, NamedGroup, ProtocolVersion, ServerHello, SignatureScheme,
};
use dtls13_handshake::{
    Accept, Acceptor, CookiePolicy, DropReason, Error, Event, ServerConfig, TimeProvider,
};

const SENTINEL: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

fn config(key: &str) -> Arc<ServerConfig> {
    Arc::new(server_builder(key).build().unwrap())
}

fn config12_only(key: &str) -> Arc<ServerConfig> {
    Arc::new(
        server_builder(key)
            .with_versions(&[DtlsVersion::Dtls12])
            .build()
            .unwrap(),
    )
}

/// The first datagram of a fresh DTLS 1.2 client.
fn hello12(config: Client12Config) -> (TestClient12, Vec<u8>) {
    let mut c = TestClient12::new(provider(), config);
    let mut out = vec![0u8; 4096];
    let n = c
        .poll_transmit(std::time::Instant::now(), &mut out)
        .unwrap();
    out.truncate(n);
    (c, out)
}

fn accept(a: &mut Acceptor, d: &[u8]) -> (Accept, Vec<u8>) {
    let mut out = vec![0u8; 4096];
    let r = a.accept(std::time::Instant::now(), &client_address(), d, &mut out);
    if let Accept::Reply(n) = r {
        out.truncate(n);
    }
    (r, out)
}

/// ClientHello1, the HelloVerifyRequest and ClientHello2.
fn verify_round(a: &mut Acceptor, cfg: Client12Config) -> (TestClient12, Vec<u8>, Vec<u8>) {
    let (mut c, ch1) = hello12(cfg);
    let (r, hvr) = accept(a, &ch1);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    let now = std::time::Instant::now();
    c.handle_datagram(now, &mut hvr.clone());
    let mut out = vec![0u8; 4096];
    let n = c.poll_transmit(now, &mut out).expect("ClientHello2");
    out.truncate(n);
    (c, hvr, out)
}

/// The ServerHello of the server's first datagram after ClientHello2.
fn server_hello_of(d: &[u8]) -> (u64, u16, Vec<u8>) {
    let (seq, mseq, t, body) = plain_handshake(d).expect("a handshake record");
    assert_eq!(t, HandshakeType::SERVER_HELLO);
    (seq, mseq, body)
}

/// A complete handshake, the ServerHello body and the connection.
fn handshake12(
    config: Arc<ServerConfig>,
    client: Client12Config,
) -> (dtls13_handshake::ServerConnection, Vec<u8>, TestClient12) {
    let mut a = acceptor(config);
    let (mut c, _, ch2) = verify_round(&mut a, client);
    let (r, _) = accept(&mut a, &ch2);
    let Accept::New { mut conn, .. } = r else {
        panic!("{r:?}")
    };
    let now = std::time::Instant::now();
    let mut out = vec![0u8; 2048];
    let mut first = None;
    for _ in 0..8 {
        while let Some(n) = conn.poll_transmit(now, &mut out) {
            if first.is_none() {
                first = Some(out[..n].to_vec());
            }
            c.handle_datagram(now, &mut out[..n]);
        }
        let mut sent = false;
        while let Some(n) = c.poll_transmit(now, &mut out) {
            sent = true;
            let _ = conn.handle_datagram(now, &mut out[..n]).count();
        }
        if !sent {
            break;
        }
    }
    let sh = server_hello_of(&first.unwrap()).2;
    (*conn, sh, c)
}

// ------------------------------------------------------------ happy paths

#[test]
fn every_suite_group_and_key_type() {
    // docs/DESIGN.md §2: ECDHE_ECDSA with AEAD only (RFC 5289, RFC 7905),
    // ECDSA and Ed25519 certificates (RFC 8422 §5.1.3), X25519, P-256 and
    // P-384 (RFC 8422 §5.1.1)
    let suites = [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    let groups = [
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ];
    let keys = [
        ("server-p256", SignatureScheme::ECDSA_SECP256R1_SHA256),
        ("server-p384", SignatureScheme::ECDSA_SECP384R1_SHA384),
        ("server-ed25519", SignatureScheme::ED25519),
    ];
    let mut n = 0;
    for (key, scheme) in keys {
        for suite in suites {
            for group in groups {
                // RFC 8422 §5.3: the certificate's curve must be one the
                // client lists; the server is told which group to use
                let config = Arc::new(server_builder(key).with_groups(&[group]).build().unwrap());
                let mut c = Client12Config::new();
                c.suites = vec![suite];
                c.groups = Some(vec![group, NamedGroup::SECP256R1, NamedGroup::SECP384R1]);
                let mut p = connected12(Arc::clone(&config), c);
                let neg = p.conn().negotiated();
                assert_eq!(neg.version, DtlsVersion::Dtls12);
                assert_eq!(neg.cipher_suite, suite, "{key}");
                assert_eq!(neg.group, group, "{key}");
                assert_eq!(neg.signature_scheme, scheme, "{key}");
                assert_eq!(p.client.negotiated_group, Some(group));
                echo(&mut p);
                n += 1;
            }
        }
    }
    assert_eq!(n, 27);
}

/// Application data both ways.
fn echo(p: &mut Pair<TestClient12>) {
    let mut out = vec![0u8; 2048];
    let n = p.client.send(b"ping", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert_eq!(p.server_received.last().unwrap(), b"ping");
    let now = p.now;
    let n = p.conn().send(now, b"pong", &mut out).unwrap();
    p.client.handle_datagram(now, &mut out[..n]);
    assert_eq!(p.client.received.last().unwrap(), b"pong");
}

#[test]
fn the_servers_preference_wins() {
    // docs/DESIGN.md §7.4: the server picks by its own preference
    let mut c = Client12Config::new();
    c.suites.reverse();
    c.groups = Some(vec![
        NamedGroup::SECP384R1,
        NamedGroup::SECP256R1,
        NamedGroup::X25519,
    ]);
    let mut p = connected12(config("server-p256"), c);
    let neg = p.conn().negotiated();
    assert_eq!(
        neg.cipher_suite,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    );
    assert_eq!(neg.group, NamedGroup::X25519);
    // a server that prefers others
    let config = Arc::new(
        server_builder("server-p256")
            .with_dtls12_cipher_suites(&[
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ])
            .with_groups(&[NamedGroup::SECP384R1, NamedGroup::X25519])
            .build()
            .unwrap(),
    );
    let mut p = connected12(config, Client12Config::new());
    let neg = p.conn().negotiated();
    assert_eq!(
        neg.cipher_suite,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
    );
    assert_eq!(neg.group, NamedGroup::SECP384R1);
}

#[test]
fn without_supported_groups_the_server_uses_its_first_curve() {
    // RFC 8422 §5.1: the Supported Elliptic Curves extension "SHOULD be
    // sent"; without it nothing restricts the server's curve
    let mut c = Client12Config::new();
    c.groups = None;
    let mut p = connected12(config("server-p256"), c);
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519);
}

#[test]
fn hybrid_groups_are_never_used_in_dtls12() {
    // docs/DESIGN.md §7.4: "DTLS 1.2 never uses hybrid groups (they are TLS
    // 1.3-only named groups)"
    let config = Arc::new(
        server_builder("server-p256")
            .with_groups(&[NamedGroup::X25519_MLKEM768, NamedGroup::SECP256R1])
            .build()
            .unwrap(),
    );
    let mut c = Client12Config::new();
    c.groups = Some(vec![NamedGroup::X25519_MLKEM768, NamedGroup::SECP256R1]);
    let mut p = connected12(config, c);
    assert_eq!(p.conn().negotiated().group, NamedGroup::SECP256R1);
    // only the hybrid group in common: handshake_failure
    let config = Arc::new(
        server_builder("server-p256")
            .with_groups(&[NamedGroup::X25519_MLKEM768])
            .build()
            .unwrap(),
    );
    let mut c = Client12Config::new();
    c.groups = Some(vec![NamedGroup::X25519_MLKEM768]);
    let mut p = Pair::new12(config, c);
    p.run();
    assert_eq!(
        p.client.failure().map(|f| f.1),
        Some(Some(AlertDescription::HANDSHAKE_FAILURE))
    );
}

// ------------------------------------------------------------ versions

#[test]
fn version_negotiation_and_the_downgrade_sentinel() {
    // RFC 8446 §4.1.3 (RFC 9147 §5.3 for DTLS): "If negotiating TLS 1.2,
    // TLS 1.3 servers MUST set the last 8 bytes of their Random value to
    // the bytes: 44 4F 57 4E 47 52 44 01"; a server without TLS 1.3 does
    // not
    // a DTLS 1.2-only client and a server with both versions
    let mut c = Client12Config::new();
    c.expect_sentinel = Some(true);
    let (conn, sh, _) = handshake12(config("server-p256"), c);
    assert_eq!(conn.version(), DtlsVersion::Dtls12);
    let sh = ServerHello::decode_exact(&sh).unwrap();
    assert_eq!(sh.random[24..], SENTINEL);
    // a DTLS 1.2-only server
    let mut c = Client12Config::new();
    c.expect_sentinel = Some(false);
    let (_, sh, _) = handshake12(config12_only("server-p256"), c);
    let sh = ServerHello::decode_exact(&sh).unwrap();
    assert_ne!(sh.random[24..], SENTINEL);
    // a dual-version client against a DTLS 1.2-only server: DTLS 1.2, no
    // sentinel (RFC 8446 §4.2.1: the server uses supported_versions)
    let mut c = Client12Config::new();
    c.offer_dtls13 = true;
    c.expect_sentinel = Some(false);
    let (conn, sh, _) = handshake12(config12_only("server-p256"), c);
    assert_eq!(conn.version(), DtlsVersion::Dtls12);
    let sh = ServerHello::decode_exact(&sh).unwrap();
    assert_ne!(sh.random[24..], SENTINEL);
    // a DTLS 1.3 client against a server with both: DTLS 1.3 (docs/DESIGN.md
    // §5.9: "the server picks 1.3")
    let mut p = connected(config("server-p256"), ClientConfig::new());
    assert_eq!(p.conn().version(), DtlsVersion::Dtls13);
    assert_eq!(p.conn().negotiated().version, DtlsVersion::Dtls13);
}

#[test]
fn no_common_version_is_dropped_before_validation() {
    // a DTLS 1.2 client and a DTLS 1.3-only server
    let config13 = Arc::new(
        server_builder("server-p256")
            .with_versions(&[DtlsVersion::Dtls13])
            .build()
            .unwrap(),
    );
    let mut a = acceptor(config13);
    let (_, ch1) = hello12(Client12Config::new());
    let (r, _) = accept(&mut a, &ch1);
    assert!(matches!(r, Accept::Drop(DropReason::UnsupportedVersion)));
    // a DTLS 1.3-only client (supported_versions [1.3]) and a DTLS 1.2-only
    // server
    let mut a = acceptor(config12_only("server-p256"));
    let (_, ch1) = client_hello1(ClientConfig::new());
    let (r, _) = accept(&mut a, &ch1);
    assert!(matches!(r, Accept::Drop(DropReason::UnsupportedVersion)));
    // DTLS 1.0 (RFC 8996: never): a legacy_version of 0xfeff without
    // supported_versions
    let mut a = acceptor(config("server-p256"));
    let (_, ch1) = hello12(Client12Config::new());
    let mut d = ch1.clone();
    // record header (13) + handshake header (12): the legacy_version
    d[25] = 0xfe;
    d[26] = 0xff;
    let (r, _) = accept(&mut a, &d);
    assert!(
        matches!(r, Accept::Drop(DropReason::UnsupportedVersion)),
        "{r:?}"
    );
    // supported_versions with DTLS 1.0 only
    let mut c = Client12Config::new();
    c.versions = Some(vec![ProtocolVersion::DTLS1_0]);
    let (_, ch1) = hello12(c);
    let (r, _) = accept(&mut a, &ch1);
    assert!(
        matches!(r, Accept::Drop(DropReason::UnsupportedVersion)),
        "{r:?}"
    );
}

#[test]
fn fallback_scsv_with_dtls13_on_is_inappropriate_fallback() {
    // RFC 7507 §3: "If TLS_FALLBACK_SCSV appears in
    // ClientHello.cipher_suites and the highest protocol version supported
    // by the server is higher than the version indicated in
    // ClientHello.client_version, the server MUST respond with a fatal
    // inappropriate_fallback alert"
    let mut c = Client12Config::new();
    c.misbehave.fallback_scsv = true;
    let mut a = acceptor(config("server-p256"));
    let (_, _, ch2) = verify_round(&mut a, c.clone());
    let (r, reply) = accept(&mut a, &ch2);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    assert_eq!(
        plain_alert(&reply),
        Some(AlertDescription::INAPPROPRIATE_FALLBACK)
    );
    // a DTLS 1.2-only server has nothing higher: the handshake completes
    connected12(config12_only("server-p256"), c);
}

// ------------------------------------------------------------ HelloVerifyRequest

#[test]
fn a_client_hello_without_cookie_gets_a_hello_verify_request() {
    // RFC 6347 §4.2.1: "the server responds with a HelloVerifyRequest"
    let mut a = acceptor(config("server-p256"));
    let (_, ch1) = hello12(Client12Config::new());
    let (r, hvr) = accept(&mut a, &ch1);
    assert!(matches!(r, Accept::Reply(_)));
    let (record_seq, message_seq, t, body) = plain_handshake(&hvr).unwrap();
    assert_eq!(t, HandshakeType::HELLO_VERIFY_REQUEST);
    // RFC 6347 §4.2.2: the first message has message_seq 0; §4.2.1: "the
    // server MUST use the record sequence number in the ClientHello as the
    // record sequence number in the HelloVerifyRequest"
    assert_eq!(message_seq, 0);
    assert_eq!(record_seq, plain_handshake(&ch1).unwrap().0);
    let hvr_msg = HelloVerifyRequest::decode_exact(&body).unwrap();
    // RFC 6347 §4.2.1: "DTLS 1.2 server implementations SHOULD use DTLS
    // version 1.0 regardless of the version of TLS that is expected to be
    // negotiated"
    assert_eq!(hvr_msg.server_version, ProtocolVersion::DTLS1_0);
    // the cookie fits its 255 bytes (dtls13-cookie: 21)
    assert_eq!(hvr_msg.cookie.len(), dtls13_cookie::DTLS12_COOKIE_LEN);
    // RFC 6347 §4.2.1: the cookie exchange keeps the server from being
    // used "as an amplifier": the HelloVerifyRequest is smaller than the
    // ClientHello
    assert!(hvr.len() < ch1.len(), "{} vs {}", hvr.len(), ch1.len());
}

#[test]
fn client_hello2_with_the_cookie_makes_one_connection() {
    let mut a = acceptor(config("server-p256"));
    let (_, _, ch2) = verify_round(&mut a, Client12Config::new());
    let (r, _) = accept(&mut a, &ch2);
    let Accept::New { mut conn, hello } = r else {
        panic!("{r:?}")
    };
    assert!(hello.address_validated);
    assert!(hello.may_replace_existing());
    assert_eq!(hello.server_name.as_deref(), Some("server.test"));
    assert_eq!(conn.version(), DtlsVersion::Dtls12);
    let mut out = vec![0u8; 2048];
    let n = conn
        .poll_transmit(std::time::Instant::now(), &mut out)
        .unwrap();
    // RFC 6347 §4.2.2: after the HelloVerifyRequest, both ClientHello2 and
    // the ServerHello have message_seq 1; the ServerHello record reuses
    // ClientHello2's record number (as dimpl and OpenSSL do)
    let (record_seq, message_seq, _) = server_hello_of(&out[..n]);
    assert_eq!(message_seq, 1);
    assert_eq!(record_seq, plain_handshake(&ch2).unwrap().0);
    // the same ClientHello2 from the connection's address goes to the
    // connection, not to the acceptor (a retransmission)
    assert_eq!(
        Acceptor::route(&ch2, Some(&conn)),
        dtls13_handshake::Route::Connection
    );
}

/// An acceptor whose wall clock the test moves.
#[derive(Debug, Clone)]
struct Clock(Arc<AtomicU64>);

impl TimeProvider for Clock {
    fn now(&self) -> Duration {
        Duration::from_secs(self.0.load(Ordering::Relaxed))
    }
}

#[test]
fn the_server_hello_is_message_1_after_the_hello_verify_request() {
    // RFC 6347 §4.2.2: the HelloVerifyRequest is message 0, so the
    // ServerHello is message 1, even when ClientHello2 (wrongly) repeats
    // message_seq 0 (review of PR #17: it was 0 then, and the client would
    // wait for a message 1 that never came)
    let mut a = acceptor(config("server-p256"));
    let (_, _, mut ch2) = verify_round(&mut a, Client12Config::new());
    // the record header, then msg_type and length: message_seq at 17..19
    assert_eq!(&ch2[17..19], &[0, 1]);
    ch2[17..19].copy_from_slice(&[0, 0]);
    let (r, _) = accept(&mut a, &ch2);
    let Accept::New { mut conn, .. } = r else {
        panic!("{r:?}")
    };
    let mut out = vec![0u8; 2048];
    let n = conn
        .poll_transmit(std::time::Instant::now(), &mut out)
        .unwrap();
    assert_eq!(server_hello_of(&out[..n]).1, 1);
}

#[test]
fn an_invalid_cookie_gets_a_new_hello_verify_request() {
    // RFC 6347 §4.2.1: "If a server receives a ClientHello with an invalid
    // cookie, it SHOULD treat it the same as a ClientHello with no cookie"
    // (docs/DESIGN.md §5.1): a new HelloVerifyRequest, never an alert
    let secs = Arc::new(AtomicU64::new(NOW_UNIX.as_secs()));
    let mut a = Acceptor::with_config(config("server-p256"), CookiePolicy::Always(cookie_keys()))
        .with_time_provider(Arc::new(Clock(Arc::clone(&secs))));
    let (_, _, ch2) = verify_round(&mut a, Client12Config::new());
    let is_hvr =
        |d: &[u8]| plain_handshake(d).map(|h| h.2) == Some(HandshakeType::HELLO_VERIFY_REQUEST);
    // every byte of the cookie changed
    let cookie_at = find(&ch2, &ch2_cookie(&ch2));
    for i in 0..dtls13_cookie::DTLS12_COOKIE_LEN {
        let mut d = ch2.clone();
        d[cookie_at + i] ^= 0x01;
        let (r, reply) = accept(&mut a, &d);
        assert!(matches!(r, Accept::Reply(_)), "byte {i}: {r:?}");
        assert!(is_hvr(&reply), "byte {i}");
    }
    // from another port of the same host
    let other: std::net::SocketAddr = "192.0.2.11:40002".parse().unwrap();
    let mut out = vec![0u8; 4096];
    let r = a.accept(std::time::Instant::now(), &other.into(), &ch2, &mut out);
    let Accept::Reply(n) = r else { panic!("{r:?}") };
    assert!(is_hvr(&out[..n]));
    // too old (the default lifetime is 30 s)
    secs.fetch_add(31, Ordering::Relaxed);
    let (r, reply) = accept(&mut a, &ch2);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    assert!(is_hvr(&reply));
    secs.fetch_sub(31, Ordering::Relaxed);
    // the genuine one still works
    let (r, _) = accept(&mut a, &ch2);
    assert!(matches!(r, Accept::New { .. }), "{r:?}");
}

/// The cookie of a ClientHello2 datagram.
fn ch2_cookie(d: &[u8]) -> Vec<u8> {
    let (_, _, _, body) = plain_handshake(d).unwrap();
    let ch = dtls13_codec::ClientHello::decode_exact(&body).unwrap();
    ch.cookie.to_vec()
}

fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .expect("not found")
}

#[test]
fn the_cookie_binds_the_client_hello_fields() {
    // RFC 6347 §4.2.1: the cookie must be bound to the ClientHello's
    // version, random, session_id, cipher_suites and compression_methods
    // (docs/DESIGN.md §5.1); ClientHello2 that changes its random gets a
    // new HelloVerifyRequest
    let mut a = acceptor(config("server-p256"));
    let mut c = Client12Config::new();
    c.misbehave.change_random_in_ch2 = true;
    let (_, _, ch2) = verify_round(&mut a, c);
    let (r, reply) = accept(&mut a, &ch2);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    assert_eq!(
        plain_handshake(&reply).unwrap().2,
        HandshakeType::HELLO_VERIFY_REQUEST
    );
    // a cookie of DTLS 1.3 (a HelloRetryRequest's) is no DTLS 1.2 cookie
    let mut c = Client12Config::new();
    c.misbehave.replace_cookie = Some(vec![0; 60]);
    let (_, _, ch2) = verify_round(&mut a, c);
    let (r, reply) = accept(&mut a, &ch2);
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(
        plain_handshake(&reply).unwrap().2,
        HandshakeType::HELLO_VERIFY_REQUEST
    );
}

/// A rule broken on purpose: its name, how the client breaks it, the alert.
type Fault = (
    &'static str,
    Box<dyn Fn(&mut Client12Config)>,
    AlertDescription,
);

#[test]
fn nothing_but_a_hello_verify_request_before_validation() {
    // docs/DESIGN.md §5.7: no alert before the address is validated. A
    // ClientHello1 that breaks a rule still gets a HelloVerifyRequest;
    // ClientHello2 repeats the fault and gets its alert.
    let cases: Vec<Fault> = vec![
        (
            "no extended_master_secret",
            Box::new(|c| c.extended_master_secret = false),
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            "renegotiation_info not empty",
            Box::new(|c| c.misbehave.renegotiation_info_data = Some(vec![1, 0])),
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            "no null compression",
            Box::new(|c| c.misbehave.compression = Some(vec![1])),
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "ec_point_formats without uncompressed",
            Box::new(|c| c.ec_point_formats = Some(vec![1, 2])),
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "no common suite",
            Box::new(|c| c.suites = vec![CipherSuite(0xc023)]),
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            "no common group",
            Box::new(|c| c.groups = Some(vec![NamedGroup(0x0019)])),
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            "no common signature scheme",
            Box::new(|c| c.schemes = vec![SignatureScheme::RSA_PSS_RSAE_SHA256]),
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            "a server name that is not a host name",
            Box::new(|c| c.server_name = Some("bad name".into())),
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "a certificate curve the client does not list (RFC 8422 §5.3)",
            Box::new(|c| c.groups = Some(vec![NamedGroup::X25519])),
            AlertDescription::HANDSHAKE_FAILURE,
        ),
    ];
    for (what, f, alert) in cases {
        let mut c = Client12Config::new();
        f(&mut c);
        let mut a = acceptor(config("server-p256"));
        let (_, ch1) = hello12(c.clone());
        let (r, reply) = accept(&mut a, &ch1);
        assert!(matches!(r, Accept::Reply(_)), "{what}: {r:?}");
        assert_eq!(
            plain_handshake(&reply).map(|h| h.2),
            Some(HandshakeType::HELLO_VERIFY_REQUEST),
            "{what}"
        );
        let (_, _, ch2) = verify_round(&mut a, c);
        let (r, reply) = accept(&mut a, &ch2);
        assert!(matches!(r, Accept::Reply(_)), "{what}: {r:?}");
        assert_eq!(plain_alert(&reply), Some(alert), "{what}");
        // the alert reuses ClientHello2's record number, as the ServerHello
        // would
        assert_eq!(
            plain_records(&reply)[0].2,
            plain_handshake(&ch2).unwrap().0,
            "{what}"
        );
    }
}

#[test]
fn a_record_size_limit_below_64_does_not_decode() {
    // RFC 8449 §4: below 64 is illegal; the codec refuses to decode such a
    // hello, so it is dropped like any undecodable datagram (it cannot show
    // a cookie, docs/DESIGN.md §3.12)
    let mut c = Client12Config::new();
    c.record_size_limit = Some(64);
    c.misbehave.patch_hello = Some((vec![0, 0x1c, 0, 2, 0, 64], vec![0, 0x1c, 0, 2, 0, 63]));
    let mut a = acceptor(config("server-p256"));
    let (_, ch1) = hello12(c);
    let (r, _) = accept(&mut a, &ch1);
    assert!(matches!(r, Accept::Drop(DropReason::Malformed)), "{r:?}");
}

#[test]
fn extended_master_secret_is_required() {
    // RFC 7627 §5.2: "If the server receives a ClientHello without the
    // extension, it SHOULD abort the handshake if it does not wish to
    // interoperate with legacy clients" (docs/DESIGN.md §2, §5.9)
    let mut c = Client12Config::new();
    c.extended_master_secret = false;
    let mut p = Pair::new12(config("server-p256"), c);
    p.run();
    assert_eq!(
        p.client.failure(),
        Some((
            "received AlertDescription(handshake_failure)",
            Some(AlertDescription::HANDSHAKE_FAILURE),
            true
        ))
    );
    assert!(p.conn.is_none());
}

#[test]
fn no_application_protocol_in_common() {
    // RFC 7301 §3.2: "the server SHALL respond with a fatal
    // "no_application_protocol" alert"
    let config = Arc::new(
        server_builder("server-p256")
            .with_alpn_protocols(vec![b"h2".to_vec()])
            .build()
            .unwrap(),
    );
    let mut c = Client12Config::new();
    c.alpn = vec![b"coap".to_vec()];
    let mut p = Pair::new12(Arc::clone(&config), c);
    p.run();
    assert_eq!(
        p.client.failure().map(|f| f.1),
        Some(Some(AlertDescription::NO_APPLICATION_PROTOCOL))
    );
    let mut c = Client12Config::new();
    c.alpn = vec![b"coap".to_vec(), b"h2".to_vec()];
    let mut p = connected12(config, c);
    assert_eq!(p.conn().alpn(), Some(&b"h2"[..]));
    assert_eq!(p.client.alpn.as_deref(), Some(&b"h2"[..]));
}

// ------------------------------------------------------------ ServerHello

#[test]
fn the_server_hello_extensions() {
    // RFC 7627 §5.2: the server "MUST include the "extended_master_secret"
    // extension in its ServerHello"; RFC 5746 §3.6: an empty
    // renegotiation_info when the client signalled secure renegotiation;
    // RFC 8422 §5.2: ec_point_formats answered; RFC 6066 §3: an empty
    // server_name when the name was used; RFC 8449 §4: record_size_limit
    // answered
    let mut c = Client12Config::new();
    c.record_size_limit = Some(1000);
    let (_, sh, client) = handshake12(config("server-p256"), c);
    let sh = ServerHello::decode_exact(&sh).unwrap();
    // no session resumption: an empty session_id (RFC 5246 §7.4.1.3)
    assert!(sh.legacy_session_id_echo.is_empty());
    assert_eq!(sh.legacy_version, ProtocolVersion::DTLS1_2);
    assert_eq!(sh.legacy_compression_method, 0);
    let mut ext = client.server_extensions.clone();
    ext.sort_by_key(|e| e.0);
    assert_eq!(
        ext,
        vec![
            ExtensionType::SERVER_NAME,
            ExtensionType::EC_POINT_FORMATS,
            ExtensionType::EXTENDED_MASTER_SECRET,
            ExtensionType::RECORD_SIZE_LIMIT,
            ExtensionType::RENEGOTIATION_INFO,
        ]
    );
    // TLS_EMPTY_RENEGOTIATION_INFO_SCSV instead of the extension: answered
    // the same way (RFC 5746 §3.6)
    let mut c = Client12Config::new();
    c.renegotiation_info = Some(false);
    c.server_name = None;
    c.ec_point_formats = None;
    let (_, _, client) = handshake12(config("server-p256"), c);
    assert_eq!(
        client.server_extensions,
        vec![
            ExtensionType::RENEGOTIATION_INFO,
            ExtensionType::EXTENDED_MASTER_SECRET
        ]
    );
    // neither: no renegotiation_info
    let mut c = Client12Config::new();
    c.renegotiation_info = None;
    c.server_name = None;
    c.ec_point_formats = None;
    let (_, _, client) = handshake12(config("server-p256"), c);
    assert_eq!(
        client.server_extensions,
        vec![ExtensionType::EXTENDED_MASTER_SECRET]
    );
}

#[test]
fn use_srtp_and_unknown_extensions_are_ignored() {
    // use_srtp (RFC 5764 §4.1.1) is not negotiated (docs/DESIGN.md: DTLS-SRTP
    // is not in scope; RFC 5764 §4.1.1: a server that does not answer it
    // leaves the client without SRTP); session_ticket, encrypt_then_mac,
    // heartbeat and GREASE values are ignored too
    let mut c = Client12Config::new();
    c.extra_extensions = vec![
        (14, vec![0, 2, 0, 1, 0]),
        (35, vec![]),
        (22, vec![]),
        (15, vec![1]),
        (0x0a0a, vec![]),
    ];
    let (_, _, client) = handshake12(config("server-p256"), c);
    for t in [14u16, 35, 22, 15, 0x0a0a] {
        assert!(!client.server_extensions.contains(&ExtensionType(t)), "{t}");
    }
    assert!(client.is_connected());
}

#[test]
fn record_size_limit_is_honoured() {
    // RFC 8449 §4: the server's protected records stay within the client's
    // limit ("the limit covers all input to compression and encryption" in
    // TLS 1.2)
    let mut c = Client12Config::new();
    c.record_size_limit = Some(100);
    let mut p = connected12(config("server-p256"), c);
    let now = p.now;
    let mut out = vec![0u8; 2048];
    let err = p.conn().send(now, &[7; 101], &mut out).unwrap_err();
    assert_eq!(err, Error::PayloadTooLarge { max: 100 });
    let n = p.conn().send(now, &[7; 100], &mut out).unwrap();
    p.client.handle_datagram(now, &mut out[..n]);
    assert_eq!(p.client.received.last().unwrap().len(), 100);
}

// ------------------------------------------------------------ after the handshake

#[test]
fn exporters_agree() {
    // RFC 5705 §4: no context and an empty context differ in DTLS 1.2
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let label = b"EXTRACTOR-dtls_srtp";
    for context in [None, Some(&b""[..]), Some(&b"ctx"[..])] {
        let mut a = [0u8; 60];
        let mut b = [0u8; 60];
        p.conn()
            .export_keying_material(&mut a, label, context)
            .unwrap();
        assert!(p.client.export(label, context, &mut b));
        assert_eq!(a, b, "{context:?}");
    }
    let mut none = [0u8; 32];
    let mut empty = [0u8; 32];
    p.conn()
        .export_keying_material(&mut none, label, None)
        .unwrap();
    p.conn()
        .export_keying_material(&mut empty, label, Some(&[]))
        .unwrap();
    assert_ne!(none, empty);
    // RFC 5705 §4: labels of the protocol are refused
    let mut out = [0u8; 8];
    assert!(matches!(
        p.conn()
            .export_keying_material(&mut out, b"master secret", None),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        p.conn().export_keying_material(&mut out, b"", None),
        Err(Error::Config(_))
    ));
}

#[test]
fn key_update_is_not_in_dtls12() {
    // docs/DESIGN.md §5.8: "DTLS 1.2 has no key update"
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let now = p.now;
    assert_eq!(
        p.conn().key_update(now, false),
        Err(Error::Unsupported("DTLS 1.2 has no KeyUpdate"))
    );
    assert_eq!(
        Error::Unsupported("x").disposition(),
        dtls13_handshake::Disposition::Refused
    );
}

#[test]
fn close_notify_both_ways() {
    // RFC 5246 §7.2.1: "The other party MUST respond with a close_notify
    // alert of its own"
    let mut p = connected12(config("server-p256"), Client12Config::new());
    p.client.close();
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(p.events.contains(&Event::PeerClosed));
    assert!(p.conn().is_closed());
    let out = p.server_output();
    assert_eq!(out.len(), 1);
    // the server's close_notify, protected
    let recs: Vec<_> = dtls13_codec::records(&out[0]).collect();
    assert_eq!(recs.len(), 1);
    // and the server closing
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let now = p.now;
    p.conn().close(now);
    for mut d in p.server_output() {
        p.client.handle_datagram(now, &mut d);
    }
    assert_eq!(p.client.state, Client12State::Closed);
    assert_eq!(
        p.client.alerts_received.last().map(|a| a.description),
        Some(AlertDescription::CLOSE_NOTIFY)
    );
    let mut out = vec![0u8; 2048];
    assert_eq!(p.conn().send(now, b"x", &mut out), Err(Error::Closed));
}

#[test]
fn a_replayed_record_is_delivered_once() {
    // RFC 6347 §4.1.2.6: the replay window of epoch 1
    let mut p = connected12(config("server-p256"), Client12Config::new());
    let mut out = vec![0u8; 2048];
    let n = p.client.send(b"once", &mut out).unwrap();
    let d = out[..n].to_vec();
    p.deliver(d.clone());
    p.deliver(d);
    assert_eq!(p.server_received, vec![b"once".to_vec()]);
    assert!(p.conn().stats().records_discarded >= 1);
}

#[test]
fn configuration_checks() {
    use dtls13_handshake::DEFAULT_VERSIONS;
    assert_eq!(
        DEFAULT_VERSIONS,
        &[DtlsVersion::Dtls13, DtlsVersion::Dtls12]
    );
    let c = config("server-p256");
    assert_eq!(c.versions(), DEFAULT_VERSIONS);
    assert!(c.supports(DtlsVersion::Dtls12));
    assert_eq!(
        c.dtls12_cipher_suites().collect::<Vec<_>>(),
        dtls13_handshake::DEFAULT_DTLS12_CIPHER_SUITES
    );
    assert!(matches!(
        server_builder("server-p256").with_versions(&[]).build(),
        Err(Error::Config(_))
    ));
    // a DTLS 1.3 code point is no DTLS 1.2 suite
    assert!(matches!(
        server_builder("server-p256")
            .with_dtls12_cipher_suites(&[CipherSuite::TLS_AES_128_GCM_SHA256])
            .build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        server_builder("server-p256")
            .with_versions(&[DtlsVersion::Dtls12])
            .with_dtls12_cipher_suites(&[])
            .build(),
        Err(Error::Config(_))
    ));
    // DTLS 1.2 alone does not need DTLS 1.3 suites
    let c = server_builder("server-p256")
        .with_versions(&[DtlsVersion::Dtls12, DtlsVersion::Dtls12])
        .with_cipher_suites(&[])
        .build()
        .unwrap();
    assert_eq!(c.versions(), &[DtlsVersion::Dtls12]);
}

#[test]
fn a_fragmented_client_hello_goes_through_the_pending_pool() {
    // docs/DESIGN.md §3.12, "As implemented (M11)": a DTLS 1.2 ClientHello
    // in fragments (RFC 6347 §4.2.3) waits in the acceptor's pool. The
    // streamed path (PoolConfig::streaming, docs/DESIGN.md §7 "As
    // implemented (streaming)") keeps only what a HelloRetryRequest
    // needs, not the fields the HelloVerifyRequest's cookie binds (RFC
    // 6347 §4.2.1), so the first copy is dropped (RetryBuffered) and the
    // client's retransmission is buffered whole and answered
    for streaming in [true, false] {
        let mut pool = dtls13_handshake::PoolConfig::default();
        pool.streaming = streaming;
        let mut c = Client12Config::new();
        c.mtu = 300;
        // padding (RFC 7685): a ClientHello of about 900 bytes
        c.extra_extensions = vec![(21, vec![0; 700])];
        let mut p = Pair::with_client(
            acceptor(config("server-p256"))
                .with_pool_config(pool)
                .unwrap(),
            TestClient12::new(provider(), c),
        );
        p.run();
        if streaming {
            assert_eq!(p.drops, [DropReason::RetryBuffered], "{:?}", p.drops);
            assert!(!p.complete());
            // the client's timer (RFC 6347 §4.2.4.1: 1 s)
            p.advance(Duration::from_secs(1));
            p.run();
        }
        assert!(p.pending >= 2, "{}", p.pending);
        assert!(
            p.complete(),
            "streaming {streaming}: {:?} {:?}",
            p.drops,
            p.events
        );
        assert!(p.client.is_done());
        assert_eq!(p.conn().version(), DtlsVersion::Dtls12);
    }
}
