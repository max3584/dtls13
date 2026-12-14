//! The library's DTLS 1.3 client (`ClientConnection`, M13) against the
//! library's server, in memory: every suite, group and server key type,
//! the HelloRetryRequest paths, server names (DNS and IP) and their
//! checks, ALPN, client certificates, application data, KeyUpdates in both
//! directions, close, and the retransmission cases of OpenSSL issues 34328
//! and 34329 (the drop patterns that stall OpenSSL's client; ours must not
//! stall).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::real_client::*;
use common::*;
use dtls13::cert::pki_types::{CertificateDer, ServerName};
use dtls13::cert::{
    CertError, CertifiedKey, ClientCertVerifier, ServerCertVerifier, WebPkiClientVerifier,
    WebPkiServerVerifier,
};
use dtls13::client::{ClientConfig, ClientConfigBuilder, ClientConnection};
use dtls13::codec::{AlertDescription, CipherSuite, DtlsVersion, NamedGroup, SignatureScheme};
use dtls13::crypto::PrivateKeyDer;
use dtls13::server::{Error, Event, KeyUpdateDirection, ServerConfig};

type RealPair = Pair<RealClient>;

fn srv_send(p: &mut RealPair, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let now = p.now;
    p.conn.as_mut().unwrap().send(now, data, out)
}

fn srv_key_update(p: &mut RealPair, request: bool) -> Result<(), Error> {
    let now = p.now;
    p.conn.as_mut().unwrap().key_update(now, request)
}

fn pair(server: Arc<ServerConfig>, client: Arc<ClientConfig>, name: &str) -> RealPair {
    let now = Instant::now();
    let c = RealClient::new(client, name, now);
    let mut p = Pair::with_client(acceptor(server), c);
    p.now = now;
    p
}

fn connect(server: Arc<ServerConfig>, client: Arc<ClientConfig>, name: &str) -> RealPair {
    let mut p = pair(server, client, name);
    p.run();
    assert!(p.client.complete(), "{}", p.client.describe());
    assert!(p.complete(), "server events {:?}", p.events);
    p
}

fn client_key(name: &str, intermediates: &[&str]) -> Arc<CertifiedKey> {
    let mut chain = vec![cert(name)];
    chain.extend(intermediates.iter().map(|i| cert(i)));
    let key = fixture(&format!("{name}.key.der"));
    Arc::new(CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider()).unwrap())
}

fn client_verifier(mandatory: bool) -> Arc<dyn ClientCertVerifier> {
    let roots = ["root-p256", "root-p384", "root-ed25519"]
        .iter()
        .map(|r| cert(r))
        .collect();
    let b = WebPkiClientVerifier::builder(roots, provider());
    let b = if mandatory {
        b
    } else {
        b.allow_unauthenticated()
    };
    Arc::new(b.build().unwrap())
}

fn verifier_for(roots: &[&str]) -> Arc<dyn ServerCertVerifier> {
    Arc::new(
        WebPkiServerVerifier::builder(roots.iter().map(|r| cert(r)).collect(), provider())
            .build()
            .unwrap(),
    )
}

/// Moves time forward in steps until neither side has anything to do
/// before `limit`.
fn settle(p: &mut RealPair, limit: Duration) {
    let end = p.now + limit;
    while p.now < end {
        p.run();
        let next = [
            p.client.poll_timeout(),
            p.conn.as_ref().and_then(|c| c.poll_timeout()),
        ]
        .into_iter()
        .flatten()
        .min();
        match next {
            Some(t) if t <= end => {
                let step = t
                    .saturating_duration_since(p.now)
                    .max(Duration::from_millis(1));
                p.advance(step);
            }
            _ => break,
        }
    }
    p.run();
}

#[test]
fn defaults_negotiate_the_hybrid_group() {
    let p = connect(hybrid_server(), real_config(), "localhost");
    let n = p.client.conn.negotiated().unwrap();
    assert_eq!(n.version, DtlsVersion::Dtls13);
    assert_eq!(n.group, NamedGroup::X25519_MLKEM768);
    assert_eq!(n.cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
    assert_eq!(n.signature_scheme, SignatureScheme::ECDSA_SECP256R1_SHA256);
    assert_eq!(p.conn.as_ref().unwrap().negotiated().group, n.group);
    // the cookie HelloRetryRequest of the default server, and the
    // fragmented hybrid ClientHello (1.4 KB at the default MTU of 1200)
    assert_eq!(p.client.conn.stats().hello_retry_requests, 1);
    assert_eq!(p.conn.as_ref().unwrap().server_name(), Some("localhost"));
    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls13);
    let chain = p.client.conn.peer_certificates().unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0], cert("server-p256"));
    assert!(!p.client.conn.is_handshaking());
}

#[test]
fn every_suite_group_and_key() {
    let suites = [
        CipherSuite::TLS_AES_128_GCM_SHA256,
        CipherSuite::TLS_AES_256_GCM_SHA384,
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
    ];
    let groups = [
        NamedGroup::X25519_MLKEM768,
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ];
    let keys = [
        ("server-p256", SignatureScheme::ECDSA_SECP256R1_SHA256),
        ("server-p384", SignatureScheme::ECDSA_SECP384R1_SHA384),
        ("server-ed25519", SignatureScheme::ED25519),
    ];
    for suite in suites {
        for group in groups {
            for (key, scheme) in keys {
                let server = Arc::new(full_server(key).build().unwrap());
                let client = Arc::new(
                    real_builder()
                        .with_cipher_suites(&[suite])
                        .with_groups(&[group])
                        .build()
                        .unwrap(),
                );
                let mut p = connect(server, client, "server.test");
                let n = p.client.conn.negotiated().unwrap();
                assert_eq!(
                    (n.cipher_suite, n.group, n.signature_scheme),
                    (suite, group, scheme),
                    "{suite:?} {group:?} {key}"
                );
                // echo both ways
                let mut out = vec![0u8; 2048];
                let len = p.client.conn.send(p.now, b"ping", &mut out).unwrap();
                p.deliver(out[..len].to_vec());
                assert_eq!(p.server_received, vec![b"ping".to_vec()]);
                let len = srv_send(&mut p, b"pong", &mut out).unwrap();
                p.client.handle_datagram(p.now, &mut out[..len]);
                assert_eq!(p.client.received, vec![b"pong".to_vec()]);
            }
        }
    }
}

#[test]
fn hello_retry_request_asks_for_the_hybrid_share() {
    // a classical share only, the hybrid group listed first: the server's
    // cookie HelloRetryRequest asks for the hybrid share (§7.3)
    let client = Arc::new(
        real_builder()
            .with_key_shares(&[NamedGroup::X25519])
            .build()
            .unwrap(),
    );
    let p = connect(hybrid_server(), client, "localhost");
    assert_eq!(
        p.client.conn.negotiated().unwrap().group,
        NamedGroup::X25519_MLKEM768
    );
    assert_eq!(p.client.conn.stats().hello_retry_requests, 1);
}

#[test]
fn hello_retry_request_from_hybrid_to_classical() {
    let server = Arc::new(
        full_server("server-p256")
            .with_groups(&[NamedGroup::SECP256R1])
            .build()
            .unwrap(),
    );
    let client = Arc::new(
        real_builder()
            .with_key_shares(&[NamedGroup::X25519_MLKEM768])
            .build()
            .unwrap(),
    );
    let p = connect(server, client, "localhost");
    assert_eq!(
        p.client.conn.negotiated().unwrap().group,
        NamedGroup::SECP256R1
    );
}

#[test]
fn no_key_share_at_all() {
    let client = Arc::new(real_builder().with_key_shares(&[]).build().unwrap());
    let p = connect(hybrid_server(), client, "localhost");
    assert_eq!(
        p.client.conn.negotiated().unwrap().group,
        NamedGroup::X25519_MLKEM768
    );
}

#[test]
fn without_a_cookie_exchange() {
    // CookiePolicy::WhenNeeded with the default hello (hybrid and X25519
    // shares, 1.4 KB) and a server that takes the X25519 share: its flight
    // fits twice in three times the hello, so the server answers
    // ClientHello1 at once (no HelloRetryRequest, docs/DESIGN.md §3.13)
    let config = Arc::new(
        full_server("server-ed25519")
            .with_groups(&[NamedGroup::X25519])
            .with_mtu(1472)
            .build()
            .unwrap(),
    );
    let acceptor = dtls13::server::Acceptor::with_config(
        config,
        dtls13::server::CookiePolicy::WhenNeeded(cookie_keys()),
    )
    .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let client = Arc::new(real_builder().with_mtu(1472).build().unwrap());
    let now = Instant::now();
    let mut p = Pair::with_client(acceptor, RealClient::new(client, "localhost", now));
    p.now = now;
    p.run();
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(p.client.conn.stats().hello_retry_requests, 0);
}

#[test]
fn server_names() {
    // an IP address: no server_name sent, matched against the IP names
    let server = Arc::new(full_server("names-ip").build().unwrap());
    let now = Instant::now();
    let c = RealClient::for_name(
        real_config(),
        ServerName::from("127.0.0.1".parse::<std::net::IpAddr>().unwrap()),
        now,
    );
    let mut p = Pair::with_client(acceptor(server.clone()), c);
    p.now = now;
    p.run();
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(p.conn.as_ref().unwrap().server_name(), None);
    // the same certificate for its DNS name, and a trailing dot (not sent)
    let p = connect(server.clone(), real_config(), "ip.test");
    assert_eq!(p.conn.as_ref().unwrap().server_name(), Some("ip.test"));
    let p = connect(server, real_config(), "IP.test.");
    assert_eq!(p.conn.as_ref().unwrap().server_name(), Some("ip.test"));
}

/// The client refuses the server's certificate: it sends the verifier's
/// alert, protected, and the server sees it.
fn refused(server: Arc<ServerConfig>, client: Arc<ClientConfig>, name: &str) -> (Error, RealPair) {
    let mut p = pair(server, client, name);
    p.run();
    let e = p
        .client
        .failure()
        .cloned()
        .expect("the client did not fail");
    assert!(!p.client.complete());
    (e, p)
}

#[test]
fn wrong_names_and_unknown_issuers_are_refused() {
    let (e, p) = refused(hybrid_server(), real_config(), "other.test");
    assert_eq!(e, Error::Certificate(CertError::NotValidForName));
    assert_eq!(e.alert(), Some(AlertDescription::BAD_CERTIFICATE));
    assert_eq!(
        p.failed(),
        Some(&Error::AlertReceived(AlertDescription::BAD_CERTIFICATE))
    );
    // an IP address the certificate does not name
    let mut p = Pair::with_client(
        acceptor(hybrid_server()),
        RealClient::for_name(
            real_config(),
            ServerName::from("127.0.0.1".parse::<std::net::IpAddr>().unwrap()),
            Instant::now(),
        ),
    );
    p.run();
    assert_eq!(
        p.client.failure(),
        Some(&Error::Certificate(CertError::NotValidForName))
    );
    // a root the client does not trust
    let client = Arc::new(
        ClientConfig::builder()
            .with_server_cert_verifier(verifier_for(&["names-root"]))
            .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
            .build()
            .unwrap(),
    );
    let (e, p) = refused(hybrid_server(), client, "localhost");
    assert_eq!(e, Error::Certificate(CertError::UnknownIssuer));
    assert_eq!(
        p.failed(),
        Some(&Error::AlertReceived(AlertDescription::UNKNOWN_CA))
    );
    // a certificate that is not valid at the client's time
    let client = Arc::new(
        real_builder()
            .with_time_provider(Arc::new(FixedTime(Duration::from_secs(1_700_000_000))))
            .build()
            .unwrap(),
    );
    let (e, _) = refused(hybrid_server(), client, "localhost");
    assert_eq!(e, Error::Certificate(CertError::NotValidYet));
    // a client certificate as the server's (id-kp-clientAuth only)
    let server = Arc::new(full_server("names-client-only").build().unwrap());
    let (e, _) = refused(server, real_config(), "localhost");
    assert_eq!(e, Error::Certificate(CertError::InvalidPurpose));
}

#[test]
fn the_danger_verifier_accepts_any_name() {
    let client = Arc::new(
        ClientConfig::builder()
            .with_server_cert_verifier(Arc::new(dtls13::cert::danger::AcceptAnyServerCert::new(
                provider(),
            )))
            .build()
            .unwrap(),
    );
    let p = connect(hybrid_server(), client, "anything.test");
    assert_eq!(
        p.client.conn.peer_certificates().unwrap()[0],
        cert("server-p256")
    );
}

#[test]
fn alpn() {
    let server = Arc::new(
        full_server("server-p256")
            .with_alpn_protocols(vec![b"b".to_vec(), b"a".to_vec()])
            .build()
            .unwrap(),
    );
    let client = Arc::new(
        real_builder()
            .with_alpn_protocols(vec![b"a".to_vec(), b"b".to_vec()])
            .build()
            .unwrap(),
    );
    let p = connect(server.clone(), client, "localhost");
    // the server's preference
    assert_eq!(p.client.conn.alpn(), Some(&b"b"[..]));
    assert_eq!(p.conn.as_ref().unwrap().alpn(), Some(&b"b"[..]));
    // a client without ALPN: none
    let p = connect(server, real_config(), "localhost");
    assert_eq!(p.client.conn.alpn(), None);
}

#[test]
fn client_certificates() {
    for (key, inter) in [
        ("client-p256", &[][..]),
        ("client-p384", &["inter-p384"][..]),
        ("client-ed25519", &[][..]),
    ] {
        let server = Arc::new(
            full_server("server-p256")
                .with_client_cert_verifier(client_verifier(true))
                .build()
                .unwrap(),
        );
        let client = Arc::new(
            real_builder()
                .with_client_cert(client_key(key, inter))
                .build()
                .unwrap(),
        );
        let p = connect(server, client, "localhost");
        let chain = p.conn.as_ref().unwrap().peer_certificates().unwrap();
        assert_eq!(chain[0], cert(key), "{key}");
    }
}

#[test]
fn client_without_a_certificate() {
    // optional: the client answers with an empty Certificate
    let server = Arc::new(
        full_server("server-p256")
            .with_client_cert_verifier(client_verifier(false))
            .build()
            .unwrap(),
    );
    let p = connect(server, real_config(), "localhost");
    assert_eq!(p.conn.as_ref().unwrap().peer_certificates(), None);
    // mandatory: the server refuses with certificate_required, protected,
    // which the client reports
    let server = Arc::new(
        full_server("server-p256")
            .with_client_cert_verifier(client_verifier(true))
            .build()
            .unwrap(),
    );
    let mut p = pair(server, real_config(), "localhost");
    p.run();
    // the client completed its side; the server's alert ends it
    assert_eq!(
        p.client.failure(),
        Some(&Error::AlertReceived(
            AlertDescription::CERTIFICATE_REQUIRED
        ))
    );
    assert_eq!(
        p.failed(),
        Some(&Error::Certificate(CertError::CertificateRequired))
    );
}

#[test]
fn a_client_key_the_server_does_not_accept_is_not_sent() {
    // the server's verifier takes ECDSA P-256 only: an Ed25519 client key
    // is not sent, the client answers with an empty Certificate
    #[derive(Debug)]
    struct P256Only(Arc<dyn ClientCertVerifier>);
    impl ClientCertVerifier for P256Only {
        fn client_auth_mandatory(&self) -> bool {
            false
        }
        fn root_hint_subjects(&self) -> &[dtls13::cert::DistinguishedNameBuf] {
            &[]
        }
        fn verify_client_cert(
            &self,
            e: &CertificateDer<'_>,
            i: &[CertificateDer<'_>],
            now: dtls13::cert::pki_types::UnixTime,
        ) -> Result<dtls13::cert::ClientCertVerified, CertError> {
            self.0.verify_client_cert(e, i, now)
        }
        fn verify_signature(
            &self,
            v: DtlsVersion,
            m: &[u8],
            e: &CertificateDer<'_>,
            s: SignatureScheme,
            sig: &[u8],
        ) -> Result<(), CertError> {
            self.0.verify_signature(v, m, e, s, sig)
        }
        fn supported_schemes(&self) -> &[SignatureScheme] {
            &[SignatureScheme::ECDSA_SECP256R1_SHA256]
        }
    }
    let server = Arc::new(
        full_server("server-p256")
            .with_client_cert_verifier(Arc::new(P256Only(client_verifier(false))))
            .build()
            .unwrap(),
    );
    let client = Arc::new(
        real_builder()
            .with_client_cert(client_key("client-ed25519", &[]))
            .build()
            .unwrap(),
    );
    let p = connect(server, client, "localhost");
    assert_eq!(p.conn.as_ref().unwrap().peer_certificates(), None);
}

#[test]
fn application_data_and_the_exporter() {
    let mut p = connect(hybrid_server(), real_config(), "localhost");
    let mut out = vec![0u8; dtls13::server::MAX_RECORD_LEN];
    // records far longer than the MTU, up to 2^14 - 1 bytes (the server
    // announced no record_size_limit)
    for len in [0usize, 1, 1500, 16383] {
        let data = vec![len as u8; len];
        let n = p.client.conn.send(p.now, &data, &mut out).unwrap();
        p.deliver(out[..n].to_vec());
        let n = srv_send(&mut p, &data, &mut out).unwrap();
        p.client.handle_datagram(p.now, &mut out[..n]);
    }
    assert_eq!(p.server_received.len(), 4);
    assert_eq!(p.client.received.len(), 4);
    assert_eq!(p.client.received[3].len(), 16383);
    assert_eq!(
        p.client.conn.send(p.now, &[0; 16384], &mut out),
        Err(Error::PayloadTooLarge { max: 16383 })
    );
    assert_eq!(
        p.client.conn.send(p.now, &[0; 100], &mut [0u8; 50]),
        Err(Error::BufferTooSmall { needed: 100 + 22 })
    );
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    p.client
        .conn
        .export_keying_material(&mut a, b"EXPERIMENTAL test", Some(b"ctx"))
        .unwrap();
    p.conn()
        .export_keying_material(&mut b, b"EXPERIMENTAL test", Some(b"ctx"))
        .unwrap();
    assert_eq!(a, b);
    assert!(
        p.client.conn.memory_usage() < 8 * 1024,
        "{}",
        p.client.conn.memory_usage()
    );
}

#[test]
fn record_size_limit() {
    // the client announces 2^14 + 1: the server answers with its own and
    // full records go both ways
    let client = Arc::new(
        real_builder()
            .with_record_size_limit(Some(u16::MAX))
            .build()
            .unwrap(),
    );
    let mut p = connect(hybrid_server(), client, "localhost");
    let mut out = vec![0u8; dtls13::server::MAX_RECORD_LEN];
    let n = p.client.conn.send(p.now, &[7; 16384], &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    let n = srv_send(&mut p, &[8; 16384], &mut out).unwrap();
    p.client.handle_datagram(p.now, &mut out[..n]);
    assert_eq!(p.server_received[0].len(), 16384);
    assert_eq!(p.client.received[0].len(), 16384);
    // a small limit of the server bounds what the client sends
    let server = Arc::new(
        full_server("server-p256")
            .with_record_size_limit(256)
            .build()
            .unwrap(),
    );
    let client = Arc::new(
        real_builder()
            .with_record_size_limit(Some(1024))
            .build()
            .unwrap(),
    );
    let mut p = connect(server, client, "localhost");
    assert_eq!(
        p.client.conn.send(p.now, &[0; 256], &mut out),
        Err(Error::PayloadTooLarge { max: 255 })
    );
}

#[test]
fn small_mtus() {
    let server = Arc::new(full_server("server-p384").with_mtu(200).build().unwrap());
    let client = Arc::new(real_builder().with_mtu(200).build().unwrap());
    let mut p = pair(server, client, "localhost");
    let mut biggest = 0;
    for _ in 0..50 {
        let c = p.client_output();
        biggest = c.iter().map(Vec::len).max().unwrap_or(0).max(biggest);
        let ce = c.is_empty();
        for d in c {
            p.deliver(d);
        }
        let s = p.server_output();
        let se = s.is_empty();
        for mut d in s {
            p.client.handle_datagram(p.now, &mut d);
        }
        if ce && se {
            break;
        }
    }
    assert!(p.client.complete(), "{}", p.client.describe());
    assert!(biggest <= 200, "{biggest}");
}

#[test]
fn key_updates_both_ways() {
    let mut p = connect(hybrid_server(), real_config(), "localhost");
    // the client's final flight is not acknowledged before the run's ACK;
    // run() delivered it, so updates may start
    for round in 0..6u64 {
        if round % 2 == 0 {
            p.client.conn.key_update(p.now, round % 4 == 0).unwrap();
        } else {
            srv_key_update(&mut p, round % 3 == 0).unwrap();
        }
        settle(&mut p, Duration::from_secs(3));
        let mut out = vec![0u8; 2048];
        let n = p.client.conn.send(p.now, b"c", &mut out).unwrap();
        p.deliver(out[..n].to_vec());
        let n = srv_send(&mut p, b"s", &mut out).unwrap();
        p.client.handle_datagram(p.now, &mut out[..n]);
    }
    assert_eq!(p.server_received.len(), 6);
    assert_eq!(p.client.received.len(), 6);
    let sending = p
        .client
        .events
        .iter()
        .filter(|e| {
            matches!(
                e,
                Event::KeyUpdated {
                    direction: KeyUpdateDirection::Sending,
                    ..
                }
            )
        })
        .count();
    let receiving = p
        .client
        .events
        .iter()
        .filter(|e| {
            matches!(
                e,
                Event::KeyUpdated {
                    direction: KeyUpdateDirection::Receiving,
                    ..
                }
            )
        })
        .count();
    // three of the client's own, one answer to the server's request; three
    // of the server's and two answers to the client's requests
    assert!(sending >= 4, "{:?}", p.client.events);
    assert!(receiving >= 4, "{:?}", p.client.events);
    assert!(p.client.failure().is_none() && p.failed().is_none());
}

#[test]
fn key_update_waits_for_the_final_flight() {
    let mut p = pair(hybrid_server(), real_config(), "localhost");
    // up to the client's final flight, which is not delivered
    for _ in 0..4 {
        for d in p.client_output() {
            p.deliver(d);
        }
        for mut d in p.server_output() {
            p.client.handle_datagram(p.now, &mut d);
        }
        if p.client.complete() {
            break;
        }
    }
    assert!(p.client.complete());
    assert_eq!(
        p.client.conn.key_update(p.now, false),
        Err(Error::KeyUpdateInProgress)
    );
    // application data may go already (RFC 8446 §4.4.4)
    let mut out = vec![0u8; 2048];
    assert!(p.client.conn.send(p.now, b"early", &mut out).is_ok());
    p.run();
    p.client.conn.key_update(p.now, false).unwrap();
}

#[test]
fn close_both_ways() {
    let mut p = connect(hybrid_server(), real_config(), "localhost");
    p.client.conn.close(p.now);
    p.run();
    assert!(p.events.contains(&Event::PeerClosed));
    assert!(p.client.conn.is_closed());
    let mut out = vec![0u8; 64];
    assert_eq!(
        p.client.conn.send(p.now, b"x", &mut out),
        Err(Error::Closed)
    );

    let mut p = connect(hybrid_server(), real_config(), "localhost");
    {
        let n = p.now;
        p.conn().close(n)
    };
    p.run();
    assert!(p.client.events.contains(&Event::PeerClosed));
    assert!(p.client.conn.is_closed());
}

#[test]
fn calls_before_the_handshake() {
    let mut c = ClientConnection::new(real_config(), dns("localhost"), Instant::now()).unwrap();
    let mut out = vec![0u8; 64];
    assert_eq!(
        c.send(Instant::now(), b"x", &mut out),
        Err(Error::NotEstablished)
    );
    assert_eq!(
        c.key_update(Instant::now(), false),
        Err(Error::NotEstablished)
    );
    assert_eq!(
        c.export_keying_material(&mut [0; 8], b"x", None),
        Err(Error::NotEstablished)
    );
    assert!(c.is_handshaking());
    assert!(c.negotiated().is_none());
    assert!(c.peer_certificates().is_none());
}

#[test]
fn a_silent_server_times_out() {
    let client = Arc::new(
        real_builder()
            .with_handshake_timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
    );
    let start = Instant::now();
    let mut c = RealClient::new(client, "localhost", start);
    let mut out = vec![0u8; 2048];
    let mut sent = 0;
    let mut now = start;
    while !c.is_failed() {
        while c.poll_transmit(now, &mut out).is_some() {
            sent += 1;
        }
        let t = c.poll_timeout().expect("a timer while handshaking");
        now = t;
        c.handle_timeout(now);
    }
    assert_eq!(c.failure(), Some(&Error::HandshakeTimeout));
    assert_eq!(now - start, Duration::from_secs(10));
    // ClientHello1 (two datagrams) and its retransmissions at 1, 3 and 7 s
    assert_eq!(sent, 8);
    assert!(c.poll_timeout().is_none());
}

#[test]
fn an_unprotected_alert_is_reported_only_at_the_deadline() {
    let client = Arc::new(
        real_builder()
            .with_handshake_timeout(Duration::from_secs(5))
            .build()
            .unwrap(),
    );
    let start = Instant::now();
    let mut c = RealClient::new(client, "localhost", start);
    let mut out = vec![0u8; 2048];
    while c.poll_transmit(start, &mut out).is_some() {}
    // a handshake_failure, unprotected: anyone could have sent it
    let mut alert = vec![0u8; 64];
    let n = common::client::plaintext(dtls13::codec::ContentType::ALERT, 0, &[2, 40], &mut alert);
    c.handle_datagram(start, &mut alert[..n]);
    assert!(!c.is_failed());
    assert_eq!(
        c.conn.unprotected_alert(),
        Some(AlertDescription::HANDSHAKE_FAILURE)
    );
    assert_eq!(c.conn.stats().unprotected_ignored, 1);
    let mut now = start;
    while !c.is_failed() {
        while c.poll_transmit(now, &mut out).is_some() {}
        now = c.poll_timeout().unwrap();
        c.handle_timeout(now);
    }
    assert_eq!(
        c.failure(),
        Some(&Error::AlertReceived(AlertDescription::HANDSHAKE_FAILURE))
    );
    // nothing was sent in reply
    assert_eq!(c.poll_transmit(now, &mut out), None);
}

/// OpenSSL issue 34329's drop pattern, our side: the server's datagram
/// with the ServerHello is lost but a later one of its flight arrives; the
/// client completes from the retransmission, and its final flight is
/// acknowledged whether the ACK names the first or the retransmitted
/// transmission. Then data flows, with no ticket from the server (where
/// OpenSSL's blocking client, completing on the ACK inside `SSL_read()`,
/// waits for application data instead; docs/DESIGN.md §9.5).
#[test]
fn lost_server_hello_datagram() {
    let server = Arc::new(
        full_server("server-p384")
            .with_mtu(600)
            .with_empty_session_ticket(false)
            .build()
            .unwrap(),
    );
    let client = Arc::new(
        real_builder()
            .with_groups(&[NamedGroup::X25519])
            .build()
            .unwrap(),
    );
    let mut p = pair(server, client, "localhost");
    // ClientHello1, HelloRetryRequest, ClientHello2
    for d in p.client_output() {
        p.deliver(d);
    }
    for mut d in p.server_output() {
        p.client.handle_datagram(p.now, &mut d);
    }
    for d in p.client_output() {
        p.deliver(d);
    }
    let flight = p.server_output();
    assert!(flight.len() >= 2, "{}", flight.len());
    // the first datagram (with the ServerHello) is lost
    for mut d in flight.into_iter().skip(1) {
        p.client.handle_datagram(p.now, &mut d);
    }
    assert!(!p.client.complete());
    // the client resends ClientHello2 on its timer; the server resends
    settle(&mut p, Duration::from_secs(5));
    assert!(p.client.complete(), "{}", p.client.describe());
    let mut out = vec![0u8; 2048];
    let n = p.client.conn.send(p.now, b"line", &mut out).unwrap();
    p.deliver(out[..n].to_vec());
    assert_eq!(p.server_received, vec![b"line".to_vec()]);
    settle(&mut p, Duration::from_secs(20));
    // nothing more is retransmitted: the final flight was acknowledged
    let after = p.client.conn.stats().retransmissions;
    settle(&mut p, Duration::from_secs(60));
    assert_eq!(p.client.conn.stats().retransmissions, after);
    assert!(p.client.failure().is_none());
}

/// The server's ACK of the final flight is lost: the client retransmits
/// its Finished, the server acknowledges again, and the client stops.
#[test]
fn lost_final_ack() {
    let server = Arc::new(
        full_server("server-p256")
            .with_empty_session_ticket(false)
            .build()
            .unwrap(),
    );
    let mut p = pair(server, real_config(), "localhost");
    loop {
        for d in p.client_output() {
            p.deliver(d);
        }
        let out = p.server_output();
        if p.complete() {
            // the server's ACK of the final flight: lost
            break;
        }
        for mut d in out {
            p.client.handle_datagram(p.now, &mut d);
        }
    }
    assert!(p.client.complete());
    let before = p.client.conn.stats().retransmissions;
    settle(&mut p, Duration::from_secs(10));
    let after = p.client.conn.stats().retransmissions;
    assert!(after > before);
    settle(&mut p, Duration::from_secs(60));
    assert_eq!(p.client.conn.stats().retransmissions, after);
    assert!(p.client.failure().is_none());
}

/// OpenSSL issue 34328, our side: the client's ACK of the server's
/// KeyUpdate (update_requested) is lost; the server retransmits it, the
/// client acknowledges again and updates its own keys, and application
/// data keeps flowing from the client.
#[test]
fn lost_ack_of_the_servers_key_update() {
    let mut p = connect(hybrid_server(), real_config(), "localhost");
    settle(&mut p, Duration::from_secs(2));
    srv_key_update(&mut p, true).unwrap();
    for mut d in p.server_output() {
        p.client.handle_datagram(p.now, &mut d);
    }
    // the client's ACK (and its own KeyUpdate) are lost
    let lost = p.client_output();
    assert!(!lost.is_empty());
    settle(&mut p, Duration::from_secs(10));
    let mut out = vec![0u8; 2048];
    for i in 0..3u8 {
        let n = p.client.conn.send(p.now, &[i], &mut out).unwrap();
        p.deliver(out[..n].to_vec());
    }
    assert_eq!(p.server_received.len(), 3);
    assert!(p.client.events.iter().any(|e| matches!(
        e,
        Event::KeyUpdated {
            direction: KeyUpdateDirection::Sending,
            ..
        }
    )));
    assert!(p.events.iter().any(|e| matches!(
        e,
        Event::KeyUpdated {
            direction: KeyUpdateDirection::Receiving,
            ..
        }
    )));
}

#[test]
fn configuration_errors() {
    let e = ClientConfig::builder().build().unwrap_err();
    assert_eq!(e, Error::Config("no server certificate verifier"));
    let b = || real_builder();
    assert!(matches!(
        b().with_cipher_suites(&[]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_cipher_suites(&[CipherSuite(0x1304)]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_groups(&[]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_groups(&[NamedGroup::X25519])
            .with_key_shares(&[NamedGroup::SECP256R1])
            .build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(b().with_mtu(10).build(), Err(Error::Config(_))));
    assert!(matches!(
        b().with_record_size_limit(Some(63)).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_alpn_protocols(vec![Vec::new()]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_handshake_timeout(Duration::ZERO).build(),
        Err(Error::Config(_))
    ));
    // the derived key shares: the first group, and the first classical one
    // after a hybrid group
    let c = b().build().unwrap();
    assert_eq!(
        c.key_share_groups().collect::<Vec<_>>(),
        vec![NamedGroup::X25519_MLKEM768, NamedGroup::X25519]
    );
    let c = b()
        .with_groups(&[NamedGroup::SECP384R1, NamedGroup::X25519])
        .build()
        .unwrap();
    assert_eq!(
        c.key_share_groups().collect::<Vec<_>>(),
        vec![NamedGroup::SECP384R1]
    );
    assert!(format!("{c:?}").contains("ClientConfig"));
}

#[allow(dead_code)]
fn _builder_is_reexported(_: ClientConfigBuilder) {}
