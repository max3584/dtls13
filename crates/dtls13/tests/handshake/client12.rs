//! The library's client (`ClientConnection`, M13) as a DTLS 1.2 client
//! against the library's DTLS 1.2 server, in memory: every suite, group and
//! server key type, the HelloVerifyRequest, the version choice and the
//! downgrade sentinel (RFC 8446 §4.1.3), the ServerHello rules (extended
//! master secret required, renegotiation_info, ALPN, extensions not
//! offered), forged and tampered copies of the server's unprotected flight
//! (refused, the server's own copy still taken), certificate checks,
//! client certificates, losses, application data, exporter and close.
#![cfg(feature = "dtls12")]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::real_client::*;
use common::*;
use dtls13::cert::pki_types::CertificateDer;
use dtls13::cert::{CertifiedKey, ClientCertVerifier, WebPkiClientVerifier};
use dtls13::client::{ClientConfig, ClientConfigBuilder};
use dtls13::codec::{
    AlertDescription, CipherSuite, ContentType, Decode, DtlsVersion, Encode, Extension,
    ExtensionType, Extensions, HandshakeType, NamedGroup, ProtocolVersion, ServerHello,
    SignatureScheme,
};
use dtls13::crypto::PrivateKeyDer;
use dtls13::server::{Error, Event, ServerConfig};

type RealPair = Pair<RealClient>;

const SENTINEL: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];

const SUITES12: [CipherSuite; 3] = [
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
];

fn server12_builder(key: &str) -> dtls13::server::ServerConfigBuilder {
    full_server(key).with_versions(&[DtlsVersion::Dtls12])
}

fn server12(key: &str) -> Arc<ServerConfig> {
    Arc::new(server12_builder(key).build().unwrap())
}

/// A client that offers DTLS 1.2 only.
fn builder12() -> ClientConfigBuilder {
    real_builder().with_versions(&[DtlsVersion::Dtls12])
}

/// [`builder12`] with the randomness of `seed`
/// ([`common::interop::DeterministicProvider::seeded`]).
fn seeded_builder12(seed: u64) -> ClientConfigBuilder {
    let provider = common::interop::DeterministicProvider::seeded(seed);
    let roots = ["root-p256", "root-p384", "root-ed25519", "names-root"]
        .iter()
        .map(|r| cert(r))
        .collect();
    let verifier = dtls13::cert::WebPkiServerVerifier::builder(roots, provider.clone())
        .build()
        .unwrap();
    ClientConfig::builder_with_provider(provider)
        .with_server_cert_verifier(Arc::new(verifier))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
        .with_groups(&[
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
            NamedGroup::SECP384R1,
        ])
        .with_versions(&[DtlsVersion::Dtls12])
}

fn config12() -> Arc<ClientConfig> {
    Arc::new(builder12().build().unwrap())
}

fn pair(server: Arc<ServerConfig>, client: Arc<ClientConfig>, name: &str) -> RealPair {
    let now = Instant::now();
    let c = RealClient::new(client, name, now);
    let mut p = Pair::with_client(acceptor(server), c);
    p.now = now;
    p
}

/// Runs the pair, firing the timers, until the client is done (complete
/// or closed) or `limit` passed.
fn drive_for(p: &mut RealPair, limit: Duration) {
    let end = p.now + limit;
    while p.now < end {
        p.run();
        if p.client.complete() || p.client.conn.is_closed() {
            p.run();
            return;
        }
        p.advance(Duration::from_millis(250));
    }
}

fn drive(p: &mut RealPair) {
    drive_for(p, Duration::from_secs(40));
}

fn connect(server: Arc<ServerConfig>, client: Arc<ClientConfig>, name: &str) -> RealPair {
    let mut p = pair(server, client, name);
    drive(&mut p);
    assert!(p.client.complete(), "{}", p.client.describe());
    assert!(p.complete(), "server events {:?}", p.events);
    p
}

fn srv_send(p: &mut RealPair, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let now = p.now;
    p.conn.as_mut().unwrap().send(now, data, out)
}

/// Echoes one record each way.
fn echo(p: &mut RealPair) {
    let mut out = vec![0u8; 2048];
    let len = p.client.conn.send(p.now, b"ping", &mut out).unwrap();
    p.deliver(out[..len].to_vec());
    assert_eq!(p.server_received.last().unwrap(), b"ping");
    let len = srv_send(p, b"pong", &mut out).unwrap();
    p.client.handle_datagram(p.now, &mut out[..len]);
    assert_eq!(p.client.received.last().unwrap(), b"pong");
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

// ------------------------------------------------------------ tampering

/// Rewrites the whole handshake messages in the unprotected records of
/// datagram `d` with `f` (type, body), fixing the lengths. Pieces of
/// messages are left as they are.
fn map_handshake(d: &[u8], mut f: impl FnMut(HandshakeType, &mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::with_capacity(d.len());
    let mut pos = 0;
    while pos + 13 <= d.len() {
        let len = usize::from(u16::from_be_bytes([d[pos + 11], d[pos + 12]]));
        let end = (pos + 13 + len).min(d.len());
        let header = &d[pos..pos + 11];
        let body = &d[pos + 13..end];
        let epoch = u16::from_be_bytes([d[pos + 3], d[pos + 4]]);
        let first = d[pos];
        let mut new_body = body.to_vec();
        if first == ContentType::HANDSHAKE.0 && epoch == 0 {
            new_body.clear();
            let mut hp = 0;
            while hp + 12 <= body.len() {
                let ty = HandshakeType(body[hp]);
                let length = u32::from_be_bytes([0, body[hp + 1], body[hp + 2], body[hp + 3]]);
                let seq = [body[hp + 4], body[hp + 5]];
                let off = u32::from_be_bytes([0, body[hp + 6], body[hp + 7], body[hp + 8]]);
                let flen = u32::from_be_bytes([0, body[hp + 9], body[hp + 10], body[hp + 11]]);
                let fend = (hp + 12 + flen as usize).min(body.len());
                let mut frag = body[hp + 12..fend].to_vec();
                if off == 0 && flen == length {
                    f(ty, &mut frag);
                }
                let (l, o, fl) = if off == 0 && flen == length {
                    (frag.len() as u32, 0, frag.len() as u32)
                } else {
                    (length, off, flen)
                };
                new_body.push(ty.0);
                new_body.extend_from_slice(&l.to_be_bytes()[1..]);
                new_body.extend_from_slice(&seq);
                new_body.extend_from_slice(&o.to_be_bytes()[1..]);
                new_body.extend_from_slice(&fl.to_be_bytes()[1..]);
                new_body.extend_from_slice(&frag);
                hp = fend;
            }
        }
        out.extend_from_slice(header);
        out.extend_from_slice(&(new_body.len() as u16).to_be_bytes());
        out.extend_from_slice(&new_body);
        pos = end;
    }
    out
}

/// Re-encodes a ServerHello with `f` applied to its fields and extensions.
fn rewrite_sh(body: &mut Vec<u8>, f: impl FnOnce(&mut ServerHello<'_>, &mut Vec<Extension<'_>>)) {
    let old = body.clone();
    let mut sh = ServerHello::decode_exact(&old).unwrap();
    let mut ext: Vec<Extension<'_>> = sh.extensions().iter().collect();
    f(&mut sh, &mut ext);
    let sh = ServerHello {
        extensions: Some(Extensions::new(&ext)),
        ..sh
    };
    *body = sh.encode_to_vec().unwrap();
}

/// Applies `f` to the server's datagrams before the client sees them:
/// `f` gets the datagram (the server's n-th, counting from 0) and returns
/// what is delivered (nothing, to drop it).
fn drive_tampered(
    p: &mut RealPair,
    limit: Duration,
    mut f: impl FnMut(usize, Vec<u8>) -> Option<Vec<u8>>,
) {
    let end = p.now + limit;
    let mut n = 0usize;
    while p.now < end {
        for _ in 0..50 {
            let c = p.client_output();
            let c_empty = c.is_empty();
            for d in c {
                p.deliver(d);
            }
            let s = p.server_output();
            let s_empty = s.is_empty();
            for d in s {
                let i = n;
                n += 1;
                if let Some(mut d) = f(i, d) {
                    p.client.handle_datagram(p.now, &mut d);
                }
            }
            if c_empty && s_empty {
                break;
            }
        }
        if p.client.complete() || p.client.conn.is_closed() {
            return;
        }
        p.advance(Duration::from_millis(250));
    }
}

/// Whether the datagram holds the ServerHello (unprotected).
fn has_server_hello(d: &[u8]) -> bool {
    let mut found = false;
    map_handshake(d, |t, _| found |= t == HandshakeType::SERVER_HELLO);
    found
}

/// Tampers the ServerHello with `f` in every copy (`always`) or the first
/// only, and returns the pair after the handshake ran.
fn tampered_server_hello(
    always: bool,
    f: impl Fn(&mut ServerHello<'_>, &mut Vec<Extension<'_>>) + Copy,
) -> RealPair {
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let mut done = false;
    drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
        if !has_server_hello(&d) || (done && !always) {
            return Some(d);
        }
        done = true;
        Some(map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                rewrite_sh(b, f);
            }
        }))
    });
    p
}

fn refusal(p: &RealPair) -> Option<AlertDescription> {
    p.client.failure().and_then(Error::alert)
}

// ------------------------------------------------------------ handshakes

#[test]
fn every_suite_group_and_key() {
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
    for suite in SUITES12 {
        for group in groups {
            for (key, scheme) in keys {
                // RFC 8422 §5.1: the curve of an ECDSA certificate must be
                // among the client's groups too
                let curve = match key {
                    "server-p384" => NamedGroup::SECP384R1,
                    _ => NamedGroup::SECP256R1,
                };
                // DTLS 1.2 only, and both versions (the server has 1.2 only)
                for versions in [
                    &[DtlsVersion::Dtls12][..],
                    &[DtlsVersion::Dtls13, DtlsVersion::Dtls12],
                ] {
                    let client = Arc::new(
                        real_builder()
                            .with_versions(versions)
                            .with_dtls12_cipher_suites(&[suite])
                            .with_groups(&[group, curve])
                            .build()
                            .unwrap(),
                    );
                    let server =
                        Arc::new(server12_builder(key).with_groups(&[group]).build().unwrap());
                    let mut p = connect(server, client, "server.test");
                    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls12);
                    let n = p.client.conn.negotiated().unwrap();
                    assert_eq!(
                        (n.version, n.cipher_suite, n.group, n.signature_scheme),
                        (DtlsVersion::Dtls12, suite, group, scheme),
                        "{suite:?} {group:?} {key}"
                    );
                    assert_eq!(p.conn().negotiated(), n);
                    echo(&mut p);
                }
            }
        }
    }
}

#[test]
fn the_server_with_both_versions_picks_dtls13() {
    let server = Arc::new(full_server("server-p256").build().unwrap());
    let mut p = pair(server, real_config(), "localhost");
    p.run();
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls13);
    assert_eq!(p.client.conn.stats().hello_verify_requests, 0);
}

#[test]
fn hello_verify_request() {
    // a classical share only: ClientHello1 fits in one datagram, and the
    // server's HelloVerifyRequest is answered by ClientHello2 with its
    // cookie (message_seq 1)
    let client = Arc::new(
        real_builder()
            .with_groups(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .build()
            .unwrap(),
    );
    let p = connect(server12("server-p256"), client, "localhost");
    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls12);
    assert_eq!(p.client.conn.stats().hello_verify_requests, 1);
    // DTLS 1.2 only: the same
    let p = connect(server12("server-p256"), config12(), "localhost");
    assert_eq!(p.client.conn.stats().hello_verify_requests, 1);
}

#[test]
fn without_a_cookie_exchange() {
    // a DTLS 1.2 server that answers ClientHello1 at once: its ServerHello
    // is message 0
    // (two copies of its flight fit in three times the client's hello,
    // which has the hybrid share)
    let config = server12_builder("server-ed25519")
        .with_mtu(1472)
        .build()
        .unwrap();
    let acceptor = dtls13::server::Acceptor::with_config(
        Arc::new(config),
        dtls13::server::CookiePolicy::WhenNeeded(cookie_keys()),
    )
    .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let now = Instant::now();
    let client = Arc::new(real_builder().with_mtu(1472).build().unwrap());
    let mut p = Pair::with_client(acceptor, RealClient::new(client, "localhost", now));
    p.now = now;
    drive(&mut p);
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(p.client.conn.stats().hello_verify_requests, 0);
}

#[test]
fn a_dtls12_client_takes_the_sentinel_of_a_server_with_both_versions() {
    // RFC 8446 §4.1.3: the sentinel tells a DTLS 1.3 client it was
    // downgraded; a client that offered DTLS 1.2 only expects it
    let server = Arc::new(full_server("server-p256").build().unwrap());
    let mut sentinel = false;
    let mut p = pair(server, config12(), "localhost");
    drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
        map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                sentinel |= ServerHello::decode_exact(b).unwrap().random[24..] == SENTINEL;
            }
        });
        Some(d)
    });
    assert!(sentinel);
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls12);
}

/// Strips the DTLS 1.3 offer from the client's ClientHellos (as a
/// downgrading attacker on the path would): supported_versions, key_share
/// and the DTLS 1.3 suites.
fn strip_dtls13(d: Vec<u8>) -> Vec<u8> {
    map_handshake(&d, |t, b| {
        if t != HandshakeType::CLIENT_HELLO {
            return;
        }
        let old = b.clone();
        let ch = dtls13::codec::ClientHello::decode_exact(&old).unwrap();
        let ext: Vec<Extension<'_>> = ch
            .extensions()
            .iter()
            .filter(|e| {
                !matches!(
                    e.ext_type(),
                    ExtensionType::SUPPORTED_VERSIONS | ExtensionType::KEY_SHARE
                )
            })
            .collect();
        let suites: Vec<CipherSuite> = ch
            .cipher_suites
            .iter()
            .filter(|s| s.0 >> 8 != 0x13)
            .collect();
        *b = dtls13::codec::ClientHello {
            cipher_suites: dtls13::codec::List::from_items(&suites),
            extensions: Some(Extensions::new(&ext)),
            ..ch
        }
        .encode_to_vec()
        .unwrap();
    })
}

#[test]
fn the_downgrade_sentinel_is_refused() {
    // a client with both versions, its DTLS 1.3 offer stripped on the way:
    // the server (both versions) answers DTLS 1.2 with the sentinel, which
    // the client refuses (RFC 8446 §4.1.3: illegal_parameter); unprotected,
    // so not at once: the handshake ends at its deadline with that refusal
    let server = Arc::new(full_server("server-p256").build().unwrap());
    let client = Arc::new(
        real_builder()
            .with_groups(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .build()
            .unwrap(),
    );
    let now = Instant::now();
    let mut p = Pair::with_client(acceptor(server), RealClient::new(client, "localhost", now));
    p.now = now;
    let end = p.now + Duration::from_secs(40);
    let mut flight5 = false;
    while p.now < end && !p.client.conn.is_closed() {
        for _ in 0..20 {
            let c = p.client_output();
            for d in &c {
                flight5 |= plain_records(d)
                    .iter()
                    .any(|r| r.0 == ContentType::CHANGE_CIPHER_SPEC);
            }
            let quiet = c.is_empty();
            for d in c {
                p.deliver(strip_dtls13(d));
            }
            let s = p.server_output();
            let quiet = quiet && s.is_empty();
            for mut d in s {
                p.client.handle_datagram(p.now, &mut d);
            }
            if quiet {
                break;
            }
        }
        p.advance(Duration::from_millis(250));
    }
    assert!(!p.client.complete());
    assert!(!flight5, "the client went on with DTLS 1.2");
    assert_eq!(refusal(&p), Some(AlertDescription::ILLEGAL_PARAMETER));
    assert!(p.client.conn.stats().hello_verify_requests >= 1);
}

#[test]
fn a_forged_sentinel_does_not_stop_the_handshake() {
    // a forged copy of the server's ServerHello with the sentinel (or
    // any other refused copy) is not fatal: the server's own copy is
    // taken when it retransmits
    let client = Arc::new(
        real_builder()
            .with_groups(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .build()
            .unwrap(),
    );
    let mut p = pair(server12("server-p256"), client, "localhost");
    let mut done = false;
    drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
        if done || !has_server_hello(&d) {
            return Some(d);
        }
        done = true;
        Some(map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                rewrite_sh(b, |sh, _| sh.random[24..].copy_from_slice(&SENTINEL));
            }
        }))
    });
    assert!(p.client.complete(), "{}", p.client.describe());
    assert!(p.client.conn.stats().retransmissions >= 1);
}

// ------------------------------------------------------------ ServerHello rules

#[test]
fn server_hello_rules() {
    type Tamper = fn(&mut ServerHello<'_>, &mut Vec<Extension<'_>>);
    let cases: [(&str, Tamper, AlertDescription); 8] = [
        (
            "no extended master secret",
            |_, e| e.retain(|x| x.ext_type() != ExtensionType::EXTENDED_MASTER_SECRET),
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            "renegotiation_info not empty",
            |_, e| {
                e.retain(|x| x.ext_type() != ExtensionType::RENEGOTIATION_INFO);
                e.push(Extension::RenegotiationInfo(&[1, 2]));
            },
            AlertDescription::HANDSHAKE_FAILURE,
        ),
        (
            "an extension not offered",
            |_, e| e.push(Extension::RecordSizeLimit(1000)),
            AlertDescription::UNSUPPORTED_EXTENSION,
        ),
        (
            "compression",
            |sh, _| sh.legacy_compression_method = 1,
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "a suite not offered",
            |sh, _| sh.cipher_suite = CipherSuite::TLS_AES_128_GCM_SHA256,
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "DTLS 1.0",
            |sh, _| sh.legacy_version = ProtocolVersion::DTLS1_0,
            AlertDescription::PROTOCOL_VERSION,
        ),
        (
            "no point formats",
            |_, e| {
                e.retain(|x| x.ext_type() != ExtensionType::EC_POINT_FORMATS);
                e.push(Extension::EcPointFormats(&[1]));
            },
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            // the randoms are signed: the ServerKeyExchange no longer
            // verifies
            "another random",
            |sh, _| sh.random[0] ^= 1,
            AlertDescription::DECRYPT_ERROR,
        ),
    ];
    for (what, tamper, alert) in cases {
        // once: the server's own copy is taken when it retransmits
        let p = tampered_server_hello(false, tamper);
        assert!(p.client.complete(), "{what}: {}", p.client.describe());
        // every copy: the handshake ends at its deadline with the refusal
        let p = tampered_server_hello(true, tamper);
        assert!(!p.client.complete(), "{what}");
        assert_eq!(refusal(&p), Some(alert), "{what}: {:?}", p.client.failure());
    }
}

#[test]
fn a_tampered_server_key_exchange() {
    for always in [false, true] {
        let mut p = pair(server12("server-p256"), config12(), "localhost");
        let mut done = false;
        drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
            if done && !always {
                return Some(d);
            }
            Some(map_handshake(&d, |t, b| {
                if t == HandshakeType::SERVER_KEY_EXCHANGE {
                    done = true;
                    let n = b.len();
                    b[n - 1] ^= 1;
                }
            }))
        });
        assert_eq!(p.client.complete(), !always, "{}", p.client.describe());
        if always {
            assert_eq!(refusal(&p), Some(AlertDescription::DECRYPT_ERROR));
        }
    }
}

#[test]
fn forged_hello_verify_requests() {
    // a forged HelloVerifyRequest before the server's: ClientHello2 goes
    // out with the forged cookie, the server answers with a new
    // HelloVerifyRequest (RFC 6347 §4.2.1: an invalid cookie is treated
    // as none), which is taken
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let forged = {
        let hvr = dtls13::codec::HelloVerifyRequest {
            server_version: ProtocolVersion::DTLS1_0,
            cookie: &[7; 32],
        }
        .encode_to_vec()
        .unwrap();
        record(HandshakeType::HELLO_VERIFY_REQUEST, 0, &hvr)
    };
    let first = p.client_output();
    p.client.handle_datagram(p.now, &mut forged.clone());
    for d in first {
        p.deliver(d);
    }
    drive(&mut p);
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(p.client.conn.stats().hello_verify_requests, 2);
}

/// An unprotected record holding one whole handshake message.
fn record(ty: HandshakeType, seq: u16, body: &[u8]) -> Vec<u8> {
    let mut hs = vec![ty.0];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&seq.to_be_bytes());
    hs.extend_from_slice(&[0, 0, 0]);
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(body);
    let mut r = vec![ContentType::HANDSHAKE.0, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9];
    r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    r.extend_from_slice(&hs);
    r
}

#[test]
fn a_forged_server_hello_in_the_middle_of_the_flight() {
    // the server's ServerHello is taken, then a forged one replaces it
    // before the rest of the flight: the flight does not verify with the
    // forged randoms, and the server's retransmission completes it
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let mut injected = false;
    drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
        if injected || !has_server_hello(&d) {
            return Some(d);
        }
        injected = true;
        let mut forged = None;
        map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                let mut f = b.clone();
                rewrite_sh(&mut f, |sh, _| sh.random[5] ^= 0x55);
                forged = Some(f);
            }
        });
        // the server's datagram (ServerHello and what follows), with the
        // forged ServerHello in a record of its own after it
        let mut out = d.clone();
        out.extend_from_slice(&record(HandshakeType::SERVER_HELLO, 1, &forged.unwrap()));
        Some(out)
    });
    assert!(p.client.complete(), "{}", p.client.describe());
}

#[test]
fn unprotected_alerts_are_ignored() {
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let alert = vec![
        ContentType::ALERT.0,
        0xfe,
        0xfd,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        1,
        0,
        2,
        2,
        AlertDescription::HANDSHAKE_FAILURE.0,
    ];
    drive_tampered(&mut p, Duration::from_secs(40), |_, mut d| {
        d.extend_from_slice(&alert);
        Some(d)
    });
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(
        p.client.conn.unprotected_alert(),
        Some(AlertDescription::HANDSHAKE_FAILURE)
    );
}

// ------------------------------------------------------------ certificates

#[test]
fn a_certificate_for_another_name_is_fatal() {
    // the ServerKeyExchange verified under the certificate, so the flight
    // is not a blind forgery: the chain's refusal ends the handshake at
    // once, with an alert
    let mut p = pair(server12("server-p256"), config12(), "other.example");
    let start = p.now;
    drive(&mut p);
    assert!(p.client.conn.is_closed());
    assert!(
        matches!(p.client.failure(), Some(Error::Certificate(_))),
        "{:?}",
        p.client.failure()
    );
    assert!(p.now - start < Duration::from_secs(5));
}

#[test]
fn client_certificates() {
    for (key, inter) in [
        ("client-p256", &[][..]),
        ("client-p384", &["inter-p384"][..]),
        ("client-ed25519", &[][..]),
    ] {
        let server = Arc::new(
            server12_builder("server-p256")
                .with_client_cert_verifier(client_verifier(true))
                .build()
                .unwrap(),
        );
        let client = Arc::new(
            builder12()
                .with_client_cert(client_key(key, inter))
                .build()
                .unwrap(),
        );
        let p = connect(server, client, "localhost");
        let chain: &[CertificateDer<'static>] =
            p.conn.as_ref().unwrap().peer_certificates().unwrap();
        assert_eq!(chain[0], cert(key), "{key}");
    }
}

#[test]
fn client_without_a_certificate() {
    // optional: an empty Certificate
    let server = Arc::new(
        server12_builder("server-p256")
            .with_client_cert_verifier(client_verifier(false))
            .build()
            .unwrap(),
    );
    let p = connect(server, config12(), "localhost");
    assert_eq!(p.conn.as_ref().unwrap().peer_certificates(), None);
    // mandatory: the server refuses, protected
    let server = Arc::new(
        server12_builder("server-p256")
            .with_client_cert_verifier(client_verifier(true))
            .build()
            .unwrap(),
    );
    let mut p = pair(server, config12(), "localhost");
    drive(&mut p);
    assert!(!p.client.complete());
    assert!(
        matches!(p.client.failure(), Some(Error::AlertReceived(_))),
        "{:?}",
        p.client.failure()
    );
    assert!(p.failed().is_some());
}

// ------------------------------------------------------------ after the handshake

#[test]
fn alpn_data_exporter_and_close() {
    let server = Arc::new(
        server12_builder("server-p256")
            .with_alpn_protocols(vec![b"b".to_vec(), b"a".to_vec()])
            .build()
            .unwrap(),
    );
    let client = Arc::new(
        builder12()
            .with_alpn_protocols(vec![b"a".to_vec(), b"b".to_vec()])
            .build()
            .unwrap(),
    );
    let mut p = connect(server, client, "localhost");
    assert_eq!(p.client.conn.alpn(), Some(&b"b"[..]));
    assert_eq!(
        p.client.conn.peer_certificates().unwrap()[0],
        cert("server-p256")
    );
    echo(&mut p);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    p.client
        .conn
        .export_keying_material(&mut a, b"EXTRACTOR-dtls_srtp", None)
        .unwrap();
    p.conn()
        .export_keying_material(&mut b, b"EXTRACTOR-dtls_srtp", None)
        .unwrap();
    assert_eq!(a, b);
    assert_eq!(
        p.client.conn.key_update(p.now, false),
        Err(Error::Unsupported("KeyUpdate"))
    );
    let mut out = vec![0u8; 20000];
    assert_eq!(
        p.client.conn.send(p.now, &[0; 16385], &mut out),
        Err(Error::PayloadTooLarge { max: 16384 })
    );
    assert!(
        p.client.conn.memory_usage() < 8 * 1024,
        "{}",
        p.client.conn.memory_usage()
    );
    // the client closes: the server sees close_notify
    p.client.conn.close(p.now);
    p.run();
    assert!(p.events.contains(&Event::PeerClosed), "{:?}", p.events);
    assert!(p.client.conn.is_closed());
}

#[test]
fn the_server_closes() {
    let mut p = connect(server12("server-p256"), config12(), "localhost");
    let now = p.now;
    p.conn().close(now);
    p.run();
    assert!(p.client.events.contains(&Event::PeerClosed));
    assert!(p.client.conn.is_closed());
}

#[test]
fn before_the_handshake_completes() {
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls13);
    assert_eq!(
        p.client.conn.send(p.now, b"x", &mut [0u8; 100]),
        Err(Error::NotEstablished)
    );
    drive(&mut p);
    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls12);
}

// ------------------------------------------------------------ losses

#[test]
fn every_single_loss() {
    // each datagram of the handshake, in either direction, lost once
    for lost in 0..16 {
        for from_server in [false, true] {
            let mut p = pair(server12("server-p256"), config12(), "localhost");
            let end = p.now + Duration::from_secs(40);
            let (mut nc, mut ns) = (0usize, 0usize);
            while p.now < end && !(p.client.complete() && p.complete()) {
                for _ in 0..50 {
                    let c = p.client_output();
                    let c_quiet = c.is_empty();
                    for d in c {
                        let i = nc;
                        nc += 1;
                        if from_server || i != lost {
                            p.deliver(d);
                        }
                    }
                    let s = p.server_output();
                    let s_quiet = s.is_empty();
                    for mut d in s {
                        let i = ns;
                        ns += 1;
                        if !from_server || i != lost {
                            p.client.handle_datagram(p.now, &mut d);
                        }
                    }
                    if c_quiet && s_quiet {
                        break;
                    }
                }
                p.advance(Duration::from_millis(250));
            }
            assert!(
                p.client.complete() && p.complete(),
                "lost {lost} from server {from_server}: {}",
                p.client.describe()
            );
            echo(&mut p);
        }
    }
}

#[test]
fn a_dtls12_client_and_a_dtls13_server() {
    let server = Arc::new(
        full_server("server-p256")
            .with_versions(&[DtlsVersion::Dtls13])
            .build()
            .unwrap(),
    );
    let mut p = pair(server, config12(), "localhost");
    drive(&mut p);
    assert!(!p.client.complete());
    assert!(p.client.conn.is_closed());
}

#[test]
fn configuration() {
    // DTLS 1.2 only without DTLS 1.2 suites is refused
    assert!(builder12().with_dtls12_cipher_suites(&[]).build().is_err());
    // hybrid groups only: nothing for DTLS 1.2
    assert!(
        builder12()
            .with_groups(&[NamedGroup::X25519_MLKEM768])
            .build()
            .is_err()
    );
    let c = real_config();
    assert!(c.supports(DtlsVersion::Dtls12));
    assert!(c.supports(DtlsVersion::Dtls13));
    let _ = Event::HandshakeComplete;
}

#[test]
fn a_forged_cookie_after_the_server_took_the_first() {
    // the server takes ClientHello2 with its cookie, its flight is lost
    // twice, and a forged HelloVerifyRequest makes the client switch to
    // another cookie: the server's flight answers the first ClientHello2,
    // which the client cannot tell, so it sends a Finished for each
    // transcript; the server opens the one of its own, and its Finished
    // tells the client which one it is
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    // ClientHello1, HelloVerifyRequest, ClientHello2
    for d in p.client_output() {
        p.deliver(d);
    }
    for mut d in p.server_output() {
        p.client.handle_datagram(p.now, &mut d);
    }
    for d in p.client_output() {
        p.deliver(d);
    }
    assert!(p.conn.is_some());
    // the server's flight 4 is lost; the client retransmits on its timer,
    // twice (also lost)
    let _ = p.server_output();
    for _ in 0..2 {
        let start = p.client.conn.stats().retransmissions;
        while p.client.conn.stats().retransmissions == start {
            p.advance(Duration::from_millis(500));
        }
        assert!(!p.client_output().is_empty());
    }
    // a forged HelloVerifyRequest: the client switches
    let hvr = dtls13::codec::HelloVerifyRequest {
        server_version: ProtocolVersion::DTLS1_0,
        cookie: &[7; 20],
    }
    .encode_to_vec()
    .unwrap();
    p.client.handle_datagram(
        p.now,
        &mut record(HandshakeType::HELLO_VERIFY_REQUEST, 0, &hvr),
    );
    assert_eq!(p.client.conn.stats().hello_verify_requests, 2);
    // the forged cookie's ClientHello2 reaches the server, which sends its
    // flight again
    for d in p.client_output() {
        p.deliver(d);
    }
    drive(&mut p);
    assert!(p.client.complete(), "{}", p.client.describe());
    assert!(p.complete());
    assert_eq!(p.client.conn.stats().transcript_switches, 1);
    echo(&mut p);
}

/// An unprotected record holding one handshake fragment.
fn frag_record(ty: HandshakeType, seq: u16, length: u32, off: u32, body: &[u8]) -> Vec<u8> {
    let mut hs = vec![ty.0];
    hs.extend_from_slice(&length.to_be_bytes()[1..]);
    hs.extend_from_slice(&seq.to_be_bytes());
    hs.extend_from_slice(&off.to_be_bytes()[1..]);
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(body);
    let mut r = vec![ContentType::HANDSHAKE.0, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9];
    r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    r.extend_from_slice(&hs);
    r
}

#[test]
fn forged_pieces_of_the_rest_of_the_flight() {
    // before each of the server's datagrams: forged whole messages and
    // pieces of other lengths at the message_seqs of flight 4 (the
    // genuine pieces are kept apart, by length, and the forged whole
    // messages are candidates that do not verify)
    let mut p = pair(
        server12("server-p256"),
        Arc::new(builder12().with_mtu(300).build().unwrap()),
        "localhost",
    );
    let mut n = 0u8;
    drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
        n = n.wrapping_add(1);
        let mut out = Vec::new();
        for seq in 2..=4u16 {
            out.extend(frag_record(
                HandshakeType::CERTIFICATE,
                seq,
                900 + u32::from(n),
                0,
                &[n; 40],
            ));
            out.extend(record(HandshakeType::SERVER_KEY_EXCHANGE, seq, &[n; 70]));
        }
        out.extend(record(HandshakeType::SERVER_HELLO_DONE, 3, &[]));
        out.extend_from_slice(&d);
        Some(out)
    });
    assert!(p.client.complete(), "{}", p.client.describe());
}

#[test]
fn a_flood_of_forged_server_hellos() {
    // 40 forged DTLS 1.2 ServerHellos around the server's, in each of its
    // datagrams with one: the candidates stay bounded, and the server's
    // flight is taken
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
        if !has_server_hello(&d) {
            return Some(d);
        }
        let mut sh = Vec::new();
        map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                sh = b.clone();
            }
        });
        let mut before = Vec::new();
        let mut after = Vec::new();
        for i in 0..40u8 {
            let mut f = sh.clone();
            rewrite_sh(&mut f, |h, _| h.random[0] = h.random[0].wrapping_add(i + 1));
            let r = record(HandshakeType::SERVER_HELLO, 1, &f);
            if i % 2 == 0 {
                before.extend(r);
            } else {
                after.extend(r);
            }
        }
        before.extend_from_slice(&d);
        before.extend(after);
        Some(before)
    });
    assert!(p.client.complete(), "{}", p.client.describe());
}

#[test]
fn supported_groups_in_the_server_hello() {
    // webrtc-rs `dtls` sends its groups in its DTLS 1.2 ServerHello (not
    // defined there, RFC 8422 §5.2, so our encoder refuses it: added by
    // hand): ignored
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    drive_tampered(&mut p, Duration::from_secs(40), |_, d| {
        Some(map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                let at = 2 + 32 + 1 + usize::from(b[34]) + 3;
                let len = u16::from_be_bytes([b[at], b[at + 1]]) + 10;
                b[at..at + 2].copy_from_slice(&len.to_be_bytes());
                b.extend_from_slice(&[0, 10, 0, 6, 0, 4, 0, 23, 0, 29]);
            }
        }))
    });
    // taken: the client went on with DTLS 1.2 (the server's transcript has
    // its own ServerHello, so the Finished cannot match here; webrtc_server
    // in interop/ completes with the real thing)
    assert_eq!(
        p.client.conn.version(),
        DtlsVersion::Dtls12,
        "{}",
        p.client.describe()
    );
}

// ------------------------------------------------ the review's probes (#21)

fn hs_seqs(d: &[u8]) -> Vec<(u8, u16)> {
    let mut v = Vec::new();
    let mut pos = 0;
    while pos + 13 <= d.len() {
        let len = usize::from(u16::from_be_bytes([d[pos + 11], d[pos + 12]]));
        if d[pos] == ContentType::HANDSHAKE.0 && pos + 13 + 12 <= d.len() {
            v.push((d[pos + 13], u16::from_be_bytes([d[pos + 17], d[pos + 18]])));
        }
        pos += 13 + len;
    }
    v
}

#[test]
fn forged_flight4_messages_are_counted_and_bounded() {
    // a forged ServerHello in place of the server's, then sixteen forged
    // Certificates of 16,000 bytes: they are counted in memory_usage and
    // held to 64 KiB (the review: 256,000 bytes held, 3,593 counted)
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let mut done = false;
    drive_tampered(&mut p, Duration::from_secs(5), |_, d| {
        if done {
            return None;
        }
        if !has_server_hello(&d) {
            return Some(d);
        }
        let seq = hs_seqs(&d)
            .into_iter()
            .find(|(t, _)| *t == HandshakeType::SERVER_HELLO.0)
            .unwrap()
            .1;
        let mut sh = Vec::new();
        map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                sh = b.clone();
            }
        });
        rewrite_sh(&mut sh, |h, _| h.random[0] ^= 1);
        done = true;
        let first = record(HandshakeType::SERVER_HELLO, seq, &sh);
        FORGED.with(|f| *f.borrow_mut() = Some((seq, first)));
        None
    });
    let (seq, first) = FORGED.with(|f| f.borrow_mut().take()).unwrap();
    let before = p.client.conn.memory_usage();
    p.client.conn.handle_datagram(p.now, &mut first.clone());
    for i in 0..16u8 {
        let body = vec![i; 16000];
        let mut r = record(HandshakeType::CERTIFICATE, seq + 1, &body);
        p.client.conn.handle_datagram(p.now, &mut r);
    }
    let after = p.client.conn.memory_usage();
    // the forged messages are counted, and their bytes bounded (64 KiB)
    assert!(after >= before + 48_000, "before {before} after {after}");
    assert!(after < before + 80_000, "before {before} after {after}");
}

thread_local! {
    static FORGED: std::cell::RefCell<Option<(u16, Vec<u8>)>> = const { std::cell::RefCell::new(None) };
}

#[test]
fn forged_server_key_exchanges_are_bounded() {
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let mut done = false;
    drive_tampered(&mut p, Duration::from_secs(5), |_, d| {
        if done {
            return None;
        }
        if !has_server_hello(&d) {
            return Some(d);
        }
        let seq = hs_seqs(&d)
            .into_iter()
            .find(|(t, _)| *t == HandshakeType::SERVER_HELLO.0)
            .unwrap()
            .1;
        let mut sh = Vec::new();
        let mut cert = Vec::new();
        map_handshake(&d, |t, b| {
            if t == HandshakeType::SERVER_HELLO {
                sh = b.clone();
            }
            if t == HandshakeType::CERTIFICATE {
                cert = b.clone();
            }
        });
        assert!(!cert.is_empty(), "certificate not whole in the datagram");
        let mut out = Vec::new();
        for i in 0..16u8 {
            let mut f = sh.clone();
            rewrite_sh(&mut f, |h, _| h.random[1] = i);
            out.extend(record(HandshakeType::SERVER_HELLO, seq, &f));
        }
        out.extend(record(HandshakeType::CERTIFICATE, seq + 1, &cert));
        out.extend(record(HandshakeType::SERVER_HELLO_DONE, seq + 3, &[]));
        done = true;
        FORGED.with(|f| *f.borrow_mut() = Some((seq, out)));
        None
    });
    let (seq, mut first) = FORGED.with(|f| f.borrow_mut().take()).unwrap();
    p.client.conn.handle_datagram(p.now, &mut first);
    let n = 300u32;
    let mut now = p.now;
    let t = Instant::now();
    for i in 0..n {
        let mut ske = vec![3, 0, 23, 65, 4];
        // a point on P-256: the generator
        ske.extend_from_slice(&[
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7,
            0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
            0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ]);
        ske.extend_from_slice(&[4, 3, 0, 70, 0x30, 68, 2, 32]);
        let mut r = [0u8; 32];
        r[1..5].copy_from_slice(&i.to_be_bytes());
        r[0] = 0x11;
        r[4] = 1;
        ske.extend_from_slice(&r);
        ske.extend_from_slice(&[2, 32]);
        ske.extend_from_slice(&r);
        let mut rec = record(HandshakeType::SERVER_KEY_EXCHANGE, seq + 2, &ske);
        now += Duration::from_millis(60);
        p.client.conn.handle_datagram(now, &mut rec);
    }
    let el = t.elapsed();
    eprintln!("{n} forged ServerKeyExchanges: {:?} per datagram", el / n);
    assert!(!p.client.conn.is_closed());
}

#[test]
fn forged_server_hellos_and_a_certificate_do_not_stall_flight4() {
    for mtu in [300usize, 1200] {
        let mut p = pair(
            server12("server-p256"),
            Arc::new(builder12().with_mtu(mtu).build().unwrap()),
            "localhost",
        );
        let mut injected = false;
        let mut layout = Vec::new();
        drive_tampered(&mut p, Duration::from_secs(70), |_, d| {
            layout.push(hs_seqs(&d));
            if injected || !has_server_hello(&d) {
                return Some(d);
            }
            injected = true;
            let seq = hs_seqs(&d)
                .into_iter()
                .find(|(t, _)| *t == HandshakeType::SERVER_HELLO.0)
                .unwrap()
                .1;
            let mut sh = Vec::new();
            map_handshake(&d, |t, b| {
                if t == HandshakeType::SERVER_HELLO {
                    sh = b.clone();
                }
            });
            // the server's datagram, then 15 forged ServerHellos and one
            // forged Certificate (garbage) at the next message_seq
            let mut msgs: Vec<(HandshakeType, Vec<u8>)> = Vec::new();
            map_handshake(&d, |t, b| msgs.push((t, b.clone())));
            let mut out = record(msgs[0].0, seq, &msgs[0].1);
            for i in 0..15u8 {
                let mut f = sh.clone();
                rewrite_sh(&mut f, |h, _| h.random[2] = h.random[2].wrapping_add(i + 1));
                out.extend(record(HandshakeType::SERVER_HELLO, seq, &f));
            }
            out.extend(record(HandshakeType::CERTIFICATE, seq + 1, &[0xAA; 33]));
            for (k, (t, b)) in msgs.iter().enumerate().skip(1) {
                out.extend(record(*t, seq + k as u16, b));
            }
            Some(out)
        });
        assert!(
            p.client.complete(),
            "mtu {mtu}: {} {:?} first server datagrams {:?}",
            p.client.describe(),
            p.client.conn.stats(),
            &layout[..layout.len().min(6)]
        );
    }
}

#[test]
fn a_forged_server_hello_after_a_hello_verify_request() {
    // the simulator's find: after the HelloVerifyRequest the flight is
    // ClientHello2, so a forged HelloRetryRequest is not answered; a forged
    // DTLS 1.3 ServerHello at message_seq 1 then answers no ClientHello2
    // sent, and was an internal error (fatal): it is refused now
    // (a classical share: ClientHello1 in one datagram, answered at once)
    let client = Arc::new(
        real_builder()
            .with_groups(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .build()
            .unwrap(),
    );
    let mut p = pair(server12("server-p256"), client, "localhost");
    for d in p.client_output() {
        p.deliver(d);
    }
    for mut d in p.server_output() {
        p.client.handle_datagram(p.now, &mut d);
    }
    assert_eq!(p.client.conn.stats().hello_verify_requests, 1);
    let _ = p.client_output();
    let hrr = ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
        legacy_session_id_echo: &[],
        cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(&[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::Cookie(&[9; 16]),
        ])),
    }
    .encode_to_vec()
    .unwrap();
    p.client
        .handle_datagram(p.now, &mut record(HandshakeType::SERVER_HELLO, 0, &hrr));
    let share = [5u8; 32];
    let sh = ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: [3; 32],
        legacy_session_id_echo: &[],
        cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(&[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::KeyShareServer(dtls13::codec::KeyShareEntry {
                group: NamedGroup::X25519,
                key_exchange: &share,
            }),
        ])),
    }
    .encode_to_vec()
    .unwrap();
    p.client
        .handle_datagram(p.now, &mut record(HandshakeType::SERVER_HELLO, 1, &sh));
    assert!(!p.client.conn.is_closed(), "{}", p.client.describe());
    for d in p.client_output() {
        p.deliver(d);
    }
    drive(&mut p);
    assert!(p.client.complete(), "{}", p.client.describe());
}

#[test]
fn a_forged_hello_retry_request_before_the_hello_verify_request() {
    // the default client's ClientHello1 is in two datagrams, which our
    // DTLS 1.2 server answers only from a retransmission: a forged
    // HelloRetryRequest before then is answered (a DTLS 1.3 ClientHello2),
    // and the server's HelloVerifyRequests were refused after it, which
    // stalled the handshake; they are taken once that ClientHello2 went
    // out twice more unanswered
    let mut p = pair(server12("server-p256"), real_config(), "localhost");
    let hrr = ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
        legacy_session_id_echo: &[],
        cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(&[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::Cookie(&[9; 16]),
        ])),
    }
    .encode_to_vec()
    .unwrap();
    for d in p.client_output() {
        p.deliver(d);
    }
    p.client
        .handle_datagram(p.now, &mut record(HandshakeType::SERVER_HELLO, 0, &hrr));
    assert_eq!(p.client.conn.stats().hello_retry_requests, 1);
    drive(&mut p);
    assert!(p.client.complete(), "{}", p.client.describe());
    assert_eq!(p.client.conn.version(), DtlsVersion::Dtls12);
}
thread_local! { static PRE: std::cell::RefCell<bool> = const { std::cell::RefCell::new(false) }; }
/// The final re-review's probe: `per` forged (ServerHello,
/// ServerKeyExchange, Certificate) triples with every datagram of the
/// server's that carries handshake messages, ahead of it, behind it, or
/// (with `PRE`) before the whole flight.
fn starve(mtu: usize, per: u8, ahead: bool) -> (bool, String) {
    starve_seeded(mtu, per, ahead, None)
}

/// [`starve`] with the client's randomness from `seed` (its own without).
fn starve_seeded(mtu: usize, per: u8, ahead: bool, seed: Option<u64>) -> (bool, String) {
    let client = match seed {
        Some(seed) => seeded_builder12(seed),
        None => builder12(),
    };
    let mut p = pair(
        server12("server-p256"),
        Arc::new(client.with_mtu(mtu).build().unwrap()),
        "localhost",
    );
    let start = p.now;
    let mut sh: Option<(u16, Vec<u8>)> = None;
    let mut ctr: u32 = 0;
    drive_tampered(&mut p, Duration::from_secs(70), |_, d| {
        if sh.is_none()
            && let Some((_, s)) = hs_seqs(&d)
                .into_iter()
                .find(|(t, _)| *t == HandshakeType::SERVER_HELLO.0)
        {
            let mut b = Vec::new();
            map_handshake(&d, |t, x| {
                if t == HandshakeType::SERVER_HELLO {
                    b = x.clone()
                }
            });
            sh = Some((s, b));
        }
        let Some((seq, shb)) = sh.clone() else {
            return Some(d);
        };
        if hs_seqs(&d).is_empty() {
            return Some(d);
        }
        let mut forged = Vec::new();
        for _ in 0..per {
            ctr += 1;
            let mut f = shb.clone();
            let c = ctr;
            rewrite_sh(&mut f, move |h, _| {
                h.random[3..7].copy_from_slice(&c.to_be_bytes())
            });
            forged.extend(record(HandshakeType::SERVER_HELLO, seq, &f));
            let mut ske = vec![3, 0, 23, 65, 4];
            ske.extend_from_slice(&[0x6b; 64]);
            ske.extend_from_slice(&[4, 3, 0, 8]);
            ske.extend_from_slice(&c.to_be_bytes());
            ske.extend_from_slice(&[0; 4]);
            forged.extend(record(HandshakeType::SERVER_KEY_EXCHANGE, seq + 2, &ske));
            forged.extend(record(HandshakeType::CERTIFICATE, seq + 1, &{
                let mut v = vec![0xAA; 33];
                v[..4].copy_from_slice(&c.to_be_bytes());
                v
            }));
        }
        if d.len() > 3 && u16::from_be_bytes([d[3], d[4]]) != 0 {
            return Some(d);
        }
        let forged = {
            let mut hs = Vec::new();
            let mut pos = 0;
            while pos + 13 <= forged.len() {
                let len = usize::from(u16::from_be_bytes([forged[pos + 11], forged[pos + 12]]));
                hs.extend_from_slice(&forged[pos + 13..pos + 13 + len]);
                pos += 13 + len;
            }
            let mut r = vec![ContentType::HANDSHAKE.0, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9];
            r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            r.extend_from_slice(&hs);
            r
        };
        let mut msgs: Vec<(HandshakeType, u16, Vec<u8>)> = Vec::new();
        let mut k = 0u16;
        map_handshake(&d, |t, b| {
            msgs.push((t, seq + k, b.clone()));
            k += 1;
        });
        let whole = msgs
            .first()
            .is_some_and(|m| m.0 == HandshakeType::SERVER_HELLO)
            && msgs.iter().any(|m| m.0 == HandshakeType::SERVER_HELLO_DONE);
        let mut out = Vec::new();
        if PRE.with(|x| *x.borrow()) && ahead {
            out.extend(forged);
            out.extend(d);
        } else if ahead && whole && msgs.len() > 1 {
            out.extend(record(msgs[0].0, msgs[0].1, &msgs[0].2));
            out.extend(forged);
            for (t, s, b) in &msgs[1..] {
                out.extend(record(*t, *s, b));
            }
        } else if ahead {
            out.extend(forged);
            out.extend(d);
        } else {
            out.extend(d);
            out.extend(forged);
        }
        Some(out)
    });
    let el = p.now.duration_since(start);
    (
        p.client.complete(),
        format!("t={el:?} {:?}", p.client.conn.stats()),
    )
}

#[test]
fn forged_flights_ahead_of_the_server_s_do_not_starve_it() {
    // the oldest-first sweep of a retransmission once ranked the server's
    // flight behind dozens of forged ones (8 checks per retransmission:
    // failed at 59f20c3); the flights whose messages all came again are
    // checked first now, and only signature checks count
    for mtu in [300usize, 1200] {
        for per in [3u8, 6, 12, 24, 40] {
            for ahead in [true, false] {
                for pre in [false, true] {
                    PRE.with(|x| *x.borrow_mut() = pre);
                    let (ok, st) = starve(mtu, per, ahead);
                    assert!(ok, "mtu {mtu} per {per} ahead {ahead} pre {pre}: {st}");
                }
            }
        }
    }
}

#[test]
fn forged_server_hellos_do_not_hold_off_the_hello_verify_request() {
    // the final re-review: a forged HelloVerifyRequest wins the race, then
    // a forged DTLS 1.2 ServerHello comes with every datagram of the
    // server; a ServerHello reset the count of unanswered retransmissions,
    // so the server's HelloVerifyRequest was refused for ever
    let client = Arc::new(
        real_builder()
            .with_groups(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .build()
            .unwrap(),
    );
    let mut p = pair(server12("server-p256"), client, "localhost");
    let hvr = dtls13::codec::HelloVerifyRequest {
        server_version: ProtocolVersion::DTLS1_0,
        cookie: &[7; 20],
    }
    .encode_to_vec()
    .unwrap();
    p.client.handle_datagram(
        p.now,
        &mut record(HandshakeType::HELLO_VERIFY_REQUEST, 0, &hvr),
    );
    let mut n = 0u8;
    drive_tampered(&mut p, Duration::from_secs(40), |_, mut d| {
        n = n.wrapping_add(1);
        let sh = ServerHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random: [n; 32],
            legacy_session_id_echo: &[],
            cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            legacy_compression_method: 0,
            extensions: Some(Extensions::new(&[
                Extension::RenegotiationInfo(&[]),
                Extension::ExtendedMasterSecret,
                Extension::EcPointFormats(&[0]),
            ])),
        }
        .encode_to_vec()
        .unwrap();
        d.extend(record(HandshakeType::SERVER_HELLO, 1, &sh));
        Some(d)
    });
    assert!(p.client.complete(), "{}", p.client.describe());
}

#[test]
fn forged_flights_ahead_of_the_server_s_do_not_starve_it_seeded() {
    // the probe above with the client's randomness fixed: each of these
    // seeds failed every time before (the probe failed about 1 run in 20,
    // in CI too): the server's Certificate or ServerHelloDone gave way at
    // random to its own messages behind the forged ones, its ServerHello
    // to forged ones, and the sweeps missed the flight (the two tests
    // below). The newest message of each slot stays now
    let failed = [
        (28, 24, false),
        (49, 12, false),
        (82, 12, true),
        (86, 12, true),
        (92, 12, false),
        (120, 12, false),
        (120, 12, true),
        (192, 24, false),
    ]
    .into_iter()
    .filter_map(|(seed, per, pre)| {
        PRE.with(|x| *x.borrow_mut() = pre);
        let (ok, st) = starve_seeded(1200, per, true, Some(seed));
        (!ok).then(|| format!("seed {seed} per {per} pre {pre}: {st}"))
    })
    .collect::<Vec<_>>();
    assert!(
        failed.is_empty(),
        "{} failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

#[test]
fn the_server_s_flight_is_checked_once_all_of_it_came_again() {
    // the server's flight with twelve forged ServerHellos and
    // ServerKeyExchanges between its ServerHello and the rest (nothing
    // pushed out): the newest-first pass of its ServerHelloDone spends its
    // 8 signature checks on the forged ServerHellos. Its retransmission,
    // untouched, swept at its ServerHello, the first copy, before the rest
    // came again, and the copies behind it swept nothing within the
    // acknowledgement delay: the flight waited for the next retransmission
    // (3 s). The copies that complete a flight of copies sweep it now
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let start = p.now;
    let mut first = true;
    drive_tampered(&mut p, Duration::from_millis(2500), |_, d| {
        let sh = hs_seqs(&d)
            .into_iter()
            .find(|(t, _)| *t == HandshakeType::SERVER_HELLO.0);
        let Some((_, seq)) = sh.filter(|_| first) else {
            return Some(d);
        };
        first = false;
        let mut msgs: Vec<(HandshakeType, u16, Vec<u8>)> = Vec::new();
        map_handshake(&d, |t, b| {
            msgs.push((t, seq + msgs.len() as u16, b.clone()));
        });
        assert_eq!(
            msgs[0].0,
            HandshakeType::SERVER_HELLO,
            "a whole flight in one datagram"
        );
        assert!(msgs.iter().any(|m| m.0 == HandshakeType::SERVER_HELLO_DONE));
        let mut out = record(msgs[0].0, seq, &msgs[0].2);
        for c in 1..=12u32 {
            let mut f = msgs[0].2.clone();
            rewrite_sh(&mut f, move |h, _| {
                h.random[3..7].copy_from_slice(&c.to_be_bytes())
            });
            out.extend(record(HandshakeType::SERVER_HELLO, seq, &f));
            let mut ske = vec![3, 0, 23, 65, 4];
            ske.extend_from_slice(&[0x6b; 64]);
            ske.extend_from_slice(&[4, 3, 0, 8]);
            ske.extend_from_slice(&c.to_be_bytes());
            ske.extend_from_slice(&[0; 4]);
            out.extend(record(HandshakeType::SERVER_KEY_EXCHANGE, seq + 2, &ske));
        }
        for (t, s, b) in &msgs[1..] {
            out.extend(record(*t, *s, b));
        }
        Some(out)
    });
    assert!(
        p.client.complete(),
        "after {:?}: {}",
        p.now.duration_since(start),
        p.client.describe()
    );
}

#[test]
fn a_new_message_tries_the_server_hello_that_came_again_first() {
    // the server's flight without its ServerKeyExchange, then its
    // retransmission with twelve forged ServerHellos behind its
    // ServerHello and the ServerKeyExchange last: the pass of the new
    // ServerKeyExchange went newest first and spent its 8 signature checks
    // on the forged ServerHellos (and 64 flights at most would have been
    // looked at), so the flight waited for the next retransmission (3 s).
    // The ServerHellos that came again are tried first now
    let mut p = pair(server12("server-p256"), config12(), "localhost");
    let start = p.now;
    let mut n = 0;
    drive_tampered(&mut p, Duration::from_millis(2500), |_, d| {
        let sh = hs_seqs(&d)
            .into_iter()
            .find(|(t, _)| *t == HandshakeType::SERVER_HELLO.0);
        let Some((_, seq)) = sh.filter(|_| n < 2) else {
            return Some(d);
        };
        n += 1;
        let mut msgs: Vec<(HandshakeType, u16, Vec<u8>)> = Vec::new();
        map_handshake(&d, |t, b| {
            msgs.push((t, seq + msgs.len() as u16, b.clone()));
        });
        assert_eq!(
            msgs[0].0,
            HandshakeType::SERVER_HELLO,
            "a whole flight in one datagram"
        );
        let is_ske = |m: &(HandshakeType, u16, Vec<u8>)| m.0 == HandshakeType::SERVER_KEY_EXCHANGE;
        let mut out = record(msgs[0].0, seq, &msgs[0].2);
        if n == 2 {
            for c in 1..=12u32 {
                let mut f = msgs[0].2.clone();
                rewrite_sh(&mut f, move |h, _| {
                    h.random[3..7].copy_from_slice(&c.to_be_bytes())
                });
                out.extend(record(HandshakeType::SERVER_HELLO, seq, &f));
            }
        }
        for (t, s, b) in msgs[1..].iter().filter(|m| !is_ske(m)) {
            out.extend(record(*t, *s, b));
        }
        if n == 2 {
            for (t, s, b) in msgs.iter().filter(|m| is_ske(m)) {
                out.extend(record(*t, *s, b));
            }
        }
        Some(out)
    });
    assert!(
        p.client.complete(),
        "after {:?}: {}",
        p.now.duration_since(start),
        p.client.describe()
    );
}

#[test]
#[ignore = "a probe: STARVE_SEEDS=n (from STARVE_SEED0) runs every case with n seeds"]
fn forged_flights_probe_by_seed() {
    let var = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (from, n) = (var("STARVE_SEED0", 0), var("STARVE_SEEDS", 100));
    let mut failed = Vec::new();
    for seed in from..from + n {
        for mtu in [300usize, 1200] {
            for per in [3u8, 6, 12, 24, 40] {
                for ahead in [true, false] {
                    for pre in [false, true] {
                        PRE.with(|x| *x.borrow_mut() = pre);
                        let (ok, st) = starve_seeded(mtu, per, ahead, Some(seed));
                        if !ok {
                            failed.push(format!(
                                "seed {seed} mtu {mtu} per {per} ahead {ahead} pre {pre}: {st}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} failed:\n{}",
        failed.len(),
        failed.join("\n")
    );
}
