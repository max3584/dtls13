//! Interoperability with pion/dtls v4 (Go, MIT), DTLS 1.3 and 1.2, both
//! ways, over real UDP on the loopback: the library's server against
//! pion's client, and the library's client against pion's server. The
//! peer is the small program of `interop/pion/` (`pion-peer`), which
//! echoes data and prints what it negotiated.
//!
//! The cases: pion's defaults (an X25519 share with X25519MLKEM768 listed:
//! the server's cookie HelloRetryRequest asks for the hybrid share, and
//! pion's ClientHello2 comes in fragments at its 1200-byte MTU), the
//! hybrid group alone, each classical group, each suite, each server key
//! type pion can verify, client certificates (P-256 and Ed25519), KeyUpdates both ways,
//! and in DTLS 1.2 the HelloVerifyRequest, each key type and suite and
//! client certificates. Our client: its defaults against pion's (the
//! hybrid ClientHello in two fragments), a HelloRetryRequest for each
//! classical group, suites, key types, client certificates, KeyUpdates
//! both ways, DTLS 1.2 alone and from a client with both versions.
//!
//! Ignored by default: pion is Go. The interop workflow
//! (`.github/workflows/interop.yml`, job `pion`) builds the peer and runs
//!
//! ```sh
//! (cd interop/pion && CGO_ENABLED=0 go build -o /tmp/pion-peer .)
//! PION_PEER=/tmp/pion-peer \
//!     cargo test -p dtls13 --features client --test handshake_pion -- --ignored
//! ```
//!
//! Without `PION_PEER` the tests say so and pass. `DTLS13_DEBUG_DUMP=1`
//! prints both sides even when a case passes.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::peer::{Process, UdpClient, UdpServer, client_key, client_verifier, fixtures};
use common::real_client::{ALL_GROUPS, full_key, real_builder};
use common::{FixedTime, NOW_UNIX};
use dtls13::codec::{CipherSuite, DtlsVersion, NamedGroup, SignatureScheme};
use dtls13::server::{ClientConfigBuilder, Event, KeyUpdateDirection, ServerConfig};

fn peer() -> Option<String> {
    let bin = std::env::var("PION_PEER").ok()?;
    assert!(
        std::path::Path::new(&bin).exists(),
        "PION_PEER={bin} does not exist"
    );
    Some(bin)
}

fn version_name(v: DtlsVersion) -> &'static str {
    match v {
        DtlsVersion::Dtls12 => "1.2",
        _ => "1.3",
    }
}

fn debug() -> bool {
    std::env::var("DTLS13_DEBUG_DUMP").is_ok()
}

// ------------------------------------------------------------ our server

/// pion's client against our server.
struct ServerCase {
    /// pion's `-version` (1.3, 1.2 or any) and the version that must be
    /// negotiated.
    pion_version: &'static str,
    version: DtlsVersion,
    /// More arguments for pion (`-curves`, `-suites`, `-mtu`).
    pion: &'static [&'static str],
    /// The server's key (a fixture, with its whole chain).
    key: &'static str,
    /// The server's groups (None: the defaults with X25519MLKEM768).
    groups: Option<&'static [NamedGroup]>,
    /// The server's versions (None: the defaults, DTLS 1.3 and 1.2).
    server_versions: Option<&'static [DtlsVersion]>,
    /// The server asks for a certificate (required).
    client_auth: bool,
    /// pion's certificate (a fixture).
    client_cert: Option<&'static str>,
    /// pion updates its keys (requesting ours) before its second ping.
    pion_key_update: bool,
    /// The server updates its keys (requesting pion's) after the first
    /// ping.
    server_key_update: bool,
    expect_group: NamedGroup,
    expect_suite: CipherSuite,
    /// The ClientHello came in fragments (the acceptor's pool).
    expect_fragmented: bool,
}

const SERVER: ServerCase = ServerCase {
    pion_version: "1.3",
    version: DtlsVersion::Dtls13,
    pion: &[],
    key: "server-p256",
    groups: None,
    server_versions: None,
    client_auth: false,
    client_cert: None,
    pion_key_update: false,
    server_key_update: false,
    expect_group: NamedGroup::X25519_MLKEM768,
    expect_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
    expect_fragmented: false,
};

const SERVER12: ServerCase = ServerCase {
    pion_version: "1.2",
    version: DtlsVersion::Dtls12,
    expect_group: NamedGroup::X25519,
    expect_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ..SERVER
};

fn serve(name: &str, case: ServerCase) {
    let Some(bin) = peer() else {
        eprintln!("{name}: skipped, PION_PEER is not set");
        return;
    };
    let fx = fixtures();
    let mut b = ServerConfig::builder()
        .with_single_cert(full_key(case.key))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
        .with_groups(case.groups.unwrap_or(ALL_GROUPS));
    if case.client_auth {
        b = b.with_client_cert_verifier(client_verifier(true));
    }
    if let Some(v) = case.server_versions {
        b = b.with_versions(v);
    }
    let mut server = UdpServer::new(b.build().unwrap(), None);
    let pings = if case.server_key_update { 3 } else { 2 };
    let mut args: Vec<String> = vec![
        "-mode".into(),
        "client".into(),
        "-addr".into(),
        format!("127.0.0.1:{}", server.port()),
        "-version".into(),
        case.pion_version.into(),
        "-ca".into(),
        format!("{fx}/root-p256.der,{fx}/root-p384.der,{fx}/root-ed25519.der"),
        "-server-name".into(),
        "localhost".into(),
        "-pings".into(),
        pings.to_string(),
    ];
    if let Some(c) = case.client_cert {
        let root = if c.ends_with("ed25519") {
            "root-ed25519"
        } else {
            "root-p256"
        };
        args.extend([
            "-cert".into(),
            format!("{fx}/{c}.der,{fx}/{root}.der"),
            "-key".into(),
            format!("{fx}/{c}.key.der"),
        ]);
    }
    if case.pion_key_update {
        args.push("-key-update".into());
    }
    args.extend(case.pion.iter().map(|s| s.to_string()));
    let mut pion = Process::spawn(&bin, &args);

    server.until(
        "the handshake",
        Duration::from_secs(20),
        &mut pion,
        |s, _| s.complete(),
    );
    if case.server_key_update {
        server.until("ping 1", Duration::from_secs(10), &mut pion, |s, _| {
            s.got("ping 1")
        });
        // a KeyUpdate waits for the ACK of the session ticket (RFC 9147
        // §8): try again until it goes
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while server.key_update(true).is_err() {
            assert!(std::time::Instant::now() < end, "{}", server.dump());
            server.step(Duration::from_millis(20));
        }
    }
    server.until(
        "pion's close",
        Duration::from_secs(20),
        &mut pion,
        |s, _| s.events.contains(&Event::PeerClosed),
    );
    let status = pion.wait_exit(Duration::from_secs(5));
    let dump = format!("{name}\n{}\n{}", server.dump(), pion.dump());
    assert!(status.is_some_and(|s| s.success()), "{dump}");
    let out = pion.text();
    for i in 1..=pings {
        assert!(out.contains(&format!("echo ping {i}")), "{dump}");
    }
    assert!(
        out.contains(&format!(
            "handshake version={} suite={}",
            version_name(case.version),
            case.expect_suite.name().unwrap()
        )),
        "{dump}"
    );
    let conn = server.conn.as_ref().unwrap();
    let n = conn.negotiated();
    assert_eq!(n.version, case.version, "{dump}");
    assert_eq!(n.cipher_suite, case.expect_suite, "{dump}");
    assert_eq!(n.group, case.expect_group, "{dump}");
    assert!(server.hello_retries > 0, "{dump}");
    assert_eq!(server.pending > 0, case.expect_fragmented, "{dump}");
    assert_eq!(
        conn.peer_certificates().is_some(),
        case.client_cert.is_some(),
        "{dump}"
    );
    if case.pion_key_update || case.server_key_update {
        assert!(server.key_updated(KeyUpdateDirection::Receiving), "{dump}");
        assert!(server.key_updated(KeyUpdateDirection::Sending), "{dump}");
    }
    if case.pion_key_update {
        assert!(out.contains("key update done"), "{dump}");
    }
    if debug() {
        eprintln!("{dump}");
    }
}

macro_rules! server_cases {
    ($($name:ident: $case:expr;)*) => {
        $(
            #[test]
            #[ignore = "needs the pion peer (PION_PEER)"]
            fn $name() {
                serve(stringify!($name), $case);
            }
        )*
    };
}

server_cases! {
    // pion's defaults: an X25519 share, X25519MLKEM768 listed second; the
    // cookie HelloRetryRequest asks for the hybrid share, and the 1.3 kB
    // ClientHello2 comes in two fragments at pion's MTU (1200)
    server_defaults: ServerCase { expect_fragmented: true, ..SERVER };
    // the hybrid group alone
    server_hybrid_only: ServerCase {
        pion: &["-curves", "X25519MLKEM768"],
        expect_fragmented: true,
        ..SERVER
    };
    server_x25519: ServerCase {
        pion: &["-curves", "X25519"],
        expect_group: NamedGroup::X25519,
        ..SERVER
    };
    server_secp256r1: ServerCase {
        pion: &["-curves", "P-256"],
        expect_group: NamedGroup::SECP256R1,
        ..SERVER
    };
    server_secp384r1_p384: ServerCase {
        pion: &["-curves", "P-384"],
        key: "server-p384",
        expect_group: NamedGroup::SECP384R1,
        ..SERVER
    };
    server_aes256: ServerCase {
        pion: &["-curves", "X25519", "-suites", "TLS_AES_256_GCM_SHA384"],
        expect_group: NamedGroup::X25519,
        expect_suite: CipherSuite::TLS_AES_256_GCM_SHA384,
        ..SERVER
    };
    server_chacha20: ServerCase {
        pion: &["-curves", "X25519", "-suites", "TLS_CHACHA20_POLY1305_SHA256"],
        expect_group: NamedGroup::X25519,
        expect_suite: CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        ..SERVER
    };
    // No Ed25519 server key against pion's client: pion/dtls v4.0.3
    // refuses every certificate signed with Ed25519 ("certificate uses a
    // signature algorithm that is not allowed", in DTLS 1.3 and 1.2).
    // `signaturehash.FromCertificate` maps x509.PureEd25519 to
    // {hash.None, Ed25519}, but the default list it is compared with
    // (`signaturehash.Algorithms`) has {hash.Ed25519, Ed25519}, so
    // `ValidateCertificateSignatureAlgorithms`
    // (internal/handshakecrypto/crypto.go) never matches (interop/README.md).
    // Ed25519 client certificates go the other way: our server verifies
    // them.
    server_client_auth_p256: ServerCase {
        client_auth: true,
        client_cert: Some("client-p256"),
        expect_fragmented: true,
        ..SERVER
    };
    server_key_update_pion: ServerCase {
        pion_key_update: true,
        expect_fragmented: true,
        ..SERVER
    };
    server_key_update_server: ServerCase {
        server_key_update: true,
        expect_fragmented: true,
        ..SERVER
    };
    // pion with both versions: DTLS 1.3
    server_any_version: ServerCase { pion_version: "any", expect_fragmented: true, ..SERVER };
    server_dtls12: SERVER12;
    // pion with both versions, the server with DTLS 1.2 only
    server_dtls12_from_both: ServerCase {
        pion_version: "any",
        server_versions: Some(&[DtlsVersion::Dtls12]),
        ..SERVER12
    };
    server_dtls12_secp384r1_p384: ServerCase {
        pion: &["-curves", "P-384"],
        key: "server-p384",
        expect_group: NamedGroup::SECP384R1,
        expect_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ..SERVER12
    };
    server_dtls12_aes256: ServerCase {
        pion: &["-suites", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"],
        expect_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ..SERVER12
    };
    server_dtls12_chacha20: ServerCase {
        pion: &["-suites", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"],
        expect_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ..SERVER12
    };
    server_dtls12_client_auth_p256: ServerCase {
        client_auth: true,
        client_cert: Some("client-p256"),
        ..SERVER12
    };
    server_dtls12_client_auth_ed25519: ServerCase {
        client_auth: true,
        client_cert: Some("client-ed25519"),
        ..SERVER12
    };
}

// ------------------------------------------------------------ our client

/// Our client against pion's server.
struct ClientCase {
    pion_version: &'static str,
    version: DtlsVersion,
    /// More arguments for pion (`-curves`, `-suites`).
    pion: &'static [&'static str],
    key: &'static str,
    client: fn(ClientConfigBuilder) -> ClientConfigBuilder,
    /// pion requires a certificate, and ours is this fixture.
    client_cert: Option<&'static str>,
    /// Our client updates its keys (requesting pion's) after the first
    /// echo.
    client_key_update: bool,
    /// pion updates its keys (requesting ours) after the first echo.
    pion_key_update: bool,
    expect_group: NamedGroup,
    expect_suite: CipherSuite,
    expect_scheme: SignatureScheme,
    expect_hrr: u64,
}

/// pion's DTLS 1.3 server always sends a HelloRetryRequest with a cookie.
const CLIENT: ClientCase = ClientCase {
    pion_version: "1.3",
    version: DtlsVersion::Dtls13,
    pion: &[],
    key: "server-p256",
    client: |b| b,
    client_cert: None,
    client_key_update: false,
    pion_key_update: false,
    expect_group: NamedGroup::X25519_MLKEM768,
    expect_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
    expect_scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
    expect_hrr: 1,
};

/// DTLS 1.2: pion's HelloVerifyRequest is not counted as a
/// HelloRetryRequest.
const CLIENT12: ClientCase = ClientCase {
    pion_version: "1.2",
    version: DtlsVersion::Dtls12,
    expect_group: NamedGroup::X25519,
    expect_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    expect_hrr: 0,
    ..CLIENT
};

fn connect(name: &str, case: ClientCase) {
    let Some(bin) = peer() else {
        eprintln!("{name}: skipped, PION_PEER is not set");
        return;
    };
    let fx = fixtures();
    let chain: &[&str] = match case.key {
        "server-p384" => &["inter-p384", "root-p384"],
        "server-ed25519" => &["root-ed25519"],
        _ => &["root-p256"],
    };
    let mut certs = format!("{fx}/{}.der", case.key);
    for c in chain {
        certs.push_str(&format!(",{fx}/{c}.der"));
    }
    let mut args: Vec<String> = vec![
        "-mode".into(),
        "server".into(),
        "-addr".into(),
        "127.0.0.1:0".into(),
        "-version".into(),
        case.pion_version.into(),
        "-cert".into(),
        certs,
        "-key".into(),
        format!("{fx}/{}.key.der", case.key),
    ];
    if case.client_cert.is_some() {
        args.extend([
            "-client-auth".into(),
            "require".into(),
            "-ca".into(),
            format!("{fx}/root-p256.der,{fx}/root-ed25519.der"),
        ]);
    }
    if case.pion_key_update {
        args.push("-key-update".into());
    }
    args.extend(case.pion.iter().map(|s| s.to_string()));
    let mut pion = Process::spawn(&bin, &args);
    assert!(
        pion.wait_for("listening ", Duration::from_secs(10)),
        "{}",
        pion.dump()
    );
    let port: u16 = pion
        .text()
        .lines()
        .find_map(|l| l.strip_prefix("listening 127.0.0.1:"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut b = (case.client)(real_builder());
    if let Some(c) = case.client_cert {
        b = b.with_client_cert(client_key(c));
    }
    let mut client = UdpClient::new(Arc::new(b.build().unwrap()), port, "localhost");
    client.until(
        "the handshake",
        Duration::from_secs(20),
        &mut pion,
        |c, _| c.complete(),
    );
    let ping = |client: &mut UdpClient, pion: &mut Process, i: u32| {
        let text = format!("ping-{i}");
        client.send(text.as_bytes());
        client.until("the echo", Duration::from_secs(10), pion, |c, _| {
            c.got(&text)
        });
    };
    ping(&mut client, &mut pion, 1);
    if case.client_key_update {
        client
            .conn
            .key_update(std::time::Instant::now(), true)
            .unwrap();
        client.until(
            "our KeyUpdate acknowledged",
            Duration::from_secs(10),
            &mut pion,
            |c, _| c.key_updated(KeyUpdateDirection::Sending),
        );
    }
    if case.pion_key_update {
        client.until(
            "pion's KeyUpdate",
            Duration::from_secs(10),
            &mut pion,
            |c, p| {
                c.key_updated(KeyUpdateDirection::Receiving) && p.text().contains("key update done")
            },
        );
    }
    ping(&mut client, &mut pion, 2);
    if case.client_key_update || case.pion_key_update {
        client.until(
            "the KeyUpdates both ways",
            Duration::from_secs(10),
            &mut pion,
            |c, _| {
                c.key_updated(KeyUpdateDirection::Sending)
                    && c.key_updated(KeyUpdateDirection::Receiving)
            },
        );
    }
    client.close();
    let status = pion.wait_exit(Duration::from_secs(10));
    let dump = format!("{name}\n{}\n{}", client.dump(), pion.dump());
    assert!(status.is_some_and(|s| s.success()), "{dump}");
    let out = pion.text();
    assert!(out.contains("closed"), "{dump}");
    assert!(
        out.contains(&format!(
            "handshake version={} suite={} peer_certificates={}",
            version_name(case.version),
            case.expect_suite.name().unwrap(),
            if case.client_cert.is_some() { 2 } else { 0 }
        )),
        "{dump}"
    );
    let n = client.conn.negotiated().unwrap();
    assert_eq!(client.conn.version(), case.version, "{dump}");
    assert_eq!(n.version, case.version, "{dump}");
    assert_eq!(n.cipher_suite, case.expect_suite, "{dump}");
    assert_eq!(n.group, case.expect_group, "{dump}");
    assert_eq!(n.signature_scheme, case.expect_scheme, "{dump}");
    assert_eq!(
        client.conn.stats().hello_retry_requests,
        case.expect_hrr,
        "{dump}"
    );
    if debug() {
        eprintln!("{dump}");
    }
}

macro_rules! client_cases {
    ($($name:ident: $case:expr;)*) => {
        $(
            #[test]
            #[ignore = "needs the pion peer (PION_PEER)"]
            fn $name() {
                connect(stringify!($name), $case);
            }
        )*
    };
}

client_cases! {
    // the defaults of both: X25519MLKEM768 (our ClientHello in two
    // fragments at our MTU, 1200)
    client_defaults: CLIENT;
    // a server without the hybrid group: X25519 from our second share
    client_x25519: ClientCase {
        pion: &["-curves", "X25519"],
        expect_group: NamedGroup::X25519,
        ..CLIENT
    };
    // each NIST group: pion's one HelloRetryRequest asks for the share
    // (and has the cookie)
    client_secp256r1: ClientCase {
        pion: &["-curves", "P-256"],
        expect_group: NamedGroup::SECP256R1,
        ..CLIENT
    };
    client_secp384r1_p384: ClientCase {
        pion: &["-curves", "P-384"],
        key: "server-p384",
        expect_group: NamedGroup::SECP384R1,
        expect_scheme: SignatureScheme::ECDSA_SECP384R1_SHA384,
        ..CLIENT
    };
    client_aes256: ClientCase {
        client: |b| b.with_cipher_suites(&[CipherSuite::TLS_AES_256_GCM_SHA384]),
        expect_suite: CipherSuite::TLS_AES_256_GCM_SHA384,
        ..CLIENT
    };
    client_chacha20_ed25519: ClientCase {
        client: |b| b.with_cipher_suites(&[CipherSuite::TLS_CHACHA20_POLY1305_SHA256]),
        key: "server-ed25519",
        expect_suite: CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        expect_scheme: SignatureScheme::ED25519,
        ..CLIENT
    };
    // No Ed25519 client certificate for pion's server: it refuses
    // certificates signed with Ed25519 (see `server_client_auth_p256`)
    client_client_auth_p256: ClientCase { client_cert: Some("client-p256"), ..CLIENT };
    client_key_update_client: ClientCase { client_key_update: true, ..CLIENT };
    client_key_update_pion: ClientCase { pion_key_update: true, ..CLIENT };
    // our client with DTLS 1.2 only
    client_dtls12: ClientCase {
        client: |b| b.with_versions(&[DtlsVersion::Dtls12]),
        ..CLIENT12
    };
    // our client with both versions, pion with DTLS 1.2 only
    client_dtls12_from_both: CLIENT12;
    // our client with DTLS 1.2 only, pion with both versions (the
    // downgrade sentinel of RFC 8446 §4.1.3, which a client that offered
    // DTLS 1.2 only takes)
    client_dtls12_to_both: ClientCase {
        pion_version: "any",
        client: |b| b.with_versions(&[DtlsVersion::Dtls12]),
        ..CLIENT12
    };
    // pion signs its ServerKeyExchange with the P-384 key and SHA-256,
    // which DTLS 1.2 allows (RFC 5246 §7.4.1.4.1: the hash is not bound
    // to the curve); 0x0403 is ecdsa_secp256r1_sha256 only in TLS 1.3
    client_dtls12_p384: ClientCase {
        key: "server-p384",
        expect_scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        ..CLIENT12
    };
    client_dtls12_ed25519: ClientCase {
        key: "server-ed25519",
        expect_scheme: SignatureScheme::ED25519,
        ..CLIENT12
    };
    client_dtls12_chacha20: ClientCase {
        client: |b| {
            b.with_dtls12_cipher_suites(&[
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ])
        },
        expect_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ..CLIENT12
    };
    client_dtls12_client_auth_p256: ClientCase { client_cert: Some("client-p256"), ..CLIENT12 };
}
