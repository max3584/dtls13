//! Interoperability with wolfSSL's DTLS 1.3 and 1.2 example client and
//! server (`examples/client/client -u`, `examples/server/server -u`), over
//! real UDP on the loopback: the library's server against wolfSSL's
//! client, and the library's client against wolfSSL's server.
//!
//! wolfSSL is GPL-3.0: it is only run, as a black box, built from its
//! release tarball by the interop workflow; its sources are not read
//! (interop/README.md). The options come from the wolfSSL manual
//! (chapter 3, "Getting Started") and the programs' `--help`.
//!
//! The cases: wolfSSL's defaults, X25519MLKEM768 (`--pqc`), the classical
//! groups the server or the client is limited to, each server key type,
//! client certificates (P-256 and Ed25519), KeyUpdates both ways (`-I`,
//! `-U`, and ours), and DTLS 1.2. wolfSSL's client sends one message and
//! reads the answer: the server echoes it; wolfSSL's server answers the
//! client's message with a message of its own.
//!
//! Ignored by default. The interop workflow
//! (`.github/workflows/interop.yml`, job `wolfssl`) builds wolfSSL and
//! runs
//!
//! ```sh
//! WOLFSSL_ROOT=/path/to/wolfssl \
//! WOLFSSL_CLIENT=/path/to/wolfssl/examples/client/client \
//! WOLFSSL_SERVER=/path/to/wolfssl/examples/server/server \
//!     cargo test -p dtls13 --features client --test handshake_wolfssl -- --ignored
//! ```
//!
//! Without them the tests say so and pass. `DTLS13_DEBUG_DUMP=1` prints
//! both sides even when a case passes.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::peer::{
    Process, UdpClient, UdpServer, client_key, client_verifier, free_port, pem_dir,
};
use common::real_client::{ALL_GROUPS, full_key, real_builder};
use common::{FixedTime, NOW_UNIX};
use dtls13::codec::{CipherSuite, DtlsVersion, NamedGroup, SignatureScheme};
use dtls13::server::{ClientConfigBuilder, KeyUpdateDirection, ServerConfig};

fn bin(var: &str) -> Option<String> {
    let bin = std::env::var(var).ok()?;
    assert!(
        std::path::Path::new(&bin).exists(),
        "{var}={bin} does not exist"
    );
    Some(bin)
}

/// The directory the example programs run in (`WOLFSSL_ROOT`, with the
/// release's `certs/`): their default files are under `./certs/` (the
/// manual), and the tests give their own.
fn root() -> Option<String> {
    std::env::var("WOLFSSL_ROOT").ok()
}

/// `DTLS13_WOLFSSL_EXTRA="-J n"` adds arguments to the example program,
/// for experiments.
fn extra() -> Vec<String> {
    std::env::var("DTLS13_WOLFSSL_EXTRA")
        .map(|v| v.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn debug() -> bool {
    std::env::var("DTLS13_DEBUG_DUMP").is_ok()
}

/// `-v 4` (DTLS 1.3) or `-v 3` (DTLS 1.2), with `-u`.
fn version_args(v: DtlsVersion) -> [&'static str; 3] {
    match v {
        DtlsVersion::Dtls12 => ["-u", "-v", "3"],
        _ => ["-u", "-v", "4"],
    }
}

// ------------------------------------------------------------ our server

/// wolfSSL's client against our server.
struct ServerCase {
    version: DtlsVersion,
    /// More arguments for wolfSSL's client.
    wolfssl: &'static [&'static str],
    key: &'static str,
    groups: Option<&'static [NamedGroup]>,
    /// The server requires a client certificate, and the client has this
    /// one.
    client_cert: Option<&'static str>,
    /// The client updates its keys (`-I`).
    client_key_update: bool,
    /// The server updates its keys (requesting the client's) before it
    /// echoes.
    server_key_update: bool,
    expect_group: Option<NamedGroup>,
    expect_suite: Option<CipherSuite>,
    expect_fragmented: Option<bool>,
}

/// wolfSSL's client sends a small first ClientHello; the server's cookie
/// HelloRetryRequest asks for the hybrid share, and wolfSSL's second
/// ClientHello comes in fragments (`--enable-dtls-frag-ch`).
const SERVER: ServerCase = ServerCase {
    version: DtlsVersion::Dtls13,
    wolfssl: &[],
    key: "server-p256",
    groups: None,
    client_cert: None,
    client_key_update: false,
    server_key_update: false,
    expect_group: Some(NamedGroup::X25519_MLKEM768),
    expect_suite: Some(CipherSuite::TLS_AES_128_GCM_SHA256),
    expect_fragmented: Some(true),
};

const SERVER12: ServerCase = ServerCase {
    version: DtlsVersion::Dtls12,
    expect_group: Some(NamedGroup::X25519),
    expect_suite: Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
    expect_fragmented: Some(false),
    ..SERVER
};

fn serve(name: &str, case: ServerCase) {
    let Some(bin) = bin("WOLFSSL_CLIENT") else {
        eprintln!("{name}: skipped, WOLFSSL_CLIENT is not set");
        return;
    };
    let pem = pem_dir();
    let mut b = ServerConfig::builder()
        .with_single_cert(full_key(case.key))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
        .with_groups(case.groups.unwrap_or(ALL_GROUPS));
    if case.client_cert.is_some() {
        b = b.with_client_cert_verifier(client_verifier(true));
    }
    let mut server = UdpServer::new(b.build().unwrap(), None);
    server.echo = !case.server_key_update;
    let mut args: Vec<String> = version_args(case.version)
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend([
        "-h".into(),
        "127.0.0.1".into(),
        "-p".into(),
        server.port().to_string(),
        "-A".into(),
        format!("{pem}/roots.pem"),
    ]);
    match case.client_cert {
        Some(c) => args.extend([
            "-c".into(),
            format!("{pem}/{c}.chain.pem"),
            "-k".into(),
            format!("{pem}/{c}.key.pem"),
        ]),
        None => args.push("-x".into()),
    }
    if case.client_key_update {
        args.push("-I".into());
    }
    args.extend(case.wolfssl.iter().map(|s| s.to_string()));
    args.extend(extra());
    let mut wolfssl = Process::spawn_in(&bin, &args, root().as_deref());

    server.until(
        "the handshake",
        Duration::from_secs(20),
        &mut wolfssl,
        |s, _| s.complete(),
    );
    server.until(
        "the client's message",
        Duration::from_secs(10),
        &mut wolfssl,
        |s, _| !s.received.is_empty(),
    );
    if case.server_key_update {
        // a KeyUpdate waits for the ACK of the session ticket (RFC 9147
        // §8): try again until it goes
        let end = Instant::now() + Duration::from_secs(5);
        while server.key_update(true).is_err() {
            assert!(Instant::now() < end, "{}", server.dump());
            server.step(Duration::from_millis(20));
        }
        let data = server.received[0].clone();
        server.send(&data);
    }
    // until wolfSSL's client exits (after the echo)
    server.until(
        "the client's exit",
        Duration::from_secs(15),
        &mut wolfssl,
        |_, p| p.exited().is_some(),
    );
    // what is still in flight
    let end = Instant::now() + Duration::from_millis(300);
    while Instant::now() < end {
        server.step(Duration::from_millis(20));
    }
    let status = wolfssl.wait_exit(Duration::from_secs(1));
    let dump = format!("{name}\n{}\n{}", server.dump(), wolfssl.dump());
    let conn = server.conn.as_ref().unwrap();
    let n = conn.negotiated();
    eprintln!(
        "{name}: negotiated {n:?}, HelloRetryRequests {}, ClientHello fragments pooled {}",
        server.hello_retries, server.pending
    );
    assert!(status.is_some_and(|s| s.success()), "{dump}");
    // the client printed the echo of its message
    let message = String::from_utf8_lossy(&server.received[0]).into_owned();
    let message = message.trim_end_matches(['\0', '\n']);
    assert!(wolfssl.text().contains(message), "{dump}");
    assert_eq!(n.version, case.version, "{dump}");
    if let Some(g) = case.expect_group {
        assert_eq!(n.group, g, "{dump}");
    }
    if let Some(s) = case.expect_suite {
        assert_eq!(n.cipher_suite, s, "{dump}");
    }
    if let Some(f) = case.expect_fragmented {
        assert_eq!(server.pending > 0, f, "{dump}");
    }
    assert!(server.hello_retries > 0, "{dump}");
    assert_eq!(
        conn.peer_certificates().is_some(),
        case.client_cert.is_some(),
        "{dump}"
    );
    if case.client_key_update {
        assert!(server.key_updated(KeyUpdateDirection::Receiving), "{dump}");
    }
    if case.server_key_update {
        assert!(server.key_updated(KeyUpdateDirection::Sending), "{dump}");
    }
    if debug() {
        eprintln!("{dump}");
    }
}

macro_rules! server_cases {
    ($($name:ident: $case:expr;)*) => {
        $(
            #[test]
            #[ignore = "needs wolfSSL's example client (WOLFSSL_CLIENT)"]
            fn $name() {
                serve(stringify!($name), $case);
            }
        )*
    };
}

server_cases! {
    server_defaults: SERVER;
    // the hybrid key share alone
    server_hybrid: ServerCase {
        wolfssl: &["--pqc", "X25519MLKEM768"],
        expect_group: Some(NamedGroup::X25519_MLKEM768),
        ..SERVER
    };
    // a server limited to one classical group
    server_x25519: ServerCase {
        groups: Some(&[NamedGroup::X25519]),
        expect_group: Some(NamedGroup::X25519),
        expect_fragmented: Some(false),
        ..SERVER
    };
    server_secp256r1: ServerCase {
        groups: Some(&[NamedGroup::SECP256R1]),
        expect_group: Some(NamedGroup::SECP256R1),
        expect_fragmented: Some(false),
        ..SERVER
    };
    server_p384: ServerCase { key: "server-p384", ..SERVER };
    server_ed25519: ServerCase { key: "server-ed25519", ..SERVER };
    server_client_auth_p256: ServerCase { client_cert: Some("client-p256"), ..SERVER };
    server_client_auth_ed25519: ServerCase { client_cert: Some("client-ed25519"), ..SERVER };
    server_key_update_client: ServerCase { client_key_update: true, ..SERVER };
    server_key_update_server: ServerCase { server_key_update: true, ..SERVER };
    server_dtls12: SERVER12;
    server_dtls12_secp256r1: ServerCase {
        groups: Some(&[NamedGroup::SECP256R1]),
        expect_group: Some(NamedGroup::SECP256R1),
        ..SERVER12
    };
    server_dtls12_p384: ServerCase { key: "server-p384", ..SERVER12 };
    server_dtls12_ed25519: ServerCase { key: "server-ed25519", ..SERVER12 };
    server_dtls12_client_auth_p256: ServerCase { client_cert: Some("client-p256"), ..SERVER12 };
    server_dtls12_client_auth_ed25519: ServerCase {
        client_cert: Some("client-ed25519"),
        ..SERVER12
    };
}

// ------------------------------------------------------------ our client

/// Our client against wolfSSL's server.
struct ClientCase {
    version: DtlsVersion,
    /// More arguments for wolfSSL's server.
    wolfssl: &'static [&'static str],
    key: &'static str,
    client: fn(ClientConfigBuilder) -> ClientConfigBuilder,
    /// wolfSSL's server requires a certificate, and ours is this fixture.
    client_cert: Option<&'static str>,
    /// Our client updates its keys (requesting the server's) before it
    /// sends.
    client_key_update: bool,
    /// wolfSSL's server updates its keys (`-U`).
    server_key_update: bool,
    expect_group: Option<NamedGroup>,
    expect_suite: Option<CipherSuite>,
    expect_scheme: Option<SignatureScheme>,
}

/// Our defaults on a 1500-byte path (an MTU of 1472: the hybrid
/// ClientHello in one datagram, see `client_cases!`): wolfSSL's server
/// takes X25519MLKEM768 and prefers AES-256-GCM.
const CLIENT: ClientCase = ClientCase {
    version: DtlsVersion::Dtls13,
    wolfssl: &[],
    key: "server-p256",
    client: |b| b.with_mtu(1472),
    client_cert: None,
    client_key_update: false,
    server_key_update: false,
    expect_group: Some(NamedGroup::X25519_MLKEM768),
    expect_suite: Some(CipherSuite::TLS_AES_256_GCM_SHA384),
    expect_scheme: Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
};

/// DTLS 1.2: wolfSSL's server prefers AES-256-GCM, and signs with
/// SHA-256 whatever the curve of its key (as DTLS 1.2 allows).
const CLIENT12: ClientCase = ClientCase {
    version: DtlsVersion::Dtls12,
    client: |b| b.with_versions(&[DtlsVersion::Dtls12]),
    expect_group: Some(NamedGroup::X25519),
    expect_suite: Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
    ..CLIENT
};

fn connect(name: &str, case: ClientCase) {
    let Some(bin) = bin("WOLFSSL_SERVER") else {
        eprintln!("{name}: skipped, WOLFSSL_SERVER is not set");
        return;
    };
    let pem = pem_dir();
    let port = free_port();
    let mut args: Vec<String> = version_args(case.version)
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend([
        "-p".into(),
        port.to_string(),
        "-c".into(),
        format!("{pem}/{}.chain.pem", case.key),
        "-k".into(),
        format!("{pem}/{}.key.pem", case.key),
    ]);
    match case.client_cert {
        Some(_) => args.extend(["-A".into(), format!("{pem}/roots.pem")]),
        None => args.push("-d".into()),
    }
    if case.server_key_update {
        args.push("-U".into());
    }
    args.extend(case.wolfssl.iter().map(|s| s.to_string()));
    args.extend(extra());
    let mut wolfssl = Process::spawn_in(&bin, &args, root().as_deref());
    // the server binds its socket at once; our ClientHello is resent
    // until it is there anyway
    std::thread::sleep(Duration::from_millis(300));
    let mut b = (case.client)(real_builder());
    if let Some(c) = case.client_cert {
        b = b.with_client_cert(client_key(c));
    }
    let mut client = UdpClient::new(Arc::new(b.build().unwrap()), port, "localhost");
    client.until(
        "the handshake",
        Duration::from_secs(20),
        &mut wolfssl,
        |c, _| c.complete(),
    );
    if case.client_key_update {
        client.conn.key_update(Instant::now(), true).unwrap();
        client.until(
            "our KeyUpdate acknowledged",
            Duration::from_secs(10),
            &mut wolfssl,
            |c, _| c.key_updated(KeyUpdateDirection::Sending),
        );
    }
    client.send(b"ping from dtls13\n");
    client.until(
        "the server's answer",
        Duration::from_secs(10),
        &mut wolfssl,
        |c, _| !c.received.is_empty(),
    );
    if case.server_key_update || case.client_key_update {
        client.until(
            "the server's KeyUpdate",
            Duration::from_secs(10),
            &mut wolfssl,
            |c, _| c.key_updated(KeyUpdateDirection::Receiving),
        );
    }
    client.close();
    let status = wolfssl.wait_exit(Duration::from_secs(10));
    let dump = format!("{name}\n{}\n{}", client.dump(), wolfssl.dump());
    let n = client.conn.negotiated().unwrap();
    eprintln!(
        "{name}: negotiated {n:?}, HelloRetryRequests {}, answer {:?}",
        client.conn.stats().hello_retry_requests,
        String::from_utf8_lossy(&client.received)
    );
    assert!(status.is_some_and(|s| s.success()), "{dump}");
    assert!(wolfssl.text().contains("ping from dtls13"), "{dump}");
    assert_eq!(client.conn.version(), case.version, "{dump}");
    assert_eq!(n.version, case.version, "{dump}");
    if let Some(g) = case.expect_group {
        assert_eq!(n.group, g, "{dump}");
    }
    if let Some(s) = case.expect_suite {
        assert_eq!(n.cipher_suite, s, "{dump}");
    }
    if let Some(s) = case.expect_scheme {
        assert_eq!(n.signature_scheme, s, "{dump}");
    }
    if debug() {
        eprintln!("{dump}");
    }
}

macro_rules! client_cases {
    ($($name:ident: $case:expr;)*) => {
        $(
            #[test]
            #[ignore = "needs wolfSSL's example server (WOLFSSL_SERVER)"]
            fn $name() {
                connect(stringify!($name), $case);
            }
        )*
    };
}

client_cases! {
    // No case with our ClientHello1 in fragments: wolfSSL 5.9.4's server
    // never answers a fragmented first ClientHello, in DTLS 1.3 (with or
    // without its cookie, `-J n`) and in DTLS 1.2. Our default client at
    // its default MTU (1200) sends its 1381-byte hybrid ClientHello in
    // two records (1166 + 215 bytes, message_seq 0): the server stays
    // silent through every retransmission, and answers the same hello in
    // one datagram at once (`client_hybrid_one_datagram`). Its own client
    // sends a small first ClientHello and fragments only the second,
    // after the cookie, which the server reassembles (seen in packet
    // captures; interop/README.md). Hence the 1500-byte path of `CLIENT`.
    //
    // our defaults with the hybrid share, in one datagram
    client_hybrid_one_datagram: CLIENT;
    // an X25519 share, X25519MLKEM768 listed, and a server whose key
    // share is the hybrid group (`--pqc`): its HelloRetryRequest asks for
    // the hybrid share, and our ClientHello2 comes in two fragments at
    // our default MTU
    client_hybrid_via_hrr: ClientCase {
        wolfssl: &["--pqc", "X25519MLKEM768"],
        client: |b| b.with_key_shares(&[NamedGroup::X25519]),
        expect_group: Some(NamedGroup::X25519_MLKEM768),
        ..CLIENT
    };
    // our client limited to one classical group
    client_x25519: ClientCase {
        client: |b| b.with_groups(&[NamedGroup::X25519]),
        expect_group: Some(NamedGroup::X25519),
        ..CLIENT
    };
    client_secp256r1: ClientCase {
        client: |b| b.with_groups(&[NamedGroup::SECP256R1]),
        expect_group: Some(NamedGroup::SECP256R1),
        ..CLIENT
    };
    client_aes128: ClientCase {
        client: |b| {
            b.with_mtu(1472)
                .with_cipher_suites(&[CipherSuite::TLS_AES_128_GCM_SHA256])
        },
        expect_suite: Some(CipherSuite::TLS_AES_128_GCM_SHA256),
        ..CLIENT
    };
    client_chacha20: ClientCase {
        client: |b| {
            b.with_mtu(1472)
                .with_cipher_suites(&[CipherSuite::TLS_CHACHA20_POLY1305_SHA256])
        },
        expect_suite: Some(CipherSuite::TLS_CHACHA20_POLY1305_SHA256),
        ..CLIENT
    };
    client_p384: ClientCase {
        key: "server-p384",
        expect_scheme: Some(SignatureScheme::ECDSA_SECP384R1_SHA384),
        ..CLIENT
    };
    client_ed25519: ClientCase {
        key: "server-ed25519",
        expect_scheme: Some(SignatureScheme::ED25519),
        ..CLIENT
    };
    client_client_auth_p256: ClientCase { client_cert: Some("client-p256"), ..CLIENT };
    client_client_auth_ed25519: ClientCase { client_cert: Some("client-ed25519"), ..CLIENT };
    client_key_update_client: ClientCase { client_key_update: true, ..CLIENT };
    client_key_update_server: ClientCase { server_key_update: true, ..CLIENT };
    client_dtls12: CLIENT12;
    // our client with both versions (its hybrid ClientHello in one
    // datagram), wolfSSL's server with DTLS 1.2
    client_dtls12_from_both: ClientCase { client: |b| b.with_mtu(1472), ..CLIENT12 };
    // the P-384 key: wolfSSL's server takes the P-384 group
    client_dtls12_p384: ClientCase {
        key: "server-p384",
        expect_group: Some(NamedGroup::SECP384R1),
        ..CLIENT12
    };
    client_dtls12_ed25519: ClientCase {
        key: "server-ed25519",
        expect_scheme: Some(SignatureScheme::ED25519),
        ..CLIENT12
    };
    client_dtls12_client_auth_p256: ClientCase { client_cert: Some("client-p256"), ..CLIENT12 };
}
