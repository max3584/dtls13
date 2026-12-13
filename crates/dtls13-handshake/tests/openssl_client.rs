//! Interoperability of the library's client (`ClientConnection`, M13) with
//! OpenSSL's DTLS 1.3 and 1.2 servers (`openssl s_server -dtls1_3`,
//! `-dtls1_2`, `-dtls`; OpenSSL 4.1 or later, Apache-2.0), over real UDP on
//! the loopback. DTLS 1.3: OpenSSL's defaults
//! (X25519MLKEM768), each classical group, each suite, each server key
//! type, a HelloRetryRequest for another group (OpenSSL 4.1.1's s_server
//! has no DTLS 1.3 cookie exchange: `-listen` is DTLS 1.2 only, and
//! `-stateless` TLS only), ALPN, client certificates, small
//! MTUs, KeyUpdates both ways, chosen lost datagrams both ways (among them
//! the datagram with the ServerHello, and the ACK of the client's
//! Finished: the drop pattern of OpenSSL issue 34329 with our client), the
//! name check, and close. DTLS 1.2: the client with both versions and with DTLS 1.2 only,
//! the HelloVerifyRequest (`-listen`), each suite and server key type,
//! ALPN, client certificates, a small MTU, lost datagrams, the name check,
//! and the downgrade sentinel of a server with both versions (taken by a
//! client that offered DTLS 1.2 only). Each case echoes data both ways through s_server's standard
//! input and output.
//!
//! Ignored by default, as `openssl.rs`: run with
//!
//! ```sh
//! OPENSSL_BIN=/path/to/openssl-4.1/apps/openssl \
//!     cargo test -p dtls13-handshake --test openssl_client -- --ignored
//! ```
//!
//! Without an OpenSSL that knows `-dtls1_3` the tests say so and pass.
//! `DTLS13_DEBUG_DUMP=1` prints s_server's output even when a case passes.

mod common;

use std::io::{Read, Write};
use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use common::real_client::{dns, full_key};
use common::{FixedTime, NOW_UNIX, cert, fixture, provider};
use dtls13_cert::pki_types::ServerName;
use dtls13_cert::{CertError, CertifiedKey, WebPkiServerVerifier};
use dtls13_codec::{CipherSuite, DtlsVersion, NamedGroup, SignatureScheme};
use dtls13_crypto::PrivateKeyDer;
use dtls13_handshake::{
    ClientConfig, ClientConfigBuilder, ClientConnection, Error, Event, KeyUpdateDirection,
};

fn openssl() -> String {
    std::env::var("OPENSSL_BIN").unwrap_or_else(|_| "openssl".to_owned())
}

fn has_dtls13(bin: &str) -> bool {
    Command::new(bin)
        .args(["s_server", "-help"])
        .output()
        .map(|o| String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).contains("-dtls1_3"))
        .unwrap_or(false)
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn collect(mut r: impl Read + Send + 'static) -> Arc<Mutex<Vec<u8>>> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let b = buf.clone();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n) = r.read(&mut chunk) {
            if n == 0 {
                break;
            }
            b.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
    });
    buf
}

/// The fixtures s_server needs in PEM, made once with the OpenSSL under
/// test.
fn pem_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("dtls13-openssl-client-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = format!(
            "{}/../dtls13-cert/tests/fixtures",
            env!("CARGO_MANIFEST_DIR")
        );
        for name in ["inter-p384", "root-p256", "root-p384", "root-ed25519"] {
            let ok = Command::new(openssl())
                .args(["x509", "-inform", "DER", "-in"])
                .arg(format!("{src}/{name}.der"))
                .arg("-out")
                .arg(dir.join(format!("{name}.pem")))
                .status()
                .unwrap()
                .success();
            assert!(ok, "{name}");
        }
        dir.to_string_lossy().into_owned()
    })
}

fn fixtures() -> String {
    format!(
        "{}/../dtls13-cert/tests/fixtures",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// One case.
struct Case {
    /// s_server's version option (`-dtls1_3`, `-dtls1_2`, or `-dtls` for
    /// both) and the version the client must end up with.
    server_version: &'static str,
    version: DtlsVersion,
    /// The server's key (a fixture).
    key: &'static str,
    /// More arguments for s_server.
    server: Vec<&'static str>,
    client: fn(ClientConfigBuilder) -> ClientConfigBuilder,
    /// The name the client connects to.
    name: &'static str,
    /// Datagrams to lose, by index: towards the server, towards the
    /// client.
    drop_out: &'static [usize],
    drop_in: &'static [usize],
    /// Lose what the client sends right after the server's KeyUpdate
    /// arrives (its ACK).
    lose_key_update_ack: bool,
    /// KeyUpdates once data flowed: the client's (with update_requested)
    /// and the server's (`K`, with update_requested).
    client_key_update: bool,
    server_key_update: bool,
    expect_group: Option<NamedGroup>,
    expect_suite: Option<CipherSuite>,
    expect_scheme: Option<SignatureScheme>,
    expect_hrr: Option<u64>,
    expect_alpn: Option<&'static [u8]>,
    /// The client must refuse the server with this error.
    expect_failure: Option<Error>,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            server_version: "-dtls1_3",
            version: DtlsVersion::Dtls13,
            key: "server-p256",
            server: Vec::new(),
            client: |b| b,
            name: "localhost",
            drop_out: &[],
            drop_in: &[],
            lose_key_update_ack: false,
            client_key_update: false,
            server_key_update: false,
            expect_group: None,
            expect_suite: None,
            expect_scheme: None,
            expect_hrr: None,
            expect_alpn: None,
            expect_failure: None,
        }
    }
}

fn client_builder() -> ClientConfigBuilder {
    let roots = ["root-p256", "root-p384", "root-ed25519"]
        .iter()
        .map(|r| cert(r))
        .collect();
    let verifier = WebPkiServerVerifier::builder(roots, provider())
        .build()
        .unwrap();
    ClientConfig::builder()
        .with_server_cert_verifier(Arc::new(verifier))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)))
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Run {
    conn: ClientConnection,
    socket: UdpSocket,
    events: Vec<Event>,
    received: Vec<u8>,
    sent: usize,
    got: usize,
    drop_out: &'static [usize],
    drop_in: &'static [usize],
    /// Lose the next datagram the client sends after a KeyUpdate of the
    /// server (armed by the case, fired once).
    lose_after_key_update: bool,
    lose_next: bool,
    out: Vec<u8>,
    buf: Vec<u8>,
}

impl Run {
    /// Sends what the client has, receives for up to `wait`, fires timers.
    fn step(&mut self, wait: Duration) {
        let now = Instant::now();
        while let Some(n) = self.conn.poll_transmit(now, &mut self.out) {
            let i = self.sent;
            self.sent += 1;
            if self.lose_next {
                self.lose_next = false;
                continue;
            }
            if !self.drop_out.contains(&i) {
                let _ = self.socket.send(&self.out[..n]);
            }
        }
        let wait = self
            .conn
            .poll_timeout()
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or(wait)
            .clamp(Duration::from_millis(1), wait);
        self.socket.set_read_timeout(Some(wait)).unwrap();
        if let Ok(n) = self.socket.recv(&mut self.buf) {
            let i = self.got;
            self.got += 1;
            if !self.drop_in.contains(&i) {
                let mut d = self.buf[..n].to_vec();
                let data: Vec<Vec<u8>> = self
                    .conn
                    .handle_datagram(Instant::now(), &mut d)
                    .map(<[u8]>::to_vec)
                    .collect();
                for x in data {
                    self.received.extend(x);
                }
            }
        }
        let now = Instant::now();
        if self.conn.poll_timeout().is_some_and(|t| t <= now) {
            self.conn.handle_timeout(now);
        }
        while let Some(e) = self.conn.poll_event() {
            if self.lose_after_key_update
                && matches!(
                    e,
                    Event::KeyUpdated {
                        direction: KeyUpdateDirection::Receiving,
                        ..
                    }
                )
            {
                self.lose_after_key_update = false;
                self.lose_next = true;
            }
            self.events.push(e);
        }
    }

    fn until(&mut self, what: &str, limit: Duration, mut done: impl FnMut(&Self) -> bool) {
        let end = Instant::now() + limit;
        while !done(self) {
            assert!(
                Instant::now() < end,
                "timed out waiting for {what}: {:?}",
                self.events
            );
            assert!(
                !self.events.iter().any(|e| matches!(e, Event::Failed(_))),
                "{what}: {:?}",
                self.events
            );
            self.step(Duration::from_millis(50));
        }
    }

    /// Application data, after what the connection has to send (the
    /// final flight first: data that reaches the server before the
    /// client's Finished is dropped, RFC 9147 §5.8.1).
    fn send(&mut self, data: &[u8]) {
        self.step(Duration::from_millis(1));
        let n = self.conn.send(Instant::now(), data, &mut self.out).unwrap();
        let _ = self.socket.send(&self.out[..n]);
    }
}

fn run(name: &str, case: Case) {
    let bin = openssl();
    if !has_dtls13(&bin) {
        eprintln!("{name}: skipped, {bin} has no -dtls1_3");
        return;
    }
    let pem = pem_dir();
    let fx = fixtures();
    let port = free_port();
    let mut args: Vec<String> = vec![
        "s_server".into(),
        case.server_version.into(),
        "-accept".into(),
        format!("127.0.0.1:{port}"),
        "-naccept".into(),
        "1".into(),
        "-cert".into(),
        format!("{fx}/{}.der", case.key),
        "-certform".into(),
        "DER".into(),
        "-key".into(),
        format!("{fx}/{}.key.der", case.key),
        "-keyform".into(),
        "DER".into(),
    ];
    if case.key == "server-p384" {
        args.push("-cert_chain".into());
        args.push(format!("{pem}/inter-p384.pem"));
    }
    for a in &case.server {
        args.push(a.replace("{pem}", pem));
    }
    let child = Command::new(&bin)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut server = KillOnDrop(child);
    let mut stdin = server.0.stdin.take().unwrap();
    let out = collect(server.0.stdout.take().unwrap());
    let err = collect(server.0.stderr.take().unwrap());
    let text = || {
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.lock().unwrap()),
            String::from_utf8_lossy(&err.lock().unwrap())
        )
    };
    let start = Instant::now();
    while !text().contains("ACCEPT") {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{name}: s_server: {}",
            text()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let config = Arc::new((case.client)(client_builder()).build().unwrap());
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(("127.0.0.1", port)).unwrap();
    let server_name = ServerName::try_from(case.name.to_owned()).unwrap();
    let mut r = Run {
        conn: ClientConnection::new(config, server_name, Instant::now()).unwrap(),
        socket,
        events: Vec::new(),
        received: Vec::new(),
        sent: 0,
        got: 0,
        drop_out: case.drop_out,
        drop_in: case.drop_in,
        lose_after_key_update: false,
        lose_next: false,
        out: vec![0u8; dtls13_handshake::MAX_RECORD_LEN],
        buf: vec![0u8; 65536],
    };
    let dump = |r: &Run| {
        format!(
            "{name}: client {:?} events {:?} stats {:?}\n--- s_server ---\n{}",
            r.conn,
            r.events,
            r.conn.stats(),
            text()
        )
    };
    if let Some(expected) = &case.expect_failure {
        let end = Instant::now() + Duration::from_secs(10);
        while !r.events.iter().any(|e| matches!(e, Event::Failed(_))) {
            assert!(Instant::now() < end, "{}", dump(&r));
            r.step(Duration::from_millis(50));
        }
        let got = r.events.iter().find_map(|e| match e {
            Event::Failed(e) => Some(e.clone()),
            _ => None,
        });
        assert_eq!(got.as_ref(), Some(expected), "{}", dump(&r));
        // the alert reaches OpenSSL, protected
        r.step(Duration::from_millis(50));
        let end = Instant::now() + Duration::from_secs(3);
        let alert = expected
            .alert()
            .and_then(|a| a.name())
            .unwrap_or("?")
            .replace('_', " ");
        while !text().contains(&alert) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            text().contains(&alert),
            "no '{alert}' at s_server: {}",
            dump(&r)
        );
        return;
    }
    r.until("the handshake", Duration::from_secs(25), |r| {
        r.events.contains(&Event::HandshakeComplete)
    });
    let n = r.conn.negotiated().unwrap();
    assert_eq!(r.conn.version(), case.version, "{}", dump(&r));
    assert_eq!(n.version, case.version, "{}", dump(&r));
    if let Some(g) = case.expect_group {
        assert_eq!(n.group, g, "{}", dump(&r));
    }
    if let Some(s) = case.expect_suite {
        assert_eq!(n.cipher_suite, s, "{}", dump(&r));
    }
    if let Some(s) = case.expect_scheme {
        assert_eq!(n.signature_scheme, s, "{}", dump(&r));
    }
    if let Some(h) = case.expect_hrr {
        assert_eq!(r.conn.stats().hello_retry_requests, h, "{}", dump(&r));
    }
    if let Some(a) = case.expect_alpn {
        assert_eq!(r.conn.alpn(), Some(a), "{}", dump(&r));
    }
    // data both ways
    let echo = |r: &mut Run, stdin: &mut std::process::ChildStdin, tag: &str| {
        let ping = format!("ping-{tag}\n");
        r.send(ping.as_bytes());
        let end = Instant::now() + Duration::from_secs(10);
        while !text().contains(&format!("ping-{tag}")) {
            assert!(
                Instant::now() < end,
                "s_server did not get {tag}: {}",
                dump(r)
            );
            r.step(Duration::from_millis(20));
        }
        let pong = format!("pong-{tag}\n");
        stdin.write_all(pong.as_bytes()).unwrap();
        stdin.flush().unwrap();
        r.until("the server's data", Duration::from_secs(10), |r| {
            String::from_utf8_lossy(&r.received).contains(&format!("pong-{tag}"))
        });
    };
    echo(&mut r, &mut stdin, "1");
    if case.client_key_update {
        r.conn.key_update(Instant::now(), true).unwrap();
        r.until("the client's KeyUpdate", Duration::from_secs(10), |r| {
            r.events.iter().any(|e| {
                matches!(
                    e,
                    Event::KeyUpdated {
                        direction: KeyUpdateDirection::Sending,
                        ..
                    }
                )
            })
        });
        echo(&mut r, &mut stdin, "2");
        assert!(
            r.events.iter().any(|e| matches!(
                e,
                Event::KeyUpdated {
                    direction: KeyUpdateDirection::Receiving,
                    ..
                }
            )),
            "the server answered update_requested: {}",
            dump(&r)
        );
    }
    if case.server_key_update {
        r.lose_after_key_update = case.lose_key_update_ack;
        stdin.write_all(b"K\n").unwrap();
        stdin.flush().unwrap();
        r.until("the server's KeyUpdate", Duration::from_secs(10), |r| {
            r.events.iter().any(|e| {
                matches!(
                    e,
                    Event::KeyUpdated {
                        direction: KeyUpdateDirection::Receiving,
                        ..
                    }
                )
            })
        });
        // let the ACKs and the client's answer settle
        let end = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < end {
            r.step(Duration::from_millis(20));
        }
        echo(&mut r, &mut stdin, "3");
    }
    // close
    r.conn.close(Instant::now());
    r.step(Duration::from_millis(10));
    let end = Instant::now() + Duration::from_secs(5);
    while !text().contains("CONNECTION CLOSED") && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(text().contains("CONNECTION CLOSED"), "{}", dump(&r));
    if case.lose_key_update_ack {
        // the loss was armed and happened
        assert!(!r.lose_after_key_update && !r.lose_next, "{}", dump(&r));
    }
    if std::env::var("DTLS13_DEBUG_DUMP").is_ok() {
        eprintln!("{}", dump(&r));
    }
}

fn client_cert(b: ClientConfigBuilder) -> ClientConfigBuilder {
    let chain = vec![cert("client-p256"), cert("root-p256")];
    let key = fixture("client-p256.key.der");
    b.with_client_cert(Arc::new(
        CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider()).unwrap(),
    ))
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn defaults() {
    run(
        "defaults",
        Case {
            expect_group: Some(NamedGroup::X25519_MLKEM768),
            expect_suite: Some(CipherSuite::TLS_AES_128_GCM_SHA256),
            expect_scheme: Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn groups() {
    for (g, name) in [
        (NamedGroup::X25519, "X25519"),
        (NamedGroup::SECP256R1, "P-256"),
        (NamedGroup::SECP384R1, "P-384"),
    ] {
        let server = match name {
            "X25519" => vec!["-groups", "X25519"],
            "P-256" => vec!["-groups", "P-256"],
            _ => vec!["-groups", "P-384"],
        };
        run(
            name,
            Case {
                server,
                expect_group: Some(g),
                // the client's shares are X25519MLKEM768 and X25519: P-256
                // and P-384 take a HelloRetryRequest
                expect_hrr: (g != NamedGroup::X25519).then_some(1),
                ..Case::default()
            },
        );
    }
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn hello_retry_request_from_hybrid() {
    // a client with the hybrid share only, a server without the group
    run(
        "hrr from hybrid",
        Case {
            server: vec!["-groups", "P-256:X25519"],
            client: |b| b.with_key_shares(&[NamedGroup::X25519_MLKEM768]),
            expect_group: Some(NamedGroup::X25519),
            expect_hrr: Some(1),
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn suites() {
    for (s, name) in [
        (
            CipherSuite::TLS_AES_256_GCM_SHA384,
            "TLS_AES_256_GCM_SHA384",
        ),
        (
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            "TLS_CHACHA20_POLY1305_SHA256",
        ),
    ] {
        let server = if name.contains("AES") {
            vec!["-ciphersuites", "TLS_AES_256_GCM_SHA384"]
        } else {
            vec!["-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"]
        };
        run(
            name,
            Case {
                server,
                expect_suite: Some(s),
                ..Case::default()
            },
        );
    }
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn server_keys() {
    run(
        "P-384 with an intermediate",
        Case {
            key: "server-p384",
            expect_scheme: Some(SignatureScheme::ECDSA_SECP384R1_SHA384),
            ..Case::default()
        },
    );
    run(
        "Ed25519",
        Case {
            key: "server-ed25519",
            expect_scheme: Some(SignatureScheme::ED25519),
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn alpn() {
    run(
        "alpn",
        Case {
            server: vec!["-alpn", "b,a"],
            client: |b| b.with_alpn_protocols(vec![b"a".to_vec(), b"b".to_vec()]),
            // OpenSSL's s_server chooses by its own order
            expect_alpn: Some(b"b"),
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn client_certificates() {
    run(
        "client certificate required",
        Case {
            server: vec![
                "-Verify",
                "2",
                "-verifyCAfile",
                "{pem}/root-p256.pem",
                "-verify_return_error",
            ],
            client: client_cert,
            ..Case::default()
        },
    );
    run(
        "client certificate asked, none sent",
        Case {
            server: vec!["-verify", "2", "-verifyCAfile", "{pem}/root-p256.pem"],
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn small_mtus() {
    run(
        "mtu 300",
        Case {
            server: vec!["-mtu", "300"],
            client: |b| b.with_mtu(300),
            key: "server-p384",
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn key_updates() {
    run(
        "client key update",
        Case {
            client_key_update: true,
            ..Case::default()
        },
    );
    run(
        "server key update",
        Case {
            server_key_update: true,
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn lost_datagrams() {
    // the server's first datagram (with the ServerHello) lost, the rest of
    // its flight arriving, no tickets (OpenSSL issue 34329's drop pattern,
    // with our client in place of OpenSSL's, which stalls there in a
    // blocking read)
    run(
        "lost server hello",
        Case {
            server: vec!["-mtu", "600", "-num_tickets", "0"],
            client: |b| b.with_groups(&[NamedGroup::X25519]),
            drop_in: &[0],
            ..Case::default()
        },
    );
    // the client's Finished lost
    run(
        "lost finished",
        Case {
            client: |b| b.with_groups(&[NamedGroup::X25519]),
            drop_out: &[1],
            ..Case::default()
        },
    );
    // the server's ACK of the client's Finished lost (with the tickets
    // after it, and without)
    run(
        "lost final ack",
        Case {
            server: vec!["-num_tickets", "0"],
            client: |b| b.with_groups(&[NamedGroup::X25519]),
            drop_in: &[1],
            ..Case::default()
        },
    );
    // the ClientHello (two datagrams, hybrid) lost once
    run(
        "lost client hello",
        Case {
            drop_out: &[0, 1],
            ..Case::default()
        },
    );
    // the ACK of the server's KeyUpdate lost (OpenSSL issue 34328, from
    // the client's side: the client must go on sending)
    run(
        "lost key update ack",
        Case {
            server_key_update: true,
            client: |b| b.with_groups(&[NamedGroup::X25519]),
            lose_key_update_ack: true,
            ..Case::default()
        },
    );
}

#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn wrong_name() {
    run(
        "wrong name",
        Case {
            name: "other.test",
            expect_failure: Some(Error::Certificate(CertError::NotValidForName)),
            ..Case::default()
        },
    );
}

// ------------------------------------------------------------ DTLS 1.2
// (`#[cfg(feature = "dtls12")]` on each: the client offers DTLS 1.2 with
// that feature only)

#[cfg(feature = "dtls12")]
fn dtls12(case: Case) -> Case {
    Case {
        server_version: "-dtls1_2",
        version: DtlsVersion::Dtls12,
        ..case
    }
}

#[cfg(feature = "dtls12")]
fn only12(b: ClientConfigBuilder) -> ClientConfigBuilder {
    b.with_versions(&[DtlsVersion::Dtls12])
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_defaults() {
    // the default client (both versions, the hybrid share first: a
    // ClientHello in two datagrams), and one with DTLS 1.2 only
    run(
        "dtls12 defaults",
        dtls12(Case {
            expect_group: Some(NamedGroup::X25519),
            expect_scheme: Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
            ..Case::default()
        }),
    );
    run(
        "dtls12 only",
        dtls12(Case {
            client: only12,
            expect_group: Some(NamedGroup::X25519),
            ..Case::default()
        }),
    );
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_hello_verify_request() {
    // s_server -listen: DTLSv1_listen's HelloVerifyRequest. It takes a
    // ClientHello in one datagram only: a classical share (or DTLS 1.2
    // only)
    run(
        "dtls12 listen",
        dtls12(Case {
            server: vec!["-listen"],
            client: |b| b.with_key_shares(&[NamedGroup::X25519]),
            ..Case::default()
        }),
    );
    run(
        "dtls12 listen, DTLS 1.2 only",
        dtls12(Case {
            server: vec!["-listen"],
            client: only12,
            ..Case::default()
        }),
    );
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_suites() {
    for suite in [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ] {
        let client: fn(ClientConfigBuilder) -> ClientConfigBuilder = match suite {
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
        run(
            &format!("dtls12 {suite:?}"),
            dtls12(Case {
                client,
                expect_suite: Some(suite),
                ..Case::default()
            }),
        );
    }
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_server_keys() {
    for (key, scheme) in [
        ("server-p256", SignatureScheme::ECDSA_SECP256R1_SHA256),
        // TLS 1.2 does not tie the hash to the curve: OpenSSL signs with
        // SHA-256, the client's first ECDSA scheme
        ("server-p384", SignatureScheme::ECDSA_SECP256R1_SHA256),
        ("server-ed25519", SignatureScheme::ED25519),
    ] {
        run(
            &format!("dtls12 {key}"),
            dtls12(Case {
                key,
                expect_scheme: Some(scheme),
                ..Case::default()
            }),
        );
    }
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_alpn_client_certificates_and_small_mtu() {
    run(
        "dtls12 alpn",
        dtls12(Case {
            server: vec!["-alpn", "b,a"],
            client: |b| b.with_alpn_protocols(vec![b"a".to_vec(), b"b".to_vec()]),
            expect_alpn: Some(b"b"),
            ..Case::default()
        }),
    );
    run(
        "dtls12 client certificate",
        dtls12(Case {
            server: vec![
                "-Verify",
                "2",
                "-verifyCAfile",
                "{pem}/root-p256.pem",
                "-verify_return_error",
            ],
            client: client_cert,
            ..Case::default()
        }),
    );
    run(
        "dtls12 mtu 300",
        dtls12(Case {
            server: vec!["-mtu", "300"],
            client: |b| b.with_mtu(300),
            ..Case::default()
        }),
    );
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_lost_datagrams() {
    // the client's ClientHello, its flight 5; the server's flight 4 (its
    // first datagram), its Finished
    for (out, inn) in [
        (&[0usize][..], &[][..]),
        (&[2], &[]),
        (&[], &[0]),
        (&[], &[1]),
    ] {
        run(
            &format!("dtls12 lost out {out:?} in {inn:?}"),
            dtls12(Case {
                client: only12,
                drop_out: out,
                drop_in: inn,
                ..Case::default()
            }),
        );
    }
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_wrong_name() {
    run(
        "dtls12 wrong name",
        dtls12(Case {
            client: only12,
            name: "other.test",
            expect_failure: Some(Error::Certificate(CertError::NotValidForName)),
            ..Case::default()
        }),
    );
}

#[cfg(feature = "dtls12")]
#[test]
#[ignore = "needs OpenSSL 4.1 (OPENSSL_BIN)"]
fn dtls12_and_dtls13_server() {
    // a server with both versions: the client with both gets DTLS 1.3, the
    // client with DTLS 1.2 only gets DTLS 1.2 and the sentinel (RFC 8446
    // §4.1.3), which it does not refuse
    run(
        "both versions",
        Case {
            server_version: "-dtls",
            ..Case::default()
        },
    );
    run(
        "both versions, DTLS 1.2 client",
        Case {
            server_version: "-dtls",
            version: DtlsVersion::Dtls12,
            client: only12,
            ..Case::default()
        },
    );
}

#[allow(dead_code)]
fn _unused() {
    let _ = (dns, full_key);
}
