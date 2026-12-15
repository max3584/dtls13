//! The system under test of the state-machine learning (state-learning/,
//! docs/DESIGN.md §9.6): a DTLS server or client on a fixed UDP port with
//! fixed certificates, which DTLS-Fuzzer starts afresh for every test
//! (its `-cmd`) and kills at the end of it.
//!
//! ```sh
//! cargo run -p dtls13 --features client --example learning_sut -- server \
//!     --listen 127.0.0.1:20000 --cert cert.pem --key key.pem \
//!     --version 1.3 [--client-auth none|optional|required --client-ca ca.pem]
//! cargo run -p dtls13 --features client --example learning_sut -- client \
//!     --connect 127.0.0.1:20000 --ca ca.pem --name localhost \
//!     --version 1.3 [--cert cert.pem --key key.pem]
//! ```
//!
//! What differs from the echo examples, and why:
//!
//! - One protocol version (`--version 1.3` or `1.2`), so that each learned
//!   model is about one state machine.
//! - Classical groups only (secp256r1, X25519, secp384r1): TLS-Attacker,
//!   the learner's DTLS stack, has no X25519MLKEM768.
//! - The retransmission timer starts at one hour. A model must not depend
//!   on how long the learner took between two inputs; with the default
//!   1 s timer a slow runner would see retransmitted flights in some runs
//!   and not in others. Retransmissions caused by messages (a repeated
//!   flight from the peer) still happen and are learned.
//! - No idle timeout and a one-hour handshake deadline, for the same
//!   reason.
//! - Both sides echo application data (the learner's `APPLICATION` input
//!   comes back as an `APPLICATION` output once the handshake is
//!   complete), and neither side ever exits on its own: after a failure it
//!   stays silent, as a server that dropped the connection would, until
//!   it is killed.
//! - The server binds its socket before anything else, so that what the
//!   learner sends while the process starts up waits in the socket's
//!   buffer. Startup takes about 200 ms, nearly all of it the first
//!   random bytes from aws-lc (the cookie seed on the server, the
//!   ClientHello random on the client). For the server the learner's
//!   `-startWait` covers it; when it learns the client, the learner waits
//!   for the ClientHello in its first input; a ClientHello that bounced
//!   (port unreachable: the learner's first test, while its JVM warms
//!   up) starts the connection again, as long as nothing came back.
//!   `--start-delay`
//!   (milliseconds, default 0) delays the client's first ClientHello
//!   further if a runner needs it.

use std::collections::HashMap;
use std::error::Error;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dtls13::cert::pki_types::pem::PemObject;
use dtls13::cert::pki_types::{CertificateDer, ServerName};
use dtls13::cert::{
    CertifiedKey, ClientCertVerifier, ServerCertVerifier, WebPkiClientVerifier,
    WebPkiServerVerifier,
};
use dtls13::client::{ClientConfig, ClientConnection};
use dtls13::codec::{DtlsVersion, NamedGroup};
use dtls13::cookie::{CookieConfig, CookieKeys, CookieSecret, UnixTime};
use dtls13::crypto::{CryptoProvider, PrivateKeyDer};
use dtls13::fragment::TimerConfig;
use dtls13::server::{
    Accept, Acceptor, CookiePolicy, MAX_RECORD_LEN, Route, ServerConfig, ServerConnection,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "usage: learning_sut server --listen ADDR --cert CERT --key KEY \
                     --version 1.3|1.2 [--client-auth none|optional|required --client-ca ROOT] \
                     [--cookie always|when-needed]\n       \
                     learning_sut client --connect ADDR --ca ROOT --name NAME \
                     --version 1.3|1.2 [--cert CERT --key KEY] [--start-delay MS]";

/// The groups both sides use: classical only, P-256 first (the share
/// TLS-Attacker sends).
const GROUPS: &[NamedGroup] = &[
    NamedGroup::SECP256R1,
    NamedGroup::X25519,
    NamedGroup::SECP384R1,
];

/// Long enough that no timer fires during a test.
const LONG: Duration = Duration::from_secs(3600);

#[derive(Default)]
struct Args {
    role: String,
    addr: Option<SocketAddr>,
    cert: Option<String>,
    key: Option<String>,
    ca: Option<String>,
    name: Option<String>,
    version: Option<DtlsVersion>,
    client_auth: String,
    cookie_when_needed: bool,
    start_delay: Duration,
}

fn parse_args() -> Result<Args> {
    let mut it = std::env::args().skip(1);
    let mut args = Args {
        role: it.next().ok_or(USAGE)?,
        client_auth: "none".into(),
        start_delay: Duration::ZERO,
        ..Args::default()
    };
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .ok_or_else(|| format!("{a} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--listen" | "--connect" => args.addr = Some(value()?.parse()?),
            "--cert" => args.cert = Some(value()?),
            "--key" => args.key = Some(value()?),
            "--ca" | "--client-ca" => args.ca = Some(value()?),
            "--name" => args.name = Some(value()?),
            "--version" => {
                args.version = Some(match value()?.as_str() {
                    "1.3" => DtlsVersion::Dtls13,
                    "1.2" => DtlsVersion::Dtls12,
                    v => return Err(format!("--version {v}: 1.3 or 1.2\n{USAGE}").into()),
                })
            }
            "--client-auth" => args.client_auth = value()?,
            "--cookie" => {
                args.cookie_when_needed = match value()?.as_str() {
                    "always" => false,
                    "when-needed" => true,
                    v => return Err(format!("--cookie {v}: always or when-needed").into()),
                }
            }
            "--start-delay" => args.start_delay = Duration::from_millis(value()?.parse()?),
            _ => return Err(format!("unknown argument {a}\n{USAGE}").into()),
        }
    }
    if args.addr.is_none() || args.version.is_none() {
        return Err(USAGE.into());
    }
    Ok(args)
}

fn is_pem(bytes: &[u8]) -> bool {
    bytes.windows(11).any(|w| w == b"-----BEGIN ")
}

fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    if !is_pem(&bytes) {
        return Ok(vec![CertificateDer::from(bytes)]);
    }
    let certs =
        CertificateDer::pem_slice_iter(&bytes).collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        return Err(format!("{path}: no certificate").into());
    }
    Ok(certs)
}

fn load_key(cert: &str, key: &str, provider: &dyn CryptoProvider) -> Result<Arc<CertifiedKey>> {
    use dtls13::cert::pki_types::PrivateKeyDer as Pem;
    let chain = load_certs(cert)?;
    let bytes = std::fs::read(key).map_err(|e| format!("{key}: {e}"))?;
    let key = match Pem::from_pem_slice(&bytes)? {
        Pem::Pkcs8(k) => {
            CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(k.secret_pkcs8_der()), provider)?
        }
        Pem::Sec1(k) => {
            CertifiedKey::from_der(chain, PrivateKeyDer::Sec1(k.secret_sec1_der()), provider)?
        }
        _ => return Err(format!("{key}: not a PKCS #8 or SEC 1 key").into()),
    };
    Ok(Arc::new(key))
}

fn timer() -> TimerConfig {
    let mut timer = TimerConfig::default();
    timer.initial = LONG;
    timer.max = LONG;
    timer
}

fn main() -> Result<()> {
    let args = parse_args()?;
    match args.role.as_str() {
        "server" => server(&args),
        "client" => client(&args),
        _ => Err(USAGE.into()),
    }
}

/// Sends one datagram; a failure (the learner went away) is only logged.
fn send(socket: &UdpSocket, data: &[u8], peer: Option<SocketAddr>) {
    let sent = match peer {
        Some(peer) => socket.send_to(data, peer),
        None => socket.send(data),
    };
    if let Err(e) = sent {
        eprintln!("send failed: {e}");
    }
}

/// Receives one datagram, waiting at most until `deadline`.
fn recv(
    socket: &UdpSocket,
    buf: &mut [u8],
    deadline: Option<Instant>,
) -> Result<Option<(usize, SocketAddr)>> {
    let wait = deadline.map(|d| {
        d.saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1))
    });
    socket.set_read_timeout(wait)?;
    match socket.recv_from(buf) {
        Ok(r) => Ok(Some(r)),
        // the timeout, or an ICMP error of an earlier send
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::WouldBlock
                    | ErrorKind::TimedOut
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

fn server(args: &Args) -> Result<()> {
    // bound first: what the learner sends while the rest starts up waits
    // in the socket's buffer instead of being lost
    let socket = UdpSocket::bind(args.addr.ok_or(USAGE)?)?;
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let (Some(cert), Some(key)) = (&args.cert, &args.key) else {
        return Err(format!("--cert and --key are needed\n{USAGE}").into());
    };
    let key = load_key(cert, key, &*provider)?;
    let mut builder = ServerConfig::builder()
        .with_single_cert(key)
        .with_versions(&[args.version.unwrap_or(DtlsVersion::Dtls13)])
        .with_groups(GROUPS)
        .with_timer(timer())
        .with_handshake_timeout(LONG)
        .with_idle_timeout(None);
    match args.client_auth.as_str() {
        "none" => {}
        auth @ ("optional" | "required") => {
            let ca = args.ca.as_ref().ok_or("--client-auth needs --client-ca")?;
            let b = WebPkiClientVerifier::builder(load_certs(ca)?, provider.clone());
            let b = if auth == "optional" {
                b.allow_unauthenticated()
            } else {
                b
            };
            let verifier: Arc<dyn ClientCertVerifier> = Arc::new(b.build()?);
            builder = builder.with_client_cert_verifier(verifier);
        }
        a => return Err(format!("--client-auth {a}: none, optional or required").into()),
    }
    let config = Arc::new(builder.build()?);
    let seed = CookieSecret::generate(&*provider)?;
    let cookies = CookieKeys::with_schedule(
        provider.clone(),
        CookieConfig::default(),
        &seed,
        UnixTime::from(SystemTime::now()),
    )?;
    let policy = if args.cookie_when_needed {
        CookiePolicy::WhenNeeded(cookies)
    } else {
        CookiePolicy::Always(cookies)
    };
    let mut acceptor = Acceptor::with_config(config, policy);
    eprintln!("listening on {}", socket.local_addr()?);

    let mut conns: HashMap<SocketAddr, Box<ServerConnection>> = HashMap::new();
    let mut out = vec![0u8; MAX_RECORD_LEN];
    let mut buf = vec![0u8; 65536];
    loop {
        let deadline = conns.values().filter_map(|c| c.poll_timeout()).min();
        if let Some((n, peer)) = recv(&socket, &mut buf, deadline)? {
            let now = Instant::now();
            let datagram = &mut buf[..n];
            let route = Acceptor::route(datagram, conns.get(&peer).map(|c| &**c));
            eprintln!("{peer}: {n} bytes, {route:?}");
            if route == Route::Connection {
                if let Some(conn) = conns.get_mut(&peer) {
                    for data in conn.handle_datagram(now, datagram) {
                        if let Ok(n) = conn.send(now, data, &mut out) {
                            send(&socket, &out[..n], Some(peer));
                        }
                    }
                }
            } else {
                let result = if route == Route::AcceptRequiringCookie {
                    acceptor.validate_requiring_cookie(now, &peer.into(), datagram, &mut out)
                } else {
                    acceptor.validate(now, &peer.into(), datagram, &mut out)
                };
                let result = match result {
                    Accept::Validated(hello) => {
                        if route == Route::AcceptRequiringCookie
                            && !hello.hello().may_replace_existing()
                        {
                            continue;
                        }
                        hello.build(now, &mut out)
                    }
                    other => other,
                };
                match result {
                    Accept::Reply(n) | Accept::PendingAck(n) => {
                        send(&socket, &out[..n], Some(peer));
                    }
                    Accept::New { conn, .. } => {
                        eprintln!("{peer}: new connection");
                        conns.insert(peer, conn);
                    }
                    other => eprintln!("{peer}: {other:?}"),
                }
            }
        }
        let now = Instant::now();
        for (peer, conn) in &mut conns {
            if conn.poll_timeout().is_some_and(|t| t <= now) {
                conn.handle_timeout(now);
            }
            while let Some(n) = conn.poll_transmit(now, &mut out) {
                send(&socket, &out[..n], Some(*peer));
            }
            while let Some(event) = conn.poll_event() {
                eprintln!("{peer}: {event:?}");
            }
        }
        // a closed connection stays in the table (silent), so that what
        // the learner sends next is not taken for a new ClientHello
        // unless it is one (Acceptor::route)
    }
}

fn client(args: &Args) -> Result<()> {
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let ca = args.ca.as_ref().ok_or("--ca is needed")?;
    let verifier: Arc<dyn ServerCertVerifier> =
        Arc::new(WebPkiServerVerifier::builder(load_certs(ca)?, provider.clone()).build()?);
    let mut builder = ClientConfig::builder()
        .with_server_cert_verifier(verifier)
        .with_versions(&[args.version.unwrap_or(DtlsVersion::Dtls13)])
        .with_groups(GROUPS)
        .with_key_shares(&[NamedGroup::SECP256R1])
        .with_timer(timer())
        .with_handshake_timeout(LONG)
        .with_idle_timeout(None);
    if let (Some(c), Some(k)) = (&args.cert, &args.key) {
        builder = builder.with_client_cert(load_key(c, k, &*provider)?);
    }
    let config = Arc::new(builder.build()?);
    let server = args.addr.ok_or(USAGE)?;
    let name = ServerName::try_from(args.name.clone().unwrap_or_else(|| server.ip().to_string()))?;
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "127.0.0.1:0"
    } else {
        "[::1]:0"
    })?;
    socket.connect(server)?;
    std::thread::sleep(args.start_delay);
    let mut conn = ClientConnection::new(config.clone(), name.clone(), Instant::now())?;
    let mut out = vec![0u8; MAX_RECORD_LEN];
    let mut buf = vec![0u8; 65536];
    // nothing came from the learner yet
    let mut silent = true;
    loop {
        let now = Instant::now();
        while let Some(n) = conn.poll_transmit(now, &mut out) {
            send(&socket, &out[..n], None);
        }
        while let Some(event) = conn.poll_event() {
            eprintln!("{event:?}");
        }
        socket.set_read_timeout(conn.poll_timeout().map(|d| {
            d.saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1))
        }))?;
        match socket.recv(&mut buf) {
            Ok(n) => {
                silent = false;
                let now = Instant::now();
                let echoes: Vec<Vec<u8>> = conn
                    .handle_datagram(now, &mut buf[..n])
                    .map(<[u8]>::to_vec)
                    .collect();
                for data in echoes {
                    if let Ok(n) = conn.send(now, &data, &mut out) {
                        send(&socket, &out[..n], None);
                    }
                }
            }
            // The first ClientHello bounced (port unreachable): the
            // learner, which starts this process, was not listening yet
            // (its first test, while the JVM warms up). Nothing was
            // received, so a new connection is the same as the old one,
            // and its ClientHello goes out at once. Never after the
            // learner has answered: a model must not depend on timing.
            Err(e) if e.kind() == ErrorKind::ConnectionRefused && silent => {
                std::thread::sleep(Duration::from_millis(50));
                conn = ClientConnection::new(config.clone(), name.clone(), Instant::now())?;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock
                        | ErrorKind::TimedOut
                        | ErrorKind::ConnectionRefused
                        | ErrorKind::ConnectionReset
                ) => {}
            Err(e) => return Err(e.into()),
        }
        let now = Instant::now();
        if conn.poll_timeout().is_some_and(|t| t <= now) {
            conn.handle_timeout(now);
        }
    }
}
