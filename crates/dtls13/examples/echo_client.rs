//! A DTLS client on a plain `std::net::UdpSocket`: it connects, sends each
//! message given (or each line of standard input), prints what comes back,
//! and closes.
//!
//! ```sh
//! cargo run -p dtls13 --features client --example echo_client -- 127.0.0.1:4433 \
//!     --name localhost --ca root.pem [--cert cert.pem --key key.pem] \
//!     [--mtu 1200] [--message hello]... [--insecure]
//! ```
//!
//! The server's certificate is verified for `--name` (a DNS name, sent as
//! server_name; an IP address is matched against the certificate's IP
//! address names) under the roots of `--ca`. `--insecure` accepts any
//! server certificate instead (`dtls13::cert::danger::AcceptAnyServerCert`;
//! never in production). `--cert` and `--key` (PEM or DER; ECDSA P-256 or
//! P-384, or Ed25519) answer a server that asks for a client certificate.
//! With the echo server of this crate:
//!
//! ```sh
//! cargo run -p dtls13 --example echo_server -- cert.pem key.pem
//! cargo run -p dtls13 --features client --example echo_client -- 127.0.0.1:4433 \
//!     --name localhost --ca root.pem --message hello
//! ```
//!
//! The shape: one socket connected to the server, one `ClientConnection`,
//! and the socket's read timeout set to the connection's `poll_timeout`.

use std::error::Error;
use std::io::{BufRead, ErrorKind};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls13::cert::pki_types::pem::PemObject;
use dtls13::cert::pki_types::{CertificateDer, ServerName};
use dtls13::cert::{CertifiedKey, ServerCertVerifier, WebPkiServerVerifier, danger};
use dtls13::client::{ClientConfig, ClientConnection, Event, MAX_RECORD_LEN};
use dtls13::crypto::{CryptoProvider, PrivateKeyDer};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "usage: echo_client <server-addr> [--name NAME] [--ca ROOT]... \
                     [--insecure] [--cert CERT --key KEY] [--mtu N] [--message TEXT]...";

struct Args {
    server: SocketAddr,
    name: Option<String>,
    roots: Vec<String>,
    insecure: bool,
    cert: Option<String>,
    key: Option<String>,
    mtu: Option<usize>,
    messages: Vec<String>,
}

fn parse_args() -> Result<Args> {
    let mut positional = Vec::new();
    let mut args = Args {
        server: "127.0.0.1:4433".parse()?,
        name: None,
        roots: Vec::new(),
        insecure: false,
        cert: None,
        key: None,
        mtu: None,
        messages: Vec::new(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .ok_or_else(|| format!("{a} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--name" => args.name = Some(value()?),
            "--ca" => args.roots.push(value()?),
            "--insecure" => args.insecure = true,
            "--cert" => args.cert = Some(value()?),
            "--key" => args.key = Some(value()?),
            "--mtu" => args.mtu = Some(value()?.parse()?),
            "--message" => args.messages.push(value()?),
            "-h" | "--help" => return Err(USAGE.into()),
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n{USAGE}").into()),
            _ => positional.push(a),
        }
    }
    let [server] = <[String; 1]>::try_from(positional).map_err(|_| USAGE)?;
    args.server = server.parse()?;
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
    let chain = load_certs(cert)?;
    let bytes = std::fs::read(key).map_err(|e| format!("{key}: {e}"))?;
    let key = if is_pem(&bytes) {
        use dtls13::cert::pki_types::PrivateKeyDer as Pem;
        match Pem::from_pem_slice(&bytes)? {
            Pem::Pkcs8(k) => {
                CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(k.secret_pkcs8_der()), provider)?
            }
            Pem::Sec1(k) => {
                CertifiedKey::from_der(chain, PrivateKeyDer::Sec1(k.secret_sec1_der()), provider)?
            }
            _ => return Err(format!("{key}: not a PKCS #8 or SEC 1 key").into()),
        }
    } else {
        CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&bytes), provider)?
    };
    Ok(Arc::new(key))
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let verifier: Arc<dyn ServerCertVerifier> = if args.insecure {
        Arc::new(danger::AcceptAnyServerCert::new(provider.clone()))
    } else {
        let mut roots = Vec::new();
        for r in &args.roots {
            roots.extend(load_certs(r)?);
        }
        if roots.is_empty() {
            return Err(format!("--ca or --insecure is needed\n{USAGE}").into());
        }
        Arc::new(WebPkiServerVerifier::builder(roots, provider.clone()).build()?)
    };
    let mut builder = ClientConfig::builder().with_server_cert_verifier(verifier);
    if let (Some(c), Some(k)) = (&args.cert, &args.key) {
        builder = builder.with_client_cert(load_key(c, k, &*provider)?);
    }
    if let Some(mtu) = args.mtu {
        builder = builder.with_mtu(mtu);
    }
    let config = Arc::new(builder.build()?);
    let name_text = args
        .name
        .clone()
        .unwrap_or_else(|| args.server.ip().to_string());
    let name = ServerName::try_from(name_text)?;

    let socket = UdpSocket::bind(if args.server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(args.server)?;
    let mut conn = ClientConnection::new(config, name, Instant::now())?;

    let mut messages = args.messages.clone();
    if messages.is_empty() {
        for line in std::io::stdin().lock().lines() {
            messages.push(line?);
        }
    }
    let mut to_send = messages.into_iter();
    let mut waiting = 0usize;
    let mut out = vec![0u8; MAX_RECORD_LEN];
    let mut buf = vec![0u8; 65536];
    let mut connected = false;
    loop {
        let now = Instant::now();
        while let Some(n) = conn.poll_transmit(now, &mut out) {
            socket.send(&out[..n])?;
        }
        while let Some(event) = conn.poll_event() {
            match event {
                Event::HandshakeComplete => {
                    connected = true;
                    eprintln!("connected: {:?}", conn.negotiated());
                }
                Event::PeerClosed => {
                    eprintln!("the server closed the connection");
                    return Ok(());
                }
                Event::Failed(e) => return Err(format!("connection failed: {e}").into()),
                _ => {}
            }
        }
        if connected && waiting == 0 {
            match to_send.next() {
                Some(m) => {
                    let n = conn.send(now, m.as_bytes(), &mut out)?;
                    socket.send(&out[..n])?;
                    waiting += 1;
                }
                None => {
                    conn.close(now);
                    while let Some(n) = conn.poll_transmit(now, &mut out) {
                        socket.send(&out[..n])?;
                    }
                    return Ok(());
                }
            }
        }
        // wait for a datagram, at most until the connection's timer (and
        // at most 5 s for an echo)
        let wait = conn
            .poll_timeout()
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or(Duration::from_secs(5))
            .clamp(Duration::from_millis(1), Duration::from_secs(5));
        socket.set_read_timeout(Some(wait))?;
        match socket.recv(&mut buf) {
            Ok(n) => {
                for data in conn.handle_datagram(Instant::now(), &mut buf[..n]) {
                    println!("{}", String::from_utf8_lossy(data));
                    waiting = waiting.saturating_sub(1);
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if connected && waiting > 0 && conn.poll_timeout().is_none() {
                    return Err("no echo".into());
                }
            }
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => {}
            Err(e) => return Err(e.into()),
        }
        let now = Instant::now();
        if conn.poll_timeout().is_some_and(|t| t <= now) {
            conn.handle_timeout(now);
        }
    }
}
