//! A DTLS 1.3 echo server on a plain `std::net::UdpSocket`: every
//! application datagram a client sends comes back to it.
//!
//! ```sh
//! cargo run -p dtls13 --example echo_server -- cert.pem key.pem \
//!     [--listen 127.0.0.1:4433] [--client-ca ca.pem [--require-client-cert]] \
//!     [--mtu 1200] [--when-needed]
//! ```
//!
//! `cert.pem` is the server's chain (leaf first) and `key.pem` its private
//! key (PKCS #8, or SEC 1 for ECDSA), both PEM or DER; ECDSA P-256 and
//! P-384 and Ed25519 keys work. With `--client-ca` the server asks for a
//! client certificate issued under that root (mandatory with
//! `--require-client-cert`). `--when-needed` skips the cookie exchange
//! for hellos whose share is acceptable (`CookiePolicy::WhenNeeded`, for
//! networks where amplification is not a concern). Try it with OpenSSL
//! 4.1 or later:
//!
//! ```sh
//! openssl s_client -dtls1_3 -connect 127.0.0.1:4433
//! ```
//!
//! The shape is the one docs/DESIGN.md §4.3 describes, without threads:
//! one socket, one stateless `Acceptor`, a table of connections by
//! address, every datagram routed with `Acceptor::route`, and the socket's
//! read timeout set to the earliest `poll_timeout` of the connections.

use std::collections::HashMap;
use std::error::Error;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dtls13::cert::pki_types::CertificateDer;
use dtls13::cert::pki_types::pem::PemObject;
use dtls13::cert::{CertifiedKey, ClientCertVerifier, WebPkiClientVerifier};
use dtls13::cookie::{CookieConfig, CookieKeys, CookieSecret, UnixTime};
use dtls13::crypto::{CryptoProvider, PrivateKeyDer};
use dtls13::server::{
    Accept, Acceptor, CookiePolicy, Event, Route, ServerConfig, ServerConnection,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Args {
    cert: String,
    key: String,
    listen: SocketAddr,
    client_ca: Option<String>,
    require_client_cert: bool,
    mtu: Option<usize>,
    when_needed: bool,
}

const USAGE: &str = "usage: echo_server <cert> <key> [--listen ADDR] [--client-ca ROOT \
                     [--require-client-cert]] [--mtu N] [--when-needed]";

fn parse_args() -> Result<Args> {
    let mut positional = Vec::new();
    let mut listen: SocketAddr = "127.0.0.1:4433".parse()?;
    let (mut client_ca, mut require, mut mtu, mut when_needed) = (None, false, None, false);
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .ok_or_else(|| format!("{a} needs a value\n{USAGE}"))
        };
        match a.as_str() {
            "--listen" => listen = value()?.parse()?,
            "--client-ca" => client_ca = Some(value()?),
            "--require-client-cert" => require = true,
            "--mtu" => mtu = Some(value()?.parse()?),
            "--when-needed" => when_needed = true,
            "-h" | "--help" => return Err(USAGE.into()),
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n{USAGE}").into()),
            _ => positional.push(a),
        }
    }
    let [cert, key] = <[String; 2]>::try_from(positional).map_err(|_| USAGE)?;
    Ok(Args {
        cert,
        key,
        listen,
        client_ca,
        require_client_cert: require,
        mtu,
        when_needed,
    })
}

fn is_pem(bytes: &[u8]) -> bool {
    bytes.windows(11).any(|w| w == b"-----BEGIN ")
}

/// The certificates of a PEM file, or the one certificate of a DER file.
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

/// The server's chain and key, signing with `provider`.
fn load_key(args: &Args, provider: &dyn CryptoProvider) -> Result<Arc<CertifiedKey>> {
    let chain = load_certs(&args.cert)?;
    let bytes = std::fs::read(&args.key).map_err(|e| format!("{}: {e}", args.key))?;
    let key = if is_pem(&bytes) {
        use dtls13::cert::pki_types::PrivateKeyDer as Pem;
        match Pem::from_pem_slice(&bytes)? {
            Pem::Pkcs8(k) => {
                CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(k.secret_pkcs8_der()), provider)?
            }
            Pem::Sec1(k) => {
                CertifiedKey::from_der(chain, PrivateKeyDer::Sec1(k.secret_sec1_der()), provider)?
            }
            _ => return Err(format!("{}: not a PKCS #8 or SEC 1 key", args.key).into()),
        }
    } else {
        CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&bytes), provider)?
    };
    Ok(Arc::new(key))
}

fn main() -> Result<()> {
    let args = parse_args()?;
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let key = load_key(&args, &*provider)?;

    let mut builder = ServerConfig::builder().with_single_cert(key);
    if let Some(ca) = &args.client_ca {
        let b = WebPkiClientVerifier::builder(load_certs(ca)?, provider.clone());
        let b = if args.require_client_cert {
            b
        } else {
            b.allow_unauthenticated()
        };
        let verifier: Arc<dyn ClientCertVerifier> = Arc::new(b.build()?);
        builder = builder.with_client_cert_verifier(verifier);
    }
    if let Some(mtu) = args.mtu {
        builder = builder.with_mtu(mtu);
    }
    let config = Arc::new(builder.build()?);

    // Cookie keys that rotate by themselves (the acceptor refreshes them),
    // from a random seed. Several servers behind one address would share
    // the seed instead.
    let seed = CookieSecret::generate(&*provider)?;
    let cookies = CookieKeys::with_schedule(
        provider.clone(),
        CookieConfig::default(),
        &seed,
        UnixTime::from(SystemTime::now()),
    )?;
    let policy = if args.when_needed {
        CookiePolicy::WhenNeeded(cookies)
    } else {
        CookiePolicy::Always(cookies)
    };
    let mut server = Server {
        socket: UdpSocket::bind(args.listen)?,
        acceptor: Acceptor::with_config(config, policy),
        conns: HashMap::new(),
        out: vec![0; 2048],
    };
    eprintln!("listening on {}", server.socket.local_addr()?);
    server.run()
}

struct Server {
    socket: UdpSocket,
    acceptor: Acceptor,
    conns: HashMap<SocketAddr, Box<ServerConnection>>,
    out: Vec<u8>,
}

impl Server {
    fn run(&mut self) -> Result<()> {
        let mut buf = vec![0u8; 65536];
        loop {
            // Wait for a datagram, at most until the earliest timer.
            let deadline = self.conns.values().filter_map(|c| c.poll_timeout()).min();
            let wait = deadline.map(|d| {
                d.saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1))
            });
            self.socket.set_read_timeout(wait)?;
            match self.socket.recv_from(&mut buf) {
                Ok((n, peer)) => self.datagram(peer, &mut buf[..n])?,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                // e.g. an ICMP port unreachable reported on Linux
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {}
                Err(e) => return Err(e.into()),
            }
            let now = Instant::now();
            for conn in self.conns.values_mut() {
                if conn.poll_timeout().is_some_and(|t| t <= now) {
                    conn.handle_timeout(now);
                }
            }
            self.flush()?;
        }
    }

    /// One datagram from `peer`, routed as docs/DESIGN.md §4.3 says.
    fn datagram(&mut self, peer: SocketAddr, datagram: &mut [u8]) -> Result<()> {
        let now = Instant::now();
        let route = Acceptor::route(datagram, self.conns.get(&peer).map(|c| &**c));
        if route == Route::Connection {
            let Some(conn) = self.conns.get_mut(&peer) else {
                return Ok(());
            };
            for data in conn.handle_datagram(now, datagram) {
                // echo; refused only before the handshake or after close
                if let Ok(n) = conn.send(now, data, &mut self.out) {
                    self.socket.send_to(&self.out[..n], peer)?;
                }
            }
            return Ok(());
        }
        let result = if route == Route::AcceptRequiringCookie {
            // a new ClientHello on an address with a connection: it must
            // prove the address before it replaces that connection
            // (RFC 9147 §5.11)
            self.acceptor
                .accept_requiring_cookie(now, &peer.into(), datagram, &mut self.out)
        } else {
            self.acceptor
                .accept(now, &peer.into(), datagram, &mut self.out)
        };
        match result {
            // a HelloRetryRequest or an alert; nothing was kept
            Accept::Reply(n) => {
                self.socket.send_to(&self.out[..n], peer)?;
            }
            Accept::New { conn, hello } => {
                if route == Route::Accept || hello.may_replace_existing() {
                    eprintln!(
                        "{peer}: new connection (server name {:?})",
                        hello.server_name
                    );
                    self.conns.insert(peer, conn);
                }
            }
            // not a usable ClientHello: dropped silently
            Accept::Drop(_) => {}
            _ => {}
        }
        Ok(())
    }

    /// Sends what the connections have to send and reads their events.
    fn flush(&mut self) -> Result<()> {
        let now = Instant::now();
        for (peer, conn) in &mut self.conns {
            while let Some(n) = conn.poll_transmit(now, &mut self.out) {
                self.socket.send_to(&self.out[..n], peer)?;
            }
            while let Some(event) = conn.poll_event() {
                match event {
                    Event::HandshakeComplete => {
                        let n = conn.negotiated();
                        eprintln!(
                            "{peer}: handshake complete: {:?}, {:?}, {:?}, client certificate: {}",
                            n.cipher_suite,
                            n.group,
                            n.signature_scheme,
                            conn.peer_certificates().is_some()
                        );
                    }
                    Event::PeerClosed => eprintln!("{peer}: closed by the client"),
                    Event::Failed(e) => eprintln!("{peer}: failed: {e}"),
                    other => eprintln!("{peer}: {other:?}"),
                }
            }
        }
        // a closed or failed connection has sent its last alert above
        self.conns.retain(|_, c| !c.is_closed());
        Ok(())
    }
}
