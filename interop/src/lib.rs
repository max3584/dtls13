//! The harness of the interoperability tests (docs/DESIGN.md §9.5): our
//! server, driven as the echo example drives it, with everything a test
//! wants to check recorded, and the networks it runs on.
//!
//! - [`Server`]: one [`Acceptor`] and the connection of one client,
//!   sans-I/O. It answers every application datagram with an echo, and the
//!   first one also with [`GREETING`] (data the server sends on its own).
//!   It records what a test checks ([`Observed`]): the HelloVerifyRequests
//!   and HelloRetryRequests the acceptor sent, the ServerHello randoms on
//!   the wire (the downgrade sentinel), the handshake fragments and the
//!   size of every datagram, the negotiated parameters, the client's
//!   certificates, the exporter, the events.
//! - [`Loss`]: which datagrams a network drops, chosen ones or at random
//!   (seeded).
//! - [`dimpl_peer`]: dimpl (sans-I/O) against the server in memory, on a
//!   virtual clock.
//! - [`udp`]: the server on a UDP socket of the loopback in its own
//!   thread, for webrtc-rs `dtls` (which needs real sockets and tokio).

#![forbid(unsafe_code)]

pub mod dimpl_peer;
pub mod dimpl_server;
pub mod udp;
pub mod webrtc_peer;
pub mod webrtc_server;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use dtls13::cert::pki_types::CertificateDer;
use dtls13::cert::{CertifiedKey, ClientCertVerifier, WebPkiClientVerifier};
use dtls13::codec::{CipherSuite, DtlsVersion, NamedGroup, SignatureScheme};
use dtls13::cookie::{CookieConfig, CookieKeys, CookieSecret, UnixTime};
use dtls13::crypto::{CryptoProvider, PrivateKeyDer};
use dtls13::server::{
    Accept, Acceptor, CookiePolicy, Event, Negotiated, Route, ServerConfig, ServerConnection,
};

/// What a client sends once the handshake is complete; the server echoes it.
pub const PING: &[u8] = b"ping from the client";
/// What the server sends on its own, after the first application datagram.
pub const GREETING: &[u8] = b"greeting from the server";
/// The DTLS-SRTP exporter label (RFC 5764 §4.2), no context, 60 bytes
/// (two SRTP_AES128_CM_HMAC_SHA1_80 keys and salts).
pub const EXPORTER_LABEL: &str = "EXTRACTOR-dtls_srtp";
/// The exporter's output length.
pub const EXPORTER_LEN: usize = 60;
/// The last 8 bytes of ServerHello.random when a server that speaks TLS 1.3
/// negotiates TLS 1.2 (RFC 8446 §4.1.3).
pub const DOWNGRADE_SENTINEL_12: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];
/// ServerHello.random of a HelloRetryRequest (RFC 8446 §4.1.3).
pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

// ---------------------------------------------------------------- fixtures

/// The bytes of a certificate fixture of the cert tests
/// (`crates/dtls13/tests/cert/fixtures/`, made by its `generate.sh`).
pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../crates/dtls13/tests/cert/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The server's key type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerKey {
    /// `server-p256`, issued by `root-p256`.
    P256,
    /// `server-p384`, issued by `inter-p384` under `root-p384`.
    P384,
    /// `server-ed25519`, issued by `root-ed25519`.
    Ed25519,
}

impl ServerKey {
    /// The certificate chain, leaf first, without the root.
    pub fn chain(self) -> Vec<Vec<u8>> {
        match self {
            ServerKey::P256 => vec![fixture("server-p256.der")],
            ServerKey::P384 => vec![fixture("server-p384.der"), fixture("inter-p384.der")],
            ServerKey::Ed25519 => vec![fixture("server-ed25519.der")],
        }
    }

    /// The root that issued the chain.
    pub fn root(self) -> Vec<u8> {
        match self {
            ServerKey::P256 => fixture("root-p256.der"),
            ServerKey::P384 => fixture("root-p384.der"),
            ServerKey::Ed25519 => fixture("root-ed25519.der"),
        }
    }

    /// The private key, PKCS #8.
    pub fn key(self) -> Vec<u8> {
        fixture(match self {
            ServerKey::P256 => "server-p256.key.der",
            ServerKey::P384 => "server-p384.key.der",
            ServerKey::Ed25519 => "server-ed25519.key.der",
        })
    }

    /// The signature scheme our server signs with in DTLS 1.2 when the
    /// client offers it.
    pub fn scheme(self) -> SignatureScheme {
        match self {
            ServerKey::P256 => SignatureScheme::ECDSA_SECP256R1_SHA256,
            ServerKey::P384 => SignatureScheme::ECDSA_SECP384R1_SHA384,
            ServerKey::Ed25519 => SignatureScheme::ED25519,
        }
    }
}

/// A client certificate of the fixtures: `client-p256` (under `root-p256`)
/// or `client-ed25519` (under `root-ed25519`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientKey {
    /// `client-p256`.
    P256,
    /// `client-ed25519`.
    Ed25519,
}

impl ClientKey {
    /// The leaf certificate.
    pub fn cert(self) -> Vec<u8> {
        fixture(match self {
            ClientKey::P256 => "client-p256.der",
            ClientKey::Ed25519 => "client-ed25519.der",
        })
    }

    /// The private key, PKCS #8.
    pub fn key(self) -> Vec<u8> {
        fixture(match self {
            ClientKey::P256 => "client-p256.key.der",
            ClientKey::Ed25519 => "client-ed25519.key.der",
        })
    }
}

// ------------------------------------------------------------ server config

/// Whether the server asks for a client certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    /// No CertificateRequest.
    None,
    /// A CertificateRequest; a client without a certificate is accepted.
    Optional,
    /// A CertificateRequest; a client without a certificate is refused.
    Required,
}

/// How a test configures the server.
#[derive(Clone, Debug)]
pub struct ServerOptions {
    /// The server's key.
    pub key: ServerKey,
    /// The versions; the library's default is DTLS 1.3 and 1.2.
    pub versions: Vec<DtlsVersion>,
    /// The DTLS 1.2 suites, or the default (all three).
    pub suites12: Option<Vec<CipherSuite>>,
    /// The groups, or the default.
    pub groups: Option<Vec<NamedGroup>>,
    /// Client certificates (verified under `root-p256` and `root-ed25519`).
    pub client_auth: ClientAuth,
    /// The server's MTU, or the default (1200).
    pub mtu: Option<usize>,
    /// The handshake deadline, or the default (30 s).
    pub handshake_timeout: Option<Duration>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            key: ServerKey::P256,
            versions: vec![DtlsVersion::Dtls13, DtlsVersion::Dtls12],
            suites12: None,
            groups: None,
            client_auth: ClientAuth::None,
            mtu: None,
            handshake_timeout: None,
        }
    }
}

impl ServerOptions {
    /// The server configuration.
    pub fn build(&self) -> Arc<ServerConfig> {
        let provider = dtls13::crypto::aws_lc_rs::provider();
        let chain = self
            .key
            .chain()
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let key = self.key.key();
        let key = CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider)
            .expect("server key");
        let mut b = ServerConfig::builder()
            .with_single_cert(Arc::new(key))
            .with_versions(&self.versions);
        if let Some(s) = &self.suites12 {
            b = b.with_dtls12_cipher_suites(s);
        }
        if let Some(g) = &self.groups {
            b = b.with_groups(g);
        }
        if let Some(mtu) = self.mtu {
            b = b.with_mtu(mtu);
        }
        if let Some(t) = self.handshake_timeout {
            b = b.with_handshake_timeout(t);
        }
        if self.client_auth != ClientAuth::None {
            let roots = vec![
                CertificateDer::from(fixture("root-p256.der")),
                CertificateDer::from(fixture("root-ed25519.der")),
            ];
            let v = WebPkiClientVerifier::builder(roots, provider.clone());
            let v = if self.client_auth == ClientAuth::Optional {
                v.allow_unauthenticated()
            } else {
                v
            };
            let v: Arc<dyn ClientCertVerifier> = Arc::new(v.build().expect("verifier"));
            b = b.with_client_cert_verifier(v);
        }
        Arc::new(b.build().expect("server config"))
    }

    /// An acceptor with this configuration and the cookie exchange always
    /// on (`CookiePolicy::Always`), with a random cookie secret.
    pub fn acceptor(&self) -> Acceptor {
        let provider: Arc<dyn CryptoProvider> = dtls13::crypto::aws_lc_rs::provider();
        let seed = CookieSecret::generate(&*provider).expect("cookie secret");
        let keys = CookieKeys::with_schedule(
            provider,
            CookieConfig::default(),
            &seed,
            UnixTime::from(SystemTime::now()),
        )
        .expect("cookie keys");
        Acceptor::with_config(self.build(), CookiePolicy::Always(keys))
    }
}

// --------------------------------------------------------------- the wire

/// A handshake fragment of an unprotected (epoch 0) record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fragment {
    /// HandshakeType.
    pub msg_type: u8,
    /// The whole message's length.
    pub length: usize,
    /// message_seq.
    pub message_seq: u16,
    /// fragment_offset.
    pub offset: usize,
    /// The fragment's bytes.
    pub body: Vec<u8>,
}

/// A DTLS 1.2-style record (the plaintext header of RFC 6347 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// ContentType (20 change_cipher_spec, 21 alert, 22 handshake, 23
    /// application_data, 26 ack).
    pub content_type: u8,
    /// The epoch.
    pub epoch: u16,
    /// The handshake fragments, if the record is an unprotected handshake
    /// record.
    pub fragments: Vec<Fragment>,
}

/// The records of a datagram with the plaintext header. Parsing stops at
/// a DTLS 1.3 unified header (its length may be implicit) or at anything
/// malformed.
pub fn records(mut d: &[u8]) -> Vec<Record> {
    let mut out = Vec::new();
    while d.len() >= 13 && (20..=26).contains(&d[0]) {
        let len = usize::from(u16::from_be_bytes([d[11], d[12]]));
        let Some(body) = d.get(13..13 + len) else {
            break;
        };
        let epoch = u16::from_be_bytes([d[3], d[4]]);
        let mut fragments = Vec::new();
        if d[0] == 22 && epoch == 0 {
            let mut b = body;
            while b.len() >= 12 {
                let u24 = |x: &[u8]| {
                    (usize::from(x[0]) << 16) | (usize::from(x[1]) << 8) | usize::from(x[2])
                };
                let frag_len = u24(&b[9..12]);
                let Some(fb) = b.get(12..12 + frag_len) else {
                    break;
                };
                fragments.push(Fragment {
                    msg_type: b[0],
                    length: u24(&b[1..4]),
                    message_seq: u16::from_be_bytes([b[4], b[5]]),
                    offset: u24(&b[6..9]),
                    body: fb.to_vec(),
                });
                b = &b[12 + frag_len..];
            }
        }
        out.push(Record {
            content_type: d[0],
            epoch,
            fragments,
        });
        d = &d[13 + len..];
    }
    out
}

/// Handshake message types of RFC 5246 §7.4 and RFC 6347 §4.3.2.
pub mod msg {
    /// client_hello
    pub const CLIENT_HELLO: u8 = 1;
    /// server_hello (and HelloRetryRequest in DTLS 1.3)
    pub const SERVER_HELLO: u8 = 2;
    /// hello_verify_request
    pub const HELLO_VERIFY_REQUEST: u8 = 3;
    /// certificate
    pub const CERTIFICATE: u8 = 11;
    /// server_key_exchange
    pub const SERVER_KEY_EXCHANGE: u8 = 12;
    /// certificate_request
    pub const CERTIFICATE_REQUEST: u8 = 13;
    /// server_hello_done
    pub const SERVER_HELLO_DONE: u8 = 14;
    /// certificate_verify
    pub const CERTIFICATE_VERIFY: u8 = 15;
    /// client_key_exchange
    pub const CLIENT_KEY_EXCHANGE: u8 = 16;
}

/// Whether a datagram carries only handshake and change_cipher_spec
/// records (no application data, no alert): what [`Loss`] may drop at
/// random. A DTLS 1.3 record (unified header) counts as handshake.
pub fn is_handshake_only(d: &[u8]) -> bool {
    let recs = records(d);
    if recs.is_empty() {
        // a DTLS 1.3 datagram: application data and alerts are protected
        // too, so this cannot tell; only the plaintext ones are dropped
        return false;
    }
    recs.iter()
        .all(|r| r.content_type == 20 || r.content_type == 22)
}

// --------------------------------------------------------------- the server

/// What the server did and saw.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    /// Datagrams handed to the server.
    pub datagrams_in: usize,
    /// The largest datagram handed to the server.
    pub max_datagram_in: usize,
    /// (msg_type, offset, fragment length, message length) of every
    /// unprotected handshake fragment the server received.
    pub fragments_in: Vec<(u8, usize, usize, usize)>,
    /// Datagrams the server sent (before any loss).
    pub datagrams_out: usize,
    /// The largest datagram the server sent.
    pub max_datagram_out: usize,
    /// HelloVerifyRequests the acceptor sent.
    pub hello_verify_requests: usize,
    /// HelloRetryRequests the acceptor sent.
    pub hello_retry_requests: usize,
    /// Other stateless replies of the acceptor (alerts).
    pub other_replies: Vec<Vec<u8>>,
    /// The acceptor's drops, as `Debug` strings.
    pub drops: Vec<String>,
    /// Connections the acceptor made.
    pub connections: usize,
    /// ServerHello.random of every ServerHello the server sent (not the
    /// HelloRetryRequests).
    pub server_hello_randoms: Vec<[u8; 32]>,
    /// (msg_type, offset, fragment length, message length) of every
    /// unprotected handshake fragment the server sent.
    pub fragments_out: Vec<(u8, usize, usize, usize)>,
    /// The connection's version, once it exists.
    pub version: Option<DtlsVersion>,
    /// The negotiated parameters, at `HandshakeComplete`.
    pub negotiated: Option<Negotiated>,
    /// The client's certificate chain, at `HandshakeComplete`.
    pub peer_certificates: Option<Vec<Vec<u8>>>,
    /// The DTLS-SRTP exporter ([`EXPORTER_LABEL`], no context), at
    /// `HandshakeComplete`.
    pub exporter: Option<Vec<u8>>,
    /// The application data received.
    pub received: Vec<Vec<u8>>,
    /// The connection's events.
    pub events: Vec<Event>,
    /// The handshake failed or the connection ended with an error.
    pub failed: Option<String>,
    /// Every datagram in and out, in order (before any loss on the way
    /// out), for evidence.
    pub wire: Wire,
}

/// The datagrams a server received and sent, in order.
#[derive(Clone, Default)]
pub struct Wire(pub Vec<(Dir, Instant, Vec<u8>)>);

impl std::fmt::Debug for Wire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} datagrams", self.0.len())
    }
}

impl Wire {
    /// The records and handshake fragments of every datagram, one line per
    /// datagram: `> ` client to server, `< ` server to client; for each
    /// record its content type, epoch and length, and the unprotected
    /// handshake fragments as `type#seq[offset+length/total]`.
    pub fn dump(&self) -> String {
        let mut out = String::new();
        let start = self.0.first().map(|(_, t, _)| *t);
        for (dir, t, d) in &self.0 {
            let at = start.map_or(0.0, |s| t.duration_since(s).as_secs_f64());
            out.push_str(&format!("{at:8.3} s "));
            out.push_str(if *dir == Dir::ToServer { "> " } else { "< " });
            out.push_str(&format!("{:4} bytes:", d.len()));
            let mut rest = &d[..];
            while rest.len() >= 13 && (20..=26).contains(&rest[0]) {
                let len = usize::from(u16::from_be_bytes([rest[11], rest[12]]));
                let rec = records(&rest[..(13 + len).min(rest.len())]);
                let epoch = u16::from_be_bytes([rest[3], rest[4]]);
                out.push_str(&format!(" [ct {} ep {} len {}", rest[0], epoch, len));
                for r in rec {
                    for f in r.fragments {
                        out.push_str(&format!(
                            " {}#{}[{}+{}/{}]",
                            f.msg_type,
                            f.message_seq,
                            f.offset,
                            f.body.len(),
                            f.length
                        ));
                    }
                }
                out.push(']');
                rest = &rest[(13 + len).min(rest.len())..];
            }
            if !rest.is_empty() {
                out.push_str(&format!(" +{} other bytes", rest.len()));
            }
            out.push('\n');
        }
        out
    }
}

impl Observed {
    /// The handshake completed.
    pub fn complete(&self) -> bool {
        self.events.contains(&Event::HandshakeComplete)
    }

    /// The client closed the connection with a close_notify.
    pub fn peer_closed(&self) -> bool {
        self.events.contains(&Event::PeerClosed)
    }

    /// Whether the server sent some handshake message in more than one
    /// fragment.
    pub fn fragmented(&self) -> bool {
        self.fragments_out
            .iter()
            .any(|&(_, off, len, total)| off > 0 || len < total)
    }

    /// Whether the client sent some unprotected handshake message in more
    /// than one fragment.
    pub fn client_fragmented(&self) -> bool {
        self.fragments_in
            .iter()
            .any(|&(_, off, len, total)| off > 0 || len < total)
    }
}

/// Our server for one client: the acceptor and the connection, as the echo
/// example drives them (docs/DESIGN.md §4.3).
pub struct Server {
    acceptor: Acceptor,
    conn: Option<(SocketAddr, Box<ServerConnection>)>,
    out: Vec<u8>,
    greeted: bool,
    /// What happened.
    pub obs: Observed,
}

impl Server {
    /// A server with these options.
    pub fn new(options: &ServerOptions) -> Self {
        Self {
            acceptor: options.acceptor(),
            conn: None,
            out: vec![0; 65536],
            greeted: false,
            obs: Observed::default(),
        }
    }

    /// The address of the connection's client.
    pub fn peer(&self) -> Option<SocketAddr> {
        self.conn.as_ref().map(|(a, _)| *a)
    }

    /// When [`poll`](Self::poll) should be called next.
    pub fn next_timeout(&self) -> Option<Instant> {
        self.conn.as_ref().and_then(|(_, c)| c.poll_timeout())
    }

    /// The connection is closed (or failed).
    pub fn is_closed(&self) -> bool {
        self.conn.as_ref().is_some_and(|(_, c)| c.is_closed())
    }

    /// Records a datagram the server sends.
    fn sent(&mut self, now: Instant, d: &[u8], to: &mut Vec<Vec<u8>>) {
        self.obs.datagrams_out += 1;
        self.obs.wire.0.push((Dir::ToClient, now, d.to_vec()));
        self.obs.max_datagram_out = self.obs.max_datagram_out.max(d.len());
        for r in records(d) {
            for f in &r.fragments {
                self.obs
                    .fragments_out
                    .push((f.msg_type, f.offset, f.body.len(), f.length));
                if f.msg_type == msg::SERVER_HELLO && f.offset == 0 && f.body.len() >= 34 {
                    let mut random = [0; 32];
                    random.copy_from_slice(&f.body[2..34]);
                    if random == HRR_RANDOM {
                        self.obs.hello_retry_requests += 1;
                    } else {
                        self.obs.server_hello_randoms.push(random);
                    }
                }
            }
        }
        to.push(d.to_vec());
    }

    /// A datagram from `peer`; returns the datagrams to send back.
    pub fn handle(&mut self, now: Instant, peer: SocketAddr, datagram: &mut [u8]) -> Vec<Vec<u8>> {
        self.obs.datagrams_in += 1;
        self.obs
            .wire
            .0
            .push((Dir::ToServer, now, datagram.to_vec()));
        self.obs.max_datagram_in = self.obs.max_datagram_in.max(datagram.len());
        for r in records(datagram) {
            for f in &r.fragments {
                self.obs
                    .fragments_in
                    .push((f.msg_type, f.offset, f.body.len(), f.length));
            }
        }
        let mut sends = Vec::new();
        let existing = self
            .conn
            .as_ref()
            .filter(|(a, _)| *a == peer)
            .map(|(_, c)| &**c);
        let route = Acceptor::route(datagram, existing);
        if route == Route::Connection {
            let (_, conn) = self.conn.as_mut().expect("routed to the connection");
            let data: Vec<Vec<u8>> = conn
                .handle_datagram(now, datagram)
                .map(<[u8]>::to_vec)
                .collect();
            let mut replies = Vec::new();
            for d in data {
                replies.push(d.clone());
                if !self.greeted {
                    self.greeted = true;
                    replies.push(GREETING.to_vec());
                }
                self.obs.received.push(d);
            }
            for r in replies {
                let (_, conn) = self.conn.as_mut().expect("connection");
                match conn.send(now, &r, &mut self.out) {
                    Ok(n) => {
                        let d = self.out[..n].to_vec();
                        self.sent(now, &d, &mut sends);
                    }
                    Err(e) => {
                        self.obs.failed.get_or_insert_with(|| format!("send: {e}"));
                    }
                }
            }
        } else {
            let result = if route == Route::AcceptRequiringCookie {
                self.acceptor
                    .accept_requiring_cookie(now, &peer.into(), datagram, &mut self.out)
            } else {
                self.acceptor
                    .accept(now, &peer.into(), datagram, &mut self.out)
            };
            match result {
                Accept::Reply(n) => {
                    let d = self.out[..n].to_vec();
                    let recs = records(&d);
                    let hvr = recs.iter().any(|r| {
                        r.fragments
                            .iter()
                            .any(|f| f.msg_type == msg::HELLO_VERIFY_REQUEST)
                    });
                    if hvr {
                        self.obs.hello_verify_requests += 1;
                    } else if recs.iter().all(|r| r.content_type != 22) {
                        self.obs.other_replies.push(d.clone());
                    }
                    // a HelloRetryRequest is counted by `sent`
                    self.sent(now, &d, &mut sends);
                }
                Accept::New { conn, hello } => {
                    if route == Route::Accept || hello.may_replace_existing() {
                        self.obs.connections += 1;
                        self.obs.version = Some(conn.version());
                        self.conn = Some((peer, conn));
                    }
                }
                Accept::Pending => {}
                Accept::Drop(reason) => self.obs.drops.push(format!("{reason:?}")),
                other => self.obs.drops.push(format!("{other:?}")),
            }
        }
        sends.extend(self.poll(now));
        sends
    }

    /// Runs the connection's timer if it is due and returns what it has to
    /// send; reads its events.
    pub fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut sends = Vec::new();
        let Some((_, conn)) = self.conn.as_mut() else {
            return sends;
        };
        if conn.poll_timeout().is_some_and(|t| t <= now) {
            conn.handle_timeout(now);
        }
        let mut out = std::mem::take(&mut self.out);
        loop {
            let (_, conn) = self.conn.as_mut().expect("connection");
            let Some(n) = conn.poll_transmit(now, &mut out) else {
                break;
            };
            self.sent(now, &out[..n], &mut sends);
        }
        self.out = out;
        let (_, conn) = self.conn.as_mut().expect("connection");
        while let Some(event) = conn.poll_event() {
            match &event {
                Event::HandshakeComplete => {
                    self.obs.negotiated = Some(conn.negotiated());
                    self.obs.peer_certificates = conn
                        .peer_certificates()
                        .map(|c| c.iter().map(|c| c.as_ref().to_vec()).collect());
                    let mut ekm = vec![0; EXPORTER_LEN];
                    if conn
                        .export_keying_material(&mut ekm, EXPORTER_LABEL.as_bytes(), None)
                        .is_ok()
                    {
                        self.obs.exporter = Some(ekm);
                    }
                }
                Event::Failed(e) => {
                    self.obs.failed.get_or_insert_with(|| format!("{e}"));
                }
                _ => {}
            }
            self.obs.events.push(event);
        }
        // a failure queues its alert
        let mut out = std::mem::take(&mut self.out);
        loop {
            let (_, conn) = self.conn.as_mut().expect("connection");
            let Some(n) = conn.poll_transmit(now, &mut out) else {
                break;
            };
            self.sent(now, &out[..n], &mut sends);
        }
        self.out = out;
        sends
    }

    /// Closes the connection (close_notify) and returns what to send.
    pub fn close(&mut self, now: Instant) -> Vec<Vec<u8>> {
        if let Some((_, conn)) = self.conn.as_mut() {
            conn.close(now);
        }
        self.poll(now)
    }
}

// ------------------------------------------------------------------- loss

/// The direction of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Client to server.
    ToServer,
    /// Server to client.
    ToClient,
}

/// A datagram the network drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    /// The server's first datagram with a ServerHello (the start of flight
    /// 4 in DTLS 1.2, after the HelloVerifyRequest).
    FirstServerHello,
    /// The first transmission of the client's flight 5: every datagram
    /// that carries a kind of message (Certificate, ClientKeyExchange,
    /// CertificateVerify, ChangeCipherSpec, protected handshake) not seen
    /// before.
    ClientFlight5,
    /// The first transmission of the server's flight 6: every datagram
    /// with a ChangeCipherSpec or a protected handshake record not seen
    /// before.
    ServerFlight6,
    /// The client's first ClientHello.
    FirstClientHello,
    /// One datagram in `percent` out of 100 at random (seeded), both ways,
    /// among the datagrams that carry only handshake records
    /// ([`is_handshake_only`]): the handshake is lossy, the application
    /// data that checks it is not.
    Random {
        /// The loss rate.
        percent: u32,
        /// The seed.
        seed: u64,
    },
}

/// The network's losses.
#[derive(Debug, Default)]
pub struct Loss {
    rules: Vec<Drop>,
    rng: u64,
    seen_to_server: BTreeSet<u8>,
    seen_to_client: BTreeSet<u8>,
    first_server_hello_dropped: bool,
    first_client_hello_dropped: bool,
    /// Datagrams dropped, per direction.
    pub dropped_to_server: usize,
    /// Datagrams dropped, per direction.
    pub dropped_to_client: usize,
}

/// Kinds of what a datagram carries, for [`Drop::ClientFlight5`] and
/// [`Drop::ServerFlight6`]: handshake types, 200 for change_cipher_spec,
/// 201 for a protected handshake record.
fn kinds(d: &[u8]) -> BTreeSet<u8> {
    let mut k = BTreeSet::new();
    for r in records(d) {
        match (r.content_type, r.epoch) {
            (20, _) => {
                k.insert(200);
            }
            (22, 0) => k.extend(r.fragments.iter().map(|f| f.msg_type)),
            (22, _) => {
                k.insert(201);
            }
            _ => {}
        }
    }
    k
}

impl Loss {
    /// No loss.
    pub fn none() -> Self {
        Self::default()
    }

    /// These losses.
    pub fn new(rules: &[Drop]) -> Self {
        let mut l = Self {
            rules: rules.to_vec(),
            ..Self::default()
        };
        for r in rules {
            if let Drop::Random { seed, .. } = r {
                l.rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            }
        }
        l
    }

    fn next_random(&mut self) -> u32 {
        // xorshift64*
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    }

    /// Whether the network delivers this datagram.
    pub fn deliver(&mut self, dir: Dir, d: &[u8]) -> bool {
        let mut drop = false;
        for rule in self.rules.clone() {
            drop |= match (rule, dir) {
                (Drop::FirstServerHello, Dir::ToClient) if !self.first_server_hello_dropped => {
                    let hit = records(d).iter().any(|r| {
                        r.fragments.iter().any(|f| {
                            f.msg_type == msg::SERVER_HELLO
                                && f.offset == 0
                                && f.body.get(2..34) != Some(&HRR_RANDOM[..])
                        })
                    });
                    self.first_server_hello_dropped |= hit;
                    hit
                }
                (Drop::FirstClientHello, Dir::ToServer) if !self.first_client_hello_dropped => {
                    let hit = records(d)
                        .iter()
                        .any(|r| r.fragments.iter().any(|f| f.msg_type == msg::CLIENT_HELLO));
                    self.first_client_hello_dropped |= hit;
                    hit
                }
                (Drop::ClientFlight5, Dir::ToServer) => {
                    let k: BTreeSet<u8> = kinds(d)
                        .into_iter()
                        .filter(|k| {
                            [
                                msg::CERTIFICATE,
                                msg::CLIENT_KEY_EXCHANGE,
                                msg::CERTIFICATE_VERIFY,
                                200,
                                201,
                            ]
                            .contains(k)
                        })
                        .collect();
                    let new = !k.is_subset(&self.seen_to_server);
                    self.seen_to_server.extend(k);
                    new
                }
                (Drop::ServerFlight6, Dir::ToClient) => {
                    let k: BTreeSet<u8> = kinds(d)
                        .into_iter()
                        .filter(|k| [200, 201].contains(k))
                        .collect();
                    let new = !k.is_subset(&self.seen_to_client);
                    self.seen_to_client.extend(k);
                    new
                }
                (Drop::Random { percent, .. }, _) => {
                    is_handshake_only(d) && self.next_random() % 100 < percent
                }
                _ => false,
            };
        }
        if drop {
            match dir {
                Dir::ToServer => self.dropped_to_server += 1,
                Dir::ToClient => self.dropped_to_client += 1,
            }
        }
        !drop
    }
}

/// Checks what every completed DTLS 1.2 case checks on the server's side:
/// version, suite, group, signature scheme, one HelloVerifyRequest at
/// least, the downgrade sentinel exactly when the server also speaks DTLS
/// 1.3, the application data, and that the client closed.
pub fn check_dtls12(
    obs: &Observed,
    options: &ServerOptions,
    suite: CipherSuite,
    group: NamedGroup,
) {
    let n = obs.negotiated.expect("the handshake completed");
    assert_eq!(n.version, DtlsVersion::Dtls12, "{obs:#?}");
    assert_eq!(n.cipher_suite, suite, "{obs:#?}");
    assert_eq!(n.group, group, "{obs:#?}");
    assert_eq!(n.signature_scheme, options.key.scheme(), "{obs:#?}");
    assert_eq!(obs.version, Some(DtlsVersion::Dtls12));
    assert!(
        obs.hello_verify_requests >= 1,
        "no HelloVerifyRequest: {obs:#?}"
    );
    assert_eq!(obs.hello_retry_requests, 0);
    assert_eq!(obs.connections, 1, "{obs:#?}");
    assert!(!obs.server_hello_randoms.is_empty());
    let with_13 = options.versions.contains(&DtlsVersion::Dtls13);
    for r in &obs.server_hello_randoms {
        assert_eq!(
            r[24..] == DOWNGRADE_SENTINEL_12,
            with_13,
            "the downgrade sentinel (RFC 8446 §4.1.3) with DTLS 1.3 {with_13}: {r:02x?}"
        );
    }
    assert!(obs.received.iter().any(|d| d == PING), "{obs:#?}");
    assert!(obs.exporter.is_some());
    assert!(obs.failed.is_none(), "{obs:#?}");
}
