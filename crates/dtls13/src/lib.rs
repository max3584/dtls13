//! DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]) in Rust, sans-I/O: a
//! server with a stateless, cookie-validating acceptor, certificate
//! authentication both ways, KeyUpdate, the hybrid X25519MLKEM768 key
//! exchange ([RFC 10024]), and a deterministic network simulator for tests;
//! with the `client` feature, the client of both versions
//! ([docs/DESIGN.md](https://github.com/max3584/dtls13/blob/main/docs/DESIGN.md),
//! "Milestones": M13).
//!
//! **Status: in development, not published.** The server interoperates
//! with OpenSSL 4.1 (`openssl s_client -dtls1_3` and `-dtls1_2`) and
//! dimpl 0.9.
//!
//! # Sans-I/O
//!
//! Nothing in this crate opens a socket, reads a clock, spawns a thread or
//! needs an async runtime. You receive a datagram and hand it in with the
//! current [`Instant`](std::time::Instant); you send what comes out; you
//! call the timer when [`poll_timeout`][server::ServerConnection::poll_timeout]
//! says. The same code runs on a blocking `UdpSocket`, inside tokio, or in
//! a simulator.
//!
//! The server has two parts ([docs/DESIGN.md §4](https://github.com/max3584/dtls13/blob/main/docs/DESIGN.md#4-the-sans-io-api)):
//!
//! - one [`Acceptor`][server::Acceptor] per receive loop. It answers a
//!   ClientHello without a cookie with a HelloRetryRequest whose cookie
//!   carries everything it needs, so it keeps **no state per client** and
//!   allocates nothing before the client has proved its address (RFC 9147
//!   §5.1). A ClientHello with a valid cookie becomes a connection;
//! - one [`ServerConnection`][server::ServerConnection] per client, which
//!   you keep in your own table (by address), feed with that client's
//!   datagrams and drain with `poll_transmit` and `poll_event`.
//!
//! # A complete server
//!
//! An echo server on a blocking socket (the full program, with command
//! line options and client certificates, is `examples/echo_server.rs`):
//!
//! ```no_run
//! # #[cfg(all(feature = "server", feature = "aws-lc-rs"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::collections::HashMap;
//! use std::net::{SocketAddr, UdpSocket};
//! use std::sync::Arc;
//! use std::time::{Duration, Instant, SystemTime};
//!
//! use dtls13::cert::CertifiedKey;
//! use dtls13::cert::pki_types::CertificateDer;
//! use dtls13::cookie::{CookieConfig, CookieKeys, CookieSecret, UnixTime};
//! use dtls13::crypto::PrivateKeyDer;
//! use dtls13::server::{
//!     Accept, Acceptor, CookiePolicy, Event, MAX_RECORD_LEN, Route, ServerConfig, ServerConnection,
//! };
//!
//! let provider = dtls13::crypto::aws_lc_rs::provider();
//! // the server's chain (leaf first) and its PKCS #8 key, in DER
//! let chain = vec![CertificateDer::from(std::fs::read("server.der")?)];
//! let key = std::fs::read("server.key.der")?;
//! let key = CertifiedKey::from_der(chain, PrivateKeyDer::Pkcs8(&key), &*provider)?;
//! let config = Arc::new(
//!     ServerConfig::builder()
//!         .with_single_cert(Arc::new(key))
//!         // DTLS has no keep-alive: end connections that went quiet
//!         .with_idle_timeout(Some(Duration::from_secs(300)))
//!         .build()?,
//! );
//!
//! // cookie keys that rotate on their own (CookieConfig::rotation_period)
//! let seed = CookieSecret::generate(&*provider)?;
//! let cookies = CookieKeys::with_schedule(
//!     provider.clone(),
//!     CookieConfig::default(),
//!     &seed,
//!     UnixTime::from(SystemTime::now()),
//! )?;
//! let mut acceptor = Acceptor::with_config(config, CookiePolicy::Always(cookies));
//!
//! let socket = UdpSocket::bind("0.0.0.0:4433")?;
//! // a send error concerns one peer (port 0, a broadcast address, a route
//! // that went away): it must not stop the server
//! let send = |data: &[u8], peer: SocketAddr| socket.send_to(data, peer).is_ok();
//! let mut conns: HashMap<SocketAddr, Box<ServerConnection>> = HashMap::new();
//! // `out` holds any record `send` writes: application data is limited by
//! // the protocol (2^14 bytes), not by the MTU
//! let (mut buf, mut out) = (vec![0u8; 65536], vec![0u8; MAX_RECORD_LEN]);
//! loop {
//!     // sleep until a datagram comes or the earliest timer is due
//!     let next = conns.values().filter_map(|c| c.poll_timeout()).min();
//!     socket.set_read_timeout(next.map(|t| {
//!         t.saturating_duration_since(Instant::now()).max(Duration::from_millis(1))
//!     }))?;
//!     // (a real server tells a timeout from a socket error here)
//!     if let Ok((n, peer)) = socket.recv_from(&mut buf) {
//!         let (now, datagram) = (Instant::now(), &mut buf[..n]);
//!         // the routing rules, see "Routing datagrams safely" below
//!         let route = Acceptor::route(datagram, conns.get(&peer).map(|c| &**c));
//!         match route {
//!             Route::Connection => {
//!                 let conn = conns.get_mut(&peer).expect("routed to a connection");
//!                 for data in conn.handle_datagram(now, datagram) {
//!                     // the application data, decrypted in place: echo it
//!                     if let Ok(m) = conn.send(now, data, &mut out) {
//!                         send(&out[..m], peer);
//!                     }
//!                 }
//!             }
//!             _ => {
//!                 let reply = if route == Route::AcceptRequiringCookie {
//!                     acceptor.accept_requiring_cookie(now, &peer.into(), datagram, &mut out)
//!                 } else {
//!                     acceptor.accept(now, &peer.into(), datagram, &mut out)
//!                 };
//!                 match reply {
//!                     Accept::Reply(m) => {
//!                         send(&out[..m], peer);
//!                     }
//!                     Accept::New { conn, hello } => {
//!                         // (and a cap on the table's size, by address prefix)
//!                         if route == Route::Accept || hello.may_replace_existing() {
//!                             conns.insert(peer, conn);
//!                         }
//!                     }
//!                     // a fragment of a ClientHello, held in the acceptor's
//!                     // bounded pool until the hello is whole (with an ACK
//!                     // to send if PoolTuning::ack_requests is on)
//!                     Accept::Pending => {}
//!                     Accept::PendingAck(m) => {
//!                         send(&out[..m], peer);
//!                     }
//!                     _ => {} // dropped; nothing was kept
//!                 }
//!             }
//!         }
//!     }
//!     let now = Instant::now();
//!     let mut unreachable = Vec::new();
//!     for (peer, conn) in &mut conns {
//!         if conn.poll_timeout().is_some_and(|t| t <= now) {
//!             conn.handle_timeout(now);
//!         }
//!         while let Some(m) = conn.poll_transmit(now, &mut out) {
//!             if !send(&out[..m], *peer) {
//!                 unreachable.push(*peer);
//!                 break;
//!             }
//!         }
//!         while let Some(event) = conn.poll_event() {
//!             if let Event::HandshakeComplete = event {
//!                 println!("{peer}: {:?}", conn.negotiated());
//!             }
//!         }
//!     }
//!     for peer in unreachable {
//!         conns.remove(&peer);
//!     }
//!     // closed, failed or idle: gone
//!     conns.retain(|_, c| !c.is_closed());
//! }
//! # }
//! # #[cfg(not(all(feature = "server", feature = "aws-lc-rs")))]
//! # fn main() {}
//! ```
//!
//! # Routing datagrams safely
//!
//! The table from address to connection is yours (so are its limits and
//! its eviction policy), and so is the decision where a datagram goes.
//! [`Acceptor::route`][server::Acceptor::route] makes it from the
//! datagram and the connection the address has now:
//!
//! 1. **No connection for the address**: to
//!    [`Acceptor::accept`][server::Acceptor::accept]. Whatever is not a
//!    ClientHello is dropped there without an answer.
//! 2. **A connection, and the datagram is not a ClientHello, or is (a
//!    fragment of) the connection's own ClientHello**: to the connection.
//!    A first fragment is recognised by its random, a later fragment
//!    (during the handshake) by its bytes.
//!    A ClientHello with the same random is the client resending its
//!    ClientHello because the server's flight was lost; the connection
//!    resends its flight (rate-limited). Sending it to the acceptor
//!    instead would make a second connection, with another ServerHello,
//!    that the client would never answer.
//! 3. **A connection, and another ClientHello (or a fragment of one)**: a new
//!    association from the same address (RFC 9147 §5.11, for example a
//!    client that restarted). To
//!    [`Acceptor::accept_requiring_cookie`][server::Acceptor::accept_requiring_cookie],
//!    which always asks for a cookie, so that the connection it returns
//!    has proved the address. Only that connection may replace the old
//!    one ([`AcceptedHello::may_replace_existing`][server::AcceptedHello::may_replace_existing]):
//!    RFC 9147 §5.11 forbids destroying a live association for a
//!    ClientHello that anyone who knows the address could have sent.
//!
//! Remove a connection once it [`is_closed`][server::ServerConnection::is_closed]
//! (after draining its last `poll_transmit`, which may hold an alert).
//!
//! With [`CookiePolicy::Always`][server::CookiePolicy::Always] (the
//! default to use, RFC 9147 §5.1) every connection is validated.
//! [`CookiePolicy::WhenNeeded`][server::CookiePolicy::WhenNeeded] skips
//! the cookie round trip when the client's key share is acceptable and the
//! server's first flight fits twice in three times the ClientHello; it is for
//! networks where amplification is not a concern.
//!
//! # Admission before the expensive part
//!
//! [`Acceptor::accept`][server::Acceptor::accept] builds the connection
//! before it returns: the key exchange (with X25519MLKEM768, an ML-KEM
//! encapsulation) and the signature are done by then. A server with its
//! own admission checks (a cap on sessions, limits per source address or
//! prefix, a file descriptor budget) would apply them only after that
//! work, and a host with one valid cookie can resend its ClientHello for
//! the cookie's lifetime to have it done again and again. Split the two
//! steps instead:
//!
//! 1. [`Acceptor::validate`][server::Acceptor::validate] (or
//!    [`validate_requiring_cookie`][server::Acceptor::validate_requiring_cookie]
//!    for [`Route::AcceptRequiringCookie`][server::Route::AcceptRequiringCookie])
//!    in the receive loop: it answers exactly as `accept` does
//!    (HelloRetryRequest, HelloVerifyRequest, alerts, the pool's
//!    `Pending`, drops), but where `accept` would return
//!    [`Accept::New`][server::Accept::New] it returns
//!    [`Accept::Validated`][server::Accept::Validated]: the cookie checked,
//!    the configuration chosen, the parameters negotiated, no public-key
//!    operation done.
//! 2. Admission: look at the [`ValidatedHello`][server::ValidatedHello]
//!    (its address, `hello()` with the server name and
//!    `may_replace_existing()`, the version) and your own counters. To
//!    refuse, drop it: nothing was sent and nothing is kept.
//! 3. [`ValidatedHello::build`][server::ValidatedHello::build], here or in
//!    the session's own task (the value is `Send`): `Accept::New` with the
//!    connection and its first flight ready, or `Accept::Reply` with an
//!    alert to send. `accept` is `validate` followed at once by `build`,
//!    and gives the same bytes.
//!
//! ```no_run
//! # #[cfg(all(feature = "server", feature = "aws-lc-rs"))]
//! # fn f(acceptor: &mut dtls13::server::Acceptor, peer: std::net::SocketAddr,
//! #      datagram: &[u8], out: &mut [u8], sessions: usize, max_sessions: usize) {
//! use std::time::Instant;
//! use dtls13::server::Accept;
//!
//! let now = Instant::now();
//! let reply = match acceptor.validate(now, &peer.into(), datagram, out) {
//!     // admission before any public-key operation
//!     Accept::Validated(_) if sessions >= max_sessions => return,
//!     Accept::Validated(hello) => hello.build(now, out),
//!     other => other,
//! };
//! match reply {
//!     Accept::New { conn, .. } => { /* keep `conn` for `peer` */ drop(conn) }
//!     Accept::Reply(n) | Accept::PendingAck(n) => { /* send out[..n] to `peer` */ }
//!     _ => {}
//! }
//! # }
//! ```
//!
//! Until `build` returns a connection, [`Acceptor::route`][server::Acceptor::route]
//! knows nothing of the hello, so keep the hellos not built yet (and the
//! builds in flight) by address and apply the routing rules above to them
//! as to a connection:
//!
//! - the same ClientHello again
//!   ([`ValidatedHello::is_retransmission`][server::ValidatedHello::is_retransmission]):
//!   drop it, the build answers it;
//! - another ClientHello from that address: `validate_requiring_cookie`,
//!   and replace the pending hello only with a result that
//!   [`may_replace_existing`][server::AcceptedHello::may_replace_existing].
//!   Under `CookiePolicy::WhenNeeded` an unvalidated hello could come from
//!   anyone who knows the address and must not displace a legitimate
//!   pending one.
//!
//! Bound what you keep: each value holds a copy of its ClientHello (up to
//! 16 KiB, [`ValidatedHello::memory_usage`][server::ValidatedHello::memory_usage]),
//! and under `WhenNeeded` unvalidated values can arrive at packet rate.
//! Cap them by count and bytes (overall and per source), prefer
//! address-validated ones when shedding, and drop stale ones
//! ([`ValidatedHello::validated_at`][server::ValidatedHello::validated_at]).
//! In DTLS 1.3 the build negotiates again, so the certificate resolver is
//! called at `validate` and at `build`: keep it pure (a `None` at the
//! build gives a handshake_failure alert). The echo example
//! (`examples/echo_server.rs`) admits before it builds.
//!
//! # Features
//!
//! | Feature | Default | What it turns on |
//! |---|---|---|
//! | `server` | yes | [`server`][server]: the acceptor and server connection |
//! | `client` | no | `client`: the client connection (DTLS 1.3, and DTLS 1.2 with `dtls12`) and the server certificate verifiers |
//! | `dtls12` | yes | DTLS 1.2 (RFC 6347) in the server (the HelloVerifyRequest, the DTLS 1.2 state machine, `DEFAULT_VERSIONS` with both versions) and in the client (it offers both) |
//! | `aws-lc-rs` | yes | the default crypto provider, `crypto::aws_lc_rs`, and `ServerConfig::builder` |
//! | `webpki` | yes | `cert::WebPkiClientVerifier` and `cert::WebPkiServerVerifier`, the certificate verifiers built on rustls-webpki |
//! | `mlkem` | yes | X25519MLKEM768 (RFC 10024) first in the server's default groups (`DEFAULT_GROUPS`) |
//!
//! Without `aws-lc-rs`, bring your own [`crypto::CryptoProvider`] and use
//! `ServerConfig::builder_with_provider`. Without `mlkem`, the hybrid group
//! can still be configured with `ServerConfigBuilder::with_groups`. Without
//! `dtls12`, the server and the client speak DTLS 1.3 only.
//!
//! # The crates
//!
//! This crate re-exports the protocol crates, which can also be used on
//! their own (for example the codec in a sniffer):
//! [`codec`] (wire formats), [`crypto`] (the provider traits), [`keys`]
//! (the key schedule), [`record`] (record protection), [`fragment`]
//! (fragmentation, flights, retransmission, ACKs), [`cookie`] (stateless
//! cookies), [`cert`] (certificates and signatures) and, with `server`,
//! [`server`][server] (`dtls13-handshake`). To test an integration without a
//! network, `dtls13-sim` is a deterministic simulator with loss,
//! duplication, reordering and MTU changes.
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347
//! [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024

#![cfg_attr(
    feature = "server",
    doc = r#"
[server::AcceptedHello::may_replace_existing]: server::AcceptedHello::may_replace_existing
[server::Acceptor]: server::Acceptor
[server::Acceptor::accept]: server::Acceptor::accept
[server::Acceptor::accept_requiring_cookie]: server::Acceptor::accept_requiring_cookie
[server::Acceptor::route]: server::Acceptor::route
[server::CookiePolicy::Always]: server::CookiePolicy::Always
[server::CookiePolicy::WhenNeeded]: server::CookiePolicy::WhenNeeded
[server::ServerConnection]: server::ServerConnection
[server::ServerConnection::is_closed]: server::ServerConnection::is_closed
[server::ServerConnection::poll_timeout]: server::ServerConnection::poll_timeout
[server::ValidatedHello::is_retransmission]: server::ValidatedHello::is_retransmission
[server::ValidatedHello::memory_usage]: server::ValidatedHello::memory_usage
[server::ValidatedHello::validated_at]: server::ValidatedHello::validated_at
[server::Acceptor::validate]: server::Acceptor::validate
[server::Acceptor::validate_requiring_cookie]: server::Acceptor::validate_requiring_cookie
[server::Route::AcceptRequiringCookie]: server::Route::AcceptRequiringCookie
[server::Accept::New]: server::Accept::New
[server::Accept::Validated]: server::Accept::Validated
[server::ValidatedHello]: server::ValidatedHello
[server::ValidatedHello::build]: server::ValidatedHello::build
[server::ValidatedHello::client_random]: server::ValidatedHello::client_random
[server]: server
"#
)]
#![cfg_attr(
    not(feature = "server"),
    doc = r#"
[server::AcceptedHello::may_replace_existing]: https://docs.rs/dtls13-handshake
[server::Acceptor]: https://docs.rs/dtls13-handshake
[server::Acceptor::accept]: https://docs.rs/dtls13-handshake
[server::Acceptor::accept_requiring_cookie]: https://docs.rs/dtls13-handshake
[server::Acceptor::route]: https://docs.rs/dtls13-handshake
[server::CookiePolicy::Always]: https://docs.rs/dtls13-handshake
[server::CookiePolicy::WhenNeeded]: https://docs.rs/dtls13-handshake
[server::ServerConnection]: https://docs.rs/dtls13-handshake
[server::ServerConnection::is_closed]: https://docs.rs/dtls13-handshake
[server::ServerConnection::poll_timeout]: https://docs.rs/dtls13-handshake
[server::ValidatedHello::is_retransmission]: https://docs.rs/dtls13-handshake
[server::ValidatedHello::memory_usage]: https://docs.rs/dtls13-handshake
[server::ValidatedHello::validated_at]: https://docs.rs/dtls13-handshake
[server::Acceptor::validate]: https://docs.rs/dtls13-handshake
[server::Acceptor::validate_requiring_cookie]: https://docs.rs/dtls13-handshake
[server::Route::AcceptRequiringCookie]: https://docs.rs/dtls13-handshake
[server::Accept::New]: https://docs.rs/dtls13-handshake
[server::Accept::Validated]: https://docs.rs/dtls13-handshake
[server::ValidatedHello]: https://docs.rs/dtls13-handshake
[server::ValidatedHello::build]: https://docs.rs/dtls13-handshake
[server::ValidatedHello::client_random]: https://docs.rs/dtls13-handshake
[server]: https://docs.rs/dtls13-handshake
"#
)]
// The links to the server module are defined above twice, for builds with
// and without the `server` feature; with it, the definitions name their own
// target, which this lint reports.
#![allow(rustdoc::redundant_explicit_links)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

/// Records, handshake messages and extensions on the wire (the
/// [`dtls13-codec`](https://docs.rs/dtls13-codec) crate).
pub use dtls13_codec as codec;

/// The crypto provider traits and the aws-lc-rs provider (the
/// [`dtls13-crypto`](https://docs.rs/dtls13-crypto) crate).
pub use dtls13_crypto as crypto;

/// Key derivation: the DTLS 1.3 key schedule, the DTLS 1.2 PRF and the
/// transcript hash (the [`dtls13-keys`](https://docs.rs/dtls13-keys) crate).
pub use dtls13_keys as keys;

/// The record layer: record protection, epochs, the replay window and the
/// AEAD limits (the [`dtls13-record`](https://docs.rs/dtls13-record) crate).
pub use dtls13_record as record;

/// Handshake fragmentation and reassembly, flights, the retransmission
/// timer and ACK bookkeeping (the
/// [`dtls13-fragment`](https://docs.rs/dtls13-fragment) crate).
pub use dtls13_fragment as fragment;

/// Stateless cookies for the DTLS 1.3 HelloRetryRequest and the DTLS 1.2
/// HelloVerifyRequest (the [`dtls13-cookie`](https://docs.rs/dtls13-cookie)
/// crate).
pub use dtls13_cookie as cookie;

/// Certificate selection, handshake signatures and client certificate
/// verification (the [`dtls13-cert`](https://docs.rs/dtls13-cert) crate).
pub use dtls13_cert as cert;

/// The server: the stateless [`Acceptor`](server::Acceptor) with
/// HelloRetryRequest (DTLS 1.3) and HelloVerifyRequest (DTLS 1.2) cookies,
/// the [`ServerConfig`]
/// and the [`ServerConnection`](server::ServerConnection) (the
/// [`dtls13-handshake`](https://docs.rs/dtls13-handshake) crate), with the
/// cookie and certificate types a server needs.
#[cfg(feature = "server")]
#[cfg_attr(docsrs, doc(cfg(feature = "server")))]
pub mod server {
    pub use dtls13_handshake::*;

    pub use dtls13_cert::{CertifiedKey, ClientCertVerifier, ResolvesServerCert};
    pub use dtls13_cookie::{ClientAddress, CookieConfig, CookieKeys, CookieSecret};
}

#[cfg(feature = "server")]
#[cfg_attr(docsrs, doc(cfg(feature = "server")))]
pub use dtls13_handshake::ServerConfig;

#[cfg(any(feature = "server", feature = "client"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "server", feature = "client"))))]
pub use dtls13_handshake::{Error, Event};

/// The client (milestone M13): the `ClientConfig`, the `ClientConnection`
/// for one server (DTLS 1.3, or DTLS 1.2 with the `dtls12` feature when the
/// server has only that), and the verification of the server's
/// certificate (`ServerCertVerifier`; `WebPkiServerVerifier` with the
/// `webpki` feature). The same sans-I/O shape as the server's connection:
/// datagrams and the current `Instant` in, datagrams and events out.
///
/// ```no_run
/// use std::net::UdpSocket;
/// use std::sync::Arc;
/// use std::time::Instant;
///
/// use dtls13::client::{ClientConfig, ClientConnection, Event, ServerCertVerifier, ServerName};
/// use dtls13::crypto::CryptoProvider;
/// # fn run(
/// #     provider: Arc<dyn CryptoProvider>,
/// #     verifier: Arc<dyn ServerCertVerifier>,
/// # ) -> Result<(), Box<dyn std::error::Error>> {
/// // `ClientConfig::builder()` with the `aws-lc-rs` feature
/// let config = Arc::new(
///     ClientConfig::builder_with_provider(provider)
///         .with_server_cert_verifier(verifier)
///         .build()?,
/// );
/// let name = ServerName::try_from("backend.example")?;
/// let mut conn = ClientConnection::new(config, name, Instant::now())?;
/// let socket = UdpSocket::bind("0.0.0.0:0")?;
/// socket.connect("192.0.2.1:4433")?;
/// let (mut buf, mut out) = ([0u8; 65536], [0u8; 1500]);
/// loop {
///     while let Some(n) = conn.poll_transmit(Instant::now(), &mut out) {
///         socket.send(&out[..n])?;
///     }
///     if let Some(Event::HandshakeComplete) = conn.poll_event() {
///         break;
///     }
///     // wait for a datagram until conn.poll_timeout(), then
///     let n = socket.recv(&mut buf)?;
///     for data in conn.handle_datagram(Instant::now(), &mut buf[..n]) {
///         println!("{data:?}");
///     }
/// }
/// # Ok(()) }
/// ```
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client {
    pub use dtls13_handshake::{
        ClientConfig, ClientConfigBuilder, ClientConnection, Disposition, Error, Event, Incoming,
        KeyUpdateDirection, Limits, MAX_RECORD_LEN, MIN_MTU, Negotiated, Stats, SystemTimeProvider,
        TimeProvider,
    };

    #[cfg(feature = "webpki")]
    #[cfg_attr(docsrs, doc(cfg(feature = "webpki")))]
    pub use dtls13_cert::WebPkiServerVerifier;
    pub use dtls13_cert::pki_types::ServerName;
    pub use dtls13_cert::{CertifiedKey, ServerCertVerified, ServerCertVerifier, danger};
}
