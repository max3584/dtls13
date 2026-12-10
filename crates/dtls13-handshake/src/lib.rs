//! The sans-I/O DTLS 1.3 server ([RFC 9147]): a stateless [`Acceptor`]
//! that validates the client's address with a HelloRetryRequest cookie
//! before it allocates anything, and the [`ServerConnection`] state
//! machine that runs the rest of the handshake and carries application
//! data.
//!
//! Nothing here opens a socket, reads a clock or spawns a thread: the
//! caller passes datagrams and the current `Instant` in, and sends what
//! comes out (docs/DESIGN.md §4).
//!
//! # Shape
//!
//! - [`Acceptor::accept`] takes a datagram from an address that has no
//!   connection (or a ClientHello that starts a new association). A
//!   ClientHello without a cookie gets a HelloRetryRequest whose cookie
//!   carries what the server needs to continue (`dtls13-cookie`); a
//!   ClientHello with a valid cookie becomes a [`ServerConnection`]
//!   ([`Accept::New`]); an invalid cookie gets illegal_parameter (RFC
//!   9147 §5.1). [`ChooseConfig`] picks the [`ServerConfig`] per
//!   ClientHello (for example by server name). A ClientHello in several
//!   fragments (an X25519MLKEM768 hello on a 1500-byte path) waits in a
//!   bounded pool until it is whole ([`Accept::Pending`], [`PoolConfig`]),
//!   then is answered the same way.
//! - [`ServerConnection`] sends its flight (ServerHello, then
//!   EncryptedExtensions, Certificate, CertificateVerify and Finished in
//!   epoch 2), retransmits it on timeout or partial ACK (RFC 9147 §5.8),
//!   verifies the client's Finished, acknowledges the client's final
//!   flight (§7), and then carries application data in epoch 3 and up.
//!   With a `ClientCertVerifier` it asks for and checks client
//!   certificates (RFC 8446 §4.3.2, §4.4.2); KeyUpdates in both
//!   directions follow RFC 9147 §8.
//!
//! The pieces come from the other crates of this project: records from
//! `dtls13-record`, fragments, flights, timers and ACKs from
//! `dtls13-fragment`, the key schedule and transcript from `dtls13-keys`,
//! cookies from `dtls13-cookie`, certificates and signatures from
//! `dtls13-cert`, wire formats from `dtls13-codec`, primitives from
//! `dtls13-crypto`.
//!
//! # Example
//!
//! ```no_run
//! use std::net::UdpSocket;
//! use std::sync::Arc;
//! use std::time::Instant;
//!
//! use dtls13_handshake::{Accept, Acceptor, CookiePolicy, Event, ServerConfig};
//! # fn run(key: Arc<dtls13_cert::CertifiedKey>) -> Result<(), Box<dyn std::error::Error>> {
//! let config = Arc::new(ServerConfig::builder().with_single_cert(key).build()?);
//! let cookies = dtls13_cookie::CookieKeys::new(config.provider().clone(), Default::default())?;
//! let mut acceptor = Acceptor::with_config(config, CookiePolicy::Always(cookies));
//!
//! let socket = UdpSocket::bind("0.0.0.0:4433")?;
//! let (mut buf, mut out) = ([0u8; 2048], [0u8; 1500]);
//! let (n, peer) = socket.recv_from(&mut buf)?;
//! match acceptor.accept(Instant::now(), &peer.into(), &buf[..n], &mut out) {
//!     Accept::Reply(len) => { socket.send_to(&out[..len], peer)?; }
//!     Accept::New { mut conn, hello } => {
//!         println!("new client for {:?}", hello.server_name);
//!         while let Some(len) = conn.poll_transmit(Instant::now(), &mut out) {
//!             socket.send_to(&out[..len], peer)?;
//!         }
//!         // ... keep `conn` in a table keyed by `peer`, feed it the
//!         // client's datagrams with `handle_datagram`, its timer with
//!         // `handle_timeout`, and watch `poll_event` for
//!         // `Event::HandshakeComplete`.
//!         # let _ = Event::HandshakeComplete;
//!     }
//!     _ => {} // dropped: nothing was kept
//! }
//! # Ok(()) }
//! ```
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod acceptor;
mod config;
mod error;
mod hello;
mod pool;
mod server;
mod stream;
mod wire;

pub use acceptor::{
    Accept, AcceptedHello, Acceptor, ChooseConfig, CookiePolicy, DropReason, MAX_CLIENT_HELLO_LEN,
    Route,
};
pub use config::{
    DEFAULT_CIPHER_SUITES, DEFAULT_FINAL_FLIGHT_LINGER, DEFAULT_GROUPS, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_KEY_UPDATE_ANSWER_INTERVAL, DEFAULT_MTU, DEFAULT_OLD_EPOCH_LINGER, Limits, MIN_MTU,
    ServerConfig, ServerConfigBuilder, SystemTimeProvider, TimeProvider,
};
pub use error::{Disposition, Error};
pub use pool::{
    DEFAULT_HRR_CACHE_LIFETIME, DEFAULT_POOL_BYTES, DEFAULT_POOL_BYTES_PER_ADDRESS,
    DEFAULT_POOL_HELLO_LEN, DEFAULT_POOL_HELLOS_PER_ADDRESS, DEFAULT_POOL_LIFETIME,
    DEFAULT_POOL_MIN_HELLO_LEN, DEFAULT_POOL_OUT_OF_ORDER_BYTES, ENTRY_OVERHEAD, PoolConfig,
    PoolTuning, STALE_AFTER,
};
pub use server::{
    Event, Incoming, KEY_UPDATE_RESERVE, KeyUpdateDirection, MAX_INCOMING_RECORDS, Negotiated,
    ServerConnection, Stats,
};
