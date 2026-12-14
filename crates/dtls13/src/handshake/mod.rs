//! The handshake state machines: the server (the stateless acceptor and
//! the server's connection, DTLS 1.3 and DTLS 1.2) and the client of both
//! versions (the client with the `client` feature). The module is
//! private; `dtls13::server` re-exports the server's part and
//! `dtls13::client` the client's, and their documentation describes the
//! state machines.
//!
//! The pieces come from the other modules of this crate: records from
//! `crate::record`, fragments, flights, timers and ACKs from
//! `crate::fragment`, the key schedule and transcript from `crate::keys`,
//! cookies from `crate::cookie`, certificates and signatures from
//! `crate::cert`, wire formats from `crate::codec`, primitives from
//! `crate::crypto`.

#![forbid(unsafe_code)]
// With `client` alone the server's items are not public, and the client's
// documentation links to some of them (the server's connection, the
// default lists): docs.rs builds with every feature, where they are.
#![cfg_attr(not(feature = "server"), allow(rustdoc::private_intra_doc_links))]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod acceptor;
#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
mod client12;
#[cfg(feature = "client")]
mod client_config;
#[cfg(feature = "client")]
mod client_connection;
mod config;
mod connection;
mod error;
mod hello;
mod own_hello;
mod pool;
mod server;
#[cfg(feature = "dtls12")]
mod server12;
mod stream;
mod wire;

pub use acceptor::{
    Accept, AcceptedHello, Acceptor, ChooseConfig, CookiePolicy, DropReason, MAX_CLIENT_HELLO_LEN,
    Route, ValidatedHello,
};
#[cfg(feature = "client")]
pub use client_config::{ClientConfig, ClientConfigBuilder};
#[cfg(feature = "client")]
pub use client_connection::ClientConnection;
pub use config::{
    DEFAULT_CIPHER_SUITES, DEFAULT_DTLS12_CIPHER_SUITES, DEFAULT_FINAL_FLIGHT_LINGER,
    DEFAULT_GROUPS, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_KEY_UPDATE_ANSWER_INTERVAL, DEFAULT_MTU,
    DEFAULT_OLD_EPOCH_LINGER, DEFAULT_VERSIONS, Limits, MAX_RECORD_LEN, MIN_MTU, ServerConfig,
    ServerConfigBuilder, SystemTimeProvider, TimeProvider,
};
pub use connection::ServerConnection;
pub use error::{Disposition, Error};
pub use pool::{
    DEFAULT_HRR_CACHE_LIFETIME, DEFAULT_POOL_BYTES, DEFAULT_POOL_BYTES_PER_ADDRESS,
    DEFAULT_POOL_HELLO_LEN, DEFAULT_POOL_HELLOS_PER_ADDRESS, DEFAULT_POOL_LIFETIME,
    DEFAULT_POOL_MIN_HELLO_LEN, DEFAULT_POOL_OUT_OF_ORDER_BYTES, ENTRY_OVERHEAD, PoolConfig,
    PoolTuning, STALE_AFTER,
};
pub use server::{
    Event, Incoming, KEY_UPDATE_RESERVE, KeyUpdateDirection, MAX_INCOMING_RECORDS, Negotiated,
    Stats,
};
