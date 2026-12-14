//! Stateless cookies for DTLS 1.3 ([RFC 9147] §5.1) and DTLS 1.2
//! ([RFC 6347] §4.2.1): a server proves that a client can receive at its
//! address before it allocates anything for it. Sans-I/O: time is passed
//! in, and nothing reads a clock or opens a socket.
//!
//! The `Acceptor` of `dtls13::server` mints and
//! checks the cookies; this module has what it needs from the application:
//!
//! - [`CookieKeys`]: the keys that make and check cookies, rotated by hand
//!   ([`CookieKeys::new`], [`CookieKeys::rotate`]) or derived per period from
//!   a seed that several server instances share ([`CookieKeys::with_schedule`],
//!   [`CookieSecret`]), with their [`CookieConfig`] (lifetime, clock skew,
//!   rotation period);
//! - [`ClientAddress`]: the address a cookie is bound to, from a
//!   `SocketAddr` or opaque bytes;
//! - [`UnixTime`]: the time cookies carry.
//!
//! The DTLS 1.3 cookie (the `cookie` extension of a stateless
//! HelloRetryRequest) carries what the server needs to continue when
//! ClientHello2 arrives: the cipher suite, the `selected_group` of the
//! HelloRetryRequest and `Hash(ClientHello1)`, from which the transcript
//! restarts (RFC 8446 §4.4.1, RFC 9846 §4.1). The DTLS 1.2 cookie (of a
//! HelloVerifyRequest) is bound to the ClientHello fields RFC 6347 §4.2.1
//! lists.
//!
//! Every cookie is bound to the client's IP address and port
//! ([`ClientAddress`]), carries the time it was issued and the id of the
//! key that made it, and ends with a 16-byte HMAC-SHA256 tag, checked in
//! constant time with the provider's `ct_eq`. A cookie is accepted only
//! from the address and port it was sent to, only for its lifetime (30 s
//! by default, [`CookieConfig`]), and only under a key of the set
//! ([`CookieKeys`]: the current key and the previous one, rotated by hand,
//! or keys derived per period from a seed shared by several server
//! instances).
//!
//! What to do with an invalid cookie depends on the version
//! ([`CookieError::is_invalid`]): DTLS 1.3 ends the handshake with
//! illegal_parameter (RFC 9147 §5.1, MUST), DTLS 1.2 answers with a new
//! HelloVerifyRequest (RFC 6347 §4.2.1, SHOULD). The client must not learn
//! which check failed.
//!
//! # Example
//!
//! Keys shared by every instance of a server: each derives the same key per
//! rotation period from one seed, so a cookie minted by one instance is
//! accepted by another.
//!
//! ```
//! # #[cfg(feature = "aws-lc-rs")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use std::time::{Duration, SystemTime};
//!
//! use dtls13::cookie::{CookieConfig, CookieKeys, CookieSecret, UnixTime};
//!
//! let provider = dtls13::crypto::aws_lc_rs::provider();
//! // the same 32 bytes on every instance (from a secret store)
//! let seed = CookieSecret::from_bytes([0x5a; 32]);
//! let mut config = CookieConfig::default();
//! config.rotation_period = Duration::from_secs(600);
//! let now = UnixTime::from(SystemTime::now());
//! let mut keys = CookieKeys::with_schedule(provider, config, &seed, now)?;
//! assert!(keys.is_scheduled());
//! // keys of other periods are derived on demand; `refresh` moves the
//! // cached ones on (about once per period, for example from a timer)
//! keys.refresh(now.saturating_add_secs(600))?;
//! // then: Acceptor::with_config(server_config, CookiePolicy::Always(keys))
//! # Ok(()) }
//! # #[cfg(not(feature = "aws-lc-rs"))]
//! # fn main() {}
//! ```
//!
//! # Replay
//!
//! A stateless server cannot tell a first use of a cookie from a second.
//! What bounds replay:
//!
//! - The address binding: a cookie verifies only from the address and port
//!   it was sent to, so an attacker who replays it must send from that
//!   address, and every reply goes to it. Replaying a cookie therefore
//!   gains nothing over asking for a fresh one, which the address can
//!   always do. This is exactly the guarantee of RFC 9147 §5.1 ("forces the
//!   attacker/client to be able to receive the cookie"), and also its limit
//!   ("does not provide any defense against DoS attacks mounted from valid
//!   IP addresses").
//! - The lifetime: an on-path attacker who saw a cookie can spoof its
//!   address with it only until it expires (30 s by default). The
//!   attack RFC 9147 §5.1 describes ("collect a number of cookies from
//!   different addresses where it controls endpoints and then reuse them")
//!   is limited to that window as well as by key rotation.
//! - The DTLS 1.2 cookie is bound to the ClientHello's random, so it is
//!   good for one ClientHello (and its retransmissions); the DTLS 1.3
//!   cookie is bound to `Hash(ClientHello1)`, and a ClientHello2 that does
//!   not belong to it fails at the Finished messages.
//! - What a verified cookie allows (one connection per address and port)
//!   is the caller's admission policy: replacing an older handshake from
//!   the same address (RFC 9147 §5.11), caps per address and per network.
//!   A repeated ClientHello2 for an existing connection is a
//!   retransmission, which the connection handles.
//!
//! # Limits
//!
//! | What | Limit | Why |
//! |---|---|---|
//! | DTLS 1.3 cookie | 58 to 140 bytes; anything else is refused before the MAC | RFC 8446 §4.2.2 allows `<1..2^16-1>` |
//! | Server data in a DTLS 1.3 cookie | 64 bytes | Bounded cookie |
//! | DTLS 1.2 cookie | 21 bytes | RFC 6347 §4.2.1: up to 255 (32 for DTLS 1.0) |
//! | Tag | 16 bytes of HMAC-SHA256 | RFC 2104 §5 |
//! | Lifetime | 30 s by default, 1 s to 1 h | docs/DESIGN.md §5.1 |
//! | Clock skew | 5 s by default, up to 60 s | Several instances |
//! | Keys held | The current key and the previous one; on a schedule the generations around `now` are cached, others derived on demand | RFC 9147 §5.1 (overlapping lifetimes) |
//! | Address | 23 bytes (IPv6, port, scope id); opaque up to 64 ([`MAX_OPAQUE_ADDRESS_LEN`]) | Bounded tag input |
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347

#![forbid(unsafe_code)]
// Most of this module serves the handshake only. A build without part of
// the handshake (no `server`, no `client` or no `dtls12`) leaves some of it
// without a caller; the full build checks that everything has one.
#![cfg_attr(
    not(all(feature = "server", feature = "client", feature = "dtls12")),
    allow(dead_code, unused_imports)
)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::arithmetic_side_effects,
        clippy::panic
    )
)]

mod address;
mod config;
mod dtls12;
mod dtls13;
mod error;
mod keys;
mod time;

pub use address::{ClientAddress, MAX_OPAQUE_ADDRESS_LEN};
pub use config::{
    CookieConfig, DEFAULT_LIFETIME, DEFAULT_MAX_SKEW, DEFAULT_ROTATION_PERIOD, MAX_LIFETIME,
    MAX_ROTATION_PERIOD, MAX_SKEW_LIMIT,
};
internal_use!(dtls12::{ClientHelloParams, DTLS12_COOKIE_LEN});
internal_use!(dtls13::{HrrState, MAX_DTLS13_COOKIE_LEN});
internals_only_use!(dtls13::{MAX_EXTRA_LEN, MIN_DTLS13_COOKIE_LEN});
pub use error::CookieError;
internals_only_use!(error::Disposition);
pub use keys::{CookieKeys, CookieSecret, SECRET_LEN};
internals_only_use!(keys::TAG_LEN);
pub use time::UnixTime;
