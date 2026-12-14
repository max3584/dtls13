//! Stateless cookies for DTLS 1.3 ([RFC 9147] §5.1) and DTLS 1.2
//! ([RFC 6347] §4.2.1): a server proves that a client can receive at its
//! address before it allocates anything for it. Sans-I/O: time is passed
//! in, and nothing reads a clock or opens a socket.
//!
//! - [`CookieKeys::mint_dtls13`] / [`CookieKeys::verify_dtls13`]: the
//!   `cookie` extension of a stateless HelloRetryRequest. It carries what
//!   the server needs to continue when ClientHello2 arrives ([`HrrState`]):
//!   the cipher suite, the `selected_group` of the HelloRetryRequest and
//!   `Hash(ClientHello1)`, from which the transcript restarts (RFC 8446
//!   §4.4.1, RFC 9846 §4.1; `ClientHello1Hash` and
//!   `Transcript::after_hello_retry` in `dtls13::keys`).
//! - [`CookieKeys::mint_dtls12`] / [`CookieKeys::verify_dtls12`]: the
//!   cookie of a HelloVerifyRequest, bound to the ClientHello fields RFC
//!   6347 §4.2.1 lists ([`ClientHelloParams`]).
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
//! ([`Disposition::Invalid`]): DTLS 1.3 ends the handshake with
//! illegal_parameter (RFC 9147 §5.1, MUST), DTLS 1.2 answers with a new
//! HelloVerifyRequest (RFC 6347 §4.2.1, SHOULD). The client must not learn
//! which check failed.
//!
//! # Example
//!
//! ```
//! use std::net::SocketAddr;
//!
//! use dtls13::codec::{CipherSuite, NamedGroup};
//! use dtls13::cookie::{ClientAddress, CookieConfig, CookieError, CookieKeys, HrrState, UnixTime};
//! # #[cfg(feature = "aws-lc-rs")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut keys = CookieKeys::new(dtls13::crypto::aws_lc_rs::provider(), CookieConfig::default())?;
//! let client = ClientAddress::from("198.51.100.7:40000".parse::<SocketAddr>()?);
//! let now = UnixTime::from_secs(1_800_000_000);
//!
//! // ClientHello1 offered no X25519 share: ask for one, keep no state
//! let ch1_hash = [0x5a; 32]; // Transcript::client_hello1_hash() in `dtls13::keys`
//! let state = HrrState {
//!     cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
//!     selected_group: Some(NamedGroup::X25519),
//!     client_hello1_hash: &ch1_hash,
//!     extra: &[],
//! };
//! let mut cookie = [0u8; dtls13::cookie::MAX_DTLS13_COOKIE_LEN];
//! let n = keys.mint_dtls13(now, &client, &state, &mut cookie)?;
//! // ... HelloRetryRequest with this cookie; ClientHello2 echoes it ...
//!
//! let later = now.saturating_add_secs(1);
//! assert_eq!(keys.verify_dtls13(later, &client, &cookie[..n])?, state);
//!
//! // from another port: refused (illegal_parameter in DTLS 1.3)
//! let other = ClientAddress::from("198.51.100.7:40001".parse::<SocketAddr>()?);
//! let e = keys.verify_dtls13(later, &other, &cookie[..n]).unwrap_err();
//! assert_eq!(e, CookieError::BadTag);
//! assert!(e.is_invalid());
//!
//! // after a rotation the previous key is still accepted, for the lifetime
//! keys.rotate()?;
//! assert!(keys.verify_dtls13(later, &client, &cookie[..n]).is_ok());
//! let expired = now.saturating_add_secs(31);
//! assert_eq!(keys.verify_dtls13(expired, &client, &cookie[..n]), Err(CookieError::Expired));
//! // a second rotation drops it
//! keys.rotate()?;
//! assert_eq!(keys.verify_dtls13(later, &client, &cookie[..n]), Err(CookieError::UnknownKey));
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
//! | DTLS 1.3 cookie | 58 to 140 bytes ([`MIN_DTLS13_COOKIE_LEN`], [`MAX_DTLS13_COOKIE_LEN`]); anything else is refused before the MAC | RFC 8446 §4.2.2 allows `<1..2^16-1>` |
//! | `extra` in a DTLS 1.3 cookie | 64 bytes ([`MAX_EXTRA_LEN`]) | Bounded cookie |
//! | DTLS 1.2 cookie | 21 bytes ([`DTLS12_COOKIE_LEN`]) | RFC 6347 §4.2.1: up to 255 (32 for DTLS 1.0) |
//! | Tag | 16 bytes of HMAC-SHA256 ([`TAG_LEN`]) | RFC 2104 §5 |
//! | Lifetime | 30 s by default, 1 s to 1 h | docs/DESIGN.md §5.1 |
//! | Clock skew | 5 s by default, up to 60 s | Several instances |
//! | Keys held | The current key and the previous one; on a schedule the generations around `now` are cached, others derived on demand | RFC 9147 §5.1 (overlapping lifetimes) |
//! | Address | 23 bytes (IPv6, port, scope id); opaque up to 64 ([`MAX_OPAQUE_ADDRESS_LEN`]) | Bounded tag input |
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347

#![forbid(unsafe_code)]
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
pub use dtls12::{ClientHelloParams, DTLS12_COOKIE_LEN};
pub use dtls13::{HrrState, MAX_DTLS13_COOKIE_LEN, MAX_EXTRA_LEN, MIN_DTLS13_COOKIE_LEN};
pub use error::{CookieError, Disposition};
pub use keys::{CookieKeys, CookieSecret, SECRET_LEN, TAG_LEN};
pub use time::UnixTime;
