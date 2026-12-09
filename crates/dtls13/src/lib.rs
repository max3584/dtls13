//! DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]) in Rust, sans-I/O, with the
//! hybrid X25519MLKEM768 key exchange ([RFC 10024]).
//!
//! **Status: in development.** This is the facade that re-exports the
//! protocol crates behind cargo features. So far it has the wire codec,
//! [`codec`], the crypto provider traits, [`crypto`] (with the aws-lc-rs
//! provider behind the default feature `aws-lc-rs`), key derivation,
//! [`keys`], the record layer, [`record`], handshake fragmentation,
//! flights and retransmission, [`fragment`], stateless cookies, [`cookie`],
//! and certificates, [`cert`] (with the rustls-webpki client certificate
//! verifier behind the default feature `webpki`), and the DTLS 1.3 server,
//! [`handshake`] (the stateless acceptor and the server connection); DTLS
//! 1.2, the client and the rest follow (see
//! [docs/DESIGN.md](https://github.com/max3584/dtls13/blob/main/docs/DESIGN.md),
//! "Milestones").
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347
//! [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024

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

/// The DTLS 1.3 server: the stateless acceptor with HelloRetryRequest
/// cookies and the server connection (the
/// [`dtls13-handshake`](https://docs.rs/dtls13-handshake) crate).
pub use dtls13_handshake as handshake;
