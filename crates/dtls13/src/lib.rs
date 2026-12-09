//! DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]) in Rust, sans-I/O, with the
//! hybrid X25519MLKEM768 key exchange ([RFC 10024]).
//!
//! **Status: in development.** This is the facade that re-exports the
//! protocol crates behind cargo features. So far it has the wire codec,
//! [`codec`], and the crypto provider traits, [`crypto`] (with the aws-lc-rs
//! provider behind the default feature `aws-lc-rs`); the handshake, record
//! layer and the rest follow (see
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
