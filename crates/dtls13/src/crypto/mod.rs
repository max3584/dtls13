//! The crypto provider traits for DTLS 1.3 ([RFC 9147]) and DTLS 1.2
//! ([RFC 6347]), with an [aws-lc-rs] provider.
//!
//! This module is the boundary to the cryptographic library. It defines what
//! the protocol modules call, and nothing of the protocol itself: nonces,
//! labels and the key schedule belong to `dtls13::record` and `dtls13::keys`.
//! No primitive is implemented here; the hybrid group only combines a
//! provider's ML-KEM and X25519, and the checks here are input validation
//! on public values.
//!
//! # What a provider supplies
//!
//! | Need | Trait | Used for |
//! |---|---|---|
//! | AEAD | [`AeadAlgorithm`], [`AeadKey`], [`NonceMode`] | Record protection (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), keyed by sequence number |
//! | Record number mask | [`SnMaskAlgorithm`], [`SnMaskKey`] | RFC 9147 §4.2.3 (AES-ECB or ChaCha20) |
//! | Hash | [`Hash`], [`HashContext`] | Transcript hash (SHA-256, SHA-384) |
//! | HMAC | [`Hmac`], [`HmacKey`] | Finished, cookies, the DTLS 1.2 PRF |
//! | HKDF | [`Hkdf`] | The TLS 1.3 key schedule (RFC 5869) |
//! | Key exchange | [`KxGroup`], [`KxPending`] | X25519, P-256, P-384, X25519MLKEM768 |
//! | KEM | [`Kem`], [`KemDecapsulationKey`] | ML-KEM-768 inside the hybrid group |
//! | Signatures | [`SignatureVerifier`], [`SigningKey`] | ECDSA P-256/SHA-256, P-384/SHA-384, Ed25519 |
//! | Random, comparison | [`CryptoProvider`] | `fill_random`, constant-time `ct_eq` |
//!
//! [`Tls13Suite`] and [`Tls12Suite`] bundle the primitives of a cipher suite,
//! and [`CryptoProvider`] lists everything. The hybrid group
//! [`X25519MlKem768`] is built here from any provider's ML-KEM-768 and
//! X25519, so the share layout and checks of [RFC 10024] are the same for
//! every provider.
//!
//! # Secrets
//!
//! Key material is held in [`Secret`], [`Tag`] and [`SharedSecret`], which
//! are wiped on drop (the [`zeroize`] crate), never print their bytes in
//! `Debug`, and have no `==`: compare with [`CryptoProvider::ct_eq`]. Key
//! objects of a provider must not print key material either.
//!
//! # Errors
//!
//! Operations return [`CryptoError`] or, for key exchange, [`KxError`],
//! which maps to the alert RFC 8446 and RFC 10024 require. Nothing panics on
//! any input. A failed AEAD open is always [`CryptoError::OpenFailed`],
//! whatever the cause.
//!
//! # Limits
//!
//! | What | Limit | Why |
//! |---|---|---|
//! | [`Secret`], [`Tag`], [`HashOutput`] | 1 to [`MAX_HASH_LEN`] (64) bytes | The longest supported hash is 48 bytes |
//! | [`SharedSecret`] | 1 to [`MAX_SHARED_SECRET_LEN`] (128) bytes | The longest hybrid secret is 80 bytes (RFC 10024 §4.3) |
//! | HKDF-Expand PRK | at least `HashLen` bytes | RFC 5869 §2.3 |
//! | HKDF-Expand output | 0 to `255 * HashLen` bytes | RFC 5869 §2.3 |
//! | AEAD nonce, tag | [`NONCE_LEN`] (12), [`TAG_LEN`] (16) bytes | RFC 5116, RFC 8439 |
//! | AEAD sealing sequence numbers | strictly increasing per key ([`SealCounter`]) | No nonce reuse (RFC 5116 §3) |
//! | AEAD IV | 12 bytes ([`NonceMode::xor`]) or a 4-byte salt ([`NonceMode::tls12_gcm`]) | RFC 8446 §5.3, RFC 5288 §3, RFC 7905 §2 |
//! | AEAD key use | [`AeadLimits`] | RFC 8446 §5.5, RFC 9147 §4.5.3 |
//! | AEAD plaintext | none here beyond the primitive's own | The record layer enforces the record size (RFC 8446 §5.2) |
//! | Signature public keys | uncompressed ECDSA points; canonical Ed25519 keys not of small order ([`check_signature_public_key`]) | docs/DESIGN.md §5.6 |
//! | Key shares | exactly the group's length | RFC 8446 §4.2.8.2, RFC 10024 §4 |
//!
//! # Features
//!
//! - `aws-lc-rs` (default): the [`aws_lc_rs`] provider. Without it the crate
//!   (`dtls13`) has no dependency on aws-lc-rs, and another library can implement the
//!   traits.
//! - `conformance`: the [`conformance`] module, a test suite with known-answer
//!   vectors that any provider can run.
//!
//! # Conformance suite
//!
//! With the `conformance` feature, [`conformance::run_all`] checks a provider
//! against the official vectors (NIST CAVP and ACVP, RFCs, Project
//! Wycheproof) and against the rules of this crate (lengths, invalid public
//! keys, tamper detection, `Debug` redaction). The aws-lc-rs provider passes
//! it in this crate's tests (`tests/crypto/conformance.rs`).
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347
//! [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024
//! [aws-lc-rs]: https://github.com/aws/aws-lc-rs

#![forbid(unsafe_code)]
#![deny(missing_docs)]
// The module documentation links to the feature-gated modules; without the
// features those links have no target.
#![cfg_attr(
    not(all(feature = "aws-lc-rs", feature = "conformance")),
    allow(rustdoc::broken_intra_doc_links)
)]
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

mod aead;
mod error;
mod hash;
mod kx;
mod provider;
mod secret;
mod sign;
mod suite;

#[cfg(feature = "aws-lc-rs")]
#[cfg_attr(docsrs, doc(cfg(feature = "aws-lc-rs")))]
pub mod aws_lc_rs;

#[cfg(feature = "conformance")]
#[cfg_attr(docsrs, doc(cfg(feature = "conformance")))]
pub mod conformance;

pub use aead::{
    AeadAlgorithm, AeadId, AeadKey, AeadLimits, NONCE_LEN, NonceMode, SN_MASK_LEN, SN_SAMPLE_LEN,
    SealCounter, SnMaskAlgorithm, SnMaskId, SnMaskKey, TAG_LEN,
};
pub use error::{CryptoError, KxError};
pub use hash::{Hash, HashAlgorithm, HashContext, Hkdf, Hmac, HmacKey, check_expand};
pub use kx::{
    Encapsulated, Kem, KemAlgorithm, KemDecapsulationKey, KxAccepted, KxGroup, KxPending,
    X25519MlKem768, check_ecdhe_share, check_encapsulation_key, check_x25519_shared_secret,
};
pub use provider::CryptoProvider;
pub use secret::{HashOutput, MAX_HASH_LEN, MAX_SHARED_SECRET_LEN, Secret, SharedSecret, Tag};
pub use sign::{
    PrivateKeyDer, SUPPORTED_SCHEMES, SignatureVerifier, SigningKey, check_ed25519_public_key,
    check_signature_public_key, ecdsa_scheme_of_key,
};
pub use suite::{Tls12Suite, Tls13Suite, tls12_suite_params, tls13_suite_params};

/// The zeroize crate, re-exported so that providers wrap secrets the same
/// way.
pub use zeroize;
