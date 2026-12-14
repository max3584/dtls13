//! Key derivation for DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]), and
//! the handshake transcript hash.
//!
//! - **DTLS 1.3**: the TLS 1.3 key schedule (RFC 8446 §7.1 to §7.3, §7.5)
//!   with the label prefix `"dtls13"` instead of `"tls13 "` (RFC 9147
//!   §5.9, [`LabelPrefix`]), the record number key `sn_key` (RFC 9147
//!   §4.2.3), KeyUpdate (RFC 8446 §7.2), Finished (§4.4.4) and exporters
//!   (§7.5). Start with [`KeySchedule`].
//! - **Transcript**: [`Transcript`] for DTLS 1.3 (TLS-style messages
//!   without the DTLS fields, RFC 9147 §5.2; the HelloRetryRequest
//!   `message_hash`, RFC 8446 §4.4.1, also for a stateless server, whose
//!   cookie must bind what [`ClientHello1Hash`] lists) and
//!   [`Transcript12`] for DTLS 1.2 (with the DTLS fields, RFC 6347
//!   §4.2.6).
//! - **DTLS 1.2**: the PRF ([`prf_tls12`], RFC 5246 §5), the extended master
//!   secret ([`MasterSecret12::extended`], RFC 7627), the key block,
//!   Finished and exporters (RFC 5705).
//!
//! The module uses only the traits of `dtls13::crypto` (`Hkdf`, `Hmac`,
//! `Hash`, the AEAD and record number mask algorithms of a suite), so it
//! works with any provider. Its outputs are ready for the record layer:
//! AEAD keys that hold their IV ([`NonceMode`](crate::crypto::NonceMode))
//! and record number mask keys, never raw key bytes.
//!
//! # Example: a DTLS 1.3 server
//!
//! ```
//! # #[cfg(all(feature = "aws-lc-rs", feature = "unstable-internals"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use dtls13::codec::HandshakeType;
//! use dtls13::crypto::{aws_lc_rs, SharedSecret};
//! use dtls13::keys::{KeySchedule, LabelPrefix, Side, Transcript};
//!
//! let suite = &aws_lc_rs::TLS13_AES_128_GCM_SHA256;
//! # let (client_hello, server_hello, encrypted_extensions) = (&[0u8; 4][..], &[1u8; 4][..], &[2u8; 4][..]);
//! # let shared = SharedSecret::new(&[7; 32])?;
//! let mut transcript = Transcript::new(suite);
//! transcript.add(HandshakeType::CLIENT_HELLO, client_hello)?;
//! transcript.add(HandshakeType::SERVER_HELLO, server_hello)?;
//!
//! let schedule = KeySchedule::new(suite, LabelPrefix::DTLS13)?;
//! let (schedule, handshake) = schedule.into_handshake(&shared, &transcript.current())?;
//! let (mut write, read) = handshake.into_write_read(Side::Server);
//! // epoch 2: an AEAD key and an sn_key mask, given out once; keep them
//! // for the whole epoch, retransmissions included
//! let write_keys = write.write_keys()?;
//! assert_eq!(write_keys.epoch(), 2);
//! let read_keys = read.read_keys()?; // open only, any number of times
//!
//! transcript.add(HandshakeType::ENCRYPTED_EXTENSIONS, encrypted_extensions)?;
//! // ... Certificate, CertificateVerify
//! let finished = write.finished_verify_data(&transcript.current())?;
//! transcript.add(HandshakeType::FINISHED, finished.as_bytes())?;
//!
//! let (application, exporter) = schedule.into_application(&transcript.current())?;
//! let (app_write, _app_read) = application.into_write_read(Side::Server);
//! let next = app_write.into_next()?; // after a KeyUpdate: epoch 4
//! assert_eq!(next.epoch(), 4);
//! let mut srtp = [0u8; 60];
//! exporter.export(b"EXTRACTOR-dtls_srtp", b"", &mut srtp)?;
//! # let _ = read_keys;
//! # Ok(()) }
//! # #[cfg(not(all(feature = "aws-lc-rs", feature = "unstable-internals")))]
//! # fn main() {}
//! ```
//!
//! # Features
//!
//! Neither is on by default; both are for tests and debugging only, and
//! both turn on `unstable-internals` (this module is internal).
//!
//! - `dangerous-keylog`: `dangerous_secret()` (read a secret's bytes, for
//!   NSS key logs) and `dangerous_from_secret()` (build a secret from its
//!   bytes) on [`TrafficSecret`], [`Exporter`] and [`MasterSecret12`].
//!   Without it, secrets can neither leave the module nor be injected, so a
//!   secret cannot be duplicated and gives out its sealing keys once.
//! - `tls13-prefix`: `LabelPrefix::TLS13` (`"tls13 "`), to check the
//!   schedule against the TLS 1.3 vectors of RFC 8448. A DTLS connection
//!   must never use it.
//!
//! # Secrets
//!
//! Every secret is a [`Secret`](crate::crypto::Secret) (wiped on drop,
//! never in `Debug`, no `==`) held in a `Box`, so that moving the types of
//! this module moves a pointer, not the bytes. No type holding a secret is
//! `Clone`. Key bytes are derived into wiped buffers and handed straight to
//! the provider. Sealing keys come out once per secret ([`WriteKeys`],
//! [`Tls12Keys`]), so the AEAD key's sequence number check covers every
//! nonce of the epoch; opening keys ([`ReadKeys`], [`OpenKey`]) cannot
//! seal. Finished values are
//! compared with the provider's constant-time comparison
//! ([`TrafficSecret::verify_finished`], [`MasterSecret12::verify_finished`]).
//! docs/DESIGN.md §5.6 lists what cannot be wiped (copies left on the stack
//! by moves, and the provider's own copies).
//!
//! # Limits
//!
//! | What | Limit | Why |
//! |---|---|---|
//! | `HkdfLabel` label, with its prefix | 7 to 255 bytes (labels 1 to 249 bytes) | RFC 8446 §7.1 |
//! | `HkdfLabel` context | 0 to 255 bytes | RFC 8446 §7.1 |
//! | HKDF-Expand-Label output | at most `255 * Hash.length` bytes | RFC 5869 §2.3 |
//! | Any output (PRF, exporters) | at most 65535 bytes | the `uint16` length of `HkdfLabel` |
//! | DTLS 1.2 exporter context | at most 65535 bytes | RFC 5705 §4 |
//! | Transcript message body | at most `2^24 - 1` bytes | the `uint24` length |
//! | Hashes passed in | exactly the suite's hash length | a hash of another function is refused |
//! | Epochs | 2 to `2^64 - 1`, never wrapping | RFC 9147 §4.2.1, §6.1 |
//!
//! Nothing in this module parses input from the network: the transcript
//! hashes message bodies that the codec has already framed, and Finished
//! values are only compared. So there is no fuzz target; the property tests
//! cover the length checks with arbitrary inputs.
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

mod error;
mod label;
mod schedule;
mod tls12;
mod traffic_keys;
mod transcript;

// The module is private (public with `unstable-internals`): these are what
// the handshake uses, and the rest only the tests.
pub use error::KeyError;
internals_only_use!(error::{Input, Misuse});
pub use label::LabelPrefix;
internals_only_use!(label::{
    MAX_CONTEXT_LEN, MAX_LABEL_LEN, MAX_OUTPUT_LEN, derive_secret, hkdf_expand_label,
    hkdf_expand_label_secret,
});
pub use schedule::{
    EPOCH_APPLICATION, EPOCH_HANDSHAKE, Exporter, HandshakeSchedule, KeySchedule, Side,
    TrafficSecret,
};
internals_only_use!(schedule::TrafficSecrets);
pub use tls12::{MasterSecret12, Tls12Keys};
internals_only_use!(tls12::{MASTER_SECRET_LEN, MAX_EXPORTER_CONTEXT_LEN, VERIFY_DATA_LEN, prf_tls12});
pub use traffic_keys::{OpenKey, ReadKeys, WriteKeys};
pub use transcript::{ClientHello1Hash, Transcript, Transcript12};
internals_only_use!(transcript::MAX_MESSAGE_LEN);
