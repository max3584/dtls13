//! The record layer of DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]):
//! record protection, record number encryption, epochs, the anti-replay
//! window and the AEAD usage limits. Sans-I/O: datagrams in, datagrams out,
//! no clock.
//!
//! - [`RecordLayer13`]: DTLS 1.3 (RFC 9147 §4). Seals DTLSInnerPlaintext
//!   with padding under a unified header, masks the sequence number
//!   (§4.2.3); opens records by reconstructing the epoch and the sequence
//!   number from their low bits (§4.2.2), checks the replay window after
//!   deprotection (§4.5.1), and counts failures per key (§4.5.3).
//! - [`RecordLayer12`]: DTLS 1.2 with AES-GCM (RFC 5288) and
//!   ChaCha20-Poly1305 (RFC 7905): the 13-byte header, the additional data
//!   of RFC 5246 §6.2.3.3 with `epoch || sequence_number`, the explicit
//!   nonce.
//! - [`ReplayWindow`], [`reconstruct_seq`] and [`reconstruct_epoch`]: the
//!   pure parts, usable alone.
//!
//! Keys come from `dtls13::keys` and are taken by value: a traffic secret
//! gives its sealing keys ([`WriteKeys`](crate::keys::WriteKeys),
//! [`Tls12Keys`](crate::keys::Tls12Keys)) once, so the record layer is the
//! one owner of each epoch's sealing key and sequence numbers, and the AEAD
//! key refuses any sequence number twice. Opening keys
//! ([`ReadKeys`](crate::keys::ReadKeys)) cannot seal.
//!
//! # Errors: discard or close
//!
//! Every [`RecordError`] has a [`Disposition`]:
//!
//! - [`Disposition::Discard`]: an invalid received record (bad framing,
//!   unknown epoch, too short or too long, failed deprotection, replay). It
//!   is dropped silently and the connection goes on (RFC 9147 §4.5.2, RFC
//!   6347 §4.1.2.7). [`RecordError::alert`] is `None`: never answer it.
//! - [`Disposition::Fatal`]: the connection must end. Two come from
//!   received records: [`RecordError::MissingContentType`] (an authentic
//!   all-zero DTLSInnerPlaintext, unexpected_message, RFC 8446 §5.4) and
//!   [`RecordError::AuthFailureLimit`] (the integrity limit, RFC 9147
//!   §4.5.3). After a fatal error the layer is spent: every call returns
//!   it, and only an alert can still be sealed.
//! - [`Disposition::Refused`]: a local call was refused (a full buffer, a
//!   payload too long, keys used up) and nothing the peer sees changed.
//!
//! # Unprotected records are not authenticated
//!
//! Epoch-0 records (ClientHello, ServerHello, HelloRetryRequest, and
//! alerts or ACKs before keys exist) are passed through as they came, and
//! anyone can forge one: check [`Opened::is_protected`] before letting a
//! record change an established connection, and call
//! `refuse_unprotected` on the layer once the handshake no longer needs
//! them ([`RecordLayer13::refuse_unprotected`] says when).
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "aws-lc-rs")]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use dtls13::codec::ContentType;
//! use dtls13::crypto::{aws_lc_rs, HashOutput, SharedSecret};
//! use dtls13::keys::{KeySchedule, LabelPrefix, Side};
//! use dtls13::record::{DatagramCursor, RecordConfig, RecordLayer13, SealOptions};
//!
//! let suite = &aws_lc_rs::TLS13_AES_128_GCM_SHA256;
//! # let shared = SharedSecret::new(&[7; 32])?;
//! # let hello_hash = HashOutput::new(&[1; 32])?;
//! let (_, secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)?.into_handshake(&shared, &hello_hash)?;
//! let (mut write, read) = secrets.into_write_read(Side::Server);
//!
//! // the server seals with its handshake keys (epoch 2)
//! let mut server = RecordLayer13::new(suite, RecordConfig::default())?;
//! server.install_write(write.write_keys()?)?;
//! let mut datagram = [0u8; 1200];
//! let sealed = server.seal(2, ContentType::HANDSHAKE, b"EncryptedExtensions", &SealOptions::default(), &mut datagram)?;
//!
//! // a client opens it with the server's read keys
//! # let (_, client_secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)?.into_handshake(&shared, &hello_hash)?;
//! # let (_, server_secret) = client_secrets.into_write_read(Side::Client);
//! let mut client = RecordLayer13::new(suite, RecordConfig::default())?;
//! client.install_read(server_secret.read_keys()?)?;
//! let datagram = &mut datagram[..sealed.len];
//! let mut cursor = DatagramCursor::new();
//! while let Some(record) = client.open_next(datagram, &mut cursor) {
//!     match record {
//!         Ok(opened) => assert_eq!(&datagram[opened.plaintext], b"EncryptedExtensions"),
//!         Err(e) if e.is_discard() => continue, // silently
//!         Err(e) => return Err(e.into()),      // close, with e.alert() if any
//!     }
//! }
//! # let _ = read;
//! # Ok(()) }
//! # #[cfg(not(feature = "aws-lc-rs"))]
//! # fn main() {}
//! ```
//!
//! # Limits
//!
//! | What | Limit | Why |
//! |---|---|---|
//! | Content per record | 2^14 bytes ([`MAX_PLAINTEXT_LEN`]) | RFC 8446 §5.1, RFC 5246 §6.2.1 |
//! | DTLS 1.3 inner plaintext | 2^14 + 1 bytes, type and padding included ([`MAX_INNER_PLAINTEXT_LEN`]), or the record_size_limit | RFC 8446 §5.4, RFC 8449 §4 |
//! | DTLS 1.3 ciphertext | 16 to 2^14 + 256 bytes ([`MAX_CIPHERTEXT_LEN_13`]) | RFC 9147 §4.2.3, RFC 8446 §5.2 |
//! | DTLS 1.2 plaintext / fragment | 2^14 (or the record_size_limit) / 2^14 + 2048 bytes ([`MAX_CIPHERTEXT_LEN_12`]) | RFC 5246 §6.2.3, RFC 8449 §4 |
//! | record_size_limit | 64 and up ([`MIN_RECORD_SIZE_LIMIT`]); higher values lowered to the protocol's maximum | RFC 8449 §4 |
//! | Sealed records per key | AES-GCM 23,726,566 (2^24.5); KeyUpdate advised at 2^23 ([`DEFAULT_KEY_UPDATE_AFTER_SEALED`]) | RFC 8446 §5.5, RFC 9147 §4.5.3 |
//! | Failed records per key | 2^36; update_requested advised at 2^35 | RFC 9147 §4.5.3 |
//! | Sequence numbers | DTLS 1.3 `0..2^64 - 1`; unprotected and DTLS 1.2 `0..=2^48 - 1` ([`MAX_SEQ_48`]); never wrap | RFC 9147 §4, §4.2.1; RFC 6347 §4.1 |
//! | Epochs sent | up to `2^48 - 1` ([`MAX_SEND_EPOCH`]); not enforced on receipt | RFC 9147 §8 |
//! | Read epochs kept (1.3) | 3 consecutive ([`MAX_READ_EPOCHS`]) | RFC 9147 §4.2.2, §8 |
//! | Write epochs kept (1.3) | 2 ([`MAX_WRITE_EPOCHS`]) | RFC 9147 §4.2.1 |
//! | Replay window | 32 to 1024 records, 128 by default | RFC 6347 §4.1.2.6, RFC 9147 §4.5.1 |
//! | Records per datagram | 32 opened, 4 failing deprotection, by default ([`DEFAULT_MAX_RECORDS_PER_DATAGRAM`], [`DEFAULT_MAX_FAILURES_PER_DATAGRAM`]); the rest is discarded | Bounded work per datagram |
//! | Epochs | 2 and up (no epoch 1: 0-RTT is not supported); each installed once, in order; one read epoch waiting at most | RFC 9147 §6.1, §8 |
//!
//! Connection IDs (RFC 9146, RFC 9147 §9) are not supported yet: a record
//! with one does not frame and the rest of its datagram is dropped.
//!
//! # Secrets
//!
//! The layer holds the provider's key objects only, never key bytes; their
//! `Debug` output is redacted by the provider, and the layer's own `Debug`
//! shows the suite and the epochs. A record that fails deprotection is
//! zeroed in the caller's buffer, so no unauthenticated plaintext is left
//! behind.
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

mod config;
mod dtls12;
mod dtls13;
mod error;
mod inner;
mod open;
mod seq;
mod window;

pub use config::{
    DEFAULT_KEY_UPDATE_AFTER_FAILED, DEFAULT_KEY_UPDATE_AFTER_SEALED,
    DEFAULT_MAX_FAILURES_PER_DATAGRAM, DEFAULT_MAX_RECORDS_PER_DATAGRAM, MAX_CIPHERTEXT_LEN_12,
    MAX_CIPHERTEXT_LEN_13, MAX_INNER_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN, MAX_READ_EPOCHS,
    MAX_SEND_EPOCH, MAX_SEQ_48, MAX_WRITE_EPOCHS, MIN_RECORD_SIZE_LIMIT, ReadUsage, RecordConfig,
    SealOptions, Sealed, WriteUsage,
};
pub use dtls12::{OpenDatagram12, RecordLayer12};
pub use dtls13::{OpenDatagram13, RecordLayer13};
pub use error::{Discard, Disposition, Misuse, RecordError};
pub use open::{DatagramCursor, Opened};
pub use seq::{SeqLen, reconstruct_epoch, reconstruct_seq};
pub use window::{
    DEFAULT_REPLAY_WINDOW, MAX_REPLAY_WINDOW, MIN_REPLAY_WINDOW, ReplayCheck, ReplayWindow,
};
