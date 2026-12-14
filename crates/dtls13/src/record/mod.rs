//! The record layer of DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]), as
//! its users see it: its settings and its errors.
//!
//! The layer itself (record protection, record number encryption, epochs,
//! the anti-replay window and the AEAD usage limits; RFC 9147 §4, RFC 6347
//! §4.1) is internal to the connections. This module has what reaches the
//! application:
//!
//! - [`RecordConfig`]: the settings of a connection's record layer (the
//!   replay window, when to advise a KeyUpdate, lower AEAD limits, the work
//!   per datagram), given with `ServerConfigBuilder::with_record_config` or
//!   `ClientConfigBuilder::with_record_config`.
//! - [`RecordError`], with [`Discard`] and [`Misuse`]: what went wrong, in
//!   `Error::Record` of a connection.
//!
//! # Errors: discard or close
//!
//! - [`RecordError::is_discard`]: an invalid received record (bad framing,
//!   unknown epoch, too short or too long, failed deprotection, replay). It
//!   is dropped silently and the connection goes on (RFC 9147 §4.5.2, RFC
//!   6347 §4.1.2.7).
//! - [`RecordError::is_fatal`]: the connection must end. Two come from
//!   received records: [`RecordError::MissingContentType`] (an authentic
//!   all-zero DTLSInnerPlaintext, unexpected_message, RFC 8446 §5.4) and
//!   [`RecordError::AuthFailureLimit`] (the integrity limit, RFC 9147
//!   §4.5.3). [`RecordError::alert`] is the alert sent.
//! - Anything else: a local call was refused (a full buffer, a payload too
//!   long, keys used up) and nothing the peer sees changed.
//!
//! # Limits
//!
//! | What | Limit | Why |
//! |---|---|---|
//! | Content per record | 2^14 bytes | RFC 8446 §5.1, RFC 5246 §6.2.1 |
//! | DTLS 1.3 inner plaintext | 2^14 + 1 bytes, type and padding included, or the record_size_limit | RFC 8446 §5.4, RFC 8449 §4 |
//! | DTLS 1.3 ciphertext | 16 to 2^14 + 256 bytes | RFC 9147 §4.2.3, RFC 8446 §5.2 |
//! | DTLS 1.2 plaintext / fragment | 2^14 (or the record_size_limit) / 2^14 + 2048 bytes | RFC 5246 §6.2.3, RFC 8449 §4 |
//! | record_size_limit | 64 and up; higher values lowered to the protocol's maximum | RFC 8449 §4 |
//! | Sealed records per key | AES-GCM 23,726,566 (2^24.5); KeyUpdate advised at 2^23 | RFC 8446 §5.5, RFC 9147 §4.5.3 |
//! | Failed records per key | 2^36; update_requested advised at 2^35 | RFC 9147 §4.5.3 |
//! | Sequence numbers | DTLS 1.3 `0..2^64 - 1`; unprotected and DTLS 1.2 `0..=2^48 - 1`; never wrap | RFC 9147 §4, §4.2.1; RFC 6347 §4.1 |
//! | Epochs sent | up to `2^48 - 1`; not enforced on receipt | RFC 9147 §8 |
//! | Read epochs kept (1.3) | 3 consecutive | RFC 9147 §4.2.2, §8 |
//! | Write epochs kept (1.3) | 2 | RFC 9147 §4.2.1 |
//! | Replay window | 32 to 1024 records, 128 by default | RFC 6347 §4.1.2.6, RFC 9147 §4.5.1 |
//! | Records per datagram | 32 opened, 4 failing deprotection, by default; the rest is discarded | Bounded work per datagram |
//! | Epochs | 2 and up (no epoch 1: 0-RTT is not supported); each installed once, in order; one read epoch waiting at most | RFC 9147 §6.1, §8 |
//!
//! Connection IDs (RFC 9146, RFC 9147 §9) are not supported yet: a record
//! with one does not frame and the rest of its datagram is dropped.
//!
//! # Secrets
//!
//! The layer holds the provider's key objects only, never key bytes; their
//! `Debug` output is redacted by the provider. A record that fails
//! deprotection is zeroed in the caller's buffer, so no unauthenticated
//! plaintext is left behind.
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

mod config;
mod dtls12;
mod dtls13;
mod error;
mod inner;
mod open;
mod seq;
mod window;

internal_use!(config::{MAX_INNER_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN, MAX_SEND_EPOCH, MIN_RECORD_SIZE_LIMIT, SealOptions});
internals_only_use!(config::{DEFAULT_KEY_UPDATE_AFTER_FAILED, DEFAULT_KEY_UPDATE_AFTER_SEALED, DEFAULT_MAX_FAILURES_PER_DATAGRAM, DEFAULT_MAX_RECORDS_PER_DATAGRAM, MAX_CIPHERTEXT_LEN_12, MAX_CIPHERTEXT_LEN_13, MAX_READ_EPOCHS, MAX_SEQ_48, MAX_WRITE_EPOCHS, ReadUsage, Sealed, WriteUsage});
internal_use!(dtls12::RecordLayer12);
internals_only_use!(dtls12::OpenDatagram12);
internal_use!(dtls13::RecordLayer13);
internals_only_use!(dtls13::OpenDatagram13);
pub use config::RecordConfig;
pub use error::{Discard, Misuse, RecordError};
internal_use!(error::Disposition);
internal_use!(open::DatagramCursor);
internals_only_use!(open::Opened);
internals_only_use!(seq::{SeqLen, reconstruct_epoch, reconstruct_seq});
internals_only_use!(window::{DEFAULT_REPLAY_WINDOW, MAX_REPLAY_WINDOW, MIN_REPLAY_WINDOW, ReplayCheck, ReplayWindow});
