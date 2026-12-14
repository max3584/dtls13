//! Configuration, per-call options, sizes and limits.

use crate::crypto::AeadLimits;

use crate::record::error::{Misuse, RecordError};
use crate::record::seq::SeqLen;
use crate::record::window::{DEFAULT_REPLAY_WINDOW, MAX_REPLAY_WINDOW, MIN_REPLAY_WINDOW};

/// The most content one record carries: 2^14 bytes (RFC 8446 §5.1, RFC 5246
/// §6.2.1).
pub const MAX_PLAINTEXT_LEN: usize = 1 << 14;

/// The longest DTLS 1.3 DTLSInnerPlaintext, content type and padding
/// included: 2^14 + 1 bytes (RFC 8446 §5.2, §5.4). Also the largest
/// record_size_limit for DTLS 1.3 (RFC 8449 §4: "TLS 1.3 uses a limit of
/// 2^14+1 octets").
pub const MAX_INNER_PLAINTEXT_LEN: usize = MAX_PLAINTEXT_LEN + 1;

/// The longest DTLS 1.3 `encrypted_record`: 2^14 + 256 bytes (RFC 8446
/// §5.2: "The length MUST NOT exceed 2^14 + 256 bytes").
pub const MAX_CIPHERTEXT_LEN_13: usize = MAX_PLAINTEXT_LEN + 256;

/// The longest DTLS 1.2 protected fragment: 2^14 + 2048 bytes (RFC 5246
/// §6.2.3: "The length MUST NOT exceed 2^14 + 2048").
pub const MAX_CIPHERTEXT_LEN_12: usize = MAX_PLAINTEXT_LEN + 2048;

/// The smallest record_size_limit (RFC 8449 §4: "Endpoints MUST NOT send a
/// "record_size_limit" extension with a value smaller than 64").
pub const MIN_RECORD_SIZE_LIMIT: u16 = 64;

/// The largest sequence number of an unprotected record, and of any DTLS
/// 1.2 record: `2^48 - 1` (RFC 9147 §4: "Plaintext records MUST NOT be sent
/// with sequence numbers that would exceed 2^48-1"; RFC 6347 §4.1: a
/// `uint48`).
pub const MAX_SEQ_48: u64 = (1 << 48) - 1;

/// The largest epoch a DTLS 1.3 sender may use: `2^48 - 1` (RFC 9147 §8:
/// "sending implementations MUST NOT allow the epoch to exceed 2^48-1").
/// Receivers do not enforce it ("receiving implementations MUST NOT enforce
/// this rule").
pub const MAX_SEND_EPOCH: u64 = (1 << 48) - 1;

/// How many DTLS 1.3 epochs the reader keeps keys for: the one in use, the
/// one before it (reordered records, RFC 9147 §4.2.1, §8) and the one after
/// it (installed when the peer's KeyUpdate arrives, before the peer uses
/// it). Three consecutive epochs differ in their low two bits, so the epoch
/// bits of a header always name one of them (RFC 9147 §4.2.2).
pub const MAX_READ_EPOCHS: usize = 3;

/// How many DTLS 1.3 protected epochs the writer keeps keys for: the
/// current one and the previous one, for retransmissions: implementations
/// "MUST send retransmissions of lost messages using the same epoch and
/// keying material as the original transmission" (RFC 9147 §4.2.1).
///
/// Two are enough only if a sender moves to a new epoch after the KeyUpdate
/// and every earlier message are acknowledged (RFC 9147 erratum 8047), so
/// that nothing of the epoch before the previous one is ever retransmitted.
/// The handshake layer must keep that rule (docs/DESIGN.md §3.12).
pub const MAX_WRITE_EPOCHS: usize = 2;

/// The default number of sealed records after which
/// [`RecordLayer13::needs_key_update`](crate::record::RecordLayer13::needs_key_update)
/// says to update the keys: 2^23 (docs/DESIGN.md §5.8), well before the
/// AES-GCM limit of 2^24.5 (RFC 8446 §5.5).
pub const DEFAULT_KEY_UPDATE_AFTER_SEALED: u64 = 1 << 23;

/// The default number of records failing authentication with one key after
/// which [`RecordLayer13::should_request_key_update`]
/// says to ask the peer for new keys: 2^35, half the limit of 2^36 (RFC
/// 9147 §4.5.3: "SHOULD initiate a key update with update_requested before
/// reaching this limit").
///
/// [`RecordLayer13::should_request_key_update`]: crate::record::RecordLayer13::should_request_key_update
pub const DEFAULT_KEY_UPDATE_AFTER_FAILED: u64 = 1 << 35;

/// The default cap on records opened from one datagram: 32. RFC 9147
/// §5.8.3 suggests at most 10 records per transmission; a datagram of 64
/// KiB could otherwise hold about 3600 minimal DTLS 1.3 records, each an
/// AEAD attempt.
pub const DEFAULT_MAX_RECORDS_PER_DATAGRAM: usize = 32;

/// The default cap on records of one datagram that fail deprotection: 4.
/// A genuine datagram has none; after this many, the rest of the datagram
/// is discarded without further AEAD work.
pub const DEFAULT_MAX_FAILURES_PER_DATAGRAM: usize = 4;

/// Configuration of a record layer.
///
/// Build it from [`RecordConfig::default`] with the `with_*` methods. The
/// limits can only be lowered below the AEAD's own ([`AeadLimits`]), never
/// raised.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordConfig {
    /// Replay window size per epoch, in records (128 by default).
    pub replay_window: usize,
    /// Sealed records per key after which a KeyUpdate is advised (2^23 by
    /// default).
    pub key_update_after_sealed: u64,
    /// Failed records per key after which an update_requested KeyUpdate is
    /// advised (2^35 by default).
    pub key_update_after_failed: u64,
    /// A lower confidentiality limit than the AEAD's, if any: the most
    /// records sealed per key.
    pub max_sealed: Option<u64>,
    /// A lower integrity limit than the AEAD's, if any: the most records
    /// that may fail authentication per key.
    pub max_failed: Option<u64>,
    /// Records opened from one datagram at most (32 by default); the rest
    /// of the datagram is
    /// discarded ([`Discard::DatagramLimit`](crate::record::Discard::DatagramLimit)).
    pub max_records_per_datagram: usize,
    /// Records of one datagram that may fail deprotection (4 by default);
    /// after that many the rest of
    /// the datagram is discarded without further AEAD work.
    pub max_failures_per_datagram: usize,
}

impl Default for RecordConfig {
    fn default() -> Self {
        Self {
            replay_window: DEFAULT_REPLAY_WINDOW,
            key_update_after_sealed: DEFAULT_KEY_UPDATE_AFTER_SEALED,
            key_update_after_failed: DEFAULT_KEY_UPDATE_AFTER_FAILED,
            max_sealed: None,
            max_failed: None,
            max_records_per_datagram: DEFAULT_MAX_RECORDS_PER_DATAGRAM,
            max_failures_per_datagram: DEFAULT_MAX_FAILURES_PER_DATAGRAM,
        }
    }
}

impl RecordConfig {
    /// The replay window size, from 32 to 1024 records (checked when the
    /// layer is built).
    pub fn with_replay_window(mut self, records: usize) -> Self {
        self.replay_window = records;
        self
    }

    /// When to advise a KeyUpdate, in records sealed with one key.
    pub fn with_key_update_after_sealed(mut self, records: u64) -> Self {
        self.key_update_after_sealed = records;
        self
    }

    /// When to advise asking the peer for a KeyUpdate, in records that
    /// failed authentication with one key.
    pub fn with_key_update_after_failed(mut self, records: u64) -> Self {
        self.key_update_after_failed = records;
        self
    }

    /// A confidentiality limit below the AEAD's (for tests, or a stricter
    /// policy).
    pub fn with_max_sealed(mut self, records: u64) -> Self {
        self.max_sealed = Some(records);
        self
    }

    /// An integrity limit below the AEAD's.
    pub fn with_max_failed(mut self, records: u64) -> Self {
        self.max_failed = Some(records);
        self
    }

    /// The cap on records opened from one datagram (at least 1).
    pub fn with_max_records_per_datagram(mut self, records: usize) -> Self {
        self.max_records_per_datagram = records;
        self
    }

    /// The cap on failed deprotections per datagram.
    pub fn with_max_failures_per_datagram(mut self, records: usize) -> Self {
        self.max_failures_per_datagram = records;
        self
    }

    pub(crate) fn check(&self) -> Result<(), RecordError> {
        if !(MIN_REPLAY_WINDOW..=MAX_REPLAY_WINDOW).contains(&self.replay_window) {
            return Err(Misuse::ReplayWindowSize(self.replay_window).into());
        }
        if self.max_records_per_datagram == 0 {
            return Err(Misuse::DatagramLimitZero.into());
        }
        Ok(())
    }
}

/// The limits of one layer, after combining the AEAD's, the sequence
/// number space and the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyLimits {
    /// Records that may be sealed with one key: sequence numbers
    /// `0..max_sealed`.
    pub(crate) max_sealed: u64,
    pub(crate) soft_sealed: u64,
    /// Failures allowed per key; one more is over the limit.
    pub(crate) max_failed: u64,
    pub(crate) soft_failed: u64,
    pub(crate) max_records: usize,
    pub(crate) max_failures: usize,
}

impl KeyLimits {
    /// `seq_space`: how many sequence numbers a key may use at most.
    pub(crate) fn new(aead: AeadLimits, config: &RecordConfig, seq_space: u64) -> Self {
        let max_sealed = aead
            .max_sealed
            .unwrap_or(u64::MAX)
            .min(config.max_sealed.unwrap_or(u64::MAX))
            .min(seq_space);
        let max_failed = aead.max_failed.min(config.max_failed.unwrap_or(u64::MAX));
        Self {
            max_sealed,
            soft_sealed: config.key_update_after_sealed.min(max_sealed),
            max_failed,
            soft_failed: config.key_update_after_failed.min(max_failed),
            max_records: config.max_records_per_datagram,
            max_failures: config.max_failures_per_datagram,
        }
    }
}

/// How a DTLS 1.3 record is sealed: the header form and the padding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SealOptions {
    /// The width of the sequence number field: 16 bits by default. With 8
    /// bits the receiver reconstructs the sequence number only within ±128
    /// of the records it has seen (RFC 9147 §4.2.2).
    pub seq_len: SeqLen,
    /// The L bit: a length field (the default). Without it the record runs
    /// to the end of the datagram, so it must be the last record in it
    /// (RFC 9147 §4: "Omitting the length field MUST only be used for the
    /// last record in a datagram").
    pub length_present: bool,
    /// Zero bytes of padding after the content type (RFC 8446 §5.4).
    pub padding: usize,
}

impl Default for SealOptions {
    fn default() -> Self {
        Self {
            seq_len: SeqLen::Sixteen,
            length_present: true,
            padding: 0,
        }
    }
}

impl SealOptions {
    /// An 8-bit sequence number field.
    #[cfg(feature = "unstable-internals")]
    pub fn with_short_sequence(mut self) -> Self {
        self.seq_len = SeqLen::Eight;
        self
    }

    /// No length field: the record must be the last in its datagram.
    #[cfg(feature = "unstable-internals")]
    pub fn without_length(mut self) -> Self {
        self.length_present = false;
        self
    }

    /// `padding` zero bytes after the content type.
    #[cfg(feature = "unstable-internals")]
    pub fn with_padding(mut self, padding: usize) -> Self {
        self.padding = padding;
        self
    }

    /// The unified header's length with these options (no connection ID).
    pub fn header_len(&self) -> usize {
        let length = if self.length_present { 2 } else { 0 };
        self.seq_len
            .bytes()
            .saturating_add(1)
            .saturating_add(length)
    }
}

/// How much the sealing keys of an epoch have been used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WriteUsage {
    /// The epoch.
    pub epoch: u64,
    /// Records sealed (the next sequence number: skipped numbers count).
    pub sealed: u64,
    /// The confidentiality limit: sealing is refused from here on.
    pub max_sealed: u64,
    /// From here on a KeyUpdate is advised.
    pub key_update_after: u64,
}

/// How much the opening keys of an epoch have been used.
#[cfg(feature = "unstable-internals")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadUsage {
    /// The epoch.
    pub epoch: u64,
    /// Records that failed deprotection with these keys.
    pub failed: u64,
    /// The integrity limit: one more failure than this ends the keys.
    pub max_failed: u64,
    /// From here on an update_requested KeyUpdate is advised.
    pub key_update_after: u64,
}

/// A record that was sealed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sealed {
    /// Bytes written at the start of the output buffer.
    pub len: usize,
    /// The record's epoch.
    pub epoch: u64,
    /// The record's full sequence number (for ACKs, RFC 9147 §7).
    pub seq: u64,
}
