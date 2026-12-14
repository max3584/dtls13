//! Errors of the record layer, sorted by what the caller must do.

use core::fmt;

use crate::codec::{AlertDescription, ContentType, DecodeErrorKind};
use crate::crypto::CryptoError;

/// Why a received record was discarded. Every one of these is a silent
/// discard: no alert, the connection goes on (RFC 9147 §4.5.2, RFC 6347
/// §4.1.2.7). The reason is for logs and metrics only; never tell the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Discard {
    /// The datagram could not be framed from here on (RFC 9147 §4.1, §4.3):
    /// an unknown first byte, a truncated header or body, or a connection ID
    /// that was not negotiated. The rest of the datagram is dropped too.
    Framing(DecodeErrorKind),
    /// A record in a layout this connection does not use: a DTLS 1.3
    /// unified header on a DTLS 1.2 connection, a DTLSPlaintext record with
    /// a content type or epoch that may not be sent unprotected, or a
    /// DTLSPlaintext record with a non-zero epoch in DTLS 1.3.
    UnexpectedFormat,
    /// No keys for the record's epoch: never installed, already retired,
    /// or not reconstructible from the epoch bits (RFC 9147 §6.1: "SHOULD
    /// handle it as a record which fails deprotection").
    UnknownEpoch,
    /// Less than 16 bytes of DTLS 1.3 ciphertext, so no record number mask
    /// can be computed (RFC 9147 §4.2.3: "Receivers MUST reject shorter
    /// records as if they had failed deprotection"), or a DTLS 1.2 fragment
    /// shorter than its explicit nonce and tag.
    TooShort,
    /// The record is longer than the protocol (RFC 8446 §5.2, RFC 5246
    /// §6.2.3) or the record_size_limit this endpoint advertised (RFC 8449
    /// §4) allows. Detected from the length alone, before deprotection.
    TooLong,
    /// Deprotection failed. Counted against the key's integrity limit (RFC
    /// 9147 §4.5.3).
    AuthFailed,
    /// The record number was seen before in its epoch, or is left of the
    /// replay window (RFC 9147 §4.5.1, RFC 6347 §4.1.2.6).
    Replay,
    /// An unprotected (epoch 0) record after
    /// `refuse_unprotected` was called: once the handshake is over,
    /// nothing may arrive unauthenticated.
    Unprotected,
    /// The datagram reached the configured cap on records, or on records
    /// that fail deprotection
    /// ([`RecordConfig::max_records_per_datagram`](crate::record::RecordConfig::max_records_per_datagram),
    /// [`RecordConfig::max_failures_per_datagram`](crate::record::RecordConfig::max_failures_per_datagram)):
    /// the rest of it is dropped unread.
    DatagramLimit,
}

impl fmt::Display for Discard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing(kind) => write!(f, "datagram not framable ({kind:?})"),
            Self::UnexpectedFormat => write!(f, "record layout not used here"),
            Self::UnknownEpoch => write!(f, "no keys for the record's epoch"),
            Self::TooShort => write!(f, "record too short"),
            Self::TooLong => write!(f, "record too long"),
            Self::AuthFailed => write!(f, "deprotection failed"),
            Self::Replay => write!(f, "replayed record"),
            Self::Unprotected => write!(f, "unprotected record after the handshake"),
            Self::DatagramLimit => write!(f, "per-datagram limit reached"),
        }
    }
}

/// Wrong use of the API. Nothing was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Misuse {
    /// Keys were installed for an epoch that is not the next one: epochs
    /// must be installed in order, without gaps, so that the low two epoch
    /// bits of the DTLS 1.3 header always name one epoch (RFC 9147 §4.2.2).
    EpochOutOfOrder {
        /// The epoch the layer expected.
        expected: u64,
        /// The epoch of the keys.
        got: u64,
    },
    /// Read keys for one more epoch while the peer has not used the newest
    /// one yet (or, before any record deprotected, while any keys are
    /// installed): at most one epoch may be waiting. RFC 9147 §8:
    /// "implementations MUST NOT send records with the new keys or send a
    /// new KeyUpdate until the previous KeyUpdate has been acknowledged".
    TooManyEpochs,
    /// Keys for epoch 1, the 0-RTT epoch (RFC 9147 §6.1). Early data is not
    /// supported (docs/DESIGN.md §2), so neither are its keys.
    EarlyDataEpoch,
    /// A record_size_limit below 64 given for this endpoint
    /// (`set_local_record_size_limit`): a configuration mistake, refused.
    RecordSizeLimitTooSmall(u16),
    /// A per-datagram record cap of 0.
    DatagramLimitZero,
    /// The DTLS 1.2 keys were already installed (DTLS 1.2 has one protected
    /// epoch; renegotiation is not supported).
    KeysAlreadyInstalled,
    /// The epoch to retire is the one in use (or newer), or not held.
    RetireInUse,
    /// A sequence number may only move forward.
    SequenceBackwards,
    /// A replay window size outside
    /// [`MIN_REPLAY_WINDOW`](crate::record::MIN_REPLAY_WINDOW) to
    /// [`MAX_REPLAY_WINDOW`](crate::record::MAX_REPLAY_WINDOW).
    ReplayWindowSize(usize),
    /// The cipher suite's parts do not match its code point.
    InvalidSuite,
}

impl fmt::Display for Misuse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EpochOutOfOrder { expected, got } => {
                write!(f, "keys for epoch {got}, expected epoch {expected}")
            }
            Self::TooManyEpochs => write!(f, "a read epoch is already waiting to be used"),
            Self::EarlyDataEpoch => write!(f, "epoch 1 (early data) is not supported"),
            Self::RecordSizeLimitTooSmall(v) => write!(f, "record_size_limit {v} below 64"),
            Self::DatagramLimitZero => write!(f, "per-datagram record cap of 0"),
            Self::KeysAlreadyInstalled => write!(f, "keys already installed"),
            Self::RetireInUse => write!(f, "cannot retire an epoch in use or not held"),
            Self::SequenceBackwards => write!(f, "sequence numbers only move forward"),
            Self::ReplayWindowSize(n) => write!(f, "replay window size {n} out of range"),
            Self::InvalidSuite => write!(f, "cipher suite parts do not match"),
        }
    }
}

/// What the caller must do about an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Disposition {
    /// Drop the record silently and go on (RFC 9147 §4.5.2). Never answer
    /// it with an alert.
    Discard,
    /// The connection must end: send [`RecordError::alert`] if it is
    /// `Some`, then close.
    Fatal,
    /// This call was refused and changed nothing the peer can see; the
    /// connection may go on (for example after a KeyUpdate, or with a
    /// larger buffer).
    Refused,
}

/// An error of the record layer.
///
/// [`RecordError::disposition`] says what to do: most errors on received
/// records are [`Disposition::Discard`], because invalid records are
/// silently discarded in DTLS (RFC 9147 §4.5.2). No error carries secret
/// material or says why an AEAD open failed beyond "it failed".
///
/// After a [`Disposition::Fatal`] error the layer is spent: every later
/// call returns the same error (only an alert may still be sealed, to
/// send the fatal alert).
///
/// Two variants carry types of other modules of this crate
/// ([`DecodeErrorKind`] of `dtls13::codec`, [`CryptoError`] of
/// `dtls13::crypto`). That is intended: they are released together, in
/// one crate with one version number (docs/DESIGN.md §8), so the coupling
/// costs no extra semver breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// A received record was discarded (silently).
    Discarded(Discard),
    /// More records failed authentication with the keys of `epoch` than the
    /// AEAD's integrity limit allows (RFC 9147 §4.5.3: "an implementation
    /// SHOULD immediately close the connection"), and no newer read keys
    /// exist to fall back to. The keys of `epoch` were dropped. Fatal; RFC
    /// 9147 names no alert, so [`RecordError::alert`] is `None`.
    AuthFailureLimit {
        /// The epoch whose keys reached the limit.
        epoch: u64,
    },
    /// A record deprotected correctly but its DTLSInnerPlaintext is all
    /// zeros, so it has no content type. RFC 8446 §5.4: "it MUST terminate
    /// the connection with an "unexpected_message" alert". The record is
    /// authentic, so this is the peer's error, not a forgery.
    MissingContentType {
        /// The record's epoch.
        epoch: u64,
        /// The record's sequence number.
        seq: u64,
    },
    /// The sealing keys of `epoch` reached their confidentiality limit
    /// (RFC 8446 §5.5, RFC 9147 §4.5.3) or the end of their sequence number
    /// space (RFC 9147 §4.2.1: "MUST either abandon an association or rekey
    /// prior to allowing the sequence number to wrap"). Nothing was sealed.
    /// DTLS 1.3: install the next epoch's keys after a KeyUpdate; DTLS 1.2
    /// has no key update, so the connection must close.
    KeyExhausted {
        /// The epoch whose keys are used up.
        epoch: u64,
    },
    /// Unprotected records (epoch 0) may not use sequence numbers past
    /// `2^48 - 1` (RFC 9147 §4). Nothing was sealed.
    SequenceExhausted,
    /// The next epoch would pass `2^48 - 1`, which a DTLS 1.3 sender MUST
    /// NOT allow (RFC 9147 §8), or `2^64 - 1` (§4.2.1: "MUST NOT allow the
    /// epoch to wrap, but instead MUST establish a new association").
    /// Fatal.
    EpochExhausted,
    /// No sealing keys for `epoch` (never installed, or replaced).
    UnknownWriteEpoch {
        /// The epoch asked for.
        epoch: u64,
    },
    /// The payload (with the content type byte and padding, in DTLS 1.3) is
    /// longer than a record may carry towards the peer: 2^14 bytes of
    /// content (RFC 8446 §5.1), or the peer's record_size_limit (RFC 8449
    /// §4).
    PayloadTooLong {
        /// The length that was too long.
        len: usize,
        /// The largest length allowed.
        max: usize,
    },
    /// The output buffer is too small; at least `needed` bytes are needed.
    BufferTooSmall {
        /// Bytes needed.
        needed: usize,
    },
    /// The content type may not be sent this way: 0 never (RFC 8446 §5.4),
    /// and unprotected records only carry alert, handshake and ack (DTLS
    /// 1.3, RFC 9147 §4.1) or change_cipher_spec, alert and handshake
    /// (DTLS 1.2).
    IllegalContentType(ContentType),
    /// The peer's record_size_limit is below 64 (RFC 8449 §4: "An endpoint
    /// MUST treat receipt of a smaller value as a fatal error and generate
    /// an "illegal_parameter" alert"). A value for this endpoint below 64
    /// is [`Misuse::RecordSizeLimitTooSmall`] instead.
    InvalidRecordSizeLimit(u16),
    /// Wrong use of the API.
    Misuse(Misuse),
    /// The provider failed while sealing. [`CryptoError::SequenceReused`]
    /// is fatal: the layer's own sequence numbers broke an invariant.
    Crypto(CryptoError),
}

impl RecordError {
    /// What the caller must do.
    pub fn disposition(&self) -> Disposition {
        match self {
            Self::Discarded(_) => Disposition::Discard,
            Self::AuthFailureLimit { .. }
            | Self::MissingContentType { .. }
            | Self::EpochExhausted
            | Self::InvalidRecordSizeLimit(_)
            | Self::Crypto(CryptoError::SequenceReused) => Disposition::Fatal,
            Self::KeyExhausted { .. }
            | Self::SequenceExhausted
            | Self::UnknownWriteEpoch { .. }
            | Self::PayloadTooLong { .. }
            | Self::BufferTooSmall { .. }
            | Self::IllegalContentType(_)
            | Self::Misuse(_)
            | Self::Crypto(_) => Disposition::Refused,
        }
    }

    /// Whether the record must be dropped silently.
    pub fn is_discard(&self) -> bool {
        self.disposition() == Disposition::Discard
    }

    /// Whether the connection must end.
    pub fn is_fatal(&self) -> bool {
        self.disposition() == Disposition::Fatal
    }

    /// The alert to send before closing, for fatal errors that have one.
    /// Always `None` for discarded records: invalid records are never
    /// answered (RFC 9147 §4.5.2).
    pub fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::MissingContentType { .. } => Some(AlertDescription::UNEXPECTED_MESSAGE),
            Self::InvalidRecordSizeLimit(_) => Some(AlertDescription::ILLEGAL_PARAMETER),
            _ => None,
        }
    }
}

impl From<Discard> for RecordError {
    fn from(d: Discard) -> Self {
        Self::Discarded(d)
    }
}

impl From<Misuse> for RecordError {
    fn from(m: Misuse) -> Self {
        Self::Misuse(m)
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discarded(d) => write!(f, "record discarded: {d}"),
            Self::AuthFailureLimit { epoch } => {
                write!(f, "integrity limit reached for epoch {epoch}")
            }
            Self::MissingContentType { epoch, seq } => {
                write!(f, "record {epoch}/{seq} has no content type")
            }
            Self::KeyExhausted { epoch } => write!(f, "sealing keys of epoch {epoch} used up"),
            Self::SequenceExhausted => write!(f, "plaintext sequence numbers used up"),
            Self::EpochExhausted => write!(f, "epochs used up"),
            Self::UnknownWriteEpoch { epoch } => write!(f, "no sealing keys for epoch {epoch}"),
            Self::PayloadTooLong { len, max } => write!(f, "payload of {len} bytes, max {max}"),
            Self::BufferTooSmall { needed } => {
                write!(f, "buffer too small: {needed} bytes needed")
            }
            Self::IllegalContentType(t) => write!(f, "content type {t:?} not allowed here"),
            Self::InvalidRecordSizeLimit(v) => write!(f, "record_size_limit {v} below 64"),
            Self::Misuse(m) => write!(f, "misuse: {m}"),
            Self::Crypto(e) => write!(f, "crypto: {e}"),
        }
    }
}

impl std::error::Error for RecordError {}
