//! Decoding and encoding errors.

use core::fmt;

use crate::codec::codepoints::AlertDescription;

/// Why decoding failed, and where.
///
/// `offset` counts bytes from the start of the buffer handed to the outermost
/// decoder (a datagram, a record body or a handshake message body).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeError {
    /// What was wrong.
    pub kind: DecodeErrorKind,
    /// Byte offset at which the problem was found.
    pub offset: usize,
}

/// The kinds of decoding failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// The input ended before the structure did.
    Truncated,
    /// Bytes were left over after a structure that must fill its container.
    TrailingBytes,
    /// A length-prefixed vector has a length outside the bounds the
    /// specification gives (`opaque x<lo..hi>`), or a fixed-size item list
    /// does not divide evenly.
    LengthOutOfRange {
        /// The length found.
        len: usize,
        /// The smallest length allowed.
        lo: usize,
        /// The largest length allowed.
        hi: usize,
    },
    /// A configured cap in [`Limits`](crate::codec::Limits) was exceeded.
    LimitExceeded {
        /// Which cap.
        limit: &'static str,
        /// Its value.
        max: usize,
    },
    /// Two extensions of the same type in one extension block
    /// (RFC 8446 §4.2).
    DuplicateExtension(u16),
    /// Two entries with the same key where the specification forbids it:
    /// key shares for the same group (RFC 8446 §4.2.8) or server names of the
    /// same type (RFC 6066 §3).
    DuplicateEntry(u16),
    /// A field has a value the specification forbids.
    IllegalValue(&'static str),
    /// The first byte of a record is neither a known DTLSPlaintext content
    /// type nor a DTLSCiphertext unified header (RFC 9147 §4.1).
    UnknownRecordType(u8),
    /// A record carries a connection ID, but no connection ID length was
    /// configured (RFC 9147 §4, RFC 9146 §4).
    UnexpectedConnectionId,
    /// A decrypted DTLSInnerPlaintext is all zeros, so it has no content
    /// type (RFC 8446 §5.4).
    MissingContentType,
}

impl DecodeError {
    /// An error of `kind` at `offset`.
    pub const fn new(kind: DecodeErrorKind, offset: usize) -> Self {
        Self { kind, offset }
    }

    /// The alert to send for this error.
    ///
    /// Errors in records are reported as [`RecordError`] instead, which never
    /// maps to an alert. The two record kinds are listed here only for
    /// completeness and map to `None`.
    pub fn alert(&self) -> Option<AlertDescription> {
        match self.kind {
            DecodeErrorKind::Truncated
            | DecodeErrorKind::TrailingBytes
            | DecodeErrorKind::LengthOutOfRange { .. }
            | DecodeErrorKind::LimitExceeded { .. } => Some(AlertDescription::DECODE_ERROR),
            DecodeErrorKind::DuplicateExtension(_)
            | DecodeErrorKind::DuplicateEntry(_)
            | DecodeErrorKind::IllegalValue(_) => Some(AlertDescription::ILLEGAL_PARAMETER),
            DecodeErrorKind::MissingContentType => Some(AlertDescription::UNEXPECTED_MESSAGE),
            DecodeErrorKind::UnknownRecordType(_) | DecodeErrorKind::UnexpectedConnectionId => None,
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            DecodeErrorKind::Truncated => write!(f, "input truncated")?,
            DecodeErrorKind::TrailingBytes => write!(f, "trailing bytes")?,
            DecodeErrorKind::LengthOutOfRange { len, lo, hi } => {
                write!(f, "length {len} outside {lo}..={hi}")?
            }
            DecodeErrorKind::LimitExceeded { limit, max } => {
                write!(f, "limit {limit} ({max}) exceeded")?
            }
            DecodeErrorKind::DuplicateExtension(t) => write!(f, "duplicate extension {t}")?,
            DecodeErrorKind::DuplicateEntry(k) => write!(f, "duplicate entry {k}")?,
            DecodeErrorKind::IllegalValue(field) => write!(f, "illegal value in {field}")?,
            DecodeErrorKind::UnknownRecordType(b) => write!(f, "unknown record type {b}")?,
            DecodeErrorKind::UnexpectedConnectionId => write!(f, "unexpected connection ID")?,
            DecodeErrorKind::MissingContentType => {
                write!(f, "inner plaintext has no content type")?
            }
        }
        write!(f, " at offset {}", self.offset)
    }
}

impl std::error::Error for DecodeError {}

/// A datagram could not be framed into records.
///
/// Kept apart from [`DecodeError`] because the response differs: an invalid
/// record is silently discarded, never answered with an alert (RFC 9147
/// §4.5.2, RFC 6347 §4.1.2.7). Over UDP a fatal alert for a malformed
/// record would let one spoofed datagram end a connection. The kind says
/// what was wrong (for logs and metrics), and [`RecordError::alert`] is
/// always `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordError {
    /// What was wrong.
    pub kind: DecodeErrorKind,
    /// Byte offset in the datagram.
    pub offset: usize,
}

impl RecordError {
    /// Always `None`: invalid records are dropped silently.
    #[cfg(feature = "unstable-internals")]
    pub fn alert(&self) -> Option<AlertDescription> {
        None
    }
}

impl From<DecodeError> for RecordError {
    fn from(e: DecodeError) -> Self {
        Self {
            kind: e.kind,
            offset: e.offset,
        }
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid record: {}",
            DecodeError::new(self.kind, self.offset)
        )
    }
}

impl std::error::Error for RecordError {}

/// Why encoding failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncodeError {
    /// The output buffer is too small; at least `needed` bytes are required.
    BufferTooSmall {
        /// Bytes needed up to the point of failure.
        needed: usize,
    },
    /// A vector is shorter or longer than its bounds allow.
    LengthOutOfRange {
        /// Which field.
        field: &'static str,
        /// Its length.
        len: usize,
        /// The smallest length allowed.
        lo: usize,
        /// The largest length allowed.
        hi: usize,
    },
    /// A value does not fit its field or is forbidden by the specification.
    IllegalValue(&'static str),
    /// Two extensions of the same type in one block (RFC 8446 §4.2).
    DuplicateExtension(u16),
    /// Two entries with the same key where the specification forbids it:
    /// key shares for one group (RFC 8446 §4.2.8) or server names of one
    /// type (RFC 6066 §3).
    DuplicateEntry(u16),
    /// An extension whose form does not belong in the message being encoded
    /// (for example a ServerHello `key_share` in a HelloRetryRequest), or an
    /// `Unknown` extension whose type has a typed form in that message.
    WrongContext(u16),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BufferTooSmall { needed } => write!(f, "buffer too small: {needed} bytes needed"),
            Self::LengthOutOfRange { field, len, lo, hi } => {
                write!(f, "{field}: length {len} outside {lo}..={hi}")
            }
            Self::IllegalValue(field) => write!(f, "illegal value in {field}"),
            Self::DuplicateExtension(t) => write!(f, "duplicate extension {t}"),
            Self::DuplicateEntry(k) => write!(f, "duplicate entry {k}"),
            Self::WrongContext(t) => write!(f, "extension {t} does not belong in this message"),
        }
    }
}

impl std::error::Error for EncodeError {}
