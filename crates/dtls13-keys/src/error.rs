//! Errors of key derivation and the transcript hash.

use core::fmt;

use dtls13_codec::AlertDescription;
use dtls13_crypto::CryptoError;

/// Why a key derivation or a transcript operation failed.
///
/// Every variant except [`KeyError::BadFinished`] is a local failure: a
/// length outside what the specification allows, a suite whose parts do not
/// match, a call in the wrong order, or a provider error. None carries
/// secret material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// An `HkdfLabel` label that is empty or longer than 255 bytes with its
    /// prefix (`opaque label<7..255>`, RFC 8446 §7.1), or an empty or
    /// reserved DTLS 1.2 exporter label.
    InvalidLabel {
        /// The label length in bytes, without the prefix.
        len: usize,
    },
    /// An `HkdfLabel` context longer than 255 bytes (`opaque
    /// context<0..255>`, RFC 8446 §7.1), or a DTLS 1.2 exporter context
    /// longer than 65535 bytes (RFC 5705 §4).
    ContextTooLong {
        /// The context length in bytes.
        len: usize,
    },
    /// More output was requested than the function may produce:
    /// `255 * HashLen` for HKDF-Expand (RFC 5869 §2.3), and at most 65535
    /// bytes for every function of this crate (the `uint16 length` of
    /// `HkdfLabel`, RFC 8446 §7.1).
    OutputTooLong {
        /// The largest output allowed.
        max: usize,
        /// The length requested.
        requested: usize,
    },
    /// An input has the wrong length: a hash that is not the suite's hash
    /// length, a secret of the wrong size, a handshake message too long for
    /// its 24-bit length field.
    InvalidLength {
        /// Which input.
        what: &'static str,
        /// Its length in bytes.
        len: usize,
    },
    /// The cipher suite's parts do not match its code point (for example a
    /// SHA-384 HKDF in a SHA-256 suite), or the code point is not one this
    /// project supports.
    InvalidSuite,
    /// The operation is not allowed in the current state: a transcript
    /// operation out of order, a KeyUpdate of a handshake traffic secret,
    /// a Finished key from an application traffic secret.
    WrongState(&'static str),
    /// The epoch would pass `2^64 - 1`; epochs must not wrap (RFC 9147
    /// §4.2.1, §6.1). The connection must be closed instead.
    EpochExhausted,
    /// A received Finished `verify_data` did not match (RFC 8446 §4.4.4,
    /// RFC 5246 §7.4.9). The only variant that depends on peer input.
    BadFinished,
    /// The crypto provider failed.
    Crypto(CryptoError),
}

impl KeyError {
    /// The alert to send if this error ends a handshake.
    ///
    /// A Finished value that does not verify is `decrypt_error` (RFC 8446
    /// §4.4.4, §6.2; RFC 5246 §7.4.9). Everything else is a local failure:
    /// `internal_error`.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::BadFinished => AlertDescription::DECRYPT_ERROR,
            _ => AlertDescription::INTERNAL_ERROR,
        }
    }
}

impl From<CryptoError> for KeyError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::OutputTooLong { max, requested } => Self::OutputTooLong { max, requested },
            e => Self::Crypto(e),
        }
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidLabel { len } => write!(f, "invalid label of {len} bytes"),
            Self::ContextTooLong { len } => write!(f, "context of {len} bytes is too long"),
            Self::OutputTooLong { max, requested } => {
                write!(
                    f,
                    "output of {requested} bytes requested, at most {max} allowed"
                )
            }
            Self::InvalidLength { what, len } => write!(f, "invalid length {len} for {what}"),
            Self::InvalidSuite => write!(f, "cipher suite parts do not match its code point"),
            Self::WrongState(what) => write!(f, "not allowed now: {what}"),
            Self::EpochExhausted => write!(f, "epoch exhausted"),
            Self::BadFinished => write!(f, "Finished verify_data does not match"),
            Self::Crypto(e) => write!(f, "crypto provider: {e}"),
        }
    }
}

impl std::error::Error for KeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}
