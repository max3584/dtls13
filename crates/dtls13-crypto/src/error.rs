//! Errors of the provider traits.

use core::fmt;

use dtls13_codec::AlertDescription;

/// Why a cryptographic operation failed.
///
/// No variant carries secret material. A failed AEAD open is always
/// [`CryptoError::OpenFailed`], whatever the cause (wrong key, nonce, AAD
/// or tag, or a ciphertext shorter than the tag), so that the error cannot
/// become an oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// An AEAD open failed. Deliberately not detailed.
    OpenFailed,
    /// A signature did not verify, or was malformed.
    BadSignature,
    /// The algorithm, signature scheme or group is not supported by this
    /// provider.
    UnsupportedAlgorithm,
    /// A key could not be used: a private key that does not parse, a public
    /// key that is not valid for the algorithm, or key material the
    /// primitive refuses.
    BadKey,
    /// An input has a length the operation does not accept. Lengths are
    /// public, so the error says which input and how long it was.
    InvalidLength {
        /// Which input.
        what: &'static str,
        /// Its length in bytes.
        len: usize,
    },
    /// The output buffer is too small; at least `needed` bytes are required.
    BufferTooSmall {
        /// Bytes needed.
        needed: usize,
    },
    /// More output was requested than the function can produce (HKDF-Expand
    /// is limited to 255 times the hash length, RFC 5869 §2.3).
    OutputTooLong {
        /// The largest output allowed.
        max: usize,
        /// The length requested.
        requested: usize,
    },
    /// The random number generator failed.
    RandomFailed,
    /// A record was to be sealed with a sequence number that is not greater
    /// than one already used with the key, which would reuse a nonce.
    SequenceReused,
    /// The provider failed for a reason it does not report.
    Unspecified,
}

impl CryptoError {
    /// The alert to send if this error ends a handshake.
    ///
    /// A signature that does not verify is `decrypt_error` (RFC 8446
    /// §4.4.3, §6.2). A failed AEAD open is `bad_record_mac` (RFC 8446
    /// §6.2), but in DTLS such records are dropped silently instead (RFC
    /// 9147 §4.5.2). Everything else is a local failure: `internal_error`.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::BadSignature => AlertDescription::DECRYPT_ERROR,
            Self::OpenFailed => AlertDescription::BAD_RECORD_MAC,
            _ => AlertDescription::INTERNAL_ERROR,
        }
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::OpenFailed => write!(f, "AEAD open failed"),
            Self::BadSignature => write!(f, "bad signature"),
            Self::UnsupportedAlgorithm => write!(f, "unsupported algorithm"),
            Self::BadKey => write!(f, "bad key"),
            Self::InvalidLength { what, len } => write!(f, "invalid length {len} for {what}"),
            Self::BufferTooSmall { needed } => {
                write!(f, "buffer too small: {needed} bytes needed")
            }
            Self::OutputTooLong { max, requested } => {
                write!(
                    f,
                    "output of {requested} bytes requested, at most {max} allowed"
                )
            }
            Self::RandomFailed => write!(f, "random number generator failed"),
            Self::SequenceReused => write!(f, "sequence number already used with this key"),
            Self::Unspecified => write!(f, "crypto provider failure"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Why a key exchange failed.
///
/// The variants follow the alerts that RFC 8446 §4.2.8 and §7.4 and RFC
/// 10024 §4 require; see [`KxError::alert`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KxError {
    /// The peer's `key_exchange` value (or a component of a hybrid share)
    /// has the wrong length for the group.
    BadShareLength {
        /// The length the group requires.
        expected: usize,
        /// The length received.
        len: usize,
    },
    /// The peer's public value is invalid: an elliptic-curve point that is
    /// not on the curve or not in the uncompressed form, an X25519 value
    /// that gives the all-zero shared secret (RFC 8446 §7.4.2), or an
    /// ML-KEM encapsulation key that fails the FIPS 203 §7.2 check.
    InvalidPublicKey,
    /// ML-KEM decapsulation failed for a reason other than the ciphertext
    /// length (RFC 10024 §4.2).
    DecapsulationFailed,
    /// The provider failed locally (random generation, an internal error).
    Crypto(CryptoError),
}

impl KxError {
    /// The alert to send.
    ///
    /// Invalid shares and public values are `illegal_parameter` (RFC 8446
    /// §4.2.8.1 and §7.4.2; RFC 10024 §4.2 and §4.3). A failed
    /// decapsulation is `internal_error` (RFC 10024 §4.2), as is any local
    /// failure.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::BadShareLength { .. } | Self::InvalidPublicKey => {
                AlertDescription::ILLEGAL_PARAMETER
            }
            Self::DecapsulationFailed | Self::Crypto(_) => AlertDescription::INTERNAL_ERROR,
        }
    }
}

impl From<CryptoError> for KxError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for KxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BadShareLength { expected, len } => {
                write!(f, "key share of {len} bytes, expected {expected}")
            }
            Self::InvalidPublicKey => write!(f, "invalid public key"),
            Self::DecapsulationFailed => write!(f, "ML-KEM decapsulation failed"),
            Self::Crypto(e) => write!(f, "key exchange failed: {e}"),
        }
    }
}

impl std::error::Error for KxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}
