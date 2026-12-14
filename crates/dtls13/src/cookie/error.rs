//! Errors of the cookie crate, sorted by what the caller must do.

use core::fmt;

use crate::codec::AlertDescription;
use crate::crypto::CryptoError;

/// What the caller does with a [`CookieError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Disposition {
    /// The client's cookie is not valid. Nothing was allocated and nothing
    /// changed.
    ///
    /// - DTLS 1.3: end the handshake with an illegal_parameter alert
    ///   ([`CookieError::alert`]). RFC 9147 §5.1: "If a server receives a
    ///   ClientHello with an invalid cookie, it MUST terminate the
    ///   handshake with an "illegal_parameter" alert. This allows the
    ///   client to restart the connection from scratch without a cookie."
    /// - DTLS 1.2: treat the ClientHello as one without a cookie and send
    ///   a new HelloVerifyRequest, with no alert. RFC 6347 §4.2.1: "If a
    ///   server receives a ClientHello with an invalid cookie, it SHOULD
    ///   treat it the same as a ClientHello with no cookie."
    ///
    /// Either way, do not tell the client which check failed: the variant
    /// is for local metrics only.
    Invalid,
    /// A local call was refused (a configuration or usage mistake, a
    /// buffer too small, a provider failure). It says nothing about the
    /// client.
    Refused,
}

/// An error of the cookie crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CookieError {
    /// The cookie does not have the layout of a cookie of this crate (its
    /// length, a length field, a flag, trailing bytes). Invalid.
    Malformed,
    /// The cookie names a key this server does not hold (rotated out, or
    /// never ours). Invalid.
    UnknownKey,
    /// The cookie is older than its lifetime
    /// ([`CookieConfig::lifetime`](crate::cookie::CookieConfig::lifetime)).
    /// Invalid.
    Expired,
    /// The cookie was issued further in the future than the clock skew
    /// allows ([`CookieConfig::max_skew`](crate::cookie::CookieConfig::max_skew)).
    /// Invalid.
    FromFuture,
    /// The tag does not match: the cookie was changed, was made for
    /// another client address or another ClientHello, or was not made
    /// with this key. Invalid.
    BadTag,
    /// The output buffer is too small for the cookie.
    BufferTooSmall {
        /// The cookie's length.
        needed: usize,
    },
    /// An argument of a local call is out of range (a hash of the wrong
    /// length for its suite, a suite the provider does not have, an
    /// `extra` field that is too long, an address too long); the text
    /// says which.
    InvalidInput(&'static str),
    /// A configuration value is out of range; the text says which.
    InvalidConfig(&'static str),
    /// A call that does not fit the key set (rotating keys that follow a
    /// schedule, reusing the current key id); the text says which.
    Misuse(&'static str),
    /// The crypto provider failed (no HMAC-SHA256 or HKDF-SHA256, or the
    /// random number generator failed).
    Crypto(CryptoError),
}

impl CookieError {
    internal! {
        /// What the caller must do.
        pub fn disposition(&self) -> Disposition {
            match self {
                Self::Malformed
                | Self::UnknownKey
                | Self::Expired
                | Self::FromFuture
                | Self::BadTag => Disposition::Invalid,
                Self::BufferTooSmall { .. }
                | Self::InvalidInput(_)
                | Self::InvalidConfig(_)
                | Self::Misuse(_)
                | Self::Crypto(_) => Disposition::Refused,
            }
        }
    }

    /// True when the client's cookie is not valid (as opposed to a local
    /// error).
    pub fn is_invalid(&self) -> bool {
        self.disposition() == Disposition::Invalid
    }

    /// The alert a DTLS 1.3 server sends for an invalid cookie:
    /// illegal_parameter (RFC 9147 §5.1, MUST). `None` for local errors.
    ///
    /// A DTLS 1.2 server sends no alert for an invalid cookie; it answers
    /// with a new HelloVerifyRequest (RFC 6347 §4.2.1).
    pub fn alert(&self) -> Option<AlertDescription> {
        match self.disposition() {
            Disposition::Invalid => Some(AlertDescription::ILLEGAL_PARAMETER),
            Disposition::Refused => None,
        }
    }
}

impl From<CryptoError> for CookieError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for CookieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => write!(f, "malformed cookie"),
            Self::UnknownKey => write!(f, "cookie made with an unknown key"),
            Self::Expired => write!(f, "cookie expired"),
            Self::FromFuture => write!(f, "cookie issued in the future"),
            Self::BadTag => write!(f, "cookie tag does not match"),
            Self::BufferTooSmall { needed } => {
                write!(f, "buffer too small: the cookie needs {needed} bytes")
            }
            Self::InvalidInput(what) => write!(f, "invalid input: {what}"),
            Self::InvalidConfig(what) => write!(f, "invalid configuration: {what}"),
            Self::Misuse(what) => write!(f, "misuse: {what}"),
            Self::Crypto(e) => write!(f, "crypto provider: {e}"),
        }
    }
}

impl std::error::Error for CookieError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_cookies_have_illegal_parameter_and_local_errors_no_alert() {
        let all = [
            CookieError::Malformed,
            CookieError::UnknownKey,
            CookieError::Expired,
            CookieError::FromFuture,
            CookieError::BadTag,
            CookieError::BufferTooSmall { needed: 21 },
            CookieError::InvalidInput("x"),
            CookieError::InvalidConfig("x"),
            CookieError::Misuse("x"),
            CookieError::Crypto(CryptoError::RandomFailed),
        ];
        for e in all {
            assert_eq!(e.is_invalid(), e.alert().is_some(), "{e}");
            if e.is_invalid() {
                assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
            }
            assert!(!e.to_string().is_empty());
        }
        assert_eq!(
            CookieError::from(CryptoError::Unspecified),
            CookieError::Crypto(CryptoError::Unspecified)
        );
    }
}
