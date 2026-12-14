//! Errors of the handshake crate, sorted by what the caller must do.

use core::fmt;

use crate::cert::CertError;
use crate::codec::AlertDescription;
use crate::crypto::CryptoError;
use crate::record::RecordError;

/// What the caller does with an [`Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Disposition {
    /// The connection is dead. The alert named by [`Error::alert`], if
    /// any, was queued: drain
    /// [`ServerConnection::poll_transmit`](crate::handshake::ServerConnection::poll_transmit)
    /// once more, then drop the connection.
    Fatal,
    /// A local call was refused and changed nothing the peer can see; the
    /// connection goes on (for example `send` before the handshake is
    /// complete, or with a buffer that is too small).
    Refused,
}

/// An error of the handshake crate.
///
/// Errors caused by the peer say which alert was sent ([`Error::alert`]).
/// A record that fails deprotection, a replay or a record of an unknown
/// epoch is **not** an error: it is dropped silently and counted
/// ([`Stats`](crate::handshake::Stats)), as RFC 9147 §4.5.2 asks. No error carries
/// secret material.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// The peer broke a rule of the protocol; we sent `alert`. `reason`
    /// says which rule, for logs only (it is never sent).
    PeerMisbehaved {
        /// The alert sent.
        alert: AlertDescription,
        /// What was wrong.
        reason: &'static str,
    },
    /// The peer and this server have nothing in common (versions, cipher
    /// suites, groups, signature schemes, certificates, application
    /// protocols); we sent `alert` (handshake_failure,
    /// no_application_protocol, ...).
    NoCommonParameters {
        /// The alert sent.
        alert: AlertDescription,
        /// What was missing.
        what: &'static str,
    },
    /// The peer sent a fatal alert (RFC 8446 §6.2): the connection ended.
    AlertReceived(AlertDescription),
    /// The handshake did not complete in time: the handshake deadline
    /// passed or the flight was retransmitted the configured number of
    /// times without an answer (docs/DESIGN.md §5.5). No alert is sent.
    HandshakeTimeout,
    /// A KeyUpdate of this server was retransmitted the configured number
    /// of times without an acknowledgement: the client is gone. No alert
    /// is sent.
    KeyUpdateTimeout,
    /// No authentic record came from the client for the configured idle
    /// timeout (`ServerConfigBuilder::with_idle_timeout`): the connection
    /// ended, with a close_notify.
    IdleTimeout,
    /// The client's certificate or CertificateVerify was refused; the
    /// alert is [`CertError::alert`].
    Certificate(CertError),
    /// The record layer ended the connection
    /// ([`RecordError::is_fatal`]); its alert, if any, was sent.
    Record(RecordError),
    /// The crypto provider failed locally (internal_error).
    Crypto(CryptoError),
    /// An internal invariant broke (internal_error); the text says which.
    /// Should never happen.
    Internal(&'static str),
    /// The connection is closed: no more data can be sent.
    Closed,
    /// The handshake is not complete yet.
    NotEstablished,
    /// `send`: the data does not fit in one record (the peer's
    /// record_size_limit, or 2^14 bytes, 2^14 - 1 in DTLS 1.3); `max`
    /// bytes do.
    PayloadTooLarge {
        /// The longest payload that fits.
        max: usize,
    },
    /// The output buffer is too small; at least `needed` bytes are needed.
    BufferTooSmall {
        /// Bytes needed.
        needed: usize,
    },
    /// The sending keys are used up (RFC 8446 §5.5) and the KeyUpdate that
    /// replaces them is not acknowledged yet: try again later.
    KeysExhausted,
    /// `key_update`: a KeyUpdate of this server is not acknowledged yet
    /// (RFC 9147 §8: "implementations MUST NOT ... send a new KeyUpdate
    /// until the previous KeyUpdate has been acknowledged").
    KeyUpdateInProgress,
    /// `key_update`: the next sending epoch would pass `2^48 - 1` (RFC
    /// 9147 §8: "sending implementations MUST NOT allow the epoch to
    /// exceed 2^48-1").
    EpochsExhausted,
    /// The configuration is not usable; the text says why.
    Config(&'static str),
    /// The call has no meaning in the negotiated protocol version (for
    /// example `key_update` on a DTLS 1.2 connection, which has no key
    /// update); the text says which.
    Unsupported(&'static str),
}

impl Error {
    /// What the caller must do.
    pub fn disposition(&self) -> Disposition {
        match self {
            Self::PeerMisbehaved { .. }
            | Self::NoCommonParameters { .. }
            | Self::AlertReceived(_)
            | Self::HandshakeTimeout
            | Self::KeyUpdateTimeout
            | Self::IdleTimeout
            | Self::Certificate(_)
            | Self::Record(_)
            | Self::Crypto(_)
            | Self::Internal(_) => Disposition::Fatal,
            Self::Closed
            | Self::NotEstablished
            | Self::PayloadTooLarge { .. }
            | Self::BufferTooSmall { .. }
            | Self::KeysExhausted
            | Self::KeyUpdateInProgress
            | Self::EpochsExhausted
            | Self::Config(_)
            | Self::Unsupported(_) => Disposition::Refused,
        }
    }

    /// Whether the connection is dead.
    pub fn is_fatal(&self) -> bool {
        self.disposition() == Disposition::Fatal
    }

    /// The alert this side sent (or would send) for the error: `None` for
    /// a received alert, a timeout, refused local calls, and record errors
    /// without an alert.
    pub fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::PeerMisbehaved { alert, .. } | Self::NoCommonParameters { alert, .. } => {
                Some(*alert)
            }
            Self::Certificate(e) => e.alert(),
            Self::Record(e) => e.alert(),
            Self::Crypto(_) | Self::Internal(_) => Some(AlertDescription::INTERNAL_ERROR),
            Self::AlertReceived(_)
            | Self::HandshakeTimeout
            | Self::KeyUpdateTimeout
            | Self::IdleTimeout
            | Self::Closed
            | Self::NotEstablished
            | Self::PayloadTooLarge { .. }
            | Self::BufferTooSmall { .. }
            | Self::KeysExhausted
            | Self::KeyUpdateInProgress
            | Self::EpochsExhausted
            | Self::Config(_)
            | Self::Unsupported(_) => None,
        }
    }

    pub(crate) fn peer(alert: AlertDescription, reason: &'static str) -> Self {
        Self::PeerMisbehaved { alert, reason }
    }

    pub(crate) fn unexpected(reason: &'static str) -> Self {
        Self::peer(AlertDescription::UNEXPECTED_MESSAGE, reason)
    }

    pub(crate) fn illegal(reason: &'static str) -> Self {
        Self::peer(AlertDescription::ILLEGAL_PARAMETER, reason)
    }
}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerMisbehaved { alert, reason } => {
                write!(f, "peer misbehaved ({reason}); sent {}", alert_name(*alert))
            }
            Self::NoCommonParameters { alert, what } => {
                write!(f, "no common {what}; sent {}", alert_name(*alert))
            }
            Self::AlertReceived(a) => write!(f, "received fatal alert {}", alert_name(*a)),
            Self::HandshakeTimeout => write!(f, "handshake timed out"),
            Self::KeyUpdateTimeout => write!(f, "KeyUpdate never acknowledged"),
            Self::IdleTimeout => write!(f, "no traffic from the client for the idle timeout"),
            Self::Certificate(e) => write!(f, "client certificate: {e}"),
            Self::Record(e) => write!(f, "record layer: {e}"),
            Self::Crypto(e) => write!(f, "crypto provider: {e}"),
            Self::Internal(what) => write!(f, "internal error: {what}"),
            Self::Closed => write!(f, "connection closed"),
            Self::NotEstablished => write!(f, "handshake not complete"),
            Self::PayloadTooLarge { max } => {
                write!(f, "payload too large for one record (at most {max} bytes)")
            }
            Self::BufferTooSmall { needed } => {
                write!(f, "buffer too small ({needed} bytes needed)")
            }
            Self::KeysExhausted => write!(f, "sending keys used up; key update pending"),
            Self::KeyUpdateInProgress => write!(f, "a KeyUpdate is not acknowledged yet"),
            Self::EpochsExhausted => write!(f, "no sending epoch left"),
            Self::Config(what) => write!(f, "invalid configuration: {what}"),
            Self::Unsupported(what) => write!(f, "not in this protocol version: {what}"),
        }
    }
}

fn alert_name(a: AlertDescription) -> String {
    match a.name() {
        Some(n) => n.to_string(),
        None => format!("alert {}", a.0),
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispositions_and_alerts() {
        let fatal = [
            Error::illegal("x"),
            Error::NoCommonParameters {
                alert: AlertDescription::HANDSHAKE_FAILURE,
                what: "x",
            },
            Error::AlertReceived(AlertDescription::DECODE_ERROR),
            Error::HandshakeTimeout,
            Error::KeyUpdateTimeout,
            Error::IdleTimeout,
            Error::Certificate(CertError::BadSignature),
            Error::Record(RecordError::EpochExhausted),
            Error::Crypto(CryptoError::Unspecified),
            Error::Internal("x"),
        ];
        for e in &fatal {
            assert!(e.is_fatal(), "{e}");
        }
        let refused = [
            Error::Closed,
            Error::NotEstablished,
            Error::PayloadTooLarge { max: 1 },
            Error::BufferTooSmall { needed: 1 },
            Error::KeysExhausted,
            Error::KeyUpdateInProgress,
            Error::EpochsExhausted,
            Error::Config("x"),
            Error::Unsupported("x"),
        ];
        for e in &refused {
            assert_eq!(e.disposition(), Disposition::Refused, "{e}");
            assert_eq!(e.alert(), None);
        }
        assert_eq!(
            Error::illegal("x").alert(),
            Some(AlertDescription::ILLEGAL_PARAMETER)
        );
        assert_eq!(
            Error::unexpected("x").alert(),
            Some(AlertDescription::UNEXPECTED_MESSAGE)
        );
        assert_eq!(
            Error::Internal("x").alert(),
            Some(AlertDescription::INTERNAL_ERROR)
        );
        assert_eq!(
            Error::Certificate(CertError::BadSignature).alert(),
            Some(AlertDescription::DECRYPT_ERROR)
        );
        // a received alert is not answered, a timeout sends nothing
        assert_eq!(
            Error::AlertReceived(AlertDescription::DECODE_ERROR).alert(),
            None
        );
        assert_eq!(Error::HandshakeTimeout.alert(), None);
        assert!(!Error::illegal("x").to_string().is_empty());
        assert!(
            Error::AlertReceived(AlertDescription(200))
                .to_string()
                .contains("200")
        );
    }
}
