//! Errors of key derivation and the transcript hash.

use core::fmt;

#[cfg(feature = "unstable-internals")]
use crate::codec::AlertDescription;
use crate::crypto::CryptoError;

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
    /// prefix (`opaque label<7..255>`, RFC 8446 §7.1), or an empty DTLS 1.2
    /// exporter label.
    InvalidLabel {
        /// The label length in bytes, without the prefix.
        len: usize,
    },
    /// A DTLS 1.2 exporter label equal to a PRF label of the protocol
    /// ("client finished", "server finished", "master secret", "key
    /// expansion", "extended master secret"), which RFC 5705 §4 warns would
    /// collide.
    ReservedLabel,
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
    /// An input has the wrong length.
    InvalidLength {
        /// Which input.
        what: Input,
        /// Its length in bytes.
        len: usize,
    },
    /// The cipher suite's parts do not match its code point (for example a
    /// SHA-384 HKDF in a SHA-256 suite), or the code point is not one this
    /// project supports.
    InvalidSuite,
    /// The call is not allowed in the current state; the [`Misuse`] says
    /// which rule it broke.
    WrongState(Misuse),
    /// The epoch would pass `2^64 - 1`; epochs must not wrap (RFC 9147
    /// §4.2.1, §6.1). The connection must be closed instead.
    EpochExhausted,
    /// A received Finished `verify_data` did not match (RFC 8446 §4.4.4,
    /// RFC 5246 §7.4.9). The only variant that depends on peer input.
    BadFinished,
    /// The crypto provider failed.
    Crypto(CryptoError),
}

/// The input of a [`KeyError::InvalidLength`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Input {
    /// A transcript hash that is not the suite's hash length (a hash of
    /// another function).
    TranscriptHash,
    /// The HKDF pseudorandom key, shorter than the hash length (RFC 5869
    /// §2.3).
    Prk,
    /// A derived secret of zero bytes or more than
    /// [`MAX_HASH_LEN`](crate::crypto::MAX_HASH_LEN).
    DerivedSecret,
    /// A traffic, exporter or DTLS 1.2 master secret of the wrong size
    /// (only secrets built from their bytes can have one).
    #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
    Secret,
    /// A hash of ClientHello1 that is not the suite's hash length.
    ClientHello1Hash,
    /// A handshake message whose 4-byte header does not match its body, or
    /// whose body is longer than `2^24 - 1` bytes.
    HandshakeMessage,
    /// A ServerHello body too short to hold its `random`.
    ServerHello,
    /// Key material of a size the provider's algorithm does not have.
    KeyMaterial,
    /// An HMAC output shorter than its block (a broken provider).
    HmacOutput,
}

impl fmt::Display for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TranscriptHash => "transcript hash",
            Self::Prk => "HKDF PRK",
            Self::DerivedSecret => "derived secret",
            #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
            Self::Secret => "secret",
            Self::ClientHello1Hash => "ClientHello1 hash",
            Self::HandshakeMessage => "handshake message",
            Self::ServerHello => "ServerHello",
            Self::KeyMaterial => "key material",
            Self::HmacOutput => "HMAC output",
        })
    }
}

/// The rule a [`KeyError::WrongState`] call broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Misuse {
    /// The first message of a transcript must be a ClientHello.
    TranscriptStart,
    /// `message_hash` is synthetic: it is made by
    /// [`Transcript::add_hello_retry_request`](crate::keys::Transcript::add_hello_retry_request)
    /// or [`Transcript::after_hello_retry`](crate::keys::Transcript::after_hello_retry),
    /// never added as a message.
    MessageHash,
    /// A HelloRetryRequest must go through
    /// [`Transcript::add_hello_retry_request`](crate::keys::Transcript::add_hello_retry_request),
    /// which replaces ClientHello1 first (RFC 8446 §4.4.1).
    HelloRetryRequestViaAdd,
    /// The call needs a transcript that holds ClientHello1 alone (a
    /// HelloRetryRequest comes once, right after ClientHello1).
    NotAfterClientHello1,
    /// The message given as a HelloRetryRequest does not carry the
    /// HelloRetryRequest random (RFC 8446 §4.1.3).
    NotHelloRetryRequest,
    /// The ClientHello1 hash belongs to another cipher suite.
    SuiteMismatch,
    /// KeyUpdate of a handshake traffic secret (KeyUpdate comes after the
    /// handshake, RFC 8446 §4.6.3).
    KeyUpdateOfHandshakeSecret,
    /// Finished from an application traffic secret (post-handshake
    /// authentication is not supported).
    FinishedFromApplicationSecret,
    /// Traffic secrets start at epoch 2: epoch 0 has no keys and epoch 1 is
    /// early data, which is not supported (only secrets built from their
    /// bytes can have another epoch).
    #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
    EpochBeforeHandshake,
    /// The sealing keys of this secret (or this master secret) were already
    /// taken: a second sealing key would restart the sequence number check
    /// and could reuse a nonce.
    WriteKeysTaken,
    /// The DTLS 1.2 transcript does not contain HelloVerifyRequest,
    /// HelloRequest or `message_hash` (RFC 6347 §4.2.6, RFC 5246 §7.4.1.1).
    NotInTranscript12,
    /// A second ClientHello in a DTLS 1.2 transcript (it starts at
    /// ClientHello2 after a HelloVerifyRequest, and renegotiation is not
    /// supported).
    RepeatedClientHello,
    /// A `message_seq` that is not greater than the sender's previous one
    /// (RFC 6347 §4.2.2).
    SequenceNotIncreasing,
}

impl fmt::Display for Misuse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TranscriptStart => "the transcript must start with a ClientHello",
            Self::MessageHash => "message_hash cannot be added as a message",
            Self::HelloRetryRequestViaAdd => {
                "a HelloRetryRequest must be added with add_hello_retry_request"
            }
            Self::NotAfterClientHello1 => "the transcript must hold ClientHello1 alone",
            Self::NotHelloRetryRequest => "not a HelloRetryRequest",
            Self::SuiteMismatch => "the ClientHello1 hash is for another cipher suite",
            Self::KeyUpdateOfHandshakeSecret => "KeyUpdate of a handshake traffic secret",
            Self::FinishedFromApplicationSecret => "Finished from an application traffic secret",
            #[cfg(any(all(test, feature = "aws-lc-rs"), feature = "unstable-internals"))]
            Self::EpochBeforeHandshake => "traffic secrets start at epoch 2",
            Self::WriteKeysTaken => "the sealing keys were already taken",
            Self::NotInTranscript12 => "not part of the DTLS 1.2 transcript",
            Self::RepeatedClientHello => "a second ClientHello in the DTLS 1.2 transcript",
            Self::SequenceNotIncreasing => "message_seq not greater than the previous one",
        })
    }
}

impl KeyError {
    /// The alert to send if this error ends a handshake.
    ///
    /// A Finished value that does not verify is `decrypt_error` (RFC 8446
    /// §4.4.4, §6.2; RFC 5246 §7.4.9). Everything else is a local failure:
    /// `internal_error`.
    #[cfg(feature = "unstable-internals")]
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::BadFinished => AlertDescription::DECRYPT_ERROR,
            _ => AlertDescription::INTERNAL_ERROR,
        }
    }

    pub(crate) fn length(what: Input, len: usize) -> Self {
        Self::InvalidLength { what, len }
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

impl From<Misuse> for KeyError {
    fn from(m: Misuse) -> Self {
        Self::WrongState(m)
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidLabel { len } => write!(f, "invalid label of {len} bytes"),
            Self::ReservedLabel => write!(f, "exporter label reserved for the protocol"),
            Self::ContextTooLong { len } => write!(f, "context of {len} bytes is too long"),
            Self::OutputTooLong { max, requested } => {
                write!(
                    f,
                    "output of {requested} bytes requested, at most {max} allowed"
                )
            }
            Self::InvalidLength { what, len } => write!(f, "invalid length {len} for {what}"),
            Self::InvalidSuite => write!(f, "cipher suite parts do not match its code point"),
            Self::WrongState(m) => write!(f, "not allowed: {m}"),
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
