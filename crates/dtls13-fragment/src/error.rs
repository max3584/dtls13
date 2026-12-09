//! Errors of the fragment layer, sorted by what the caller must do.

use core::fmt;

use dtls13_codec::{AlertDescription, HandshakeType};

/// What the caller does with a [`FragmentError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Disposition {
    /// The received fragment was dropped and nothing changed. The
    /// connection goes on; the record that carried it must not be
    /// acknowledged (RFC 9147 §7: "Implementations MUST NOT acknowledge
    /// records containing handshake messages or fragments which have not
    /// been processed or buffered").
    Drop,
    /// The peer broke a rule: end the connection, sending
    /// [`FragmentError::alert`] if there is one.
    Fatal,
    /// A local call was refused (a configuration or usage mistake, or a
    /// buffer too small). Nothing the peer sees changed.
    Refused,
}

/// Why an unprotected fragment was refused
/// ([`FragmentError::UnprotectedRejected`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnprotectedReject {
    /// Its message is longer than the limit for its type.
    TooLarge,
    /// It reaches past the end of its message.
    OutOfRange,
    /// It disagrees with the bytes, length or type received before for
    /// its message.
    Inconsistent,
    /// Its message already has bytes from protected records.
    ProtectedMessage,
    /// Unprotected fragments are no longer accepted
    /// ([`Reassembler::refuse_unprotected`](crate::Reassembler::refuse_unprotected)).
    Refused,
}

/// An error of the fragment layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FragmentError {
    /// A message is longer than the limit for its type
    /// ([`ReassemblyLimits::max_message_len`](crate::ReassemblyLimits::max_message_len)),
    /// or (when sending) longer than a `uint24` length can say. Fatal
    /// when received: the message can never be accepted. Maps to
    /// illegal_parameter, as OpenSSL does for an excessive message size.
    MessageTooLarge {
        /// The message type.
        msg_type: HandshakeType,
        /// The `length` of the message.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// Two fragments of one message disagree on its `length` (RFC 9147
    /// §5.5: "The length field in all messages is the same as the length
    /// field of the original message"). Fatal, illegal_parameter.
    InconsistentLength {
        /// The `message_seq` of the message.
        message_seq: u16,
    },
    /// Two fragments of one message disagree on its `msg_type`. Fatal,
    /// illegal_parameter.
    InconsistentType {
        /// The `message_seq` of the message.
        message_seq: u16,
    },
    /// An overlapping fragment changes bytes already received (RFC 9147
    /// §5.5: "Senders MUST NOT change handshake message bytes upon
    /// retransmission. Receivers MAY check that retransmitted bytes are
    /// identical and SHOULD abort the handshake with an
    /// "illegal_parameter" alert if the value of a byte changes"). Fatal.
    ConflictingBytes {
        /// The `message_seq` of the message.
        message_seq: u16,
        /// The offset of the first changed byte in the message.
        offset: usize,
    },
    /// A fragment reaches past the end of its message
    /// (`fragment_offset + fragment_length > length`). The codec never
    /// decodes such a fragment; this catches a hand-built one. Fatal,
    /// decode_error.
    FragmentOutOfRange {
        /// The `message_seq` of the message.
        message_seq: u16,
    },
    /// An unprotected fragment (see
    /// [`Protection`](crate::Protection)) was refused where a protected
    /// one would have been a fatal error, or because its message already
    /// has protected bytes. Dropped: anyone on the path can forge an
    /// unprotected record, so it must not end the connection (RFC 6347
    /// §4.1.2.7, RFC 9147 §4.5.2).
    UnprotectedRejected {
        /// The fragment's `message_seq`.
        message_seq: u16,
        /// Why.
        reason: UnprotectedReject,
        /// The message's buffered (unprotected) bytes were discarded too,
        /// because the two disagreed and either may be the forgery.
        slot_discarded: bool,
    },
    /// Buffering the fragment would pass a memory limit
    /// ([`ReassemblyLimits::max_buffered_bytes`](crate::ReassemblyLimits::max_buffered_bytes)
    /// or [`ReassemblyLimits::max_ahead_bytes`](crate::ReassemblyLimits::max_ahead_bytes)).
    /// The fragment was dropped ([`Disposition::Drop`]); the peer sends
    /// it again, and the handshake layer's deadline ends a handshake that
    /// never fits.
    BufferLimit {
        /// The bytes the fragment's message would need.
        needed: usize,
        /// The bytes left under the limit that applies.
        available: usize,
    },
    /// The fragment would leave its message in more than
    /// [`MAX_RANGES_PER_MESSAGE`](crate::MAX_RANGES_PER_MESSAGE) disjoint
    /// pieces. Dropped: honest senders send contiguous ranges, and the
    /// fragment comes again once the holes before it are filled.
    TooFragmented {
        /// The `message_seq` of the message.
        message_seq: u16,
    },
    /// The fragment's `message_seq` is more than
    /// [`ReassemblyLimits::max_messages_ahead`](crate::ReassemblyLimits::max_messages_ahead)
    /// past the next expected one. Dropped (RFC 9147 §5.2: "the
    /// implementation SHOULD queue the message but MAY discard it").
    TooFarAhead {
        /// The fragment's `message_seq`.
        message_seq: u16,
        /// The next expected `message_seq`.
        next: u32,
    },
    /// An ACK names a record of a higher epoch than the record that
    /// carried the ACK. RFC 9147 §7: "ACK records MUST be sent with an
    /// epoch which is equal to or higher than the record which is being
    /// acknowledged"; erratum 8108 (reported) asks the receiver to
    /// "terminate the connection with an "illegal_parameter" alert".
    /// Fatal; the ACK changed nothing.
    AckEpochTooHigh {
        /// The epoch of the record that carried the ACK.
        ack_epoch: u64,
        /// The epoch it names.
        acked_epoch: u64,
    },
    /// All 65,536 `message_seq` values were used. RFC 9147 erratum 8048
    /// (reported): "Implementations MUST NOT allow message_seq to wrap,
    /// but instead MUST establish a new association". Refused: the
    /// connection must end.
    SequenceExhausted,
    /// The flight is full
    /// ([`FlightConfig::max_messages`](crate::FlightConfig::max_messages)
    /// or [`FlightConfig::max_bytes`](crate::FlightConfig::max_bytes)).
    FlightFull,
    /// The output buffer cannot hold even the smallest record payload
    /// (a 12-byte handshake header and one byte, or a whole empty
    /// message, or an ACK's 2-byte length).
    BufferTooSmall {
        /// The smallest size that would do.
        needed: usize,
    },
    /// A configuration value is out of range; the text says which.
    InvalidConfig(&'static str),
}

impl FragmentError {
    /// What the caller must do.
    pub fn disposition(&self) -> Disposition {
        match self {
            Self::MessageTooLarge { .. }
            | Self::InconsistentLength { .. }
            | Self::InconsistentType { .. }
            | Self::ConflictingBytes { .. }
            | Self::FragmentOutOfRange { .. }
            | Self::AckEpochTooHigh { .. } => Disposition::Fatal,
            Self::BufferLimit { .. }
            | Self::TooFragmented { .. }
            | Self::TooFarAhead { .. }
            | Self::UnprotectedRejected { .. } => Disposition::Drop,
            Self::SequenceExhausted
            | Self::FlightFull
            | Self::BufferTooSmall { .. }
            | Self::InvalidConfig(_) => Disposition::Refused,
        }
    }

    /// True for [`Disposition::Drop`].
    pub fn is_drop(&self) -> bool {
        self.disposition() == Disposition::Drop
    }

    /// True for [`Disposition::Fatal`].
    pub fn is_fatal(&self) -> bool {
        self.disposition() == Disposition::Fatal
    }

    /// The alert to send for a fatal error caused by the peer, if any.
    /// `MessageTooLarge` has one even when it comes from a local call;
    /// only send it for a received message.
    pub fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::MessageTooLarge { .. }
            | Self::InconsistentLength { .. }
            | Self::InconsistentType { .. }
            | Self::ConflictingBytes { .. }
            | Self::AckEpochTooHigh { .. } => Some(AlertDescription::ILLEGAL_PARAMETER),
            Self::FragmentOutOfRange { .. } => Some(AlertDescription::DECODE_ERROR),
            Self::BufferLimit { .. }
            | Self::TooFragmented { .. }
            | Self::TooFarAhead { .. }
            | Self::UnprotectedRejected { .. }
            | Self::SequenceExhausted
            | Self::FlightFull
            | Self::BufferTooSmall { .. }
            | Self::InvalidConfig(_) => None,
        }
    }
}

impl fmt::Display for FragmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MessageTooLarge { msg_type, len, max } => write!(
                f,
                "handshake message of type {} is {len} bytes, over the limit of {max}",
                msg_type.0
            ),
            Self::InconsistentLength { message_seq } => write!(
                f,
                "fragments of handshake message {message_seq} disagree on its length"
            ),
            Self::InconsistentType { message_seq } => write!(
                f,
                "fragments of handshake message {message_seq} disagree on its type"
            ),
            Self::ConflictingBytes {
                message_seq,
                offset,
            } => write!(
                f,
                "a fragment of handshake message {message_seq} changes byte {offset}"
            ),
            Self::FragmentOutOfRange { message_seq } => write!(
                f,
                "a fragment of handshake message {message_seq} reaches past its end"
            ),
            Self::UnprotectedRejected {
                message_seq,
                reason,
                slot_discarded,
            } => write!(
                f,
                "unprotected fragment of handshake message {message_seq} refused ({reason:?}{})",
                if *slot_discarded {
                    ", message discarded"
                } else {
                    ""
                }
            ),
            Self::BufferLimit { needed, available } => write!(
                f,
                "reassembly buffer limit: {needed} bytes needed, {available} available"
            ),
            Self::TooFragmented { message_seq } => write!(
                f,
                "handshake message {message_seq} would have too many holes"
            ),
            Self::TooFarAhead { message_seq, next } => write!(
                f,
                "handshake message {message_seq} is too far ahead of {next}"
            ),
            Self::AckEpochTooHigh {
                ack_epoch,
                acked_epoch,
            } => write!(
                f,
                "an ACK in epoch {ack_epoch} names a record of epoch {acked_epoch}"
            ),
            Self::SequenceExhausted => write!(f, "message_seq exhausted"),
            Self::FlightFull => write!(f, "flight full"),
            Self::BufferTooSmall { needed } => {
                write!(f, "buffer too small: at least {needed} bytes needed")
            }
            Self::InvalidConfig(what) => write!(f, "invalid configuration: {what}"),
        }
    }
}

impl std::error::Error for FragmentError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fatal_error_has_an_alert_and_no_other_does() {
        let all = [
            FragmentError::MessageTooLarge {
                msg_type: HandshakeType::CERTIFICATE,
                len: 2,
                max: 1,
            },
            FragmentError::InconsistentLength { message_seq: 1 },
            FragmentError::InconsistentType { message_seq: 1 },
            FragmentError::ConflictingBytes {
                message_seq: 1,
                offset: 3,
            },
            FragmentError::FragmentOutOfRange { message_seq: 1 },
            FragmentError::BufferLimit {
                needed: 1,
                available: 0,
            },
            FragmentError::TooFragmented { message_seq: 1 },
            FragmentError::UnprotectedRejected {
                message_seq: 1,
                reason: UnprotectedReject::Inconsistent,
                slot_discarded: true,
            },
            FragmentError::TooFarAhead {
                message_seq: 9,
                next: 0,
            },
            FragmentError::AckEpochTooHigh {
                ack_epoch: 0,
                acked_epoch: 2,
            },
            FragmentError::SequenceExhausted,
            FragmentError::FlightFull,
            FragmentError::BufferTooSmall { needed: 13 },
            FragmentError::InvalidConfig("x"),
        ];
        for e in all {
            assert_eq!(e.is_fatal(), e.alert().is_some(), "{e}");
            assert!(!e.to_string().is_empty());
        }
    }
}
