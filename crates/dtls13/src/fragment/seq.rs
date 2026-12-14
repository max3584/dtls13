//! The sender's `message_seq` counter (RFC 9147 §5.2).

use crate::fragment::error::FragmentError;

/// Hands out `message_seq` values for new outgoing messages: 0 first, then
/// one more for each new message (RFC 9147 §5.2: "The first message each
/// side transmits in each association always has message_seq = 0.
/// Whenever a new message is generated, the message_seq value is
/// incremented by one. When a message is retransmitted, the old
/// message_seq value is reused"). It never wraps (RFC 9147 erratum 8048,
/// reported: "Implementations MUST NOT allow message_seq to wrap, but
/// instead MUST establish a new association"); DTLS 1.3 does not reset it
/// after the handshake, so post-handshake messages continue the count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendSequence {
    /// The next value; `2^16` once all were used.
    next: u32,
}

impl SendSequence {
    /// A counter that starts at 0.
    #[cfg(any(test, feature = "unstable-internals"))]
    pub const fn new() -> Self {
        Self { next: 0 }
    }

    /// A counter that starts at `next`: a server that answered ClientHello
    /// 0 statelessly with a HelloRetryRequest (message_seq 0) sends its
    /// ServerHello as message 1.
    pub const fn starting_at(next: u16) -> Self {
        Self { next: next as u32 }
    }

    /// The value [`next`](Self::next) gives, without taking it.
    pub fn peek(&self) -> Option<u16> {
        u16::try_from(self.next).ok()
    }

    /// Takes the next value, or refuses once all 65,536 were used: the
    /// connection must end.
    #[allow(clippy::should_implement_trait)] // not an iterator: it fails, not ends
    pub fn next(&mut self) -> Result<u16, FragmentError> {
        let seq = self.peek().ok_or(FragmentError::SequenceExhausted)?;
        self.next = self.next.saturating_add(1);
        Ok(seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_and_never_wraps() {
        let mut s = SendSequence::new();
        assert_eq!(s.next(), Ok(0));
        assert_eq!(s.next(), Ok(1));
        let mut s = SendSequence::starting_at(u16::MAX - 1);
        assert_eq!(s.next(), Ok(u16::MAX - 1));
        assert_eq!(s.next(), Ok(u16::MAX));
        assert_eq!(s.peek(), None);
        assert_eq!(s.next(), Err(FragmentError::SequenceExhausted));
        assert_eq!(s.next(), Err(FragmentError::SequenceExhausted));
    }
}
