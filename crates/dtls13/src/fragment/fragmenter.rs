//! Splitting handshake messages into fragments (RFC 9147 §5.5, RFC 6347
//! §4.2.3).

#[cfg(any(test, feature = "unstable-internals"))]
use core::ops::Range;

use crate::codec::{HandshakeFragment, HandshakeType};

use crate::fragment::error::FragmentError;
use crate::fragment::reassembly::MAX_HANDSHAKE_LEN;

/// The DTLSHandshake header length (RFC 9147 §5.2).
pub const HANDSHAKE_HEADER_LEN: usize = HandshakeFragment::HEADER_LEN;

/// Splits handshake messages into fragments of at most
/// [`max_len`](Self::max_len) encoded bytes each, header included (RFC
/// 9147 §5.5: "the sender divides the message into a series of N
/// contiguous data ranges. The ranges MUST NOT overlap"). Pure: the same
/// input always gives the same fragments.
///
/// ```
/// use dtls13::codec::{Encode, HandshakeType};
/// use dtls13::fragment::Fragmenter;
///
/// let body = [0x42u8; 3000];
/// let fragmenter = Fragmenter::new(1200)?;
/// let mut covered = 0;
/// for f in fragmenter.fragments(HandshakeType::CERTIFICATE, 2, &body)? {
///     assert!(f.encoded_len()? <= 1200);
///     assert_eq!(f.fragment_offset as usize, covered);
///     covered += f.fragment.len();
/// }
/// assert_eq!(covered, body.len());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg(any(test, feature = "unstable-internals"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragmenter {
    max_len: usize,
}

#[cfg(any(test, feature = "unstable-internals"))]
impl Fragmenter {
    /// The smallest `max_len`: a header and one byte.
    pub const MIN_LEN: usize = HANDSHAKE_HEADER_LEN + 1;

    /// A fragmenter for fragments of at most `max_len` encoded bytes (the
    /// room for handshake data in one record). Refuses less than
    /// [`MIN_LEN`](Self::MIN_LEN).
    pub fn new(max_len: usize) -> Result<Self, FragmentError> {
        if max_len < Self::MIN_LEN {
            return Err(FragmentError::BufferTooSmall {
                needed: Self::MIN_LEN,
            });
        }
        Ok(Self { max_len })
    }

    /// The largest encoded fragment, header included.
    #[cfg(feature = "unstable-internals")]
    pub fn max_len(&self) -> usize {
        self.max_len
    }

    /// The fragments of a whole message, in order. An empty message gives
    /// one empty fragment.
    pub fn fragments<'m>(
        &self,
        msg_type: HandshakeType,
        message_seq: u16,
        body: &'m [u8],
    ) -> Result<Fragments<'m>, FragmentError> {
        self.fragments_in(msg_type, message_seq, body, 0..body.len())
    }

    /// The fragments covering `range` of a message, in order: for
    /// retransmitting the parts that were not acknowledged (RFC 9147
    /// §7.2). An empty range gives nothing, except `0..0` of an empty
    /// message, which gives its one fragment.
    pub fn fragments_in<'m>(
        &self,
        msg_type: HandshakeType,
        message_seq: u16,
        body: &'m [u8],
        range: Range<usize>,
    ) -> Result<Fragments<'m>, FragmentError> {
        let length = message_length(msg_type, body)?;
        if range.start > range.end || range.end > body.len() {
            return Err(FragmentError::FragmentOutOfRange { message_seq });
        }
        Ok(Fragments {
            msg_type,
            message_seq,
            length,
            body,
            pos: range.start,
            end: range.end,
            chunk: self.max_len.saturating_sub(HANDSHAKE_HEADER_LEN),
            empty_pending: body.is_empty(),
        })
    }
}

/// The `length` field of a message, refusing bodies above `2^24 - 1`.
pub(crate) fn message_length(msg_type: HandshakeType, body: &[u8]) -> Result<u32, FragmentError> {
    if body.len() > MAX_HANDSHAKE_LEN {
        return Err(FragmentError::MessageTooLarge {
            msg_type,
            len: body.len(),
            max: MAX_HANDSHAKE_LEN,
        });
    }
    u32::try_from(body.len()).map_err(|_| FragmentError::MessageTooLarge {
        msg_type,
        len: body.len(),
        max: MAX_HANDSHAKE_LEN,
    })
}

/// The fragments of one message, from [`Fragmenter`].
#[cfg(any(test, feature = "unstable-internals"))]
#[derive(Clone, Debug)]
pub struct Fragments<'m> {
    msg_type: HandshakeType,
    message_seq: u16,
    length: u32,
    body: &'m [u8],
    pos: usize,
    end: usize,
    chunk: usize,
    empty_pending: bool,
}

#[cfg(any(test, feature = "unstable-internals"))]
impl<'m> Iterator for Fragments<'m> {
    type Item = HandshakeFragment<'m>;

    fn next(&mut self) -> Option<HandshakeFragment<'m>> {
        if self.empty_pending {
            self.empty_pending = false;
            return Some(HandshakeFragment::unfragmented(
                self.msg_type,
                self.message_seq,
                &[],
            ));
        }
        if self.pos >= self.end {
            return None;
        }
        let stop = self.pos.saturating_add(self.chunk).min(self.end);
        let fragment = self.body.get(self.pos..stop)?;
        let offset = u32::try_from(self.pos).ok()?;
        self.pos = stop;
        Some(HandshakeFragment {
            msg_type: self.msg_type,
            length: self.length,
            message_seq: self.message_seq,
            fragment_offset: offset,
            fragment,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = if self.empty_pending {
            1
        } else {
            self.end
                .saturating_sub(self.pos)
                .div_ceil(self.chunk.max(1))
        };
        (n, Some(n))
    }
}

#[cfg(any(test, feature = "unstable-internals"))]
impl ExactSizeIterator for Fragments<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Encode;

    #[test]
    fn exact_fit_and_one_more() {
        let f = Fragmenter::new(12 + 10).unwrap();
        let body = [1u8; 20];
        let v: Vec<_> = f
            .fragments(HandshakeType::FINISHED, 0, &body)
            .unwrap()
            .collect();
        assert_eq!(v.len(), 2);
        let body = [1u8; 21];
        let it = f.fragments(HandshakeType::FINISHED, 0, &body).unwrap();
        assert_eq!(it.len(), 3);
        let v: Vec<_> = it.collect();
        assert_eq!(v[2].fragment_offset, 20);
        assert_eq!(v[2].fragment.len(), 1);
        for x in &v {
            assert!(x.encoded_len().unwrap() <= 22);
            assert_eq!(x.length, 21);
        }
    }

    #[test]
    fn empty_message_and_ranges() {
        let f = Fragmenter::new(13).unwrap();
        let v: Vec<_> = f
            .fragments(HandshakeType::SERVER_HELLO_DONE, 4, &[])
            .unwrap()
            .collect();
        assert_eq!(
            v,
            [HandshakeFragment::unfragmented(
                HandshakeType::SERVER_HELLO_DONE,
                4,
                &[]
            )]
        );
        let body = [9u8; 10];
        assert_eq!(
            f.fragments_in(HandshakeType::FINISHED, 0, &body, 3..3)
                .unwrap()
                .count(),
            0
        );
        let v: Vec<_> = f
            .fragments_in(HandshakeType::FINISHED, 0, &body, 3..5)
            .unwrap()
            .collect();
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].fragment_offset, 4);
        assert!(
            f.fragments_in(HandshakeType::FINISHED, 0, &body, 3..11)
                .is_err()
        );
        #[allow(clippy::reversed_empty_ranges)]
        let r = 5..3;
        assert!(
            f.fragments_in(HandshakeType::FINISHED, 0, &body, r)
                .is_err()
        );
    }

    #[test]
    fn too_small() {
        assert_eq!(
            Fragmenter::new(12),
            Err(FragmentError::BufferTooSmall { needed: 13 })
        );
    }
}
