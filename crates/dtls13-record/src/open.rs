//! Walking the records of a datagram, and what an opened record is.

use core::ops::Range;

use dtls13_codec::{ContentType, ProtocolVersion, RawRecord, Reader, UnifiedHeader};

use crate::error::{Discard, RecordError};

/// A position in a datagram, for opening its records one at a time
/// (RFC 9147 §4.3: "Multiple DTLS records MAY be placed in a single
/// datagram").
///
/// Opening one record at a time lets the caller act between records, for
/// example install the keys a handshake message in the first record gives
/// before the next record of the same datagram is opened (a DTLS 1.2
/// client often sends ClientKeyExchange, ChangeCipherSpec and an encrypted
/// Finished in one datagram).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DatagramCursor {
    at: usize,
    done: bool,
}

impl DatagramCursor {
    /// The start of a datagram.
    pub fn new() -> Self {
        Self::default()
    }

    /// The offset of the next record.
    pub fn offset(&self) -> usize {
        self.at
    }

    /// Whether the rest of the datagram was dropped because it could not
    /// be framed.
    pub fn is_stopped(&self) -> bool {
        self.done
    }
}

/// A record that was opened: authentic, new, and with a content type.
///
/// The plaintext is deprotected in place: it is
/// `datagram[plaintext.clone()]` of the datagram passed to `open_next`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Opened {
    /// The epoch: 0 for an unprotected record.
    pub epoch: u64,
    /// The full sequence number.
    pub seq: u64,
    /// The content type (for DTLS 1.3 protected records, the real one from
    /// the DTLSInnerPlaintext).
    pub content_type: ContentType,
    /// Where the content is in the datagram.
    pub plaintext: Range<usize>,
    /// Bytes of zero padding after the DTLS 1.3 content type (RFC 8446
    /// §5.4); 0 otherwise.
    pub padding: usize,
    /// Where the whole record is in the datagram.
    pub record: Range<usize>,
}

/// The parts of a framed record the layers need, copied out so that the
/// datagram can be borrowed mutably again.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Frame {
    Plaintext {
        content_type: ContentType,
        version: ProtocolVersion,
        epoch: u16,
        seq: u64,
        header_len: usize,
    },
    Unified {
        header: UnifiedHeader<'static>,
        header_len: usize,
    },
}

/// Frames the next record at `cursor` (connection IDs are not supported, so
/// a record with one does not frame). Returns the frame and the record's
/// range, and moves the cursor past it.
pub(crate) fn next_frame(
    datagram: &[u8],
    cursor: &mut DatagramCursor,
) -> Option<Result<(Frame, Range<usize>), RecordError>> {
    if cursor.done {
        return None;
    }
    let rest = datagram.get(cursor.at..)?;
    if rest.is_empty() {
        return None;
    }
    let mut r = Reader::new(rest);
    let raw = match RawRecord::decode(&mut r, 0) {
        Ok(raw) => raw,
        Err(e) => {
            cursor.done = true;
            return Some(Err(Discard::Framing(e.kind).into()));
        }
    };
    let start = cursor.at;
    let len = r.offset();
    let Some(end) = start.checked_add(len) else {
        cursor.done = true;
        return Some(Err(Discard::Framing(
            dtls13_codec::DecodeErrorKind::Truncated,
        )
        .into()));
    };
    cursor.at = end;
    let frame = match raw {
        RawRecord::Plaintext(p) => Frame::Plaintext {
            content_type: p.content_type,
            version: p.version,
            epoch: p.epoch,
            seq: p.sequence_number,
            header_len: len.saturating_sub(p.fragment.len()),
        },
        RawRecord::Unified(u) => Frame::Unified {
            header: UnifiedHeader {
                cid: None,
                sequence: u.header.sequence,
                sequence_16bit: u.header.sequence_16bit,
                length_present: u.header.length_present,
                epoch_low: u.header.epoch_low,
            },
            header_len: u.header.len(),
        },
        // a connection ID record never frames with a CID length of 0, and
        // future layouts are not ours
        _ => return Some(Err(Discard::UnexpectedFormat.into())),
    };
    Some(Ok((frame, start..end)))
}
