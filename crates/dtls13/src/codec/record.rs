//! Record headers and the demultiplexing of a datagram into records.
//!
//! RFC 9147 §4 (DTLSPlaintext, DTLSCiphertext and the unified header,
//! Figures 2 to 4), §4.1 (demultiplexing), RFC 6347 §4.1 (the DTLS 1.2
//! record layer), RFC 9146 §4 (the DTLS 1.2 record with a connection ID) and
//! RFC 8446 §5.2 (the inner plaintext). The codec does not decrypt: protected
//! bodies are returned as opaque bytes, and the sequence number of a unified
//! header is returned as it is on the wire, still encrypted (RFC 9147
//! §4.2.3).

use crate::codec::codepoints::{ContentType, ProtocolVersion};
use crate::codec::error::{DecodeError, DecodeErrorKind, EncodeError, RecordError};
use crate::codec::wire::{Encode, LenPrefix, Reader, Writer};

/// How a record must be read, from its first byte (RFC 9147 §4.1, Figure 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordFormat {
    /// The DTLSPlaintext header layout: content type, version, epoch,
    /// 48-bit sequence number, length. Content types 20 to 24 and 26. In
    /// DTLS 1.3 only 21 (alert), 22 (handshake) and 26 (ack) are valid; in
    /// DTLS 1.2 every record has this layout, protected or not.
    Plaintext,
    /// The DTLS 1.2 ciphertext with a connection ID, content type 25
    /// (RFC 9146 §4).
    Tls12Cid,
    /// A DTLS 1.3 DTLSCiphertext with a unified header: the top three bits
    /// are `001` (first byte 32 to 63).
    Unified,
    /// Anything else. RFC 9147 §4.1: reject as if deprotection failed.
    Invalid,
}

impl RecordFormat {
    /// The format of a record that starts with `first_byte`.
    pub fn of(first_byte: u8) -> Self {
        match first_byte {
            20..=24 | 26 => Self::Plaintext,
            25 => Self::Tls12Cid,
            0x20..=0x3f => Self::Unified,
            _ => Self::Invalid,
        }
    }
}

/// A record in the DTLSPlaintext layout (RFC 9147 §4, RFC 6347 §4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaintextRecord<'a> {
    /// `type`.
    pub content_type: ContentType,
    /// `legacy_record_version` (DTLS 1.3, to be ignored) or `version`
    /// (DTLS 1.2).
    pub version: ProtocolVersion,
    /// `epoch`.
    pub epoch: u16,
    /// `sequence_number`, 48 bits.
    pub sequence_number: u64,
    /// `fragment`: plaintext, or in DTLS 1.2 with epoch > 0 the protected
    /// record.
    pub fragment: &'a [u8],
}

impl<'a> PlaintextRecord<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            content_type: ContentType(r.u8()?),
            version: ProtocolVersion(r.u16()?),
            epoch: r.u16()?,
            sequence_number: r.u48()?,
            fragment: r.opaque(LenPrefix::U16, 0, 0xffff)?,
        })
    }
}

impl Encode for PlaintextRecord<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if RecordFormat::of(self.content_type.0) != RecordFormat::Plaintext {
            return Err(EncodeError::IllegalValue("DTLSPlaintext.type"));
        }
        w.u8(self.content_type.0)?;
        w.u16(self.version.0)?;
        w.u16(self.epoch)?;
        w.u48(self.sequence_number)?;
        w.opaque(
            "DTLSPlaintext.fragment",
            LenPrefix::U16,
            0,
            0xffff,
            self.fragment,
        )
    }
}

/// A DTLS 1.2 record with a connection ID, content type `tls12_cid(25)`
/// (RFC 9146 §4, Figure 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tls12CidRecord<'a> {
    /// `version`.
    pub version: ProtocolVersion,
    /// `epoch`.
    pub epoch: u16,
    /// `sequence_number`, 48 bits.
    pub sequence_number: u64,
    /// `cid`, of the negotiated length.
    pub cid: &'a [u8],
    /// `enc_content`.
    pub body: &'a [u8],
}

impl<'a> Tls12CidRecord<'a> {
    fn decode(r: &mut Reader<'a>, cid_len: usize) -> Result<Self, DecodeError> {
        r.u8()?;
        let version = ProtocolVersion(r.u16()?);
        let epoch = r.u16()?;
        let sequence_number = r.u48()?;
        if cid_len == 0 {
            return Err(r.error(DecodeErrorKind::UnexpectedConnectionId));
        }
        Ok(Self {
            version,
            epoch,
            sequence_number,
            cid: r.take(cid_len)?,
            body: r.opaque(LenPrefix::U16, 0, 0xffff)?,
        })
    }
}

impl Encode for Tls12CidRecord<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.cid.is_empty() {
            return Err(EncodeError::IllegalValue("DTLSCiphertext.cid"));
        }
        w.u8(ContentType::TLS12_CID.0)?;
        w.u16(self.version.0)?;
        w.u16(self.epoch)?;
        w.u48(self.sequence_number)?;
        w.put(self.cid)?;
        w.opaque(
            "DTLSCiphertext.enc_content",
            LenPrefix::U16,
            0,
            0xffff,
            self.body,
        )
    }
}

/// The DTLS 1.3 unified header (RFC 9147 §4, Figure 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedHeader<'a> {
    /// The connection ID, present when the C bit (0x10) is set.
    pub cid: Option<&'a [u8]>,
    /// The low 8 or 16 bits of the sequence number, as on the wire (still
    /// encrypted, RFC 9147 §4.2.3).
    pub sequence: u16,
    /// The S bit (0x08): the sequence number field is 16 bits, not 8.
    pub sequence_16bit: bool,
    /// The L bit (0x04): a 16-bit length follows. Without it the record runs
    /// to the end of the datagram, so it must be the last one.
    pub length_present: bool,
    /// The E bits (0x03): the low two bits of the epoch.
    pub epoch_low: u8,
}

impl UnifiedHeader<'_> {
    /// The fixed bits `001` of the first byte.
    pub const FIXED_BITS: u8 = 0x20;
    /// The C bit.
    pub const C_BIT: u8 = 0x10;
    /// The S bit.
    pub const S_BIT: u8 = 0x08;
    /// The L bit.
    pub const L_BIT: u8 = 0x04;
    /// The E bits.
    pub const EPOCH_MASK: u8 = 0x03;

    /// The first byte of the header.
    pub fn first_byte(&self) -> u8 {
        let mut b = Self::FIXED_BITS | (self.epoch_low & Self::EPOCH_MASK);
        if self.cid.is_some() {
            b |= Self::C_BIT;
        }
        if self.sequence_16bit {
            b |= Self::S_BIT;
        }
        if self.length_present {
            b |= Self::L_BIT;
        }
        b
    }

    /// The header's length in bytes. This prefix of the record is the AEAD
    /// additional data (after the sequence number is decrypted), RFC 9147 §4.
    pub fn len(&self) -> usize {
        let cid = self.cid.map_or(0, <[u8]>::len);
        let seq = if self.sequence_16bit { 2 } else { 1 };
        let length = if self.length_present { 2 } else { 0 };
        1usize
            .saturating_add(cid)
            .saturating_add(seq)
            .saturating_add(length)
    }

    /// Always false: a header has at least two bytes.
    #[cfg(feature = "unstable-internals")]
    pub fn is_empty(&self) -> bool {
        false
    }
}

/// A DTLS 1.3 DTLSCiphertext record: the unified header and the opaque
/// `encrypted_record`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedRecord<'a> {
    /// The header.
    pub header: UnifiedHeader<'a>,
    /// `encrypted_record`.
    pub body: &'a [u8],
}

impl<'a> UnifiedRecord<'a> {
    fn decode(r: &mut Reader<'a>, cid_len: usize) -> Result<Self, DecodeError> {
        let first = r.u8()?;
        let cid = if first & UnifiedHeader::C_BIT != 0 {
            if cid_len == 0 {
                return Err(r.error(DecodeErrorKind::UnexpectedConnectionId));
            }
            Some(r.take(cid_len)?)
        } else {
            None
        };
        let sequence_16bit = first & UnifiedHeader::S_BIT != 0;
        let sequence = if sequence_16bit {
            r.u16()?
        } else {
            u16::from(r.u8()?)
        };
        let length_present = first & UnifiedHeader::L_BIT != 0;
        let body = if length_present {
            r.opaque(LenPrefix::U16, 0, 0xffff)?
        } else {
            r.rest()
        };
        Ok(Self {
            header: UnifiedHeader {
                cid,
                sequence,
                sequence_16bit,
                length_present,
                epoch_low: first & UnifiedHeader::EPOCH_MASK,
            },
            body,
        })
    }
}

impl UnifiedHeader<'_> {
    /// Writes the header of a record whose body has `body_len` bytes (the
    /// length field, if present, is `body_len`).
    ///
    /// This is also how the record layer builds the AEAD additional data
    /// (RFC 9147 §4): the header as sent, but with the decrypted sequence
    /// number. Set [`sequence`](Self::sequence) to the decrypted value and
    /// call this, or [`aad`](Self::aad).
    pub fn encode(&self, body_len: usize, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.epoch_low > Self::EPOCH_MASK {
            return Err(EncodeError::IllegalValue("unified_hdr.epoch"));
        }
        if !self.sequence_16bit && self.sequence > 0xff {
            return Err(EncodeError::IllegalValue("unified_hdr.sequence_number"));
        }
        if self.cid.is_some_and(<[u8]>::is_empty) {
            return Err(EncodeError::IllegalValue("unified_hdr.connection_id"));
        }
        w.u8(self.first_byte())?;
        if let Some(cid) = self.cid {
            w.put(cid)?;
        }
        let [seq_hi, seq_lo] = self.sequence.to_be_bytes();
        if self.sequence_16bit {
            w.u8(seq_hi)?;
        }
        w.u8(seq_lo)?;
        if self.length_present {
            let len = u16::try_from(body_len).map_err(|_| EncodeError::LengthOutOfRange {
                field: "DTLSCiphertext.length",
                len: body_len,
                lo: 0,
                hi: 0xffff,
            })?;
            w.u16(len)?;
        }
        Ok(())
    }

    /// The header bytes for a body of `body_len` bytes, written into `out`:
    /// the AEAD additional data once [`sequence`](Self::sequence) holds the
    /// decrypted sequence number (RFC 9147 §4).
    pub fn aad<'b>(&self, body_len: usize, out: &'b mut [u8]) -> Result<&'b [u8], EncodeError> {
        let mut w = Writer::new(out);
        self.encode(body_len, &mut w)?;
        let n = w.written();
        out.get(..n)
            .ok_or(EncodeError::BufferTooSmall { needed: n })
    }
}

impl Encode for UnifiedRecord<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        self.header.encode(self.body.len(), w)?;
        w.put(self.body)
    }
}

/// One record of a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RawRecord<'a> {
    /// The DTLSPlaintext layout.
    Plaintext(PlaintextRecord<'a>),
    /// A DTLS 1.2 record with a connection ID.
    Tls12Cid(Tls12CidRecord<'a>),
    /// A DTLS 1.3 record with a unified header.
    Unified(UnifiedRecord<'a>),
}

impl<'a> RawRecord<'a> {
    /// Decodes one record. `cid_len` is the negotiated connection ID length
    /// for incoming records, 0 if none.
    ///
    /// Only the framing is checked. Left to the record layer: a plaintext
    /// length above 2^14 (record_overflow), and a record without a
    /// connection ID (C bit clear, or a content type other than 25) when one
    /// was negotiated; the record layer knows which epochs require it.
    pub fn decode(r: &mut Reader<'a>, cid_len: usize) -> Result<Self, RecordError> {
        let first = r.clone().u8()?;
        Ok(match RecordFormat::of(first) {
            RecordFormat::Plaintext => Self::Plaintext(PlaintextRecord::decode(r)?),
            RecordFormat::Tls12Cid => Self::Tls12Cid(Tls12CidRecord::decode(r, cid_len)?),
            RecordFormat::Unified => Self::Unified(UnifiedRecord::decode(r, cid_len)?),
            RecordFormat::Invalid => {
                return Err(r.error(DecodeErrorKind::UnknownRecordType(first)).into());
            }
        })
    }

    /// The record's size on the wire.
    #[cfg(feature = "unstable-internals")]
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Plaintext(p) => 13usize.saturating_add(p.fragment.len()),
            Self::Tls12Cid(c) => 13usize
                .saturating_add(c.cid.len())
                .saturating_add(c.body.len()),
            Self::Unified(u) => u.header.len().saturating_add(u.body.len()),
        }
    }
}

impl Encode for RawRecord<'_> {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Plaintext(p) => p.encode(w),
            Self::Tls12Cid(c) => c.encode(w),
            Self::Unified(u) => u.encode(w),
        }
    }
}

/// The records of one datagram, in order (RFC 9147 §4.1, RFC 6347 §4.1.1).
///
/// After the first error the iterator ends: the rest of the datagram cannot
/// be framed. Errors are [`RecordError`]s, which never map to an alert:
/// the records are dropped silently (RFC 9147 §4.5.2).
#[derive(Clone, Debug)]
pub struct Records<'a> {
    r: Reader<'a>,
    cid_len: usize,
    done: bool,
}

impl<'a> Records<'a> {
    /// Records of a datagram on a connection without connection IDs.
    pub fn new(datagram: &'a [u8]) -> Self {
        Self::with_cid_len(datagram, 0)
    }

    /// Records of a datagram whose records carry connection IDs of
    /// `cid_len` bytes when the C bit is set or the content type is 25.
    pub fn with_cid_len(datagram: &'a [u8], cid_len: usize) -> Self {
        Self {
            r: Reader::new(datagram),
            cid_len,
            done: false,
        }
    }

    /// Offset of the next record in the datagram.
    #[cfg(feature = "unstable-internals")]
    pub fn offset(&self) -> usize {
        self.r.offset()
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<RawRecord<'a>, RecordError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.r.is_empty() {
            return None;
        }
        let rec = RawRecord::decode(&mut self.r, self.cid_len);
        self.done = rec.is_err();
        Some(rec)
    }
}

/// The records of a datagram without connection IDs. Shorthand for
/// [`Records::new`].
///
/// # Example
///
/// The ClientHellos of a datagram, as a sniffer would read them.
///
/// ```
/// # #[cfg(feature = "unstable-internals")]
/// # fn f(datagram: &[u8]) -> Result<(), dtls13::codec::DecodeError> {
/// use dtls13::codec::{handshake_fragments, records, Decode, HandshakeType, RawRecord, ClientHello};
/// for record in records(datagram) {
///     // A record that cannot be framed is dropped silently (RecordError
///     // never maps to an alert); so is the rest of the datagram.
///     let Ok(record) = record else { break };
///     if let RawRecord::Plaintext(rec) = record {
///         for frag in handshake_fragments(rec.fragment) {
///             let frag = frag?;
///             if frag.msg_type == HandshakeType::CLIENT_HELLO && frag.is_complete() {
///                 let hello = ClientHello::decode_exact(frag.fragment)?;
///                 println!("SNI {:?}, DTLS 1.3: {}", hello.server_name(), hello.offers_dtls13());
///             }
///         }
///     }
/// }
/// # Ok(()) }
/// ```
pub fn records(datagram: &[u8]) -> Records<'_> {
    Records::new(datagram)
}

/// A decrypted DTLSInnerPlaintext (RFC 9147 §4, RFC 8446 §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InnerPlaintext<'a> {
    /// `content`.
    pub content: &'a [u8],
    /// `type`, the real content type. Never 0.
    pub content_type: ContentType,
    /// Number of zero padding bytes.
    pub padding: usize,
}

impl<'a> InnerPlaintext<'a> {
    /// Splits a decrypted record: the content type is the last non-zero
    /// byte. All zeros is an error (RFC 8446 §5.4: unexpected_message).
    pub fn decode(plaintext: &'a [u8]) -> Result<Self, DecodeError> {
        let Some(at) = plaintext.iter().rposition(|&b| b != 0) else {
            return Err(DecodeError::new(DecodeErrorKind::MissingContentType, 0));
        };
        let (content, tail) = plaintext.split_at(at);
        let (&content_type, padding) = tail
            .split_first()
            .ok_or(DecodeError::new(DecodeErrorKind::MissingContentType, at))?;
        Ok(Self {
            content,
            content_type: ContentType(content_type),
            padding: padding.len(),
        })
    }
}

impl InnerPlaintext<'_> {
    /// The largest DTLSInnerPlaintext, content type and padding included:
    /// 2^14 + 1 bytes (RFC 8446 §5.4).
    pub const MAX_LEN: usize = (1 << 14) + 1;
}

impl Encode for InnerPlaintext<'_> {
    /// Fails if content, type and padding together exceed
    /// [`InnerPlaintext::MAX_LEN`]. Decoding does not check that bound: a
    /// longer received record is the record layer's record_overflow.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        if self.content_type.0 == 0 {
            return Err(EncodeError::IllegalValue("DTLSInnerPlaintext.type"));
        }
        let len = self
            .content
            .len()
            .saturating_add(1)
            .saturating_add(self.padding);
        if len > Self::MAX_LEN {
            return Err(EncodeError::LengthOutOfRange {
                field: "DTLSInnerPlaintext",
                len,
                lo: 1,
                hi: Self::MAX_LEN,
            });
        }
        w.put(self.content)?;
        w.u8(self.content_type.0)?;
        w.zeros(self.padding)?;
        Ok(())
    }
}
