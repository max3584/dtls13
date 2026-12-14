//! The byte reader and writer every structure is built on.

use crate::codec::error::{DecodeError, DecodeErrorKind, EncodeError};

/// Caps on peer-controlled counts and lengths, on top of the bounds the
/// specifications give. They apply to decoding only.
///
/// The caps are policy, not protection: decoding is linear in the input
/// whatever they are set to (duplicate checks use a bitset), and the codec
/// never allocates. They let a receiver refuse input that no sensible peer
/// sends before anything else looks at it. Encoding checks the bounds and
/// rules of the specifications but not these caps, because a sender cannot
/// know the peer's policy. Per-message-type size limits belong to the
/// reassembly layer ([`ReassemblyLimits`](crate::fragment::ReassemblyLimits)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Most extensions in one extension block. Default 64.
    pub max_extensions: usize,
    /// Most entries in a ClientHello `key_share` extension. Default 16.
    pub max_key_shares: usize,
    /// Largest DTLSHandshake `length` accepted when a handshake fragment
    /// is decoded. Default
    /// 65536 bytes.
    pub max_handshake_len: usize,
}

impl Limits {
    /// The defaults described on each field.
    pub const DEFAULT: Self = Self {
        max_extensions: 64,
        max_key_shares: 16,
        max_handshake_len: 65536,
    };

    /// No caps beyond the specifications.
    pub const NONE: Self = Self {
        max_extensions: usize::MAX,
        max_key_shares: usize::MAX,
        max_handshake_len: usize::MAX,
    };
}

/// A set of `u16` values (8 KiB), so duplicate checks stay linear.
pub(crate) struct Seen16([u64; 1024]);

impl Seen16 {
    pub(crate) fn new() -> Self {
        Self([0; 1024])
    }

    /// Adds `v`; returns false if it was already there.
    pub(crate) fn insert(&mut self, v: u16) -> bool {
        let bit = 1u64 << (v & 63);
        match self.0.get_mut(usize::from(v >> 6)) {
            Some(word) if *word & bit != 0 => false,
            Some(word) => {
                *word |= bit;
                true
            }
            None => true,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The size of a vector's length prefix (RFC 8446 §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LenPrefix {
    /// One byte, for `<..2^8-1>`.
    U8,
    /// Two bytes, for `<..2^16-1>`.
    U16,
    /// Three bytes, for `<..2^24-1>`.
    U24,
}

impl LenPrefix {
    /// Number of bytes of the prefix.
    pub const fn size(self) -> usize {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U24 => 3,
        }
    }

    /// The largest length the prefix can express.
    pub const fn max(self) -> usize {
        match self {
            Self::U8 => 0xff,
            Self::U16 => 0xffff,
            Self::U24 => 0xff_ffff,
        }
    }
}

/// A cursor over borrowed input. Every read is bounds-checked and returns
/// [`DecodeError`] instead of panicking.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    base: usize,
    limits: Limits,
    // Set when walking bytes this crate already validated: duplicate checks
    // and caps are skipped.
    trusted: bool,
}

impl<'a> Reader<'a> {
    /// A reader over `buf` with the default [`Limits`].
    pub fn new(buf: &'a [u8]) -> Self {
        Self::with_limits(buf, Limits::DEFAULT)
    }

    /// A reader over `buf` with the given limits.
    pub fn with_limits(buf: &'a [u8], limits: Limits) -> Self {
        Self {
            buf,
            pos: 0,
            base: 0,
            limits,
            trusted: false,
        }
    }

    /// A reader over bytes that were validated when they were decoded.
    pub(crate) fn trusted(buf: &'a [u8]) -> Self {
        Self {
            trusted: true,
            ..Self::with_limits(buf, Limits::NONE)
        }
    }

    /// True when walking already validated bytes.
    pub(crate) fn is_trusted(&self) -> bool {
        self.trusted
    }

    /// The limits this reader (and its sub-readers) enforce.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Offset of the next byte, counted from the start of the outermost input.
    pub fn offset(&self) -> usize {
        self.base.saturating_add(self.pos)
    }

    /// Bytes not read yet.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// True when every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// An error of `kind` at the current offset.
    pub fn error(&self, kind: DecodeErrorKind) -> DecodeError {
        DecodeError::new(kind, self.offset())
    }

    /// Reads `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n);
        match end.and_then(|end| self.buf.get(self.pos..end).map(|s| (end, s))) {
            Some((end, s)) => {
                self.pos = end;
                Ok(s)
            }
            None => Err(self.error(DecodeErrorKind::Truncated)),
        }
    }

    /// Reads everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        let s = self.buf.get(self.pos..).unwrap_or_default();
        self.pos = self.buf.len();
        s
    }

    /// Reads a fixed-size array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Reads a `uint8`.
    pub fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    /// Reads a `uint16`.
    pub fn u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Reads a `uint24`.
    pub fn u24(&mut self) -> Result<u32, DecodeError> {
        let [a, b, c] = self.array()?;
        Ok(u32::from_be_bytes([0, a, b, c]))
    }

    /// Reads a `uint32`.
    pub fn u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Reads a `uint48`.
    pub fn u48(&mut self) -> Result<u64, DecodeError> {
        let [a, b, c, d, e, f] = self.array()?;
        Ok(u64::from_be_bytes([0, 0, a, b, c, d, e, f]))
    }

    /// Reads a `uint64`.
    pub fn u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Reads a length prefix and checks it against `lo..=hi` and the input.
    pub fn length(
        &mut self,
        prefix: LenPrefix,
        lo: usize,
        hi: usize,
    ) -> Result<usize, DecodeError> {
        let at = self.offset();
        let len = match prefix {
            LenPrefix::U8 => usize::from(self.u8()?),
            LenPrefix::U16 => usize::from(self.u16()?),
            LenPrefix::U24 => self.u24()? as usize,
        };
        if len < lo || len > hi {
            return Err(DecodeError::new(
                DecodeErrorKind::LengthOutOfRange { len, lo, hi },
                at,
            ));
        }
        if len > self.remaining() {
            return Err(self.error(DecodeErrorKind::Truncated));
        }
        Ok(len)
    }

    /// Reads a vector `opaque x<lo..hi>` and returns its bytes.
    pub fn opaque(
        &mut self,
        prefix: LenPrefix,
        lo: usize,
        hi: usize,
    ) -> Result<&'a [u8], DecodeError> {
        let len = self.length(prefix, lo, hi)?;
        self.take(len)
    }

    /// Reads a vector `T x<lo..hi>` and returns a reader over its contents,
    /// with the same limits and correct offsets.
    pub fn sub(
        &mut self,
        prefix: LenPrefix,
        lo: usize,
        hi: usize,
    ) -> Result<Reader<'a>, DecodeError> {
        let len = self.length(prefix, lo, hi)?;
        self.sub_exact(len)
    }

    /// A reader over the next `len` bytes, which are consumed from `self`.
    pub fn sub_exact(&mut self, len: usize) -> Result<Reader<'a>, DecodeError> {
        let base = self.offset();
        let buf = self.take(len)?;
        Ok(Reader {
            buf,
            pos: 0,
            base,
            limits: self.limits,
            trusted: self.trusted,
        })
    }

    /// Fails with [`DecodeErrorKind::TrailingBytes`] unless all input was read.
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(self.error(DecodeErrorKind::TrailingBytes))
        }
    }
}

/// A cursor over a caller-supplied output buffer. A writer created with
/// [`Writer::counting`] writes nothing and only counts, which is how
/// [`Encode::encoded_len`] works.
#[derive(Debug)]
pub struct Writer<'a> {
    out: Option<&'a mut [u8]>,
    pos: usize,
}

impl<'a> Writer<'a> {
    /// A writer into `out`.
    pub fn new(out: &'a mut [u8]) -> Self {
        Self {
            out: Some(out),
            pos: 0,
        }
    }

    /// A writer that only counts bytes.
    pub fn counting() -> Writer<'static> {
        Writer { out: None, pos: 0 }
    }

    /// Bytes written so far.
    pub fn written(&self) -> usize {
        self.pos
    }

    /// Writes `bytes`.
    pub fn put(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(EncodeError::BufferTooSmall { needed: usize::MAX })?;
        if let Some(out) = self.out.as_deref_mut() {
            out.get_mut(self.pos..end)
                .ok_or(EncodeError::BufferTooSmall { needed: end })?
                .copy_from_slice(bytes);
        }
        self.pos = end;
        Ok(())
    }

    /// Writes `n` zero bytes; a counting writer only counts them.
    pub fn zeros(&mut self, n: usize) -> Result<(), EncodeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(EncodeError::BufferTooSmall { needed: usize::MAX })?;
        if let Some(out) = self.out.as_deref_mut() {
            out.get_mut(self.pos..end)
                .ok_or(EncodeError::BufferTooSmall { needed: end })?
                .fill(0);
        }
        self.pos = end;
        Ok(())
    }

    /// Writes a `uint8`.
    pub fn u8(&mut self, v: u8) -> Result<(), EncodeError> {
        self.put(&[v])
    }

    /// Writes a `uint16`.
    pub fn u16(&mut self, v: u16) -> Result<(), EncodeError> {
        self.put(&v.to_be_bytes())
    }

    /// Writes a `uint24`; fails if `v` does not fit.
    pub fn u24(&mut self, v: u32) -> Result<(), EncodeError> {
        match v.to_be_bytes() {
            [0, rest @ ..] => self.put(&rest),
            _ => Err(EncodeError::IllegalValue("uint24")),
        }
    }

    /// Writes a `uint32`.
    pub fn u32(&mut self, v: u32) -> Result<(), EncodeError> {
        self.put(&v.to_be_bytes())
    }

    /// Writes a `uint48`; fails if `v` does not fit.
    pub fn u48(&mut self, v: u64) -> Result<(), EncodeError> {
        match v.to_be_bytes() {
            [0, 0, rest @ ..] => self.put(&rest),
            _ => Err(EncodeError::IllegalValue("uint48")),
        }
    }

    /// Writes a `uint64`.
    pub fn u64(&mut self, v: u64) -> Result<(), EncodeError> {
        self.put(&v.to_be_bytes())
    }

    /// Writes a vector `opaque field<lo..hi>`.
    pub fn opaque(
        &mut self,
        field: &'static str,
        prefix: LenPrefix,
        lo: usize,
        hi: usize,
        bytes: &[u8],
    ) -> Result<(), EncodeError> {
        self.sub(field, prefix, lo, hi, |w| w.put(bytes))
    }

    /// Writes a vector whose contents `f` produces: a length placeholder,
    /// then the contents, then the length is filled in and checked against
    /// `lo..=hi`.
    pub fn sub<F>(
        &mut self,
        field: &'static str,
        prefix: LenPrefix,
        lo: usize,
        hi: usize,
        f: F,
    ) -> Result<(), EncodeError>
    where
        F: FnOnce(&mut Writer<'a>) -> Result<(), EncodeError>,
    {
        let start = self.pos;
        self.zeros(prefix.size())?;
        let body = self.pos;
        f(self)?;
        let len = self.pos.saturating_sub(body);
        let hi = hi.min(prefix.max());
        if len < lo || len > hi {
            return Err(EncodeError::LengthOutOfRange { field, len, lo, hi });
        }
        if let Some(out) = self.out.as_deref_mut() {
            let bytes = (len as u32).to_be_bytes();
            let len_bytes = bytes
                .get(4usize.saturating_sub(prefix.size())..)
                .unwrap_or_default();
            out.get_mut(start..body)
                .ok_or(EncodeError::BufferTooSmall { needed: body })?
                .copy_from_slice(len_bytes);
        }
        Ok(())
    }
}

/// Decoding from a [`Reader`]. Decoded values borrow from the input.
pub trait Decode<'a>: Sized {
    /// Decodes one value from the reader's current position.
    fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError>;

    /// Decodes a value that must fill `bytes` exactly, with default limits.
    fn decode_exact(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        Self::decode_exact_with(bytes, Limits::DEFAULT)
    }

    /// Decodes a value that must fill `bytes` exactly, with `limits`.
    fn decode_exact_with(bytes: &'a [u8], limits: Limits) -> Result<Self, DecodeError> {
        let mut r = Reader::with_limits(bytes, limits);
        let v = Self::decode(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

/// Encoding into a [`Writer`].
pub trait Encode {
    /// Writes the value.
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError>;

    /// The number of bytes [`encode`](Self::encode) writes.
    fn encoded_len(&self) -> Result<usize, EncodeError> {
        let mut w = Writer::counting();
        self.encode(&mut w)?;
        Ok(w.written())
    }

    /// Encodes into `out` and returns the number of bytes written.
    fn encode_into(&self, out: &mut [u8]) -> Result<usize, EncodeError> {
        let mut w = Writer::new(out);
        self.encode(&mut w)?;
        Ok(w.written())
    }

    /// Encodes into a new vector.
    fn encode_to_vec(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = vec![0u8; self.encoded_len()?];
        let n = self.encode_into(&mut out)?;
        out.truncate(n);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_integers() {
        let mut r = Reader::new(&[
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        ]);
        assert_eq!(r.u8(), Ok(1));
        assert_eq!(r.u16(), Ok(0x0203));
        assert_eq!(r.u24(), Ok(0x040506));
        assert_eq!(r.u32(), Ok(0x0708090a));
        assert_eq!(r.u48(), Ok(0x0b0c0d0e0f10));
        assert_eq!(r.u64(), Ok(0x1112131415161718));
        assert!(r.is_empty());
        assert_eq!(r.u8().unwrap_err().kind, DecodeErrorKind::Truncated);
    }

    #[test]
    fn sub_reader_offsets_are_absolute() {
        let mut r = Reader::new(&[0xff, 0x00, 0x01, 0xaa, 0xbb]);
        r.u8().unwrap();
        let mut s = r.sub(LenPrefix::U16, 0, 10).unwrap();
        assert_eq!(s.offset(), 3);
        s.u8().unwrap();
        assert_eq!(
            s.u8().unwrap_err(),
            DecodeError::new(DecodeErrorKind::Truncated, 4)
        );
        assert_eq!(
            r.finish().unwrap_err(),
            DecodeError::new(DecodeErrorKind::TrailingBytes, 4)
        );
    }

    #[test]
    fn length_bounds() {
        let mut r = Reader::new(&[3, 0, 0, 0]);
        assert_eq!(
            r.length(LenPrefix::U8, 0, 2).unwrap_err().kind,
            DecodeErrorKind::LengthOutOfRange {
                len: 3,
                lo: 0,
                hi: 2
            }
        );
        let mut r = Reader::new(&[4, 0, 0, 0]);
        assert_eq!(
            r.length(LenPrefix::U8, 0, 255).unwrap_err().kind,
            DecodeErrorKind::Truncated
        );
        let mut r = Reader::new(&[0, 0, 0]);
        assert_eq!(r.length(LenPrefix::U24, 0, 0), Ok(0));
    }

    #[test]
    fn writer_sub_fills_lengths() {
        let mut buf = [0u8; 16];
        let mut w = Writer::new(&mut buf);
        w.sub("x", LenPrefix::U24, 0, 100, |w| {
            w.u8(9)?;
            w.opaque("y", LenPrefix::U16, 1, 10, &[1, 2])
        })
        .unwrap();
        let n = w.written();
        assert_eq!(&buf[..n], &[0, 0, 5, 9, 0, 2, 1, 2]);
    }

    #[test]
    fn writer_errors() {
        let mut buf = [0u8; 2];
        let mut w = Writer::new(&mut buf);
        assert_eq!(w.u24(1), Err(EncodeError::BufferTooSmall { needed: 3 }));
        assert_eq!(w.u24(1 << 24), Err(EncodeError::IllegalValue("uint24")));
        assert_eq!(w.u48(1 << 48), Err(EncodeError::IllegalValue("uint48")));
        assert_eq!(
            w.opaque("f", LenPrefix::U8, 2, 3, &[1]),
            Err(EncodeError::LengthOutOfRange {
                field: "f",
                len: 1,
                lo: 2,
                hi: 3
            })
        );
        let mut w = Writer::counting();
        w.opaque("f", LenPrefix::U16, 0, 70000, &[0; 300]).unwrap();
        assert_eq!(w.written(), 302);
        assert_eq!(
            w.opaque("g", LenPrefix::U8, 0, 1000, &[0; 256]),
            Err(EncodeError::LengthOutOfRange {
                field: "g",
                len: 256,
                lo: 0,
                hi: 255
            })
        );
    }
}
