//! Vectors of items (`T x<lo..hi>`) that are either borrowed from the wire
//! or supplied by the caller.

use core::fmt;

use crate::error::{DecodeError, EncodeError};
use crate::wire::{Decode, Encode, LenPrefix, Limits, Reader, Writer};

/// A list of `T`.
///
/// Decoding returns [`List::Wire`]: the encoded bytes, already checked to
/// hold only valid items, walked lazily by [`List::iter`]. To encode, build a
/// [`List::Items`] from a slice. Two lists are equal when they yield the same
/// items, whatever their representation.
pub enum List<'a, T> {
    /// Validated encoded items, as found on the wire (without the length
    /// prefix).
    Wire(&'a [u8]),
    /// Items supplied by the caller.
    Items(&'a [T]),
}

impl<T> Clone for List<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for List<'_, T> {}

impl<'a, T: Decode<'a> + Copy> List<'a, T> {
    /// Reads `T x<lo..hi>`: a length prefix, then items that must fill it.
    pub fn decode_vec(
        r: &mut Reader<'a>,
        prefix: LenPrefix,
        lo: usize,
        hi: usize,
    ) -> Result<Self, DecodeError> {
        let mut sub = r.sub(prefix, lo, hi)?;
        let bytes = sub.clone().rest();
        while !sub.is_empty() {
            T::decode(&mut sub)?;
        }
        Ok(Self::Wire(bytes))
    }

    /// The items, in order.
    pub fn iter(&self) -> ListIter<'a, T> {
        match *self {
            Self::Wire(bytes) => ListIter(IterRepr::Wire(Reader::with_limits(bytes, Limits::NONE))),
            Self::Items(items) => ListIter(IterRepr::Items(items.iter())),
        }
    }

    /// Number of items (walks a wire list).
    pub fn len(&self) -> usize {
        match self {
            Self::Wire(_) => self.iter().count(),
            Self::Items(items) => items.len(),
        }
    }

    /// True when the list has no items.
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Wire(bytes) => bytes.is_empty(),
            Self::Items(items) => items.is_empty(),
        }
    }

    /// True if `item` is in the list.
    pub fn contains(&self, item: &T) -> bool
    where
        T: PartialEq,
    {
        self.iter().any(|i| i == *item)
    }
}

impl<'a, T: Encode> List<'a, T> {
    /// Writes the items without a length prefix.
    pub fn encode_items(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Wire(bytes) => w.put(bytes),
            Self::Items(items) => items.iter().try_for_each(|i| i.encode(w)),
        }
    }

    /// Writes `T field<lo..hi>`.
    pub fn encode_vec(
        &self,
        w: &mut Writer<'_>,
        field: &'static str,
        prefix: LenPrefix,
        lo: usize,
        hi: usize,
    ) -> Result<(), EncodeError> {
        w.sub(field, prefix, lo, hi, |w| self.encode_items(w))
    }
}

impl<'a, T: Decode<'a> + Copy + PartialEq> PartialEq for List<'a, T> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl<'a, T: Decode<'a> + Copy + Eq> Eq for List<'a, T> {}

impl<'a, T: Decode<'a> + Copy + fmt::Debug> fmt::Debug for List<'a, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Iterator over a [`List`].
#[derive(Clone, Debug)]
pub struct ListIter<'a, T>(IterRepr<'a, T>);

#[derive(Clone, Debug)]
enum IterRepr<'a, T> {
    Wire(Reader<'a>),
    Items(core::slice::Iter<'a, T>),
}

impl<'a, T: Decode<'a> + Copy> Iterator for ListIter<'a, T> {
    type Item = T;

    fn next(&mut self) -> Option<T> {
        match &mut self.0 {
            // The bytes were validated when the list was decoded, under limits
            // at least as strict as `Limits::NONE`, so this cannot fail; if it
            // did, the iteration would simply end.
            IterRepr::Wire(r) if !r.is_empty() => T::decode(r).ok(),
            IterRepr::Wire(_) => None,
            IterRepr::Items(it) => it.next().copied(),
        }
    }
}

macro_rules! opaque_item {
    ($(#[$meta:meta])* $name:ident, $prefix:expr, $lo:expr, $hi:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct $name<'a>(pub &'a [u8]);

        impl<'a> Decode<'a> for $name<'a> {
            fn decode(r: &mut Reader<'a>) -> Result<Self, DecodeError> {
                r.opaque($prefix, $lo, $hi).map(Self)
            }
        }

        impl Encode for $name<'_> {
            fn encode(&self, w: &mut Writer<'_>) -> Result<(), EncodeError> {
                w.opaque(stringify!($name), $prefix, $lo, $hi, self.0)
            }
        }
    };
}

opaque_item!(
    /// `opaque ProtocolName<1..2^8-1>` (RFC 7301 §3.1).
    ProtocolName,
    LenPrefix::U8,
    1,
    0xff
);

opaque_item!(
    /// `opaque DistinguishedName<1..2^16-1>` (RFC 8446 §4.2.4, RFC 5246 §7.4.4).
    DistinguishedName,
    LenPrefix::U16,
    1,
    0xffff
);

opaque_item!(
    /// `opaque ASN.1Cert<1..2^24-1>`, a DTLS 1.2 certificate (RFC 5246 §7.4.2).
    Asn1Cert,
    LenPrefix::U24,
    1,
    0xff_ffff
);
