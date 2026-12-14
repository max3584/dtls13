//! Byte containers for secrets and hash outputs.
//!
//! Secret containers ([`Secret`], [`Tag`], [`SharedSecret`]) are wiped when
//! dropped, print only their length in `Debug`, and have no `PartialEq`:
//! compare them with [`CryptoProvider::ct_eq`](crate::crypto::CryptoProvider::ct_eq).
//! [`HashOutput`] is public data (a transcript hash) and compares normally.

use core::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::error::CryptoError;

/// The largest output of a supported hash function (SHA-512 would need 64;
/// SHA-384 needs 48). The fixed-size containers below hold up to this many
/// bytes.
pub const MAX_HASH_LEN: usize = 64;

/// The largest key exchange shared secret accepted: 80 bytes for
/// SecP384r1MLKEM1024 (RFC 10024 §4.3) fits with room to spare.
pub const MAX_SHARED_SECRET_LEN: usize = 128;

/// Up to [`MAX_HASH_LEN`] bytes, with the length kept beside them.
#[derive(Clone)]
struct Buf {
    bytes: [u8; MAX_HASH_LEN],
    // invariant: len <= MAX_HASH_LEN (and len >= 1 when built by `new`)
    len: usize,
}

impl Buf {
    fn new(src: &[u8], what: &'static str) -> Result<Self, CryptoError> {
        let mut bytes = [0u8; MAX_HASH_LEN];
        match bytes.get_mut(..src.len()) {
            Some(dst) if !src.is_empty() => {
                dst.copy_from_slice(src);
                Ok(Self {
                    bytes,
                    len: src.len(),
                })
            }
            _ => Err(CryptoError::InvalidLength {
                what,
                len: src.len(),
            }),
        }
    }

    /// For values from the crate's own providers, whose lengths are known
    /// (32 or 48 bytes) and never exceed `MAX_HASH_LEN`. Infallible so the
    /// providers need no unreachable error paths: an input over
    /// `MAX_HASH_LEN` bytes is a bug, caught by the `debug_assert` in tests,
    /// and would be cut to `MAX_HASH_LEN` bytes in a release build.
    fn trusted(src: &[u8]) -> Self {
        debug_assert!(
            !src.is_empty() && src.len() <= MAX_HASH_LEN,
            "trusted value of {} bytes",
            src.len()
        );
        let mut bytes = [0u8; MAX_HASH_LEN];
        let len = src.len().min(MAX_HASH_LEN);
        if let (Some(dst), Some(src)) = (bytes.get_mut(..len), src.get(..len)) {
            dst.copy_from_slice(src);
        }
        Self { bytes, len }
    }

    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

/// Secret key material of 1 to [`MAX_HASH_LEN`] bytes: an HKDF pseudorandom
/// key, a TLS 1.3 secret, a cookie master secret.
///
/// Wiped on drop. `Debug` prints the length only.
#[derive(Clone)]
pub struct Secret(Buf);

impl Secret {
    /// Copies `bytes` into a new secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when `bytes` is empty or longer than
    /// [`MAX_HASH_LEN`].
    pub fn new(bytes: &[u8]) -> Result<Self, CryptoError> {
        Buf::new(bytes, "secret").map(Self)
    }

    /// The secret bytes.
    pub fn secret_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len
    }

    /// Whether the value is empty (never, for values built with `new`).
    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }

    #[cfg_attr(not(feature = "aws-lc-rs"), allow(dead_code))]
    pub(crate) fn trusted(bytes: &[u8]) -> Self {
        Self(Buf::trusted(bytes))
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.bytes.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secret")
            .field("len", &self.0.len)
            .finish_non_exhaustive()
    }
}

/// An HMAC output of 1 to [`MAX_HASH_LEN`] bytes (a Finished verify_data, a
/// cookie tag before truncation).
///
/// Wiped on drop, because a Finished value is secret until it is sent.
/// `Debug` prints the length only. Compare tags with
/// [`CryptoProvider::ct_eq`](crate::crypto::CryptoProvider::ct_eq).
#[derive(Clone)]
pub struct Tag(Buf);

impl Tag {
    /// Copies `bytes` into a new tag.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when `bytes` is empty or longer than
    /// [`MAX_HASH_LEN`].
    pub fn new(bytes: &[u8]) -> Result<Self, CryptoError> {
        Buf::new(bytes, "tag").map(Self)
    }

    /// The tag bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len
    }

    /// Whether the value is empty (never, for values built with `new`).
    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }

    #[cfg_attr(not(feature = "aws-lc-rs"), allow(dead_code))]
    pub(crate) fn trusted(bytes: &[u8]) -> Self {
        Self(Buf::trusted(bytes))
    }
}

impl Drop for Tag {
    fn drop(&mut self) {
        self.0.bytes.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for Tag {}

impl fmt::Debug for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tag")
            .field("len", &self.0.len)
            .finish_non_exhaustive()
    }
}

/// A hash output of 1 to [`MAX_HASH_LEN`] bytes. Public data: `Debug` prints
/// it in hex and `==` compares it.
#[derive(Clone)]
pub struct HashOutput(Buf);

impl HashOutput {
    /// Copies `bytes` into a new hash output.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when `bytes` is empty or longer than
    /// [`MAX_HASH_LEN`].
    pub fn new(bytes: &[u8]) -> Result<Self, CryptoError> {
        Buf::new(bytes, "hash output").map(Self)
    }

    /// The hash bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len
    }

    /// Whether the value is empty (never, for values built with `new`).
    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }

    #[cfg_attr(not(feature = "aws-lc-rs"), allow(dead_code))]
    pub(crate) fn trusted(bytes: &[u8]) -> Self {
        Self(Buf::trusted(bytes))
    }
}

impl AsRef<[u8]> for HashOutput {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl PartialEq for HashOutput {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for HashOutput {}

impl fmt::Debug for HashOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HashOutput(")?;
        for b in self.as_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// The shared secret of a key exchange: 1 to [`MAX_SHARED_SECRET_LEN`]
/// bytes (32 for X25519 and P-256, 48 for P-384, 64 for X25519MLKEM768).
///
/// Wiped on drop. `Debug` prints the length only.
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    /// Copies `bytes` into a new shared secret.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when `bytes` is empty or longer than
    /// [`MAX_SHARED_SECRET_LEN`].
    pub fn new(bytes: &[u8]) -> Result<Self, CryptoError> {
        Self::concat(bytes, &[])
    }

    /// The concatenation `first || second` as one shared secret, as the
    /// hybrid groups combine their parts (RFC 10024 §4.3).
    ///
    /// The buffer is allocated once at its final size, so no unwiped copy
    /// is left behind by a reallocation.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when the result would be empty or
    /// longer than [`MAX_SHARED_SECRET_LEN`].
    pub fn concat(first: &[u8], second: &[u8]) -> Result<Self, CryptoError> {
        let len = first.len().saturating_add(second.len());
        if len == 0 || len > MAX_SHARED_SECRET_LEN {
            return Err(CryptoError::InvalidLength {
                what: "shared secret",
                len,
            });
        }
        let mut v = Zeroizing::new(Vec::with_capacity(len));
        v.extend_from_slice(first);
        v.extend_from_slice(second);
        Ok(Self(v))
    }

    /// The secret bytes.
    pub fn secret_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false`: a shared secret has at least one byte.
    pub fn is_empty(&self) -> bool {
        false
    }
}

impl zeroize::ZeroizeOnDrop for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSecret")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_at_the_edges() {
        assert!(Secret::new(&[]).is_err());
        assert_eq!(Secret::new(&[7]).unwrap().secret_bytes(), &[7]);
        assert_eq!(Secret::new(&[1; MAX_HASH_LEN]).unwrap().len(), MAX_HASH_LEN);
        assert_eq!(
            Secret::new(&[1; MAX_HASH_LEN + 1]).unwrap_err(),
            CryptoError::InvalidLength {
                what: "secret",
                len: MAX_HASH_LEN + 1
            }
        );
        assert!(Tag::new(&[]).is_err());
        assert!(Tag::new(&[0; MAX_HASH_LEN + 1]).is_err());
        assert!(HashOutput::new(&[]).is_err());
        assert!(HashOutput::new(&[0; MAX_HASH_LEN + 1]).is_err());
        assert!(SharedSecret::new(&[]).is_err());
        assert_eq!(
            SharedSecret::new(&[1; MAX_SHARED_SECRET_LEN])
                .unwrap()
                .len(),
            MAX_SHARED_SECRET_LEN
        );
        assert!(SharedSecret::new(&[1; MAX_SHARED_SECRET_LEN + 1]).is_err());
        assert!(SharedSecret::concat(&[1; 64], &[2; 65]).is_err());
        assert_eq!(
            SharedSecret::concat(&[1], &[2, 3]).unwrap().secret_bytes(),
            &[1, 2, 3]
        );
    }

    #[test]
    fn debug_never_prints_secrets() {
        let bytes = [0xab; 32];
        for s in [
            format!("{:?}", Secret::new(&bytes).unwrap()),
            format!("{:?}", Tag::new(&bytes).unwrap()),
            format!("{:?}", SharedSecret::new(&bytes).unwrap()),
        ] {
            assert!(!s.contains("ab"), "{s}");
            assert!(!s.contains("171"), "{s}");
            assert!(s.contains("32"), "{s}");
        }
        assert!(format!("{:?}", HashOutput::new(&bytes).unwrap()).contains("abab"));
    }
}
