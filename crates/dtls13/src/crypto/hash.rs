//! Hashes, HMAC and HKDF.

use core::fmt::Debug;

use crate::crypto::error::CryptoError;
use crate::crypto::secret::{HashOutput, Secret, Tag};

/// The hash functions the protocol uses: SHA-256 and SHA-384 (the hashes of
/// the TLS 1.3 cipher suites, RFC 8446 Appendix B.4, and of the DTLS 1.2
/// PRF for the AEAD suites, RFC 5289 and RFC 7905).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashAlgorithm {
    /// SHA-256 (FIPS 180-4).
    Sha256,
    /// SHA-384 (FIPS 180-4).
    Sha384,
}

impl HashAlgorithm {
    /// The output length in bytes (`HashLen` in RFC 5869 and RFC 8446).
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// The longest HKDF-Expand output: 255 times the hash length (RFC 5869
    /// §2.3).
    pub const fn max_expand_len(self) -> usize {
        match self {
            Self::Sha256 => 255 * 32,
            Self::Sha384 => 255 * 48,
        }
    }
}

/// A hash function.
pub trait Hash: Send + Sync + Debug {
    /// Which function this is.
    fn algorithm(&self) -> HashAlgorithm;

    /// A new incremental hash computation.
    fn start(&self) -> Box<dyn HashContext>;

    /// The hash of `data` in one call.
    fn hash(&self, data: &[u8]) -> HashOutput {
        let mut ctx = self.start();
        ctx.update(data);
        ctx.finish()
    }
}

/// An incremental hash computation (the running transcript hash).
pub trait HashContext: Send + Sync {
    /// Absorbs `data`.
    fn update(&mut self, data: &[u8]);

    /// An independent copy of the state, so that the transcript can be
    /// hashed at a point and then continued (RFC 8446 §4.4.1).
    fn fork(&self) -> Box<dyn HashContext>;

    /// The hash of everything absorbed so far, leaving the state as it is.
    fn current(&self) -> HashOutput {
        self.fork().finish()
    }

    /// The hash of everything absorbed.
    fn finish(self: Box<Self>) -> HashOutput;
}

/// HMAC (RFC 2104) with one hash function.
pub trait Hmac: Send + Sync + Debug {
    /// The underlying hash function.
    fn hash(&self) -> HashAlgorithm;

    /// A key for computing tags. Any key length is valid (RFC 2104 §2;
    /// keys longer than the block size are hashed first).
    fn with_key(&self, key: &[u8]) -> Box<dyn HmacKey>;

    /// The output length: the hash length.
    fn tag_len(&self) -> usize {
        self.hash().output_len()
    }
}

/// An HMAC key.
pub trait HmacKey: Send + Sync + Debug {
    /// The tag over the concatenation of `data`, at full length.
    fn sign(&self, data: &[&[u8]]) -> Tag;
}

/// HKDF (RFC 5869) with one hash function.
///
/// Implementations must refuse what [`check_expand`] refuses, so that every
/// provider has the same limits.
pub trait Hkdf: Send + Sync + Debug {
    /// The underlying hash function.
    fn hash(&self) -> HashAlgorithm;

    /// HKDF-Extract (RFC 5869 §2.2). `None` and an empty salt both mean a
    /// salt of `HashLen` zero bytes (the same HMAC key).
    fn extract(&self, salt: Option<&[u8]>, ikm: &[u8]) -> Secret;

    /// HKDF-Expand (RFC 5869 §2.3) into `out`, with `info` the
    /// concatenation of the slices.
    ///
    /// # Errors
    ///
    /// The errors of [`check_expand`]: a PRK shorter than `HashLen` or an
    /// output longer than `255 * HashLen`.
    fn expand(&self, prk: &Secret, info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// HKDF-Expand to a new [`Secret`] of `len` bytes (for the TLS 1.3 key
    /// schedule, whose secrets are PRKs again).
    ///
    /// # Errors
    ///
    /// As [`Hkdf::expand`], and [`CryptoError::InvalidLength`] when `len` is
    /// zero or longer than [`MAX_HASH_LEN`](crate::crypto::MAX_HASH_LEN).
    fn expand_secret(
        &self,
        prk: &Secret,
        info: &[&[u8]],
        len: usize,
    ) -> Result<Secret, CryptoError> {
        let mut buf = zeroize::Zeroizing::new([0u8; crate::crypto::MAX_HASH_LEN]);
        let out = buf.get_mut(..len).ok_or(CryptoError::InvalidLength {
            what: "HKDF output secret",
            len,
        })?;
        self.expand(prk, info, out)?;
        Secret::new(out)
    }
}

/// The argument checks every [`Hkdf::expand`] applies.
///
/// - The PRK must be at least `HashLen` bytes (RFC 5869 §2.3: "a
///   pseudorandom key of at least HashLen octets").
/// - The output must be at most `255 * HashLen` bytes (RFC 5869 §2.3). An
///   empty output is allowed and is empty.
///
/// # Errors
///
/// [`CryptoError::InvalidLength`] for a short PRK and
/// [`CryptoError::OutputTooLong`] for a long output.
pub fn check_expand(hash: HashAlgorithm, prk: &Secret, out_len: usize) -> Result<(), CryptoError> {
    if prk.len() < hash.output_len() {
        return Err(CryptoError::InvalidLength {
            what: "HKDF PRK",
            len: prk.len(),
        });
    }
    if out_len > hash.max_expand_len() {
        return Err(CryptoError::OutputTooLong {
            max: hash.max_expand_len(),
            requested: out_len,
        });
    }
    Ok(())
}
