//! AEAD and the DTLS 1.3 record number mask.

use core::fmt::Debug;

use crate::error::CryptoError;

/// The nonce length of every supported AEAD: 12 bytes (RFC 5116 §5.1 and
/// RFC 8439 §2.8; TLS 1.3 builds it per record, RFC 8446 §5.3).
pub const NONCE_LEN: usize = 12;

/// The tag length of every supported AEAD: 16 bytes.
pub const TAG_LEN: usize = 16;

/// The ciphertext sample a record number mask is computed from: the first
/// 16 bytes of the record ciphertext (RFC 9147 §4.2.3).
pub const SN_SAMPLE_LEN: usize = 16;

/// The mask bytes returned: enough for the longest sequence number field of
/// the unified header (16 bits, RFC 9147 §4).
pub const SN_MASK_LEN: usize = 2;

/// The AEAD algorithms of the TLS 1.3 and DTLS 1.2 cipher suites this
/// project supports (docs/DESIGN.md §2). AES-CCM is not included: the
/// design lists TLS_AES_128_CCM_SHA256 only as a possible later addition,
/// and TLS_AES_128_CCM_8_SHA256 is excluded (RFC 9147 §4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AeadId {
    /// AEAD_AES_128_GCM (RFC 5116 §5.1).
    Aes128Gcm,
    /// AEAD_AES_256_GCM (RFC 5116 §5.2).
    Aes256Gcm,
    /// AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8).
    ChaCha20Poly1305,
}

impl AeadId {
    /// The key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// The record number mask algorithm that goes with this AEAD (RFC 9147
    /// §4.2.3).
    pub const fn sn_mask(self) -> SnMaskId {
        match self {
            Self::Aes128Gcm => SnMaskId::Aes128,
            Self::Aes256Gcm => SnMaskId::Aes256,
            Self::ChaCha20Poly1305 => SnMaskId::ChaCha20,
        }
    }

    /// The usage limits per key.
    pub const fn limits(self) -> AeadLimits {
        match self {
            // RFC 8446 §5.5: 2^24.5 full-size records for AES-GCM.
            Self::Aes128Gcm | Self::Aes256Gcm => AeadLimits {
                max_sealed: Some(AES_GCM_MAX_SEALED),
                max_failed: MAX_FAILED_AUTH,
            },
            // RFC 8446 §5.5: "the record sequence number would wrap before
            // the safety limit is reached".
            Self::ChaCha20Poly1305 => AeadLimits {
                max_sealed: None,
                max_failed: MAX_FAILED_AUTH,
            },
        }
    }
}

/// floor(2^24.5): 2^24.5 = 23726566.4.
const AES_GCM_MAX_SEALED: u64 = 23_726_566;

/// 2^36, for AES-GCM and ChaCha20-Poly1305 (RFC 9147 §4.5.3).
const MAX_FAILED_AUTH: u64 = 1 << 36;

/// How much one AEAD key may be used (RFC 8446 §5.5, RFC 9147 §4.5.3).
///
/// The record layer counts per key and updates keys before a limit is
/// reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AeadLimits {
    /// The most records that may be sealed with one key, or `None` when the
    /// sequence number space ends first (ChaCha20-Poly1305).
    pub max_sealed: Option<u64>,
    /// The most records that may fail authentication with one key before
    /// the connection must stop using it.
    pub max_failed: u64,
}

/// An AEAD algorithm.
pub trait AeadAlgorithm: Send + Sync + Debug {
    /// Which algorithm this is.
    fn id(&self) -> AeadId;

    /// A key for sealing and opening.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when `key` is not
    /// [`AeadId::key_len`] bytes.
    fn new_key(&self, key: &[u8]) -> Result<Box<dyn AeadKey>, CryptoError>;
}

/// An AEAD key. Its `Debug` output must not show key material.
pub trait AeadKey: Send + Sync + Debug {
    /// Encrypts `buf[..plaintext_len]` in place and appends the tag, so that
    /// `buf[..plaintext_len + TAG_LEN]` holds the ciphertext and tag.
    /// Returns `plaintext_len + TAG_LEN`. Bytes after that are untouched.
    ///
    /// The caller guarantees that `nonce` is never reused with this key
    /// (TLS 1.3 derives it from the record sequence number, RFC 8446 §5.3).
    ///
    /// # Errors
    ///
    /// [`CryptoError::BufferTooSmall`] when `buf` is shorter than
    /// `plaintext_len + TAG_LEN`.
    fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, CryptoError>;

    /// Checks and decrypts `buf` (ciphertext followed by the tag) in place,
    /// returning the plaintext, which is `buf[..buf.len() - TAG_LEN]`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::OpenFailed`] for every failure, including a `buf`
    /// shorter than the tag. The plaintext must not be used then; its bytes
    /// in `buf` are unspecified.
    fn open_in_place<'b>(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &'b mut [u8],
    ) -> Result<&'b mut [u8], CryptoError>;
}

/// The record number mask algorithms (RFC 9147 §4.2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SnMaskId {
    /// AES-128-ECB of the sample.
    Aes128,
    /// AES-256-ECB of the sample.
    Aes256,
    /// The ChaCha20 block function, with the sample's first four bytes as
    /// the little-endian block counter and the other twelve as the nonce.
    ChaCha20,
}

impl SnMaskId {
    /// The `sn_key` length in bytes (the AEAD key length, RFC 9147
    /// §4.2.3).
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 | Self::ChaCha20 => 32,
        }
    }
}

/// A record number mask algorithm.
///
/// The construction is the one QUIC uses for header protection (RFC 9001
/// §5.4.3, §5.4.4), so a provider may implement it with a QUIC header
/// protection primitive.
pub trait SnMaskAlgorithm: Send + Sync + Debug {
    /// Which algorithm this is.
    fn id(&self) -> SnMaskId;

    /// A mask key from `sn_key`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when `key` is not
    /// [`SnMaskId::key_len`] bytes.
    fn new_key(&self, key: &[u8]) -> Result<Box<dyn SnMaskKey>, CryptoError>;
}

/// A record number mask key. Its `Debug` output must not show key material.
pub trait SnMaskKey: Send + Sync + Debug {
    /// The first [`SN_MASK_LEN`] bytes of the mask for `sample`. The record
    /// layer XORs the leading ones with the sequence number field.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Unspecified`] if the primitive fails.
    fn mask(&self, sample: &[u8; SN_SAMPLE_LEN]) -> Result<[u8; SN_MASK_LEN], CryptoError>;
}
