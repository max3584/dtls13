//! Cipher suites: which primitives go together.

use core::fmt::{self, Debug};

use crate::codec::CipherSuite;

use crate::crypto::aead::{AeadAlgorithm, AeadId, SnMaskAlgorithm};
use crate::crypto::error::CryptoError;
use crate::crypto::hash::{Hash, HashAlgorithm, Hkdf, Hmac};

/// The AEAD and hash a TLS 1.3 cipher suite uses (RFC 8446 Appendix B.4),
/// for the suites this project supports.
pub(crate) fn tls13_suite_params(suite: CipherSuite) -> Option<(AeadId, HashAlgorithm)> {
    match suite {
        CipherSuite::TLS_AES_128_GCM_SHA256 => Some((AeadId::Aes128Gcm, HashAlgorithm::Sha256)),
        CipherSuite::TLS_AES_256_GCM_SHA384 => Some((AeadId::Aes256Gcm, HashAlgorithm::Sha384)),
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256 => {
            Some((AeadId::ChaCha20Poly1305, HashAlgorithm::Sha256))
        }
        _ => None,
    }
}

/// The AEAD and PRF hash a DTLS 1.2 cipher suite uses (RFC 5289 §3.2, RFC
/// 7905 §2), for the suites this project supports.
pub(crate) fn tls12_suite_params(suite: CipherSuite) -> Option<(AeadId, HashAlgorithm)> {
    match suite {
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
            Some((AeadId::Aes128Gcm, HashAlgorithm::Sha256))
        }
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
            Some((AeadId::Aes256Gcm, HashAlgorithm::Sha384))
        }
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            Some((AeadId::ChaCha20Poly1305, HashAlgorithm::Sha256))
        }
        _ => None,
    }
}

/// A TLS 1.3 / DTLS 1.3 cipher suite: its AEAD, hash, HKDF, HMAC and record
/// number mask.
///
/// A suite is data, so it is a struct rather than the trait of the design
/// sketch: providers build one with [`Tls13Suite::new`] in a `static`, and
/// [`Tls13Suite::validate`] checks that the parts match the code point.
pub struct Tls13Suite {
    suite: CipherSuite,
    hash: &'static dyn Hash,
    hkdf: &'static dyn Hkdf,
    hmac: &'static dyn Hmac,
    aead: &'static dyn AeadAlgorithm,
    sn_mask: &'static dyn SnMaskAlgorithm,
}

impl Tls13Suite {
    /// Bundles the parts of a suite. Run [`Tls13Suite::validate`] (the
    /// conformance suite does) to check that they match.
    pub const fn new(
        suite: CipherSuite,
        hash: &'static dyn Hash,
        hkdf: &'static dyn Hkdf,
        hmac: &'static dyn Hmac,
        aead: &'static dyn AeadAlgorithm,
        sn_mask: &'static dyn SnMaskAlgorithm,
    ) -> Self {
        Self {
            suite,
            hash,
            hkdf,
            hmac,
            aead,
            sn_mask,
        }
    }

    /// The code point.
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// The hash function (transcript hash, HKDF).
    pub fn hash(&self) -> &'static dyn Hash {
        self.hash
    }

    /// HKDF with the suite's hash.
    pub fn hkdf(&self) -> &'static dyn Hkdf {
        self.hkdf
    }

    /// HMAC with the suite's hash (Finished, RFC 8446 §4.4.4).
    pub fn hmac(&self) -> &'static dyn Hmac {
        self.hmac
    }

    /// The record protection AEAD.
    pub fn aead(&self) -> &'static dyn AeadAlgorithm {
        self.aead
    }

    /// The record number mask (RFC 9147 §4.2.3).
    pub fn sn_mask(&self) -> &'static dyn SnMaskAlgorithm {
        self.sn_mask
    }

    /// Checks that the parts are the ones RFC 8446 Appendix B.4 and RFC 9147
    /// §4.2.3 name for the code point.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnsupportedAlgorithm`] for an unknown code point or a
    /// part that does not match.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let (aead, hash) =
            tls13_suite_params(self.suite).ok_or(CryptoError::UnsupportedAlgorithm)?;
        if self.aead.id() != aead
            || self.sn_mask.id() != aead.sn_mask()
            || self.hash.algorithm() != hash
            || self.hkdf.hash() != hash
            || self.hmac.hash() != hash
        {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        Ok(())
    }
}

impl Debug for Tls13Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls13Suite")
            .field("suite", &self.suite)
            .field("aead", &self.aead.id())
            .field("hash", &self.hash.algorithm())
            .finish_non_exhaustive()
    }
}

/// A DTLS 1.2 AEAD cipher suite: its AEAD and the hash of its PRF.
pub struct Tls12Suite {
    suite: CipherSuite,
    hash: &'static dyn Hash,
    hmac: &'static dyn Hmac,
    aead: &'static dyn AeadAlgorithm,
}

impl Tls12Suite {
    /// Bundles the parts of a suite. Run [`Tls12Suite::validate`] to check
    /// them.
    pub const fn new(
        suite: CipherSuite,
        hash: &'static dyn Hash,
        hmac: &'static dyn Hmac,
        aead: &'static dyn AeadAlgorithm,
    ) -> Self {
        Self {
            suite,
            hash,
            hmac,
            aead,
        }
    }

    /// The code point.
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }

    /// The hash of the PRF and of the handshake hash (RFC 5246 §5, §7.4.9).
    pub fn hash(&self) -> &'static dyn Hash {
        self.hash
    }

    /// HMAC with the PRF hash (P_hash, RFC 5246 §5).
    pub fn hmac(&self) -> &'static dyn Hmac {
        self.hmac
    }

    /// The record protection AEAD.
    pub fn aead(&self) -> &'static dyn AeadAlgorithm {
        self.aead
    }

    /// The implicit part of the nonce from the key block: 4 bytes for
    /// AES-GCM (RFC 5288 §3), 12 for ChaCha20-Poly1305 (RFC 7905 §2).
    pub fn fixed_iv_len(&self) -> usize {
        match self.aead.id() {
            AeadId::ChaCha20Poly1305 => 12,
            AeadId::Aes128Gcm | AeadId::Aes256Gcm => 4,
        }
    }

    /// The [`NonceMode`](crate::crypto::NonceMode) for this suite's keys, from the
    /// implicit IV of the key block: the salt form for AES-GCM (RFC 5288
    /// §3), the XOR form for ChaCha20-Poly1305 (RFC 7905 §2). The 64-bit
    /// value passed with each record is `epoch || seq` (and, when opening
    /// AES-GCM records, the explicit nonce read from the record).
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidLength`] when `fixed_iv` is not
    /// [`Tls12Suite::fixed_iv_len`] bytes.
    pub fn nonce_mode(&self, fixed_iv: &[u8]) -> Result<crate::crypto::NonceMode, CryptoError> {
        match self.aead.id() {
            AeadId::ChaCha20Poly1305 => crate::crypto::NonceMode::xor(fixed_iv),
            AeadId::Aes128Gcm | AeadId::Aes256Gcm => crate::crypto::NonceMode::tls12_gcm(fixed_iv),
        }
    }

    /// The explicit nonce carried in each record: 8 bytes for AES-GCM (RFC
    /// 5288 §3), none for ChaCha20-Poly1305 (RFC 7905 §2).
    pub fn explicit_nonce_len(&self) -> usize {
        match self.aead.id() {
            AeadId::ChaCha20Poly1305 => 0,
            AeadId::Aes128Gcm | AeadId::Aes256Gcm => 8,
        }
    }

    /// Checks that the parts are the ones RFC 5289 and RFC 7905 name for the
    /// code point.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnsupportedAlgorithm`] for an unknown code point or a
    /// part that does not match.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let (aead, hash) =
            tls12_suite_params(self.suite).ok_or(CryptoError::UnsupportedAlgorithm)?;
        if self.aead.id() != aead || self.hash.algorithm() != hash || self.hmac.hash() != hash {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        Ok(())
    }
}

impl Debug for Tls12Suite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tls12Suite")
            .field("suite", &self.suite)
            .field("aead", &self.aead.id())
            .field("hash", &self.hash.algorithm())
            .finish_non_exhaustive()
    }
}
