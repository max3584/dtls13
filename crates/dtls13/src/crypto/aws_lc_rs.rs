//! The default provider, backed by [aws-lc-rs](https://github.com/aws/aws-lc-rs)
//! (AWS-LC, non-FIPS build).
//!
//! ```
//! use dtls13::crypto::{CryptoProvider, aws_lc_rs};
//!
//! let provider = aws_lc_rs::provider();
//! let mut random = [0u8; 32];
//! provider.fill_random(&mut random).unwrap();
//! assert_eq!(provider.tls13_cipher_suites().len(), 3);
//! ```
//!
//! # What aws-lc-rs checks, and what this module adds
//!
//! - **ML-KEM encapsulation key check (FIPS 203 §7.2).** aws-lc-rs does not
//!   check the key on import (`EncapsulationKey::new` checks only the
//!   length); AWS-LC checks it inside encapsulation (mlkem-native's
//!   `crypto_kem_enc` runs the modulus check). This module runs
//!   [`check_encapsulation_key`] before
//!   encapsulating, so a bad key is reported as
//!   [`KxError::InvalidPublicKey`] whatever AWS-LC does.
//! - **ECDHE points.** AWS-LC parses the point and checks that it is on the
//!   curve; the identity cannot be encoded in the 65- or 97-byte form. This
//!   module checks the length and the uncompressed form first
//!   ([`check_ecdhe_share`]), because AWS-LC also
//!   accepts compressed points, which TLS 1.3 forbids (RFC 8446 §4.2.8.2).
//! - **X25519 all-zero output.** AWS-LC's `X25519` refuses a small-order
//!   result; this module checks the output again
//!   ([`check_x25519_shared_secret`]) so
//!   that the RFC 8446 §7.4.2 rule does not depend on it.
//! - **HKDF-Extract** is computed as `HMAC(salt, IKM)` (RFC 5869 §2.2),
//!   because aws-lc-rs keeps the extracted PRK opaque and the TLS 1.3 key
//!   schedule needs the bytes.
//! - **HMAC outputs** are written with `hmac::sign_to_buffer` straight into
//!   a wiped buffer and copied into [`Tag`] or [`Secret`]: `hmac::Tag` is
//!   `Copy` and not wiped, so it is not used (except on an unexpected
//!   error). Copies left by aws-lc-rs internals (for example the PRK copy
//!   inside `hkdf::Prk`) cannot be reached without `unsafe`; see
//!   docs/DESIGN.md §5.6.
//! - **Signature public keys.** AWS-LC's ECDSA accepts compressed points
//!   and its Ed25519 accepts small-order keys (the identity key verifies
//!   (R = identity, S = 0) for every message). The verifier runs
//!   [`check_signature_public_key`] first and refuses both, and
//!   non-canonical Ed25519 keys.
//! - **AEAD nonces** are built by the key from the sequence number with its
//!   [`NonceMode`], and a [`SealCounter`] refuses to seal twice with the
//!   same or an older sequence number, which is what aws-lc-rs's
//!   `Nonce::assume_unique_for_key` requires.

use core::fmt;
use std::sync::Arc;

use crate::codec::{CipherSuite, NamedGroup, SignatureScheme};
use aws_lc_rs::signature::KeyPair as _;
use aws_lc_rs::{aead, agreement, constant_time, digest, hkdf, hmac, kem, rand, signature};
use zeroize::Zeroizing;

use crate::crypto::aead::{
    AeadAlgorithm, AeadId, AeadKey, NonceMode, SN_MASK_LEN, SN_SAMPLE_LEN, SealCounter,
    SnMaskAlgorithm, SnMaskId, SnMaskKey, TAG_LEN,
};
use crate::crypto::error::{CryptoError, KxError};
use crate::crypto::hash::{Hash, HashAlgorithm, HashContext, Hkdf, Hmac, HmacKey, check_expand};
use crate::crypto::kx::{
    Encapsulated, Kem, KemAlgorithm, KemDecapsulationKey, KxAccepted, KxGroup, KxPending,
    X25519MlKem768, check_ecdhe_share, check_encapsulation_key, check_x25519_shared_secret,
};
use crate::crypto::provider::CryptoProvider;
use crate::crypto::secret::{HashOutput, MAX_HASH_LEN, Secret, SharedSecret, Tag};
use crate::crypto::sign::{
    PrivateKeyDer, SUPPORTED_SCHEMES, SignatureVerifier, SigningKey, check_signature_public_key,
    ecdsa_scheme_of_key,
};
use crate::crypto::suite::{Tls12Suite, Tls13Suite};

/// The aws-lc-rs provider. Use [`PROVIDER`] or [`provider`].
#[derive(Debug)]
pub struct AwsLcRs {
    _private: (),
}

/// The aws-lc-rs provider.
pub static PROVIDER: AwsLcRs = AwsLcRs { _private: () };

/// The aws-lc-rs provider, shared.
pub fn provider() -> Arc<dyn CryptoProvider> {
    Arc::new(AwsLcRs { _private: () })
}

// ------------------------------------------------------------------ hashes

/// A hash function of aws-lc-rs.
pub struct AwsHash {
    alg: HashAlgorithm,
    digest: &'static digest::Algorithm,
}

impl fmt::Debug for AwsHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AwsHash").field(&self.alg).finish()
    }
}

/// SHA-256.
pub static SHA256: AwsHash = AwsHash {
    alg: HashAlgorithm::Sha256,
    digest: &digest::SHA256,
};

/// SHA-384.
pub static SHA384: AwsHash = AwsHash {
    alg: HashAlgorithm::Sha384,
    digest: &digest::SHA384,
};

fn hash_output(bytes: &[u8]) -> HashOutput {
    // aws-lc-rs digests are 32 or 48 bytes here.
    HashOutput::trusted(bytes)
}

impl Hash for AwsHash {
    fn algorithm(&self) -> HashAlgorithm {
        self.alg
    }

    fn start(&self) -> Box<dyn HashContext> {
        Box::new(AwsHashContext(digest::Context::new(self.digest)))
    }

    fn hash(&self, data: &[u8]) -> HashOutput {
        hash_output(digest::digest(self.digest, data).as_ref())
    }
}

struct AwsHashContext(digest::Context);

impl HashContext for AwsHashContext {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn fork(&self) -> Box<dyn HashContext> {
        Box::new(AwsHashContext(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> HashOutput {
        hash_output(self.0.finish().as_ref())
    }
}

// ------------------------------------------------------------------ HMAC

/// HMAC of aws-lc-rs.
pub struct AwsHmac {
    alg: HashAlgorithm,
    hmac: hmac::Algorithm,
}

impl fmt::Debug for AwsHmac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AwsHmac").field(&self.alg).finish()
    }
}

/// HMAC-SHA256.
pub static HMAC_SHA256: AwsHmac = AwsHmac {
    alg: HashAlgorithm::Sha256,
    hmac: hmac::HMAC_SHA256,
};

/// HMAC-SHA384.
pub static HMAC_SHA384: AwsHmac = AwsHmac {
    alg: HashAlgorithm::Sha384,
    hmac: hmac::HMAC_SHA384,
};

impl Hmac for AwsHmac {
    fn hash(&self) -> HashAlgorithm {
        self.alg
    }

    fn with_key(&self, key: &[u8]) -> Box<dyn HmacKey> {
        Box::new(AwsHmacKey {
            alg: self.alg,
            key: hmac::Key::new(self.hmac, key),
        })
    }
}

struct AwsHmacKey {
    alg: HashAlgorithm,
    key: hmac::Key,
}

impl fmt::Debug for AwsHmacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsHmacKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl AwsHmacKey {
    /// HMAC over the concatenation of `data`, written straight into `out`
    /// with `hmac::sign_to_buffer`. `hmac::Tag` is `Copy` and not wiped, so
    /// it is avoided; the caller wipes `out`.
    fn tag_into<'o>(&self, data: &[&[u8]], out: &'o mut [u8; MAX_HASH_LEN]) -> &'o [u8] {
        let written = match data {
            [one] => hmac::sign_to_buffer(&self.key, one, out).map(|t| t.len()),
            _ => {
                // sign_to_buffer takes one slice: join the parts in a wiped
                // buffer allocated once at its final size.
                let len = data
                    .iter()
                    .map(|d| d.len())
                    .fold(0usize, usize::saturating_add);
                let mut joined = Zeroizing::new(Vec::with_capacity(len));
                for d in data {
                    joined.extend_from_slice(d);
                }
                hmac::sign_to_buffer(&self.key, &joined, out).map(|t| t.len())
            }
        };
        let len = match written {
            Ok(len) => len,
            Err(_) => {
                // Not expected (the buffer is large enough); fall back to the
                // Tag API so that the function stays infallible.
                let mut ctx = hmac::Context::with_key(&self.key);
                for d in data {
                    ctx.update(d);
                }
                let tag = ctx.sign();
                let t = tag.as_ref();
                if let Some(dst) = out.get_mut(..t.len()) {
                    dst.copy_from_slice(t);
                }
                t.len()
            }
        };
        out.get(..len).unwrap_or_default()
    }
}

impl HmacKey for AwsHmacKey {
    fn sign(&self, data: &[&[u8]]) -> Tag {
        let mut buf = Zeroizing::new([0u8; MAX_HASH_LEN]);
        // HMAC-SHA256/384 tags are 32 or 48 bytes.
        Tag::trusted(self.tag_into(data, &mut buf))
    }
}

// ------------------------------------------------------------------ HKDF

/// HKDF of aws-lc-rs.
pub struct AwsHkdf {
    alg: HashAlgorithm,
    hmac: &'static AwsHmac,
    hkdf: hkdf::Algorithm,
}

impl fmt::Debug for AwsHkdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AwsHkdf").field(&self.alg).finish()
    }
}

/// HKDF-SHA256.
pub static HKDF_SHA256: AwsHkdf = AwsHkdf {
    alg: HashAlgorithm::Sha256,
    hmac: &HMAC_SHA256,
    hkdf: hkdf::HKDF_SHA256,
};

/// HKDF-SHA384.
pub static HKDF_SHA384: AwsHkdf = AwsHkdf {
    alg: HashAlgorithm::Sha384,
    hmac: &HMAC_SHA384,
    hkdf: hkdf::HKDF_SHA384,
};

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

impl Hkdf for AwsHkdf {
    fn hash(&self) -> HashAlgorithm {
        self.alg
    }

    fn extract(&self, salt: Option<&[u8]>, ikm: &[u8]) -> Secret {
        // RFC 5869 §2.2: PRK = HMAC-Hash(salt, IKM); a missing salt is
        // HashLen zeros, which is the same HMAC key as an empty salt.
        let key = AwsHmacKey {
            alg: self.alg,
            key: hmac::Key::new(self.hmac.hmac, salt.unwrap_or(&[])),
        };
        let mut buf = Zeroizing::new([0u8; MAX_HASH_LEN]);
        Secret::trusted(key.tag_into(&[ikm], &mut buf))
    }

    fn expand(&self, prk: &Secret, info: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        check_expand(self.alg, prk, out.len())?;
        if out.is_empty() {
            return Ok(());
        }
        // The PRK is at most MAX_HASH_LEN (64) bytes, the limit of
        // `Prk::new_less_safe`, so this does not panic.
        let prk = hkdf::Prk::new_less_safe(self.hkdf, prk.secret_bytes());
        let okm = prk
            .expand(info, Len(out.len()))
            .map_err(|_| CryptoError::Unspecified)?;
        okm.fill(out).map_err(|_| CryptoError::Unspecified)
    }
}

// ------------------------------------------------------------------ AEAD

/// An AEAD of aws-lc-rs.
pub struct AwsAead {
    id: AeadId,
    alg: &'static aead::Algorithm,
}

impl fmt::Debug for AwsAead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AwsAead").field(&self.id).finish()
    }
}

/// AES-128-GCM.
pub static AES_128_GCM: AwsAead = AwsAead {
    id: AeadId::Aes128Gcm,
    alg: &aead::AES_128_GCM,
};

/// AES-256-GCM.
pub static AES_256_GCM: AwsAead = AwsAead {
    id: AeadId::Aes256Gcm,
    alg: &aead::AES_256_GCM,
};

/// ChaCha20-Poly1305.
pub static CHACHA20_POLY1305: AwsAead = AwsAead {
    id: AeadId::ChaCha20Poly1305,
    alg: &aead::CHACHA20_POLY1305,
};

impl AeadAlgorithm for AwsAead {
    fn id(&self) -> AeadId {
        self.id
    }

    fn new_key(&self, key: &[u8], nonce: NonceMode) -> Result<Box<dyn AeadKey>, CryptoError> {
        if key.len() != self.id.key_len() {
            return Err(CryptoError::InvalidLength {
                what: "AEAD key",
                len: key.len(),
            });
        }
        if !nonce.allows(self.id) {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        let key = aead::UnboundKey::new(self.alg, key).map_err(|_| CryptoError::BadKey)?;
        Ok(Box::new(AwsAeadKey {
            id: self.id,
            key: aead::LessSafeKey::new(key),
            nonce,
            sealed: SealCounter::new(),
        }))
    }
}

struct AwsAeadKey {
    id: AeadId,
    key: aead::LessSafeKey,
    nonce: NonceMode,
    sealed: SealCounter,
}

impl fmt::Debug for AwsAeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsAeadKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl AeadKey for AwsAeadKey {
    fn seal_in_place(
        &self,
        seq: u64,
        aad: &[u8],
        buf: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, CryptoError> {
        let total = plaintext_len
            .checked_add(TAG_LEN)
            .ok_or(CryptoError::BufferTooSmall { needed: usize::MAX })?;
        let out = buf
            .get_mut(..total)
            .ok_or(CryptoError::BufferTooSmall { needed: total })?;
        let (data, tag_out) = out.split_at_mut(plaintext_len);
        // The counter guarantees that this nonce was never used for sealing
        // with this key, which is what `assume_unique_for_key` requires.
        self.sealed.claim(seq)?;
        let tag = self
            .key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(self.nonce.nonce(seq)),
                aead::Aad::from(aad),
                data,
            )
            .map_err(|_| CryptoError::Unspecified)?;
        tag_out.copy_from_slice(tag.as_ref());
        Ok(total)
    }

    fn open_in_place<'b>(
        &self,
        seq: u64,
        aad: &[u8],
        buf: &'b mut [u8],
    ) -> Result<&'b mut [u8], CryptoError> {
        if buf.len() < TAG_LEN {
            return Err(CryptoError::OpenFailed);
        }
        self.key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(self.nonce.nonce(seq)),
                aead::Aad::from(aad),
                buf,
            )
            .map_err(|_| CryptoError::OpenFailed)
    }
}

// ------------------------------------------------------------------ record number mask

/// A record number mask algorithm of aws-lc-rs, through its QUIC header
/// protection API (the same construction, RFC 9147 §4.2.3).
pub struct AwsSnMask {
    id: SnMaskId,
    alg: &'static aead::quic::Algorithm,
}

impl fmt::Debug for AwsSnMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AwsSnMask").field(&self.id).finish()
    }
}

/// The AES-128 record number mask.
pub static SN_MASK_AES_128: AwsSnMask = AwsSnMask {
    id: SnMaskId::Aes128,
    alg: &aead::quic::AES_128,
};

/// The AES-256 record number mask.
pub static SN_MASK_AES_256: AwsSnMask = AwsSnMask {
    id: SnMaskId::Aes256,
    alg: &aead::quic::AES_256,
};

/// The ChaCha20 record number mask.
pub static SN_MASK_CHACHA20: AwsSnMask = AwsSnMask {
    id: SnMaskId::ChaCha20,
    alg: &aead::quic::CHACHA20,
};

impl SnMaskAlgorithm for AwsSnMask {
    fn id(&self) -> SnMaskId {
        self.id
    }

    fn new_key(&self, key: &[u8]) -> Result<Box<dyn SnMaskKey>, CryptoError> {
        if key.len() != self.id.key_len() {
            return Err(CryptoError::InvalidLength {
                what: "sn_key",
                len: key.len(),
            });
        }
        let key =
            aead::quic::HeaderProtectionKey::new(self.alg, key).map_err(|_| CryptoError::BadKey)?;
        Ok(Box::new(AwsSnMaskKey { id: self.id, key }))
    }
}

struct AwsSnMaskKey {
    id: SnMaskId,
    key: aead::quic::HeaderProtectionKey,
}

impl fmt::Debug for AwsSnMaskKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSnMaskKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl SnMaskKey for AwsSnMaskKey {
    fn mask(&self, sample: &[u8; SN_SAMPLE_LEN]) -> Result<[u8; SN_MASK_LEN], CryptoError> {
        let mask = self
            .key
            .new_mask(sample)
            .map_err(|_| CryptoError::Unspecified)?;
        let [m0, m1, ..] = mask;
        Ok([m0, m1])
    }
}

// ------------------------------------------------------------------ ECDHE

/// An ECDHE group of aws-lc-rs (X25519, P-256, P-384).
pub struct AwsEcdhe {
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
}

impl fmt::Debug for AwsEcdhe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AwsEcdhe").field(&self.name).finish()
    }
}

/// X25519 (RFC 7748, RFC 8446 §7.4.2).
pub static X25519: AwsEcdhe = AwsEcdhe {
    name: NamedGroup::X25519,
    alg: &agreement::X25519,
};

/// secp256r1 (P-256) ECDHE.
pub static SECP256R1: AwsEcdhe = AwsEcdhe {
    name: NamedGroup::SECP256R1,
    alg: &agreement::ECDH_P256,
};

/// secp384r1 (P-384) ECDHE.
pub static SECP384R1: AwsEcdhe = AwsEcdhe {
    name: NamedGroup::SECP384R1,
    alg: &agreement::ECDH_P384,
};

fn ecdhe_agree(
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
    private: &agreement::PrivateKey,
    peer: &[u8],
) -> Result<SharedSecret, KxError> {
    check_ecdhe_share(name, peer)?;
    let peer = agreement::UnparsedPublicKey::new(alg, peer);
    agreement::agree(private, peer, KxError::InvalidPublicKey, |ss| {
        if name == NamedGroup::X25519 {
            check_x25519_shared_secret(ss)?;
        }
        Ok(SharedSecret::new(ss)?)
    })
}

impl AwsEcdhe {
    fn generate(&self) -> Result<(agreement::PrivateKey, Vec<u8>), CryptoError> {
        let private =
            agreement::PrivateKey::generate(self.alg).map_err(|_| CryptoError::RandomFailed)?;
        let public = private
            .compute_public_key()
            .map_err(|_| CryptoError::Unspecified)?;
        Ok((private, public.as_ref().to_vec()))
    }
}

impl KxGroup for AwsEcdhe {
    fn name(&self) -> NamedGroup {
        self.name
    }

    fn accept(&self, client_share: &[u8]) -> Result<KxAccepted, KxError> {
        // Validate the peer's share before generating anything.
        check_ecdhe_share(self.name, client_share)?;
        let (private, share) = self.generate()?;
        let secret = ecdhe_agree(self.name, self.alg, &private, client_share)?;
        Ok(KxAccepted::new(share, secret))
    }

    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError> {
        let (private, share) = self.generate()?;
        Ok(Box::new(AwsEcdhePending {
            name: self.name,
            alg: self.alg,
            private,
            share,
        }))
    }
}

struct AwsEcdhePending {
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
    private: agreement::PrivateKey,
    share: Vec<u8>,
}

impl fmt::Debug for AwsEcdhePending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsEcdhePending")
            .field("group", &self.name)
            .finish_non_exhaustive()
    }
}

impl KxPending for AwsEcdhePending {
    fn group(&self) -> NamedGroup {
        self.name
    }

    fn share(&self) -> &[u8] {
        &self.share
    }

    fn agree(&self, server_share: &[u8]) -> Result<SharedSecret, KxError> {
        ecdhe_agree(self.name, self.alg, &self.private, server_share)
    }
}

// ------------------------------------------------------------------ ML-KEM

/// ML-KEM-768 of aws-lc-rs.
pub struct AwsMlKem768 {
    _private: (),
}

impl fmt::Debug for AwsMlKem768 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsMlKem768")
    }
}

/// ML-KEM-768 (FIPS 203).
pub static MLKEM768: AwsMlKem768 = AwsMlKem768 { _private: () };

/// X25519MLKEM768 (RFC 10024), from [`MLKEM768`] and [`X25519`].
pub static X25519MLKEM768: X25519MlKem768 = X25519MlKem768::new(&MLKEM768, &X25519);

impl Kem for AwsMlKem768 {
    fn algorithm(&self) -> KemAlgorithm {
        KemAlgorithm::MlKem768
    }

    fn encapsulate(&self, encapsulation_key: &[u8]) -> Result<Encapsulated, KxError> {
        // aws-lc-rs checks only the length on import; run the FIPS 203 §7.2
        // check here (AWS-LC runs it again inside encapsulation).
        check_encapsulation_key(KemAlgorithm::MlKem768, encapsulation_key)?;
        let ek = kem::EncapsulationKey::new(&kem::ML_KEM_768, encapsulation_key)
            .map_err(|_| KxError::InvalidPublicKey)?;
        let (ct, ss) = ek
            .encapsulate()
            // The key passed the check above, so a failure here is local.
            .map_err(|_| KxError::Crypto(CryptoError::Unspecified))?;
        let secret = SharedSecret::new(ss.as_ref())?;
        Ok(Encapsulated::new(ct.as_ref().to_vec(), secret))
    }

    fn generate(&self) -> Result<Box<dyn KemDecapsulationKey>, CryptoError> {
        let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768)
            .map_err(|_| CryptoError::RandomFailed)?;
        let ek = dk
            .encapsulation_key()
            .and_then(|ek| ek.key_bytes())
            .map_err(|_| CryptoError::Unspecified)?
            .as_ref()
            .to_vec();
        Ok(Box::new(AwsMlKemDecapsulationKey { dk, ek }))
    }
}

struct AwsMlKemDecapsulationKey {
    dk: kem::DecapsulationKey,
    ek: Vec<u8>,
}

impl fmt::Debug for AwsMlKemDecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsMlKemDecapsulationKey")
            .finish_non_exhaustive()
    }
}

impl KemDecapsulationKey for AwsMlKemDecapsulationKey {
    fn encapsulation_key(&self) -> &[u8] {
        &self.ek
    }

    fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, KxError> {
        let expected = KemAlgorithm::MlKem768.ciphertext_len();
        if ciphertext.len() != expected {
            return Err(KxError::BadShareLength {
                expected,
                len: ciphertext.len(),
            });
        }
        let ss = self
            .dk
            .decapsulate(kem::Ciphertext::from(ciphertext))
            .map_err(|_| KxError::DecapsulationFailed)?;
        Ok(SharedSecret::new(ss.as_ref())?)
    }
}

// ------------------------------------------------------------------ signatures

/// The signature verifier of aws-lc-rs.
pub struct AwsVerifier {
    _private: (),
}

impl fmt::Debug for AwsVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AwsVerifier")
    }
}

/// The signature verifier.
pub static VERIFIER: AwsVerifier = AwsVerifier { _private: () };

fn verification_alg(
    scheme: SignatureScheme,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256 => Some(&signature::ECDSA_P256_SHA256_ASN1),
        SignatureScheme::ECDSA_SECP384R1_SHA384 => Some(&signature::ECDSA_P384_SHA384_ASN1),
        SignatureScheme::ED25519 => Some(&signature::ED25519),
        _ => None,
    }
}

impl SignatureVerifier for AwsVerifier {
    fn supported_schemes(&self) -> &[SignatureScheme] {
        SUPPORTED_SCHEMES
    }

    fn verify(
        &self,
        scheme: SignatureScheme,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let alg = verification_alg(scheme).ok_or(CryptoError::UnsupportedAlgorithm)?;
        // Uncompressed ECDSA points only; no small-order or non-canonical
        // Ed25519 keys (AWS-LC accepts both).
        check_signature_public_key(scheme, public_key)?;
        signature::UnparsedPublicKey::new(alg, public_key)
            .verify(message, signature)
            .map_err(|_| CryptoError::BadSignature)
    }

    fn verify_dtls12(
        &self,
        scheme: SignatureScheme,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        // DTLS 1.2: the ECDSA code point names the hash; the key names the
        // curve (RFC 8446 §4.2.3, RFC 5246 §7.4.1.4.1).
        let alg: &'static dyn signature::VerificationAlgorithm =
            match (scheme, ecdsa_scheme_of_key(public_key)) {
                (
                    SignatureScheme::ECDSA_SECP256R1_SHA256,
                    Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
                ) => &signature::ECDSA_P256_SHA256_ASN1,
                (SignatureScheme::ECDSA_SECP256R1_SHA256, Some(_)) => {
                    &signature::ECDSA_P384_SHA256_ASN1
                }
                (
                    SignatureScheme::ECDSA_SECP384R1_SHA384,
                    Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
                ) => &signature::ECDSA_P256_SHA384_ASN1,
                (SignatureScheme::ECDSA_SECP384R1_SHA384, Some(_)) => {
                    &signature::ECDSA_P384_SHA384_ASN1
                }
                _ => return self.verify(scheme, public_key, message, signature),
            };
        let curve = ecdsa_scheme_of_key(public_key).ok_or(CryptoError::BadSignature)?;
        check_signature_public_key(curve, public_key)?;
        signature::UnparsedPublicKey::new(alg, public_key)
            .verify(message, signature)
            .map_err(|_| CryptoError::BadSignature)
    }
}

enum AwsKeyPair {
    Ecdsa(signature::EcdsaKeyPair),
    Ed25519(signature::Ed25519KeyPair),
}

struct AwsSigningKey {
    scheme: SignatureScheme,
    pair: AwsKeyPair,
    public: Vec<u8>,
}

impl fmt::Debug for AwsSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSigningKey")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl SigningKey for AwsSigningKey {
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    fn public_key(&self) -> &[u8] {
        &self.public
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match &self.pair {
            AwsKeyPair::Ecdsa(k) => k
                .sign(&rand::SystemRandom::new(), message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| CryptoError::Unspecified),
            AwsKeyPair::Ed25519(k) => k
                .try_sign(message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| CryptoError::Unspecified),
        }
    }
}

const ECDSA_SIGNING: [(SignatureScheme, &signature::EcdsaSigningAlgorithm); 2] = [
    (
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
    ),
    (
        SignatureScheme::ECDSA_SECP384R1_SHA384,
        &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
    ),
];

fn load_key(key: PrivateKeyDer<'_>) -> Result<AwsSigningKey, CryptoError> {
    for (scheme, alg) in ECDSA_SIGNING {
        let pair = match key {
            PrivateKeyDer::Pkcs8(der) => signature::EcdsaKeyPair::from_pkcs8(alg, der),
            PrivateKeyDer::Sec1(der) => signature::EcdsaKeyPair::from_private_key_der(alg, der),
        };
        if let Ok(pair) = pair {
            let public = pair.public_key().as_ref().to_vec();
            return Ok(AwsSigningKey {
                scheme,
                pair: AwsKeyPair::Ecdsa(pair),
                public,
            });
        }
    }
    if let PrivateKeyDer::Pkcs8(der) = key
        && let Ok(pair) = signature::Ed25519KeyPair::from_pkcs8(der)
    {
        let public = pair.public_key().as_ref().to_vec();
        return Ok(AwsSigningKey {
            scheme: SignatureScheme::ED25519,
            pair: AwsKeyPair::Ed25519(pair),
            public,
        });
    }
    Err(CryptoError::BadKey)
}

// ------------------------------------------------------------------ suites

/// TLS_AES_128_GCM_SHA256.
pub static TLS13_AES_128_GCM_SHA256: Tls13Suite = Tls13Suite::new(
    CipherSuite::TLS_AES_128_GCM_SHA256,
    &SHA256,
    &HKDF_SHA256,
    &HMAC_SHA256,
    &AES_128_GCM,
    &SN_MASK_AES_128,
);

/// TLS_AES_256_GCM_SHA384.
pub static TLS13_AES_256_GCM_SHA384: Tls13Suite = Tls13Suite::new(
    CipherSuite::TLS_AES_256_GCM_SHA384,
    &SHA384,
    &HKDF_SHA384,
    &HMAC_SHA384,
    &AES_256_GCM,
    &SN_MASK_AES_256,
);

/// TLS_CHACHA20_POLY1305_SHA256.
pub static TLS13_CHACHA20_POLY1305_SHA256: Tls13Suite = Tls13Suite::new(
    CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
    &SHA256,
    &HKDF_SHA256,
    &HMAC_SHA256,
    &CHACHA20_POLY1305,
    &SN_MASK_CHACHA20,
);

/// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (RFC 5289).
pub static TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: Tls12Suite = Tls12Suite::new(
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    &SHA256,
    &HMAC_SHA256,
    &AES_128_GCM,
);

/// TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (RFC 5289).
pub static TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: Tls12Suite = Tls12Suite::new(
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    &SHA384,
    &HMAC_SHA384,
    &AES_256_GCM,
);

/// TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (RFC 7905).
pub static TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: Tls12Suite = Tls12Suite::new(
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    &SHA256,
    &HMAC_SHA256,
    &CHACHA20_POLY1305,
);

static TLS13_SUITES: [&Tls13Suite; 3] = [
    &TLS13_AES_128_GCM_SHA256,
    &TLS13_AES_256_GCM_SHA384,
    &TLS13_CHACHA20_POLY1305_SHA256,
];

static TLS12_SUITES: [&Tls12Suite; 3] = [
    &TLS12_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    &TLS12_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    &TLS12_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
];

// The default preference of docs/DESIGN.md §7.4.
static KX_GROUPS: [&dyn KxGroup; 4] = [&X25519MLKEM768, &X25519, &SECP256R1, &SECP384R1];

impl CryptoProvider for AwsLcRs {
    fn tls13_cipher_suites(&self) -> &[&'static Tls13Suite] {
        &TLS13_SUITES
    }

    fn tls12_cipher_suites(&self) -> &[&'static Tls12Suite] {
        &TLS12_SUITES
    }

    fn kx_groups(&self) -> &[&'static dyn KxGroup] {
        &KX_GROUPS
    }

    fn kem(&self, alg: KemAlgorithm) -> Option<&'static dyn Kem> {
        match alg {
            KemAlgorithm::MlKem768 => Some(&MLKEM768),
        }
    }

    fn hash(&self, alg: HashAlgorithm) -> Option<&'static dyn Hash> {
        match alg {
            HashAlgorithm::Sha256 => Some(&SHA256),
            HashAlgorithm::Sha384 => Some(&SHA384),
        }
    }

    fn hmac(&self, alg: HashAlgorithm) -> Option<&'static dyn Hmac> {
        match alg {
            HashAlgorithm::Sha256 => Some(&HMAC_SHA256),
            HashAlgorithm::Sha384 => Some(&HMAC_SHA384),
        }
    }

    fn hkdf(&self, alg: HashAlgorithm) -> Option<&'static dyn Hkdf> {
        match alg {
            HashAlgorithm::Sha256 => Some(&HKDF_SHA256),
            HashAlgorithm::Sha384 => Some(&HKDF_SHA384),
        }
    }

    fn signature_verifier(&self) -> &dyn SignatureVerifier {
        &VERIFIER
    }

    fn load_signing_key(&self, key: PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, CryptoError> {
        Ok(Arc::new(load_key(key)?))
    }

    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        rand::fill(out).map_err(|_| CryptoError::RandomFailed)
    }

    fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool {
        constant_time::verify_slices_are_equal(a, b).is_ok()
    }
}
