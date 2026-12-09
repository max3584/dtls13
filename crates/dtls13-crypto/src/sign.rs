//! Signatures: verification of the peer's CertificateVerify and our own
//! signing key.

use core::fmt::{self, Debug};

use dtls13_codec::SignatureScheme;

use crate::error::CryptoError;

/// The signature schemes this project supports (docs/DESIGN.md §2): ECDSA
/// on P-256 with SHA-256, ECDSA on P-384 with SHA-384, and Ed25519. RSA is
/// not supported (docs/DESIGN.md §2, non-goals).
pub const SUPPORTED_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ED25519,
];

/// Verifies signatures (CertificateVerify in TLS 1.3, RFC 8446 §4.4.3;
/// ServerKeyExchange and CertificateVerify in DTLS 1.2).
pub trait SignatureVerifier: Send + Sync + Debug {
    /// The schemes [`SignatureVerifier::verify`] accepts.
    fn supported_schemes(&self) -> &[SignatureScheme];

    /// Verifies `signature` over `message` with `public_key`.
    ///
    /// `public_key` is the content of the certificate's subjectPublicKey
    /// BIT STRING: the uncompressed point `04 || x || y` for ECDSA (SEC 1
    /// §2.3.3), the 32-byte key for Ed25519 (RFC 8410 §4). `signature` is
    /// the DER `Ecdsa-Sig-Value` for ECDSA (RFC 8446 §4.2.3) and the 64-byte
    /// signature for Ed25519 (RFC 8032 §5.1.6).
    ///
    /// In TLS 1.3 the ECDSA schemes fix the curve (RFC 8446 §4.2.3): a P-384
    /// key does not verify under `ecdsa_secp256r1_sha256`.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnsupportedAlgorithm`] for a scheme not in
    /// [`SignatureVerifier::supported_schemes`]; [`CryptoError::BadSignature`]
    /// for anything else that does not verify, including a malformed key or
    /// signature.
    fn verify(
        &self,
        scheme: SignatureScheme,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;
}

/// A private key in DER, as loaded from a key file.
///
/// `Debug` prints only the format and the length.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum PrivateKeyDer<'a> {
    /// A PKCS #8 `PrivateKeyInfo` or `OneAsymmetricKey` (RFC 5208, RFC 5958)
    /// with an EC (P-256 or P-384) or Ed25519 (RFC 8410) key.
    Pkcs8(&'a [u8]),
    /// A SEC 1 `ECPrivateKey` (RFC 5915) on P-256 or P-384.
    Sec1(&'a [u8]),
}

impl Debug for PrivateKeyDer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, len) = match self {
            Self::Pkcs8(b) => ("Pkcs8", b.len()),
            Self::Sec1(b) => ("Sec1", b.len()),
        };
        f.debug_struct(name)
            .field("len", &len)
            .finish_non_exhaustive()
    }
}

/// A private key for signing. Its `Debug` output must not show the private
/// key.
///
/// Each key signs with exactly one scheme: TLS 1.3 binds the ECDSA curve to
/// the hash (RFC 8446 §4.2.3), and Ed25519 has one scheme. (The design
/// sketch listed several schemes per key; one is all these key types can
/// use.)
pub trait SigningKey: Send + Sync + Debug {
    /// The scheme this key signs with.
    fn scheme(&self) -> SignatureScheme;

    /// The public key, in the form [`SignatureVerifier::verify`] takes.
    fn public_key(&self) -> &[u8];

    /// Signs `message`. ECDSA signatures are randomized and DER-encoded;
    /// Ed25519 signatures are deterministic.
    ///
    /// # Errors
    ///
    /// [`CryptoError`] for a local failure.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError>;
}
