//! Signatures: verification of the peer's CertificateVerify and our own
//! signing key.

use core::fmt::{self, Debug};

use crate::codec::SignatureScheme;

use crate::crypto::error::CryptoError;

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
    /// Implementations apply [`check_signature_public_key`] first: compressed
    /// ECDSA points are refused (the same policy as for key shares, RFC 8446
    /// §4.2.8.2), and so are small-order and non-canonical Ed25519 keys
    /// (docs/DESIGN.md §5.6).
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

    /// Verifies a DTLS 1.2 signature (ServerKeyExchange, CertificateVerify).
    ///
    /// In DTLS 1.2 the ECDSA code points are hash/signature pairs that do not
    /// name a curve (RFC 5246 §7.4.1.4.1; RFC 8446 §4.2.3: "the old semantics
    /// did not constrain the signing curve. If TLS 1.2 is negotiated,
    /// implementations MUST be prepared to accept a signature that uses any
    /// curve that they advertised"). So `ecdsa_secp256r1_sha256` (0x0403,
    /// {sha256, ecdsa}) and `ecdsa_secp384r1_sha384` (0x0503, {sha384,
    /// ecdsa}) take the hash from the scheme and the curve from
    /// `public_key`: a P-384 key under 0x0403 is ECDSA P-384 with SHA-256.
    /// Other schemes are checked as by [`SignatureVerifier::verify`].
    ///
    /// The default implementation is [`SignatureVerifier::verify`], which
    /// binds the curve; a provider that can verify the other pairs
    /// overrides it, as the aws-lc-rs provider does.
    ///
    /// # Errors
    ///
    /// As [`SignatureVerifier::verify`].
    fn verify_dtls12(
        &self,
        scheme: SignatureScheme,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.verify(scheme, public_key, message, signature)
    }
}

/// The TLS 1.3 ECDSA scheme of an uncompressed public key, by its length:
/// 65 bytes is P-256, 97 is P-384. For [`SignatureVerifier::verify_dtls12`],
/// which takes the curve from the key.
pub fn ecdsa_scheme_of_key(public_key: &[u8]) -> Option<SignatureScheme> {
    match public_key.len() {
        65 => Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
        97 => Some(SignatureScheme::ECDSA_SECP384R1_SHA384),
        _ => None,
    }
}

/// Checks a signature public key against this crate's policy, before the
/// provider verifies anything.
///
/// - ECDSA: exactly the uncompressed point `04 || x || y` of the scheme's
///   curve (65 bytes for P-256, 97 for P-384). Compressed points are
///   refused, as they are in key shares (RFC 8446 §4.2.8.2); curve
///   membership is the provider's job.
/// - Ed25519: 32 bytes, a canonical encoding (y < p = 2^255 - 19), and not
///   one of the 8 points of small order. A small-order key A lets the
///   signature (R = identity, S = 0) verify for every message under the
///   cofactorless equation of RFC 8032 §5.1.7, so such keys are refused
///   (the "strict" verification of ed25519-dalek and of "Taming the many
///   EdDSAs", Chalkias et al. 2020; Wycheproof's SmallOrderPublicKey
///   cases). Keys of mixed order (a small-order component added to a
///   prime-order point) are left to the provider.
/// - Other schemes: no check here.
///
/// # Errors
///
/// [`CryptoError::BadSignature`] for a refused key: verification fails the
/// same way as for a bad signature.
pub fn check_signature_public_key(
    scheme: SignatureScheme,
    public_key: &[u8],
) -> Result<(), CryptoError> {
    let ecdsa_len = match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256 => 65,
        SignatureScheme::ECDSA_SECP384R1_SHA384 => 97,
        SignatureScheme::ED25519 => return check_ed25519_public_key(public_key),
        _ => return Ok(()),
    };
    if public_key.len() != ecdsa_len || public_key.first() != Some(&4) {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
}

/// The y-coordinates (little-endian, sign bit clear) of the points of small
/// order on edwards25519: the identity (y = 1), the point of order 2
/// (y = p - 1), the two of order 4 (y = 0) and the four of order 8 (y = y8
/// and y = p - y8, each with both signs of x). Every small-order point has
/// one of these y values, so comparing y with the sign bit cleared covers
/// both encodings of each.
const ED25519_SMALL_ORDER_Y: [[u8; 32]; 5] = [
    // y = 1
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // y = p - 1
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // y = 0
    [0; 32],
    // y = y8 (order 8)
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    // y = p - y8 (order 8)
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
];

/// The Ed25519 part of [`check_signature_public_key`].
///
/// # Errors
///
/// [`CryptoError::BadSignature`] for a key that is not 32 bytes, encodes
/// y >= p (non-canonical; this also covers y = p and y = p + 1, the
/// non-canonical encodings of the small-order y = 0 and y = 1), or has
/// small order.
pub fn check_ed25519_public_key(public_key: &[u8]) -> Result<(), CryptoError> {
    let mut y: [u8; 32] = public_key
        .try_into()
        .map_err(|_| CryptoError::BadSignature)?;
    if let Some(top) = y.last_mut() {
        *top &= 0x7f; // drop the sign bit of x
    }
    // y >= p = 2^255 - 19: the top byte is 0x7f, the middle bytes are 0xff
    // and the lowest byte is at least 0xed.
    let (low, rest) = y.split_first().ok_or(CryptoError::BadSignature)?;
    let (top, middle) = rest.split_last().ok_or(CryptoError::BadSignature)?;
    if *top == 0x7f && middle.iter().all(|b| *b == 0xff) && *low >= 0xed {
        return Err(CryptoError::BadSignature);
    }
    if ED25519_SMALL_ORDER_Y.contains(&y) {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    }

    /// The small-order encodings, canonical and not: both sign bits of the
    /// five y values of the 8-torsion subgroup, and x = 0 with the sign bit
    /// set. The y values were computed from the curve equation for this
    /// test (y8 is the y of a point P with 8P = identity and 4P != identity).
    #[test]
    fn small_order_and_non_canonical_keys_are_refused() {
        let refused = [
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            // non-canonical: y = p, p + 1, ..., 2^255 - 1, both signs
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ];
        for k in refused {
            assert_eq!(
                check_ed25519_public_key(&hex32(k)),
                Err(CryptoError::BadSignature),
                "{k}"
            );
            assert_eq!(
                check_signature_public_key(SignatureScheme::ED25519, &hex32(k)),
                Err(CryptoError::BadSignature)
            );
        }
        // RFC 8032 §7.1 TEST 1 key, and y = p - 2 (the largest canonical y,
        // not small order) pass the check.
        assert!(
            check_ed25519_public_key(&hex32(
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            ))
            .is_ok()
        );
        assert!(
            check_ed25519_public_key(&hex32(
                "ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            ))
            .is_ok()
        );
        for len in [0, 31, 33] {
            assert!(check_ed25519_public_key(&vec![9; len]).is_err());
        }
    }

    #[test]
    fn ecdsa_keys_must_be_uncompressed() {
        let mut p256 = [4u8; 65];
        assert!(check_signature_public_key(SignatureScheme::ECDSA_SECP256R1_SHA256, &p256).is_ok());
        for form in [2u8, 3, 6, 7, 0] {
            p256[0] = form;
            assert!(
                check_signature_public_key(SignatureScheme::ECDSA_SECP256R1_SHA256, &p256).is_err()
            );
        }
        assert!(
            check_signature_public_key(SignatureScheme::ECDSA_SECP256R1_SHA256, &[2; 33]).is_err()
        );
        assert!(
            check_signature_public_key(SignatureScheme::ECDSA_SECP384R1_SHA384, &[4; 97]).is_ok()
        );
        assert!(
            check_signature_public_key(SignatureScheme::ECDSA_SECP384R1_SHA384, &[4; 65]).is_err()
        );
        assert!(
            check_signature_public_key(SignatureScheme::ECDSA_SECP384R1_SHA384, &[3; 49]).is_err()
        );
        assert!(check_signature_public_key(SignatureScheme::RSA_PKCS1_SHA256, &[]).is_ok());
    }
}
