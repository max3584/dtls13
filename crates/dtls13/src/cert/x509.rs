//! The few fields of an X.509 certificate (RFC 5280 §4.1) that certificate
//! selection needs, read from DER (X.690 §10) without validating anything.
//!
//! Validation (signatures, validity, path building, name constraints) is
//! rustls-webpki's job. This reader only answers: which key does the
//! certificate hold, which algorithm signed it, who issued it, and does its
//! key usage allow signing. It is strict about the DER framing (definite,
//! minimal lengths, single-byte tags, nothing left over, zero unused bits in
//! the key usage) but not about every value: the serial number INTEGER is
//! only required to be non-empty (not minimal, not positive), the validity
//! is not read, a key usage with trailing zero bits (which DER removes,
//! X.690 §11.2.2) is read, and extensions other than key usage are only
//! framed. rustls-webpki checks those when it verifies a chain.

use crate::codec::{NamedGroup, SignatureScheme};

use crate::cert::error::CertError;

/// The type of a certificate's public key (`subjectPublicKeyInfo`,
/// RFC 5280 §4.1.2.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyType {
    /// id-ecPublicKey on secp256r1 (RFC 5480 §2.1.1).
    EcdsaP256,
    /// id-ecPublicKey on secp384r1.
    EcdsaP384,
    /// id-ecPublicKey on secp521r1.
    EcdsaP521,
    /// id-ecPublicKey on another curve, or with parameters this crate does
    /// not read.
    EcdsaOther,
    /// id-Ed25519 (RFC 8410 §3).
    Ed25519,
    /// id-Ed448 (RFC 8410 §3).
    Ed448,
    /// rsaEncryption (RFC 3279 §2.3.1).
    Rsa,
    /// id-RSASSA-PSS (RFC 4055 §3.1).
    RsaPss,
    /// Anything else.
    Unknown,
}

impl KeyType {
    /// The TLS 1.3 signature scheme this project signs and verifies
    /// CertificateVerify with for this key (RFC 8446 §4.2.3): ECDSA P-256
    /// with SHA-256, ECDSA P-384 with SHA-384, Ed25519. `None` for every
    /// other key type, RSA included (docs/DESIGN.md §2).
    pub fn signature_scheme(self) -> Option<SignatureScheme> {
        match self {
            Self::EcdsaP256 => Some(SignatureScheme::ECDSA_SECP256R1_SHA256),
            Self::EcdsaP384 => Some(SignatureScheme::ECDSA_SECP384R1_SHA384),
            Self::Ed25519 => Some(SignatureScheme::ED25519),
            _ => None,
        }
    }

    /// The named group of an ECDSA key's curve, which a DTLS 1.2 client's
    /// supported_groups must list (RFC 8422 §5.3: "the public key in the
    /// server's certificate MUST respect the client's choice of elliptic
    /// curves"). `None` for other keys.
    pub fn named_group(self) -> Option<NamedGroup> {
        match self {
            Self::EcdsaP256 => Some(NamedGroup::SECP256R1),
            Self::EcdsaP384 => Some(NamedGroup::SECP384R1),
            Self::EcdsaP521 => Some(NamedGroup::SECP521R1),
            _ => None,
        }
    }
}

/// The algorithm that signed a certificate (`signatureAlgorithm`,
/// RFC 5280 §4.1.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CertSignatureAlgorithm {
    /// ecdsa-with-SHA1 (RFC 3279 §2.2.3).
    EcdsaSha1,
    /// ecdsa-with-SHA256 (RFC 5758 §3.2).
    EcdsaSha256,
    /// ecdsa-with-SHA384.
    EcdsaSha384,
    /// ecdsa-with-SHA512.
    EcdsaSha512,
    /// id-Ed25519 (RFC 8410 §3).
    Ed25519,
    /// id-Ed448.
    Ed448,
    /// sha1WithRSAEncryption (RFC 3279 §2.2.1).
    RsaPkcs1Sha1,
    /// sha256WithRSAEncryption (RFC 4055 §5).
    RsaPkcs1Sha256,
    /// sha384WithRSAEncryption.
    RsaPkcs1Sha384,
    /// sha512WithRSAEncryption.
    RsaPkcs1Sha512,
    /// id-RSASSA-PSS (RFC 4055 §3.1), with any parameters.
    RsaPss,
    /// md5WithRSAEncryption (RFC 3279 §2.2.1).
    RsaPkcs1Md5,
    /// Anything else.
    Unknown,
}

impl CertSignatureAlgorithm {
    /// Whether the algorithm hashes with SHA-1 (RFC 8446 §4.4.2.2: the
    /// fallback chain "SHOULD NOT use the deprecated SHA-1 hash algorithm in
    /// general, but MAY do so if the client's advertisement permits it, and
    /// MUST NOT do so otherwise").
    pub fn is_sha1(self) -> bool {
        matches!(self, Self::EcdsaSha1 | Self::RsaPkcs1Sha1)
    }

    /// The SignatureScheme that names this algorithm in
    /// signature_algorithms_cert (RFC 8446 §4.2.3), given the issuer's key
    /// when it is known.
    ///
    /// The ECDSA schemes name a curve as well as a hash; with the issuer's
    /// key known, a curve that does not fit the hash has no scheme. With
    /// the issuer unknown (the last certificate of a chain, issued by a
    /// root the server does not send), the hash alone decides. RSASSA-PSS
    /// is `None`: its hash is in the parameters, which this crate does not
    /// read, so such a chain is never taken as advertised.
    pub fn scheme(self, issuer: Option<KeyType>) -> Option<SignatureScheme> {
        let ecdsa = |scheme, curve| match issuer {
            None => Some(scheme),
            Some(k) if k == curve => Some(scheme),
            Some(_) => None,
        };
        match self {
            Self::EcdsaSha256 => ecdsa(SignatureScheme::ECDSA_SECP256R1_SHA256, KeyType::EcdsaP256),
            Self::EcdsaSha384 => ecdsa(SignatureScheme::ECDSA_SECP384R1_SHA384, KeyType::EcdsaP384),
            Self::EcdsaSha512 => ecdsa(SignatureScheme::ECDSA_SECP521R1_SHA512, KeyType::EcdsaP521),
            Self::EcdsaSha1 => Some(ECDSA_SHA1),
            Self::Ed25519 => Some(SignatureScheme::ED25519),
            Self::Ed448 => Some(SignatureScheme::ED448),
            Self::RsaPkcs1Sha1 => Some(RSA_PKCS1_SHA1),
            Self::RsaPkcs1Sha256 => Some(SignatureScheme::RSA_PKCS1_SHA256),
            Self::RsaPkcs1Sha384 => Some(SignatureScheme::RSA_PKCS1_SHA384),
            Self::RsaPkcs1Sha512 => Some(SignatureScheme::RSA_PKCS1_SHA512),
            Self::RsaPss | Self::RsaPkcs1Md5 | Self::Unknown => None,
        }
    }
}

/// `rsa_pkcs1_sha1(0x0201)`, a legacy scheme of RFC 8446 §4.2.3.
pub const RSA_PKCS1_SHA1: SignatureScheme = SignatureScheme(0x0201);
/// `ecdsa_sha1(0x0203)`, a legacy scheme of RFC 8446 §4.2.3.
pub const ECDSA_SHA1: SignatureScheme = SignatureScheme(0x0203);

/// The fields of a certificate this crate reads. Nothing here is
/// validated: a parsed certificate may be expired, forged or for another
/// name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertInfo<'a> {
    issuer: &'a [u8],
    subject: &'a [u8],
    key_type: KeyType,
    public_key: &'a [u8],
    signature_algorithm: CertSignatureAlgorithm,
    key_usage: Option<u16>,
}

impl<'a> CertInfo<'a> {
    /// Reads a DER certificate.
    ///
    /// # Errors
    ///
    /// [`CertError::BadEncoding`] when the input is not a DER `Certificate`
    /// whose `tbsCertificate` has the fields of RFC 5280 §4.1 in order, with
    /// the inner and outer signature algorithms equal (§4.1.1.2: "This
    /// field MUST contain the same algorithm identifier as the signature
    /// field in the sequence tbsCertificate"), at most one key usage
    /// extension (§4.2: "A certificate MUST NOT include more than one
    /// instance of a particular extension"), and nothing left over.
    pub fn parse(der: &'a [u8]) -> Result<Self, CertError> {
        parse(der).ok_or(CertError::BadEncoding)
    }

    /// The issuer's distinguished name, as the whole DER `Name` (the form
    /// of a `DistinguishedName` in certificate_authorities, RFC 8446
    /// §4.2.4).
    pub fn issuer(&self) -> &'a [u8] {
        self.issuer
    }

    /// The subject's distinguished name, as the whole DER `Name`.
    pub fn subject(&self) -> &'a [u8] {
        self.subject
    }

    /// Whether issuer and subject are the same name (a self-issued
    /// certificate, RFC 5280 §6.1; a root is one).
    pub fn is_self_issued(&self) -> bool {
        self.issuer == self.subject
    }

    /// The type of the public key.
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// The public key: the content of `subjectPublicKey` without the
    /// unused-bits byte, the form
    /// [`SignatureVerifier::verify`](crate::crypto::SignatureVerifier::verify)
    /// takes.
    pub fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    /// The algorithm the issuer signed the certificate with.
    pub fn signature_algorithm(&self) -> CertSignatureAlgorithm {
        self.signature_algorithm
    }

    /// Whether the key may sign handshake messages: true without a key
    /// usage extension, otherwise only with digitalSignature (RFC 8446
    /// §4.4.2.2; RFC 5280 §4.2.1.3).
    pub fn allows_digital_signature(&self) -> bool {
        self.key_usage
            .is_none_or(|bits| bits & KEY_USAGE_DIGITAL_SIGNATURE != 0)
    }
}

/// digitalSignature, bit 0 of KeyUsage (RFC 5280 §4.2.1.3), in the
/// big-endian 16-bit form this module keeps.
const KEY_USAGE_DIGITAL_SIGNATURE: u16 = 0x8000;

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_VERSION: u8 = 0xa0; // [0] EXPLICIT
const TAG_ISSUER_UID: u8 = 0x81; // [1] IMPLICIT
const TAG_SUBJECT_UID: u8 = 0x82; // [2] IMPLICIT
const TAG_EXTENSIONS: u8 = 0xa3; // [3] EXPLICIT

// OID contents (without tag and length).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_SECP521R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_RSA_MD5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
const OID_RSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_RSA_PSS: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_ECDSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_ECDSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];

/// A strict DER reader over a byte string.
struct Der<'a>(&'a [u8]);

/// One element: its tag, its contents, and its whole encoding.
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    whole: &'a [u8],
}

impl<'a> Der<'a> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.0.first().copied()
    }

    /// Reads one element. Multi-byte tags (low bits 0x1f), indefinite
    /// lengths, non-minimal lengths and lengths over 2^32 - 1 are refused.
    fn read(&mut self) -> Option<Tlv<'a>> {
        let input = self.0;
        let (&tag, rest) = input.split_first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            if n == 0 || n > 4 {
                return None; // indefinite, or too long for this reader
            }
            let (bytes, after) = rest.split_at_checked(n)?;
            rest = after;
            let mut len: usize = 0;
            for &b in bytes {
                len = len.checked_mul(256)?.checked_add(usize::from(b))?;
            }
            // minimal: the long form only from 128, no leading zero byte
            if len < 0x80 || bytes.first() == Some(&0) {
                return None;
            }
            len
        };
        let (value, after) = rest.split_at_checked(len)?;
        let consumed = input.len().checked_sub(after.len())?;
        let whole = input.get(..consumed)?;
        self.0 = after;
        Some(Tlv { tag, value, whole })
    }

    /// Reads one element with tag `tag`.
    fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        let tlv = self.read()?;
        (tlv.tag == tag).then_some(tlv)
    }

    /// Reads an element with tag `tag` if the next one has it.
    fn optional(&mut self, tag: u8) -> Option<Option<Tlv<'a>>> {
        if self.peek_tag() == Some(tag) {
            self.expect(tag).map(Some)
        } else {
            Some(None)
        }
    }

    fn finish(self) -> Option<()> {
        self.is_empty().then_some(())
    }
}

/// Reads a BIT STRING's contents: the unused-bits byte must be 0 (a key or
/// a signature is whole bytes).
fn whole_bytes(bits: &[u8]) -> Option<&[u8]> {
    match bits.split_first()? {
        (0, rest) => Some(rest),
        _ => None,
    }
}

/// `AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY
/// OPTIONAL }` (RFC 5280 §4.1.1.2): the OID's contents and the parameters'
/// whole encoding, if any.
fn algorithm_identifier(contents: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let mut d = Der(contents);
    let oid = d.expect(TAG_OID)?.value;
    let params = if d.is_empty() {
        None
    } else {
        Some(d.read()?.whole)
    };
    d.finish()?;
    Some((oid, params))
}

fn key_type(alg: &[u8]) -> Option<KeyType> {
    let (oid, params) = algorithm_identifier(alg)?;
    Some(match oid {
        OID_EC_PUBLIC_KEY => {
            // ECParameters ::= CHOICE { namedCurve OID, ... } (RFC 5480 §2.1.1)
            let curve = params.and_then(|p| {
                let mut d = Der(p);
                let oid = d.expect(TAG_OID)?.value;
                d.finish()?;
                Some(oid)
            });
            match curve {
                Some(OID_SECP256R1) => KeyType::EcdsaP256,
                Some(OID_SECP384R1) => KeyType::EcdsaP384,
                Some(OID_SECP521R1) => KeyType::EcdsaP521,
                _ => KeyType::EcdsaOther,
            }
        }
        // RFC 8410 §3: "the parameters MUST be absent"
        OID_ED25519 if params.is_none() => KeyType::Ed25519,
        OID_ED448 if params.is_none() => KeyType::Ed448,
        OID_RSA_ENCRYPTION => KeyType::Rsa,
        OID_RSA_PSS => KeyType::RsaPss,
        _ => KeyType::Unknown,
    })
}

fn signature_algorithm(alg: &[u8]) -> Option<CertSignatureAlgorithm> {
    let (oid, params) = algorithm_identifier(alg)?;
    use CertSignatureAlgorithm as A;
    Some(match oid {
        // RFC 5758 §3.2 and RFC 8410 §3: parameters absent
        OID_ECDSA_SHA1 if params.is_none() => A::EcdsaSha1,
        OID_ECDSA_SHA256 if params.is_none() => A::EcdsaSha256,
        OID_ECDSA_SHA384 if params.is_none() => A::EcdsaSha384,
        OID_ECDSA_SHA512 if params.is_none() => A::EcdsaSha512,
        OID_ED25519 if params.is_none() => A::Ed25519,
        OID_ED448 if params.is_none() => A::Ed448,
        // RFC 4055 §5: NULL parameters (and in practice absent ones)
        OID_RSA_SHA1 if null_or_absent(params) => A::RsaPkcs1Sha1,
        OID_RSA_SHA256 if null_or_absent(params) => A::RsaPkcs1Sha256,
        OID_RSA_SHA384 if null_or_absent(params) => A::RsaPkcs1Sha384,
        OID_RSA_SHA512 if null_or_absent(params) => A::RsaPkcs1Sha512,
        OID_RSA_MD5 if null_or_absent(params) => A::RsaPkcs1Md5,
        OID_RSA_PSS => A::RsaPss,
        _ => A::Unknown,
    })
}

fn null_or_absent(params: Option<&[u8]>) -> bool {
    matches!(params, None | Some([0x05, 0x00]))
}

/// The KeyUsage BIT STRING (RFC 5280 §4.2.1.3) as the first 16 bits,
/// big-endian (bit 0, digitalSignature, is the top bit).
fn key_usage(ext_value: &[u8]) -> Option<u16> {
    let mut d = Der(ext_value);
    let bits = d.expect(TAG_BIT_STRING)?.value;
    d.finish()?;
    let (&unused, bytes) = bits.split_first()?;
    if unused > 7 || (bytes.is_empty() && unused != 0) {
        return None;
    }
    // DER: the unused bits are zero (X.690 §11.2.1)
    if let Some(&last) = bytes.last()
        && last & ((1u8 << unused).wrapping_sub(1)) != 0
    {
        return None;
    }
    let hi = bytes.first().copied().unwrap_or(0);
    let lo = bytes.get(1).copied().unwrap_or(0);
    Some(u16::from_be_bytes([hi, lo]))
}

/// `Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension` (RFC 5280 §4.1):
/// the key usage, if present. Every extension is read; a second key usage
/// is refused.
fn extensions(contents: &[u8]) -> Option<Option<u16>> {
    let mut outer = Der(contents);
    let seq = outer.expect(TAG_SEQUENCE)?.value;
    outer.finish()?;
    let mut d = Der(seq);
    if d.is_empty() {
        return None; // SIZE (1..MAX)
    }
    let mut ku = None;
    while !d.is_empty() {
        // Extension ::= SEQUENCE { extnID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
        let mut ext = Der(d.expect(TAG_SEQUENCE)?.value);
        let id = ext.expect(TAG_OID)?.value;
        if let Some(critical) = ext.optional(TAG_BOOLEAN)? {
            // DER encodes TRUE as 0xff and never encodes the DEFAULT
            // FALSE; an explicit FALSE (0x00) is seen in the wild and read.
            if critical.value != [0xff] && critical.value != [0x00] {
                return None;
            }
        }
        let value = ext.expect(TAG_OCTET_STRING)?.value;
        ext.finish()?;
        if id == OID_KEY_USAGE {
            if ku.is_some() {
                return None;
            }
            ku = Some(key_usage(value)?);
        }
    }
    Some(ku)
}

fn parse(der: &[u8]) -> Option<CertInfo<'_>> {
    let mut top = Der(der);
    let mut cert = Der(top.expect(TAG_SEQUENCE)?.value);
    top.finish()?;
    let mut tbs = Der(cert.expect(TAG_SEQUENCE)?.value);
    let outer_alg = cert.expect(TAG_SEQUENCE)?.value;
    let sig = cert.expect(TAG_BIT_STRING)?.value;
    whole_bytes(sig)?;
    cert.finish()?;

    // TBSCertificate (RFC 5280 §4.1)
    let version = match tbs.optional(TAG_VERSION)? {
        Some(v) => {
            let mut d = Der(v.value);
            let int = d.expect(TAG_INTEGER)?.value;
            d.finish()?;
            match int {
                // v1(0) is the DEFAULT and so never encoded in DER
                [1] => 2,
                [2] => 3,
                _ => return None,
            }
        }
        None => 1,
    };
    let serial = tbs.expect(TAG_INTEGER)?.value;
    if serial.is_empty() {
        return None;
    }
    let inner_alg = tbs.expect(TAG_SEQUENCE)?.value;
    if inner_alg != outer_alg {
        return None;
    }
    let issuer = tbs.expect(TAG_SEQUENCE)?.whole;
    tbs.expect(TAG_SEQUENCE)?; // validity, checked by the verifier
    let subject = tbs.expect(TAG_SEQUENCE)?.whole;
    let mut spki = Der(tbs.expect(TAG_SEQUENCE)?.value);
    let key_alg = spki.expect(TAG_SEQUENCE)?.value;
    let public_key = whole_bytes(spki.expect(TAG_BIT_STRING)?.value)?;
    spki.finish()?;
    if version >= 2 {
        tbs.optional(TAG_ISSUER_UID)?;
        tbs.optional(TAG_SUBJECT_UID)?;
    }
    let key_usage = if version == 3 {
        match tbs.optional(TAG_EXTENSIONS)? {
            Some(exts) => extensions(exts.value)?,
            None => None,
        }
    } else {
        None
    };
    tbs.finish()?;

    Some(CertInfo {
        issuer,
        subject,
        key_type: key_type(key_alg)?,
        public_key,
        signature_algorithm: signature_algorithm(outer_alg)?,
        key_usage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_all(bytes: &[u8]) -> Option<Vec<(u8, Vec<u8>)>> {
        let mut d = Der(bytes);
        let mut out = Vec::new();
        while !d.is_empty() {
            let t = d.read()?;
            out.push((t.tag, t.value.to_vec()));
        }
        Some(out)
    }

    #[test]
    fn der_lengths_are_strict() {
        assert_eq!(read_all(&[0x04, 0x01, 0xaa]), Some(vec![(4, vec![0xaa])]));
        assert_eq!(read_all(&[0x04, 0x00]), Some(vec![(4, vec![])]));
        // long form for a length below 128: not minimal
        assert_eq!(read_all(&[0x04, 0x81, 0x01, 0xaa]), None);
        // leading zero in a long length
        let mut v = vec![0x04, 0x82, 0x00, 0x80];
        v.extend([0u8; 128]);
        assert_eq!(read_all(&v), None);
        // the smallest long form is fine
        let mut v = vec![0x04, 0x81, 0x80];
        v.extend([0u8; 128]);
        assert_eq!(read_all(&v).map(|e| e.len()), Some(1));
        // indefinite length, five length bytes, high tag number
        assert_eq!(read_all(&[0x30, 0x80, 0x00, 0x00]), None);
        assert_eq!(read_all(&[0x04, 0x85, 0, 0, 0, 0, 1, 0]), None);
        assert_eq!(read_all(&[0x1f, 0x01, 0x00]), None);
        // truncated
        assert_eq!(read_all(&[0x04, 0x02, 0xaa]), None);
        assert_eq!(read_all(&[0x04]), None);
        assert_eq!(read_all(&[0x04, 0x82, 0x01]), None);
    }

    #[test]
    fn key_usage_bits() {
        // digitalSignature only: 03 02 07 80
        assert_eq!(key_usage(&[0x03, 0x02, 0x07, 0x80]), Some(0x8000));
        // keyCertSign | cRLSign: 03 02 01 06
        assert_eq!(key_usage(&[0x03, 0x02, 0x01, 0x06]), Some(0x0600));
        // decipherOnly (bit 8) needs a second byte: 03 03 07 80 80
        assert_eq!(key_usage(&[0x03, 0x03, 0x07, 0x80, 0x80]), Some(0x8080));
        assert_eq!(key_usage(&[0x03, 0x02, 0x08, 0x80]), None);
        // unused bits that are set (X.690 §11.2.1)
        assert_eq!(key_usage(&[0x03, 0x02, 0x07, 0x81]), None);
        assert_eq!(key_usage(&[0x03, 0x02, 0x01, 0x07]), None);
        assert_eq!(key_usage(&[0x03, 0x02, 0x00, 0x81]), Some(0x8100));
        assert_eq!(key_usage(&[0x03, 0x01, 0x01]), None);
        assert_eq!(key_usage(&[0x03, 0x00]), None);
    }

    #[test]
    fn signature_algorithm_schemes() {
        use CertSignatureAlgorithm as A;
        assert_eq!(
            A::EcdsaSha256.scheme(None),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        assert_eq!(
            A::EcdsaSha256.scheme(Some(KeyType::EcdsaP256)),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        // a P-384 issuer signing with SHA-256 has no TLS 1.3 scheme
        assert_eq!(A::EcdsaSha256.scheme(Some(KeyType::EcdsaP384)), None);
        assert_eq!(
            A::EcdsaSha384.scheme(Some(KeyType::EcdsaP384)),
            Some(SignatureScheme::ECDSA_SECP384R1_SHA384)
        );
        assert_eq!(A::Ed25519.scheme(None), Some(SignatureScheme::ED25519));
        assert_eq!(A::RsaPkcs1Sha1.scheme(None), Some(RSA_PKCS1_SHA1));
        assert_eq!(A::EcdsaSha1.scheme(None), Some(ECDSA_SHA1));
        assert_eq!(A::RsaPss.scheme(Some(KeyType::Rsa)), None);
        assert_eq!(A::RsaPkcs1Md5.scheme(None), None);
        assert!(A::EcdsaSha1.is_sha1() && A::RsaPkcs1Sha1.is_sha1());
        assert!(!A::EcdsaSha256.is_sha1());
    }

    #[test]
    fn key_type_schemes() {
        assert_eq!(
            KeyType::EcdsaP256.signature_scheme(),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        assert_eq!(KeyType::Rsa.signature_scheme(), None);
        assert_eq!(KeyType::EcdsaP521.signature_scheme(), None);
        assert_eq!(KeyType::Ed25519.named_group(), None);
        assert_eq!(
            KeyType::EcdsaP384.named_group(),
            Some(NamedGroup::SECP384R1)
        );
    }
}
