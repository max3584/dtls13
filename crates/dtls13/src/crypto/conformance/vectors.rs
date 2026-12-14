//! The test vector files and their parser.
//!
//! Each file is a list of records separated by blank lines. A record is a
//! list of `name = value` lines; `#` starts a comment line. Values are hex
//! unless a file's header says otherwise. The sources and licences are in
//! `vectors/crypto/*/README.md` of this crate, and
//! `vectors/crypto/tools/convert.py` produced the files from the published
//! originals.
//!
//! The texts are public so that a provider can run its own known-answer
//! tests with them, for example static-key ECDH, which the
//! [`KxGroup`](crate::crypto::KxGroup) trait deliberately cannot express.

use core::fmt;

macro_rules! vector_files {
    ($( $(#[$m:meta])* $name:ident = $path:literal; )*) => {
        $( $(#[$m])* pub const $name: &str = include_str!(concat!("../../../vectors/crypto/", $path)); )*
    };
}

vector_files! {
    /// NIST CAVP AES-128-GCM (96-bit IV, 128-bit tag).
    NIST_AES128_GCM = "nist-cavp/aes128_gcm.txt";
    /// NIST CAVP AES-256-GCM (96-bit IV, 128-bit tag).
    NIST_AES256_GCM = "nist-cavp/aes256_gcm.txt";
    /// NIST CAVP SHA-256 (ShortMsg and the start of LongMsg).
    NIST_SHA256 = "nist-cavp/sha256.txt";
    /// NIST CAVP SHA-384 (ShortMsg and the start of LongMsg).
    NIST_SHA384 = "nist-cavp/sha384.txt";
    /// NIST CAVP ECC CDH primitive, P-256.
    NIST_ECDH_P256 = "nist-cavp/ecdh_p256.txt";
    /// NIST CAVP ECC CDH primitive, P-384.
    NIST_ECDH_P384 = "nist-cavp/ecdh_p384.txt";
    /// NIST CAVP FIPS 186-4 ECDSA SigVer, P-256 with SHA-256.
    NIST_ECDSA_P256_SIGVER = "nist-cavp/ecdsa_p256_sha256_sigver.txt";
    /// NIST CAVP FIPS 186-4 ECDSA SigVer, P-384 with SHA-384.
    NIST_ECDSA_P384_SIGVER = "nist-cavp/ecdsa_p384_sha384_sigver.txt";
    /// NIST CAVP FIPS 186-4 ECDSA SigGen, P-256 with SHA-256.
    NIST_ECDSA_P256_SIGGEN = "nist-cavp/ecdsa_p256_sha256_siggen.txt";
    /// NIST CAVP FIPS 186-4 ECDSA SigGen, P-384 with SHA-384.
    NIST_ECDSA_P384_SIGGEN = "nist-cavp/ecdsa_p384_sha384_siggen.txt";
    /// NIST ACVP ML-KEM-768 encapsulation (with the decapsulation key).
    ACVP_MLKEM768_ENCAP = "nist-acvp/mlkem768_encap.txt";
    /// NIST ACVP ML-KEM-768 decapsulation.
    ACVP_MLKEM768_DECAP = "nist-acvp/mlkem768_decap.txt";
    /// NIST ACVP ML-KEM-768 encapsulation key check (FIPS 203 §7.2).
    ACVP_MLKEM768_EK_CHECK = "nist-acvp/mlkem768_ek_check.txt";
    /// NIST ACVP ML-KEM-768 decapsulation key check (FIPS 203 §7.3).
    ACVP_MLKEM768_DK_CHECK = "nist-acvp/mlkem768_dk_check.txt";
    /// RFC 4231 HMAC-SHA256.
    RFC4231_HMAC_SHA256 = "rfc/rfc4231_hmac_sha256.txt";
    /// RFC 4231 HMAC-SHA384.
    RFC4231_HMAC_SHA384 = "rfc/rfc4231_hmac_sha384.txt";
    /// RFC 5869 HKDF-SHA256.
    RFC5869_HKDF_SHA256 = "rfc/rfc5869_hkdf_sha256.txt";
    /// RFC 7748 X25519.
    RFC7748_X25519 = "rfc/rfc7748_x25519.txt";
    /// RFC 8032 Ed25519.
    RFC8032_ED25519 = "rfc/rfc8032_ed25519.txt";
    /// RFC 8439 (and RFC 9001 A.5) ChaCha20-Poly1305.
    RFC8439_CHACHA20_POLY1305 = "rfc/rfc8439_chacha20_poly1305.txt";
    /// Record number masks: RFC 9001 Appendix A, FIPS 197 Appendix C, RFC 8439 §2.3.2.
    SN_MASK = "rfc/sn_mask.txt";
    /// Wycheproof AES-GCM.
    WYCHEPROOF_AES_GCM = "wycheproof/aes_gcm.txt";
    /// Wycheproof ChaCha20-Poly1305.
    WYCHEPROOF_CHACHA20_POLY1305 = "wycheproof/chacha20_poly1305.txt";
    /// Wycheproof HKDF-SHA256.
    WYCHEPROOF_HKDF_SHA256 = "wycheproof/hkdf_sha256.txt";
    /// Wycheproof HKDF-SHA384.
    WYCHEPROOF_HKDF_SHA384 = "wycheproof/hkdf_sha384.txt";
    /// Wycheproof HMAC-SHA256.
    WYCHEPROOF_HMAC_SHA256 = "wycheproof/hmac_sha256.txt";
    /// Wycheproof HMAC-SHA384.
    WYCHEPROOF_HMAC_SHA384 = "wycheproof/hmac_sha384.txt";
    /// Wycheproof X25519.
    WYCHEPROOF_X25519 = "wycheproof/x25519.txt";
    /// Wycheproof ECDH on secp256r1 with encoded points.
    WYCHEPROOF_ECDH_P256 = "wycheproof/ecdh_secp256r1.txt";
    /// Wycheproof ECDH on secp384r1 with encoded points.
    WYCHEPROOF_ECDH_P384 = "wycheproof/ecdh_secp384r1.txt";
    /// Wycheproof ECDSA P-256 with SHA-256 (DER signatures).
    WYCHEPROOF_ECDSA_P256 = "wycheproof/ecdsa_p256_sha256.txt";
    /// Wycheproof ECDSA P-384 with SHA-384 (DER signatures).
    WYCHEPROOF_ECDSA_P384 = "wycheproof/ecdsa_p384_sha384.txt";
    /// Wycheproof Ed25519.
    WYCHEPROOF_ED25519 = "wycheproof/ed25519.txt";
    /// Wycheproof ML-KEM-768 encapsulation keys.
    WYCHEPROOF_MLKEM768_ENCAPS = "wycheproof/mlkem768_encaps.txt";
}

/// A malformed vector file or a missing field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VectorError {
    message: String,
}

impl VectorError {
    fn new(message: String) -> Self {
        Self { message }
    }
}

impl fmt::Display for VectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for VectorError {}

/// One record of a vector file.
#[derive(Clone, Debug)]
pub struct Record<'a> {
    fields: Vec<(&'a str, &'a str)>,
}

impl<'a> Record<'a> {
    /// The raw text of field `name`.
    pub fn text(&self, name: &str) -> Result<&'a str, VectorError> {
        self.fields
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .ok_or_else(|| VectorError::new(format!("record {} has no field {name}", self.id())))
    }

    /// Whether field `name` is present.
    pub fn has(&self, name: &str) -> bool {
        self.fields.iter().any(|(k, _)| *k == name)
    }

    /// Field `name` decoded from hex.
    pub fn hex(&self, name: &str) -> Result<Vec<u8>, VectorError> {
        let text = self.text(name)?;
        decode_hex(text).ok_or_else(|| {
            VectorError::new(format!("record {}: field {name} is not hex", self.id()))
        })
    }

    /// Field `name` as a decimal number.
    pub fn number(&self, name: &str) -> Result<usize, VectorError> {
        let text = self.text(name)?;
        text.parse().map_err(|_| {
            VectorError::new(format!(
                "record {}: field {name} is not a number",
                self.id()
            ))
        })
    }

    /// The `tc` field, or `?`.
    pub fn id(&self) -> &'a str {
        self.fields
            .iter()
            .find(|(k, _)| *k == "tc")
            .map(|(_, v)| *v)
            .unwrap_or("?")
    }

    /// The expected outcome: the `result` field (`valid`, `invalid` or
    /// `acceptable`), `valid` when absent.
    pub fn result(&self) -> Expect {
        match self.text("result") {
            Ok("invalid") => Expect::Invalid,
            Ok("acceptable") => Expect::Acceptable,
            _ => Expect::Valid,
        }
    }

    /// Whether the space-separated `flags` field contains `flag`.
    pub fn has_flag(&self, flag: &str) -> bool {
        self.text("flags")
            .map(|f| f.split_whitespace().any(|x| x == flag))
            .unwrap_or(false)
    }
}

/// The expected outcome of a test case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Must succeed with the given output.
    Valid,
    /// Must fail.
    Invalid,
    /// Either outcome is allowed (Wycheproof "acceptable").
    Acceptable,
}

/// Parses a vector file into records.
///
/// # Errors
///
/// A line that is not blank, a comment or `name = value`.
pub fn records(text: &str) -> Result<Vec<Record<'_>>, VectorError> {
    let mut out = Vec::new();
    let mut cur: Vec<(&str, &str)> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(Record {
                    fields: core::mem::take(&mut cur),
                });
            }
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(|| {
            VectorError::new(format!(
                "line {}: expected name = value",
                n.saturating_add(1)
            ))
        })?;
        cur.push((k.trim(), v.trim()));
    }
    if !cur.is_empty() {
        out.push(Record { fields: cur });
    }
    Ok(out)
}

/// Decodes lowercase or uppercase hex; `None` for an odd length or a
/// non-hex character.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(c.wrapping_sub(b'a').wrapping_add(10)),
            b'A'..=b'F' => Some(c.wrapping_sub(b'A').wrapping_add(10)),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| Some((nibble(hi)? << 4) | nibble(lo)?))
        .collect()
}

/// Encodes bytes as lowercase hex.
pub fn encode_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
