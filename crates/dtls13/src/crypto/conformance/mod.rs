//! The provider conformance suite.
//!
//! Every check takes a [`CryptoProvider`] and returns the number of cases it
//! ran, or the first [`Failure`]. [`run_all`] runs them all; [`CHECKS`]
//! lists them so a test can run each on its own. The checks use only the
//! traits, so a provider other than aws-lc-rs runs the same suite.
//!
//! What is required: the three TLS 1.3 suites and the three DTLS 1.2 suites
//! of docs/DESIGN.md §2, SHA-256 and SHA-384 with HMAC and HKDF, the groups
//! X25519, secp256r1 and secp384r1, and the three signature schemes. The
//! ML-KEM and X25519MLKEM768 checks are skipped (and reported as skipped)
//! when the provider has neither.
//!
//! Known-answer tests that need a static key-exchange private key (NIST CDH,
//! RFC 7748, Wycheproof valid ECDH cases) or deterministic ML-KEM are not
//! here: the traits only create ephemeral keys. The vector texts are in
//! [`vectors`] for a provider's own tests; the aws-lc-rs provider runs them
//! in this crate's `tests/crypto/aws_lc_rs_kat.rs`.

use core::fmt;

use crate::codec::{CipherSuite, NamedGroup, SignatureScheme};

use crate::crypto::aead::{
    AeadAlgorithm, AeadId, NONCE_LEN, NonceMode, SN_SAMPLE_LEN, SnMaskAlgorithm, SnMaskId, TAG_LEN,
};
use crate::crypto::error::{CryptoError, KxError};
use crate::crypto::hash::{HashAlgorithm, Hkdf};
use crate::crypto::kx::{KemAlgorithm, KxGroup, check_encapsulation_key};
use crate::crypto::provider::CryptoProvider;
use crate::crypto::secret::Secret;
use crate::crypto::sign::PrivateKeyDer;

mod der;
pub mod vectors;

use vectors::{Expect, Record, encode_hex, records};

/// A conformance check that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    check: &'static str,
    case: String,
    detail: String,
}

impl Failure {
    fn new(check: &'static str, case: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            check,
            case: case.into(),
            detail: detail.into(),
        }
    }

    /// The check that failed.
    pub fn check(&self) -> &'static str {
        self.check
    }

    /// The case (vector id or description).
    pub fn case(&self) -> &str {
        &self.case
    }

    /// What went wrong.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: case {}: {}", self.check, self.case, self.detail)
    }
}

impl std::error::Error for Failure {}

/// The outcome of one check in [`run_all`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The check's name.
    pub name: &'static str,
    /// How many cases ran; 0 when skipped.
    pub cases: usize,
}

/// A check: its name and function.
pub type Check = (
    &'static str,
    fn(&dyn CryptoProvider) -> Result<usize, Failure>,
);

/// Every check, in the order [`run_all`] runs them.
pub const CHECKS: &[Check] = &[
    ("suites", suites),
    ("hash_kat", hash_kat),
    ("hash_incremental", hash_incremental),
    ("hmac_kat", hmac_kat),
    ("hkdf_kat", hkdf_kat),
    ("hkdf_limits", hkdf_limits),
    ("aead_kat", aead_kat),
    ("aead_tamper", aead_tamper),
    ("aead_bounds", aead_bounds),
    ("sn_mask_kat", sn_mask_kat),
    ("sn_mask_bounds", sn_mask_bounds),
    ("random", random),
    ("ct_eq", ct_eq),
    ("kx_agreement", kx_agreement),
    ("kx_bad_lengths", kx_bad_lengths),
    ("ecdhe_invalid_points", ecdhe_invalid_points),
    ("x25519_low_order", x25519_low_order),
    ("mlkem", mlkem),
    ("mlkem_key_check", mlkem_key_check),
    ("hybrid_layout", hybrid_layout),
    ("hybrid_invalid", hybrid_invalid),
    ("signature_verify_kat", signature_verify_kat),
    ("signature_verify_rules", signature_verify_rules),
    ("ed25519_sign_kat", ed25519_sign_kat),
    ("ecdsa_sign", ecdsa_sign),
    ("signing_key_load", signing_key_load),
    ("debug_redaction", debug_redaction),
];

/// Runs every check in [`CHECKS`].
///
/// # Errors
///
/// The first failure.
pub fn run_all(provider: &dyn CryptoProvider) -> Result<Vec<Outcome>, Failure> {
    CHECKS
        .iter()
        .map(|(name, check)| check(provider).map(|cases| Outcome { name, cases }))
        .collect()
}

// ------------------------------------------------------------------ helpers

fn parse(check: &'static str, text: &'static str) -> Result<Vec<Record<'static>>, Failure> {
    records(text).map_err(|e| Failure::new(check, "vector file", e.to_string()))
}

fn field(check: &'static str, rec: &Record<'_>, name: &str) -> Result<Vec<u8>, Failure> {
    rec.hex(name)
        .map_err(|e| Failure::new(check, rec.id(), e.to_string()))
}

fn ensure(
    cond: bool,
    check: &'static str,
    case: impl Into<String>,
    detail: impl Into<String>,
) -> Result<(), Failure> {
    if cond {
        Ok(())
    } else {
        Err(Failure::new(check, case, detail))
    }
}

fn aead(
    p: &dyn CryptoProvider,
    id: AeadId,
    check: &'static str,
) -> Result<&'static dyn AeadAlgorithm, Failure> {
    p.tls13_cipher_suites()
        .iter()
        .map(|s| s.aead())
        .chain(p.tls12_cipher_suites().iter().map(|s| s.aead()))
        .find(|a| a.id() == id)
        .ok_or_else(|| Failure::new(check, format!("{id:?}"), "the provider has no such AEAD"))
}

fn sn_mask(
    p: &dyn CryptoProvider,
    id: SnMaskId,
    check: &'static str,
) -> Result<&'static dyn SnMaskAlgorithm, Failure> {
    p.tls13_cipher_suites()
        .iter()
        .map(|s| s.sn_mask())
        .find(|a| a.id() == id)
        .ok_or_else(|| {
            Failure::new(
                check,
                format!("{id:?}"),
                "the provider has no such record number mask",
            )
        })
}

fn hkdf(
    p: &dyn CryptoProvider,
    alg: HashAlgorithm,
    check: &'static str,
) -> Result<&'static dyn Hkdf, Failure> {
    p.hkdf(alg).ok_or_else(|| {
        Failure::new(
            check,
            format!("{alg:?}"),
            "the provider has no HKDF for this hash",
        )
    })
}

fn group(
    p: &dyn CryptoProvider,
    name: NamedGroup,
    check: &'static str,
) -> Result<&'static dyn KxGroup, Failure> {
    p.kx_group(name)
        .ok_or_else(|| Failure::new(check, format!("{name:?}"), "the provider has no such group"))
}

const ALL_AEADS: [AeadId; 3] = [
    AeadId::Aes128Gcm,
    AeadId::Aes256Gcm,
    AeadId::ChaCha20Poly1305,
];
const ALL_HASHES: [HashAlgorithm; 2] = [HashAlgorithm::Sha256, HashAlgorithm::Sha384];
const ECDHE_GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
];

fn nonce(bytes: &[u8]) -> Option<[u8; NONCE_LEN]> {
    bytes.try_into().ok()
}

// ------------------------------------------------------------------ suites

/// Every listed suite matches its code point; the required suites, hashes,
/// HMACs, HKDFs and groups are present; group names are unique.
pub fn suites(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "suites";
    let mut n = 0usize;
    for s in p.tls13_cipher_suites() {
        s.validate()
            .map_err(|e| Failure::new(C, format!("{:?}", s.suite()), e.to_string()))?;
        n = n.saturating_add(1);
    }
    for s in p.tls12_cipher_suites() {
        s.validate()
            .map_err(|e| Failure::new(C, format!("{:?}", s.suite()), e.to_string()))?;
        ensure(
            s.fixed_iv_len().saturating_add(s.explicit_nonce_len()) == NONCE_LEN,
            C,
            format!("{:?}", s.suite()),
            "DTLS 1.2 nonce parts do not add up to 12 bytes",
        )?;
        n = n.saturating_add(1);
    }
    for suite in [
        CipherSuite::TLS_AES_128_GCM_SHA256,
        CipherSuite::TLS_AES_256_GCM_SHA384,
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
    ] {
        ensure(
            p.tls13_suite(suite).is_some(),
            C,
            format!("{suite:?}"),
            "required TLS 1.3 suite missing",
        )?;
    }
    for suite in [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ] {
        ensure(
            p.tls12_suite(suite).is_some(),
            C,
            format!("{suite:?}"),
            "required DTLS 1.2 suite missing",
        )?;
    }
    for alg in ALL_HASHES {
        let case = format!("{alg:?}");
        ensure(
            p.hash(alg).map(|h| h.algorithm()) == Some(alg),
            C,
            case.clone(),
            "hash missing or wrong",
        )?;
        ensure(
            p.hmac(alg).map(|h| h.hash()) == Some(alg),
            C,
            case.clone(),
            "HMAC missing or wrong",
        )?;
        ensure(
            p.hkdf(alg).map(|h| h.hash()) == Some(alg),
            C,
            case.clone(),
            "HKDF missing or wrong",
        )?;
        ensure(
            p.hmac(alg).map(|h| h.tag_len()) == Some(alg.output_len()),
            C,
            case,
            "HMAC tag length",
        )?;
        n = n.saturating_add(1);
    }
    for name in ECDHE_GROUPS {
        ensure(
            p.kx_group(name).is_some(),
            C,
            format!("{name:?}"),
            "required group missing",
        )?;
    }
    let groups = p.kx_groups();
    for (i, g) in groups.iter().enumerate() {
        let dup = groups
            .iter()
            .skip(i.saturating_add(1))
            .any(|h| h.name() == g.name());
        ensure(!dup, C, format!("{:?}", g.name()), "group listed twice")?;
        ensure(
            g.name().client_share_len().is_some(),
            C,
            format!("{:?}", g.name()),
            "unknown group",
        )?;
        n = n.saturating_add(1);
    }
    for scheme in crate::crypto::SUPPORTED_SCHEMES {
        ensure(
            p.signature_verifier().supported_schemes().contains(scheme),
            C,
            format!("{scheme:?}"),
            "required signature scheme missing",
        )?;
    }
    Ok(n)
}

// ------------------------------------------------------------------ hashes

/// NIST CAVP SHA-256 and SHA-384 vectors.
pub fn hash_kat(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "hash_kat";
    let mut n = 0usize;
    for (alg, text) in [
        (HashAlgorithm::Sha256, vectors::NIST_SHA256),
        (HashAlgorithm::Sha384, vectors::NIST_SHA384),
    ] {
        let hash = p
            .hash(alg)
            .ok_or_else(|| Failure::new(C, format!("{alg:?}"), "missing"))?;
        for rec in parse(C, text)? {
            let msg = field(C, &rec, "msg")?;
            let md = field(C, &rec, "md")?;
            let got = hash.hash(&msg);
            ensure(
                got.as_bytes() == md.as_slice(),
                C,
                rec.id(),
                format!("got {}", encode_hex(got.as_bytes())),
            )?;
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// Incremental hashing equals one-shot hashing for every split point, and
/// `current` and `fork` do not disturb the running state.
pub fn hash_incremental(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "hash_incremental";
    let mut n = 0usize;
    let data: Vec<u8> = (0..=255u8).cycle().take(300).collect();
    for alg in ALL_HASHES {
        let hash = p
            .hash(alg)
            .ok_or_else(|| Failure::new(C, format!("{alg:?}"), "missing"))?;
        let whole = hash.hash(&data);
        ensure(
            whole.len() == alg.output_len(),
            C,
            format!("{alg:?}"),
            "output length",
        )?;
        for split in [
            0usize, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 299, 300,
        ] {
            let (a, b) = data.split_at(split.min(data.len()));
            let mut ctx = hash.start();
            ctx.update(a);
            let prefix = ctx.current();
            ensure(
                prefix == hash.hash(a),
                C,
                format!("{alg:?} split {split}"),
                "current() of the prefix",
            )?;
            let fork = ctx.fork();
            ctx.update(b);
            ensure(
                fork.finish() == hash.hash(a),
                C,
                format!("{alg:?} split {split}"),
                "fork() changed",
            )?;
            ensure(
                ctx.finish() == whole,
                C,
                format!("{alg:?} split {split}"),
                "incremental differs",
            )?;
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// RFC 4231 and Wycheproof HMAC vectors; multi-slice input equals the
/// concatenation.
pub fn hmac_kat(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "hmac_kat";
    let mut n = 0usize;
    for (alg, texts) in [
        (
            HashAlgorithm::Sha256,
            [
                vectors::RFC4231_HMAC_SHA256,
                vectors::WYCHEPROOF_HMAC_SHA256,
            ],
        ),
        (
            HashAlgorithm::Sha384,
            [
                vectors::RFC4231_HMAC_SHA384,
                vectors::WYCHEPROOF_HMAC_SHA384,
            ],
        ),
    ] {
        let hmac = p
            .hmac(alg)
            .ok_or_else(|| Failure::new(C, format!("{alg:?}"), "missing"))?;
        for text in texts {
            for rec in parse(C, text)? {
                let key = field(C, &rec, "key")?;
                let msg = field(C, &rec, "msg")?;
                let tag = field(C, &rec, "tag")?;
                let k = hmac.with_key(&key);
                let got = k.sign(&[&msg]);
                ensure(got.len() == alg.output_len(), C, rec.id(), "tag length")?;
                let prefix = got.as_bytes().get(..tag.len());
                match rec.result() {
                    Expect::Valid => {
                        ensure(prefix == Some(tag.as_slice()), C, rec.id(), "tag differs")?
                    }
                    Expect::Invalid => ensure(
                        prefix != Some(tag.as_slice()),
                        C,
                        rec.id(),
                        "invalid tag matched",
                    )?,
                    Expect::Acceptable => {}
                }
                let (a, b) = msg.split_at(msg.len() / 2);
                ensure(
                    k.sign(&[a, &[], b]).as_bytes() == got.as_bytes(),
                    C,
                    rec.id(),
                    "multi-slice input differs",
                )?;
                n = n.saturating_add(1);
            }
        }
    }
    Ok(n)
}

// ------------------------------------------------------------------ HKDF

/// RFC 5869 (PRK and OKM) and Wycheproof HKDF vectors.
pub fn hkdf_kat(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "hkdf_kat";
    let mut n = 0usize;
    for (alg, text) in [
        (HashAlgorithm::Sha256, vectors::RFC5869_HKDF_SHA256),
        (HashAlgorithm::Sha256, vectors::WYCHEPROOF_HKDF_SHA256),
        (HashAlgorithm::Sha384, vectors::WYCHEPROOF_HKDF_SHA384),
    ] {
        let h = hkdf(p, alg, C)?;
        for rec in parse(C, text)? {
            let ikm = field(C, &rec, "ikm")?;
            let salt = field(C, &rec, "salt")?;
            let info = field(C, &rec, "info")?;
            let size = rec
                .number("size")
                .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?;
            let okm = field(C, &rec, "okm")?;
            let prk = h.extract(if salt.is_empty() { None } else { Some(&salt) }, &ikm);
            ensure(prk.len() == alg.output_len(), C, rec.id(), "PRK length")?;
            if salt.is_empty() {
                let prk2 = h.extract(Some(&[]), &ikm);
                ensure(
                    p.ct_eq(prk.secret_bytes(), prk2.secret_bytes()),
                    C,
                    rec.id(),
                    "empty salt differs from no salt",
                )?;
            }
            if rec.has("prk") {
                let want = field(C, &rec, "prk")?;
                ensure(
                    prk.secret_bytes() == want.as_slice(),
                    C,
                    rec.id(),
                    "PRK differs",
                )?;
            }
            let mut out = vec![0u8; size];
            let r = h.expand(&prk, &[&info], &mut out);
            match rec.result() {
                Expect::Valid => {
                    r.map_err(|e| Failure::new(C, rec.id(), format!("expand failed: {e}")))?;
                    ensure(out == okm, C, rec.id(), "OKM differs")?;
                    // info split over slices gives the same output
                    let (a, b) = info.split_at(info.len() / 2);
                    let mut out2 = vec![0u8; size];
                    h.expand(&prk, &[a, b], &mut out2)
                        .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?;
                    ensure(out2 == okm, C, rec.id(), "split info differs")?;
                }
                Expect::Invalid => ensure(r.is_err(), C, rec.id(), "invalid case accepted")?,
                Expect::Acceptable => {}
            }
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// The HKDF limits of [`check_expand`](crate::crypto::check_expand) at their edges.
pub fn hkdf_limits(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "hkdf_limits";
    let mut n = 0usize;
    for alg in ALL_HASHES {
        let h = hkdf(p, alg, C)?;
        let len = alg.output_len();
        let max = alg.max_expand_len();
        let case = |s: &str| format!("{alg:?} {s}");
        let prk = h.extract(None, b"ikm");
        let mut out = vec![0u8; max.saturating_add(1)];
        let ok = |r: Result<(), CryptoError>, s: &str| {
            r.map_err(|e| Failure::new(C, case(s), e.to_string()))
        };
        ok(
            h.expand(&prk, &[], out.get_mut(..0).unwrap_or_default()),
            "L = 0",
        )?;
        ok(
            h.expand(&prk, &[], out.get_mut(..1).unwrap_or_default()),
            "L = 1",
        )?;
        ok(
            h.expand(&prk, &[b"x"], out.get_mut(..max).unwrap_or_default()),
            "L = max",
        )?;
        // The first HashLen bytes of a long output equal a short output
        // (T(1) does not depend on L).
        let first: Vec<u8> = out.get(..len).unwrap_or_default().to_vec();
        let mut short = vec![0u8; len];
        ok(h.expand(&prk, &[b"x"], &mut short), "L = HashLen")?;
        ensure(first == short, C, case("prefix"), "output depends on L")?;
        ensure(
            h.expand(&prk, &[], &mut out)
                == Err(CryptoError::OutputTooLong {
                    max,
                    requested: max.saturating_add(1),
                }),
            C,
            case("L = max + 1"),
            "not refused",
        )?;
        let short_prk = Secret::new(&vec![1u8; len.saturating_sub(1)])
            .map_err(|e| Failure::new(C, case("short PRK"), e.to_string()))?;
        ensure(
            matches!(
                h.expand(&short_prk, &[], &mut short),
                Err(CryptoError::InvalidLength { .. })
            ),
            C,
            case("PRK = HashLen - 1"),
            "short PRK not refused",
        )?;
        let exact_prk = Secret::new(&vec![1u8; len])
            .map_err(|e| Failure::new(C, case("PRK"), e.to_string()))?;
        ok(h.expand(&exact_prk, &[], &mut short), "PRK = HashLen")?;
        let long_prk = Secret::new(&[1u8; crate::crypto::MAX_HASH_LEN])
            .map_err(|e| Failure::new(C, case("PRK"), e.to_string()))?;
        ok(h.expand(&long_prk, &[], &mut short), "PRK = 64")?;
        // expand_secret edges
        ensure(
            h.expand_secret(&prk, &[], 0).is_err(),
            C,
            case("secret len 0"),
            "accepted",
        )?;
        ensure(
            h.expand_secret(&prk, &[], crate::crypto::MAX_HASH_LEN)
                .is_ok(),
            C,
            case("secret len 64"),
            "refused",
        )?;
        ensure(
            h.expand_secret(&prk, &[], crate::crypto::MAX_HASH_LEN.saturating_add(1))
                .is_err(),
            C,
            case("secret len 65"),
            "accepted",
        )?;
        let s = h
            .expand_secret(&prk, &[b"x"], len)
            .map_err(|e| Failure::new(C, case("secret"), e.to_string()))?;
        ensure(
            s.secret_bytes() == first.as_slice(),
            C,
            case("secret"),
            "expand_secret differs",
        )?;
        n = n.saturating_add(9);
    }
    Ok(n)
}

// ------------------------------------------------------------------ AEAD

/// The ways a 12-byte KAT nonce `n` is reached through the sequence-number
/// API: `(mode, seq)` with `mode.nonce(seq) == n`.
fn nonce_routes(id: AeadId, n: &[u8; NONCE_LEN]) -> Vec<(&'static str, NonceMode, u64)> {
    let mut routes = Vec::new();
    // XOR form with seq 0: the IV is the nonce.
    if let Ok(m) = NonceMode::xor(n) {
        routes.push(("xor, seq 0", m, 0));
    }
    // XOR form with a nonzero seq: IV = n XOR (0^32 || seq), so that the key
    // must XOR seq into the last 8 bytes (RFC 8446 §5.3).
    let seq = 0x0102_0304_a5b6_c7d8u64;
    let mut iv = *n;
    for (b, x) in iv.iter_mut().skip(4).zip(seq.to_be_bytes()) {
        *b ^= x;
    }
    if let Ok(m) = NonceMode::xor(&iv) {
        routes.push(("xor, seq != 0", m, seq));
    }
    // DTLS 1.2 AES-GCM: salt = n[..4], explicit nonce = n[4..] (RFC 5288 §3).
    if matches!(id, AeadId::Aes128Gcm | AeadId::Aes256Gcm) {
        let (salt, explicit) = n.split_at(4);
        if let (Ok(m), Ok(e)) = (NonceMode::tls12_gcm(salt), <[u8; 8]>::try_from(explicit)) {
            routes.push(("tls12 gcm", m, u64::from_be_bytes(e)));
        }
    }
    routes
}

fn aead_case(
    p: &dyn CryptoProvider,
    id: AeadId,
    rec: &Record<'_>,
    check: &'static str,
) -> Result<(), Failure> {
    let alg = aead(p, id, check)?;
    let key = field(check, rec, "key")?;
    let iv = field(check, rec, "iv")?;
    let aad = field(check, rec, "aad")?;
    let msg = field(check, rec, "msg")?;
    let ct = field(check, rec, "ct")?;
    let tag = field(check, rec, "tag")?;
    let Some(nonce) = nonce(&iv) else {
        return ensure(
            rec.result() != Expect::Valid,
            check,
            rec.id(),
            "valid case with a non-12-byte nonce",
        );
    };
    let sealed_want = [ct.as_slice(), tag.as_slice()].concat();
    for (route, mode, seq) in nonce_routes(id, &nonce) {
        let case = format!("{} ({route})", rec.id());
        ensure(
            mode.nonce(seq) == nonce,
            check,
            case.clone(),
            "nonce construction",
        )?;
        let k = alg
            .new_key(&key, mode)
            .map_err(|e| Failure::new(check, case.clone(), e.to_string()))?;
        let mut sealed = sealed_want.clone();
        match rec.result() {
            Expect::Valid => {
                let mut buf = msg.clone();
                buf.resize(msg.len().saturating_add(TAG_LEN), 0);
                let len = k
                    .seal_in_place(seq, &aad, &mut buf, msg.len())
                    .map_err(|e| Failure::new(check, case.clone(), format!("seal: {e}")))?;
                ensure(
                    len == sealed.len() && buf == sealed,
                    check,
                    case.clone(),
                    "seal output differs",
                )?;
                let opened = k
                    .open_in_place(seq, &aad, &mut sealed)
                    .map_err(|e| Failure::new(check, case.clone(), format!("open: {e}")))?;
                ensure(opened == msg.as_slice(), check, case, "open output differs")?;
            }
            Expect::Invalid => ensure(
                k.open_in_place(seq, &aad, &mut sealed) == Err(CryptoError::OpenFailed),
                check,
                case,
                "invalid ciphertext opened",
            )?,
            Expect::Acceptable => {}
        }
    }
    Ok(())
}

/// NIST CAVP GCM, RFC 8439 (and RFC 9001 A.5) and Wycheproof AEAD vectors,
/// sealing and opening.
pub fn aead_kat(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "aead_kat";
    let mut n = 0usize;
    for (id, text) in [
        (Some(AeadId::Aes128Gcm), vectors::NIST_AES128_GCM),
        (Some(AeadId::Aes256Gcm), vectors::NIST_AES256_GCM),
        (None, vectors::WYCHEPROOF_AES_GCM),
        (
            Some(AeadId::ChaCha20Poly1305),
            vectors::RFC8439_CHACHA20_POLY1305,
        ),
        (
            Some(AeadId::ChaCha20Poly1305),
            vectors::WYCHEPROOF_CHACHA20_POLY1305,
        ),
    ] {
        for rec in parse(C, text)? {
            let id = match id {
                Some(id) => id,
                // Wycheproof AES-GCM mixes key sizes.
                None => match field(C, &rec, "key")?.len() {
                    16 => AeadId::Aes128Gcm,
                    32 => AeadId::Aes256Gcm,
                    other => {
                        return Err(Failure::new(C, rec.id(), format!("key of {other} bytes")));
                    }
                },
            };
            aead_case(p, id, &rec, C)?;
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// Every single-bit change to the tag, the ciphertext or the AAD, another
/// sequence number (so another nonce), a different key, and every
/// truncation make opening fail.
pub fn aead_tamper(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "aead_tamper";
    let mut n = 0usize;
    for id in ALL_AEADS {
        let alg = aead(p, id, C)?;
        let key: Vec<u8> = (1..=u8::try_from(id.key_len()).unwrap_or(32)).collect();
        let mode = || {
            NonceMode::xor(&[7u8; NONCE_LEN]).map_err(|e| Failure::new(C, "mode", e.to_string()))
        };
        let k = alg
            .new_key(&key, mode()?)
            .map_err(|e| Failure::new(C, format!("{id:?}"), e.to_string()))?;
        let seq = 1000u64;
        let aad = *b"dtls13 aad 13by";
        let msg = *b"seventeen bytes!!";
        let mut sealed = msg.to_vec();
        sealed.resize(msg.len().saturating_add(TAG_LEN), 0);
        k.seal_in_place(seq, &aad, &mut sealed, msg.len())
            .map_err(|e| Failure::new(C, format!("{id:?}"), e.to_string()))?;
        let case = |s: String| format!("{id:?} {s}");
        let refused = |key: &dyn crate::crypto::AeadKey, seq: u64, aad: &[u8], mut buf: Vec<u8>| {
            key.open_in_place(seq, aad, &mut buf) == Err(CryptoError::OpenFailed)
        };
        // ciphertext and tag bits
        for byte in 0..sealed.len() {
            for bit in 0..8u32 {
                let mut t = sealed.clone();
                if let Some(b) = t.get_mut(byte) {
                    *b ^= 1u8.rotate_left(bit);
                }
                ensure(
                    refused(&*k, seq, &aad, t),
                    C,
                    case(format!("flip byte {byte} bit {bit}")),
                    "opened",
                )?;
                n = n.saturating_add(1);
            }
        }
        // AAD bits, and AAD length changes
        for byte in 0..aad.len() {
            for bit in 0..8u32 {
                let mut a = aad;
                if let Some(b) = a.get_mut(byte) {
                    *b ^= 1u8.rotate_left(bit);
                }
                ensure(
                    refused(&*k, seq, &a, sealed.clone()),
                    C,
                    case(format!("AAD byte {byte} bit {bit}")),
                    "opened",
                )?;
                n = n.saturating_add(1);
            }
        }
        ensure(
            refused(&*k, seq, aad.get(..14).unwrap_or_default(), sealed.clone()),
            C,
            case("short AAD".into()),
            "opened",
        )?;
        ensure(
            refused(&*k, seq, &[aad.as_slice(), &[0]].concat(), sealed.clone()),
            C,
            case("long AAD".into()),
            "opened",
        )?;
        // every bit of the sequence number changes the nonce
        for bit in 0..64u32 {
            ensure(
                refused(&*k, seq ^ (1u64 << bit), &aad, sealed.clone()),
                C,
                case(format!("seq bit {bit}")),
                "opened",
            )?;
            n = n.saturating_add(1);
        }
        // the same key with another IV
        let other_iv = alg
            .new_key(
                &key,
                NonceMode::xor(&[8u8; NONCE_LEN])
                    .map_err(|e| Failure::new(C, "mode", e.to_string()))?,
            )
            .map_err(|e| Failure::new(C, case("iv".into()), e.to_string()))?;
        ensure(
            refused(&*other_iv, seq, &aad, sealed.clone()),
            C,
            case("other IV".into()),
            "opened",
        )?;
        // another key
        let mut other = key.clone();
        if let Some(b) = other.last_mut() {
            *b ^= 1;
        }
        let k2 = alg
            .new_key(&other, mode()?)
            .map_err(|e| Failure::new(C, case("key".into()), e.to_string()))?;
        ensure(
            refused(&*k2, seq, &aad, sealed.clone()),
            C,
            case("wrong key".into()),
            "opened",
        )?;
        // every truncation, including below the tag length
        for len in 0..sealed.len() {
            let t = sealed.get(..len).unwrap_or_default().to_vec();
            ensure(
                refused(&*k, seq, &aad, t),
                C,
                case(format!("truncated to {len}")),
                "opened",
            )?;
            n = n.saturating_add(1);
        }
        // appended byte
        ensure(
            refused(&*k, seq, &aad, [sealed.as_slice(), &[0]].concat()),
            C,
            case("extended".into()),
            "opened",
        )?;
        // and the original still opens
        let mut ok = sealed.clone();
        let opened = k
            .open_in_place(seq, &aad, &mut ok)
            .map_err(|e| Failure::new(C, case("original".into()), e.to_string()))?;
        ensure(
            opened == msg.as_slice(),
            C,
            case("original".into()),
            "round trip",
        )?;
        n = n.saturating_add(4);
    }
    Ok(n)
}

/// Key and IV lengths, buffer sizes, round trips at the record size edges,
/// and the sealing sequence rule: a key never seals twice with the same or
/// an older sequence number, so the API cannot reuse a nonce.
pub fn aead_bounds(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "aead_bounds";
    let mut n = 0usize;
    // RFC 8446 §5.2 and RFC 9147 §4: plaintext up to 2^14 bytes plus the
    // content type and up to 255 bytes of padding.
    const MAX_RECORD: usize = (1 << 14) + 256;
    let mode = |iv: u8| {
        NonceMode::xor(&[iv; NONCE_LEN]).map_err(|e| Failure::new(C, "mode", e.to_string()))
    };
    for len in [0usize, 11, 13, 16] {
        ensure(
            NonceMode::xor(&vec![0; len]).is_err(),
            C,
            format!("IV of {len} bytes"),
            "accepted",
        )?;
    }
    for len in [0usize, 3, 5, 8, 12] {
        ensure(
            NonceMode::tls12_gcm(&vec![0; len]).is_err(),
            C,
            format!("salt of {len} bytes"),
            "accepted",
        )?;
    }
    for id in ALL_AEADS {
        let alg = aead(p, id, C)?;
        let case = |s: String| format!("{id:?} {s}");
        ensure(alg.id() == id, C, case("id".into()), "id")?;
        for len in [
            0,
            1,
            id.key_len().saturating_sub(1),
            id.key_len().saturating_add(1),
            64,
        ] {
            ensure(
                matches!(
                    alg.new_key(&vec![0u8; len], mode(1)?),
                    Err(CryptoError::InvalidLength { .. })
                ),
                C,
                case(format!("key of {len} bytes")),
                "not refused",
            )?;
            n = n.saturating_add(1);
        }
        // the salt form exists only for AES-GCM (RFC 5288 vs RFC 7905)
        let salt =
            NonceMode::tls12_gcm(&[1; 4]).map_err(|e| Failure::new(C, "salt", e.to_string()))?;
        let r = alg.new_key(&vec![9u8; id.key_len()], salt);
        if id == AeadId::ChaCha20Poly1305 {
            ensure(
                matches!(r, Err(CryptoError::UnsupportedAlgorithm)),
                C,
                case("salt form".into()),
                "accepted for ChaCha20-Poly1305",
            )?;
        } else {
            ensure(
                r.is_ok(),
                C,
                case("salt form".into()),
                "refused for AES-GCM",
            )?;
        }
        let k = alg
            .new_key(&vec![9u8; id.key_len()], mode(1)?)
            .map_err(|e| Failure::new(C, case("key".into()), e.to_string()))?;
        let mut seq = 0u64;
        for len in [0usize, 1, 15, 16, 17, 255, 256, 1 << 14, MAX_RECORD] {
            let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            // one spare byte after the output must stay untouched
            let mut buf = msg.clone();
            buf.resize(len.saturating_add(TAG_LEN).saturating_add(1), 0xee);
            let out = k
                .seal_in_place(seq, b"", &mut buf, len)
                .map_err(|e| Failure::new(C, case(format!("seal {len}")), e.to_string()))?;
            ensure(
                out == len.saturating_add(TAG_LEN),
                C,
                case(format!("seal {len}")),
                "length",
            )?;
            ensure(
                buf.last() == Some(&0xee),
                C,
                case(format!("seal {len}")),
                "wrote past the output",
            )?;
            buf.truncate(out);
            let opened = k
                .open_in_place(seq, b"", &mut buf)
                .map_err(|e| Failure::new(C, case(format!("open {len}")), e.to_string()))?;
            ensure(
                opened == msg.as_slice(),
                C,
                case(format!("open {len}")),
                "round trip",
            )?;
            // one byte too small: refused before the sequence number is used
            let mut small = msg.clone();
            small.resize(len.saturating_add(TAG_LEN).saturating_sub(1), 0);
            ensure(
                k.seal_in_place(seq.saturating_add(1), b"", &mut small, len)
                    == Err(CryptoError::BufferTooSmall {
                        needed: len.saturating_add(TAG_LEN),
                    }),
                C,
                case(format!("seal {len} into a short buffer")),
                "not refused",
            )?;
            seq = seq.saturating_add(1);
            n = n.saturating_add(3);
        }
        // plaintext_len beyond the buffer, and at usize::MAX: refused, no panic
        let mut buf = vec![0u8; 32];
        ensure(
            k.seal_in_place(seq, b"", &mut buf, 33).is_err(),
            C,
            case("plaintext_len > buf".into()),
            "accepted",
        )?;
        ensure(
            k.seal_in_place(seq, b"", &mut buf, usize::MAX).is_err(),
            C,
            case("plaintext_len = MAX".into()),
            "accepted",
        )?;
        // open of an empty buffer
        ensure(
            k.open_in_place(seq, b"", &mut []) == Err(CryptoError::OpenFailed),
            C,
            case("open empty".into()),
            "accepted",
        )?;
        // the sealing sequence rule, on a fresh key
        let k = alg
            .new_key(&vec![5u8; id.key_len()], mode(2)?)
            .map_err(|e| Failure::new(C, case("key".into()), e.to_string()))?;
        let seal = |seq: u64| {
            let mut b = [0u8; TAG_LEN];
            k.seal_in_place(seq, b"", &mut b, 0)
        };
        let steps: [(u64, bool); 8] = [
            (5, true),
            (5, false),
            (4, false),
            (0, false),
            (6, true),
            (1 << 40, true),
            (u64::MAX, true),
            (u64::MAX, false),
        ];
        for (seq, ok) in steps {
            let r = seal(seq);
            let good = if ok {
                r.is_ok()
            } else {
                r == Err(CryptoError::SequenceReused)
            };
            ensure(good, C, case(format!("seal seq {seq}")), format!("{r:?}"))?;
            n = n.saturating_add(1);
        }
        // opening is not restricted: an old record still opens
        let k = alg
            .new_key(&vec![5u8; id.key_len()], mode(2)?)
            .map_err(|e| Failure::new(C, case("key".into()), e.to_string()))?;
        let mut b = [0u8; TAG_LEN];
        k.seal_in_place(3, b"", &mut b, 0)
            .map_err(|e| Failure::new(C, case("seal".into()), e.to_string()))?;
        let mut later = [0u8; TAG_LEN];
        k.seal_in_place(9, b"", &mut later, 0)
            .map_err(|e| Failure::new(C, case("seal".into()), e.to_string()))?;
        ensure(
            k.open_in_place(3, b"", &mut b).is_ok(),
            C,
            case("open old seq".into()),
            "refused",
        )?;
        let l = id.limits();
        ensure(
            l.max_failed == 1 << 36,
            C,
            case("limits".into()),
            "failure limit is not 2^36",
        )?;
        n = n.saturating_add(5);
    }
    Ok(n)
}

// ------------------------------------------------------------------ record number mask

/// RFC 9001 Appendix A, FIPS 197 Appendix C and RFC 8439 §2.3.2 masks.
pub fn sn_mask_kat(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "sn_mask_kat";
    let mut n = 0usize;
    for rec in parse(C, vectors::SN_MASK)? {
        let id = match rec
            .text("cipher")
            .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?
        {
            "aes128" => SnMaskId::Aes128,
            "aes256" => SnMaskId::Aes256,
            "chacha20" => SnMaskId::ChaCha20,
            other => return Err(Failure::new(C, rec.id(), format!("unknown cipher {other}"))),
        };
        let alg = sn_mask(p, id, C)?;
        let key = field(C, &rec, "key")?;
        let sample: [u8; SN_SAMPLE_LEN] = field(C, &rec, "sample")?
            .try_into()
            .map_err(|_| Failure::new(C, rec.id(), "sample is not 16 bytes"))?;
        let want = field(C, &rec, "mask")?;
        let k = alg
            .new_key(&key)
            .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?;
        let got = k
            .mask(&sample)
            .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?;
        ensure(
            want.get(..got.len()) == Some(got.as_slice()),
            C,
            rec.id(),
            format!("got {}", encode_hex(&got)),
        )?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// Mask key lengths, and that every suite pairs its AEAD with the matching
/// mask.
pub fn sn_mask_bounds(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "sn_mask_bounds";
    let mut n = 0usize;
    for id in [SnMaskId::Aes128, SnMaskId::Aes256, SnMaskId::ChaCha20] {
        let alg = sn_mask(p, id, C)?;
        for len in [
            0,
            1,
            id.key_len().saturating_sub(1),
            id.key_len().saturating_add(1),
        ] {
            ensure(
                matches!(
                    alg.new_key(&vec![0u8; len]),
                    Err(CryptoError::InvalidLength { .. })
                ),
                C,
                format!("{id:?} key of {len} bytes"),
                "not refused",
            )?;
            n = n.saturating_add(1);
        }
        let k = alg
            .new_key(&vec![3u8; id.key_len()])
            .map_err(|e| Failure::new(C, format!("{id:?}"), e.to_string()))?;
        // the mask depends on the sample
        let a = k
            .mask(&[0u8; SN_SAMPLE_LEN])
            .map_err(|e| Failure::new(C, format!("{id:?}"), e.to_string()))?;
        let b = k
            .mask(&[1u8; SN_SAMPLE_LEN])
            .map_err(|e| Failure::new(C, format!("{id:?}"), e.to_string()))?;
        let c = k
            .mask(&[1u8; SN_SAMPLE_LEN])
            .map_err(|e| Failure::new(C, format!("{id:?}"), e.to_string()))?;
        ensure(
            a != b && b == c,
            C,
            format!("{id:?}"),
            "mask is not a function of the sample",
        )?;
        n = n.saturating_add(1);
    }
    for s in p.tls13_cipher_suites() {
        ensure(
            s.sn_mask().id() == s.aead().id().sn_mask()
                && s.sn_mask().id().key_len() == s.aead().id().key_len(),
            C,
            format!("{:?}", s.suite()),
            "mask does not match the AEAD",
        )?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

// ------------------------------------------------------------------ random and comparison

/// The random generator fills buffers of any size and does not repeat.
pub fn random(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "random";
    p.fill_random(&mut [])
        .map_err(|e| Failure::new(C, "0 bytes", e.to_string()))?;
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for i in 0..64 {
        let mut b = [0u8; 32];
        p.fill_random(&mut b)
            .map_err(|e| Failure::new(C, format!("draw {i}"), e.to_string()))?;
        ensure(b != [0u8; 32], C, format!("draw {i}"), "all zero")?;
        ensure(
            !seen.contains(&b),
            C,
            format!("draw {i}"),
            "repeated output",
        )?;
        seen.push(b);
    }
    let mut big = vec![0u8; 1 << 16];
    p.fill_random(&mut big)
        .map_err(|e| Failure::new(C, "64 KiB", e.to_string()))?;
    // every byte value appears in 64 KiB of random data (failure chance
    // about 256 * (255/256)^65536, which is negligible)
    let mut counts = [0usize; 256];
    for b in &big {
        if let Some(c) = counts.get_mut(usize::from(*b)) {
            *c = c.saturating_add(1);
        }
    }
    ensure(
        counts.iter().all(|c| *c > 0),
        C,
        "64 KiB",
        "a byte value never appears",
    )?;
    Ok(66)
}

/// `ct_eq` agrees with `==`, including different lengths.
pub fn ct_eq(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "ct_eq";
    let mut n = 0usize;
    let a: Vec<u8> = (0..48u8).collect();
    ensure(p.ct_eq(&[], &[]), C, "empty", "unequal")?;
    ensure(p.ct_eq(&a, &a.clone()), C, "same", "unequal")?;
    ensure(
        !p.ct_eq(&a, a.get(..47).unwrap_or_default()),
        C,
        "prefix",
        "equal",
    )?;
    ensure(
        !p.ct_eq(&a, &[a.as_slice(), &[0]].concat()),
        C,
        "extended",
        "equal",
    )?;
    ensure(!p.ct_eq(&[], &[0]), C, "empty vs one", "equal")?;
    for i in 0..a.len() {
        let mut b = a.clone();
        if let Some(x) = b.get_mut(i) {
            *x ^= 0x01;
        }
        ensure(!p.ct_eq(&a, &b), C, format!("differs at {i}"), "equal")?;
        n = n.saturating_add(1);
    }
    Ok(n.saturating_add(5))
}

// ------------------------------------------------------------------ key exchange

/// For every group: share lengths, both sides agree, secrets have the right
/// length and differ between runs.
pub fn kx_agreement(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "kx_agreement";
    let mut n = 0usize;
    for g in p.kx_groups() {
        let name = g.name();
        let case = format!("{name:?}");
        let client_len = name
            .client_share_len()
            .ok_or_else(|| Failure::new(C, case.clone(), "unknown group"))?;
        let server_len = name
            .server_share_len()
            .ok_or_else(|| Failure::new(C, case.clone(), "unknown group"))?;
        let mut last: Option<Vec<u8>> = None;
        for _ in 0..8 {
            let pending = g
                .start()
                .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
            ensure(pending.group() == name, C, case.clone(), "pending group")?;
            ensure(
                pending.share().len() == client_len,
                C,
                case.clone(),
                "client share length",
            )?;
            let share = pending.share().to_vec();
            let accepted = g
                .accept(&share)
                .map_err(|e| Failure::new(C, case.clone(), format!("accept: {e}")))?;
            ensure(
                accepted.share().len() == server_len,
                C,
                case.clone(),
                "server share length",
            )?;
            let secret = pending
                .finish(accepted.share())
                .map_err(|e| Failure::new(C, case.clone(), format!("finish: {e}")))?;
            ensure(
                p.ct_eq(secret.secret_bytes(), accepted.secret().secret_bytes()),
                C,
                case.clone(),
                "secrets differ",
            )?;
            let want_len = match name {
                NamedGroup::SECP384R1 => 48,
                NamedGroup::X25519_MLKEM768 => 64,
                _ => 32,
            };
            ensure(secret.len() == want_len, C, case.clone(), "secret length")?;
            ensure(
                last.as_deref() != Some(secret.secret_bytes()),
                C,
                case.clone(),
                "secret repeated",
            )?;
            last = Some(secret.secret_bytes().to_vec());
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// Shares of the wrong length are refused with `BadShareLength`, on both
/// sides, at length 0, length - 1 and length + 1.
pub fn kx_bad_lengths(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "kx_bad_lengths";
    let mut n = 0usize;
    for g in p.kx_groups() {
        let name = g.name();
        let client_len = name.client_share_len().unwrap_or(0);
        let server_len = name.server_share_len().unwrap_or(0);
        let good = g
            .start()
            .map_err(|e| Failure::new(C, format!("{name:?}"), e.to_string()))?;
        for len in [
            0,
            1,
            client_len.saturating_sub(1),
            client_len.saturating_add(1),
        ] {
            let mut share = good.share().to_vec();
            share.resize(len, 4);
            let r = g.accept(&share);
            ensure(
                matches!(r, Err(KxError::BadShareLength { expected, len: l }) if expected == client_len && l == len),
                C,
                format!("{name:?} client share of {len} bytes"),
                format!("got {r:?}"),
            )?;
            n = n.saturating_add(1);
        }
        let accepted = g
            .accept(good.share())
            .map_err(|e| Failure::new(C, format!("{name:?}"), e.to_string()))?;
        for len in [
            0,
            1,
            server_len.saturating_sub(1),
            server_len.saturating_add(1),
        ] {
            let pending = g
                .start()
                .map_err(|e| Failure::new(C, format!("{name:?}"), e.to_string()))?;
            let mut share = accepted.share().to_vec();
            share.resize(len, 4);
            let r = pending.finish(&share);
            ensure(
                matches!(r, Err(KxError::BadShareLength { expected, len: l }) if expected == server_len && l == len),
                C,
                format!("{name:?} server share of {len} bytes"),
                format!("got {r:?}"),
            )?;
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

fn expect_invalid_share(r: Result<(), KxError>) -> bool {
    matches!(
        r,
        Err(KxError::InvalidPublicKey | KxError::BadShareLength { .. })
    )
}

/// Invalid NIST-curve points: other point forms, coordinates off the curve
/// or out of range, and the Wycheproof `ecdh_*_ecpoint` cases. Compressed
/// points, which Wycheproof calls acceptable for ECDH in general, must be
/// refused in TLS (RFC 8446 §4.2.8.2).
pub fn ecdhe_invalid_points(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "ecdhe_invalid_points";
    let mut n = 0usize;
    for (name, len, text) in [
        (
            NamedGroup::SECP256R1,
            65usize,
            vectors::WYCHEPROOF_ECDH_P256,
        ),
        (
            NamedGroup::SECP384R1,
            97usize,
            vectors::WYCHEPROOF_ECDH_P384,
        ),
    ] {
        let g = group(p, name, C)?;
        let peer = g
            .start()
            .map_err(|e| Failure::new(C, format!("{name:?}"), e.to_string()))?;
        let valid = peer.share().to_vec();
        let both = |share: &[u8]| -> (bool, bool) {
            let server = expect_invalid_share(g.accept(share).map(|_| ()));
            let client = match g.start() {
                Ok(pending) => expect_invalid_share(pending.finish(share).map(|_| ())),
                Err(_) => false,
            };
            (server, client)
        };
        let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
        for form in [0u8, 2, 3, 5, 6, 7, 0xff] {
            let mut s = valid.clone();
            if let Some(b) = s.first_mut() {
                *b = form;
            }
            cases.push((format!("{name:?} form {form:#04x}"), s));
        }
        let half = len.saturating_sub(1) / 2;
        let mut zeros = vec![0u8; len];
        if let Some(b) = zeros.first_mut() {
            *b = 4;
        }
        cases.push((format!("{name:?} (0, 0)"), zeros));
        let mut ones = vec![0xffu8; len];
        if let Some(b) = ones.first_mut() {
            *b = 4;
        }
        cases.push((format!("{name:?} (2^n - 1, 2^n - 1)"), ones));
        // y flipped: off the curve (y and p - y are the only two roots)
        let mut flipped = valid.clone();
        if let Some(b) = flipped.last_mut() {
            *b ^= 1;
        }
        cases.push((format!("{name:?} y + 1 bit"), flipped));
        // the compressed form of a valid point (33 or 49 bytes)
        let mut compressed = valid
            .get(..half.saturating_add(1))
            .unwrap_or_default()
            .to_vec();
        if let Some(b) = compressed.first_mut() {
            *b = 2 | (valid.last().copied().unwrap_or(0) & 1);
        }
        cases.push((format!("{name:?} compressed"), compressed));
        for (case, share) in &cases {
            let (s, c) = both(share);
            ensure(
                s && c,
                C,
                case.clone(),
                format!("not refused (server {s}, client {c})"),
            )?;
            n = n.saturating_add(1);
        }
        for rec in parse(C, text)? {
            let public = field(C, &rec, "public")?;
            let tls_form = public.len() == len && public.first() == Some(&4);
            let (s, c) = both(&public);
            match rec.result() {
                Expect::Valid if tls_form => {
                    ensure(!s && !c, C, rec.id(), "valid point refused")?;
                }
                Expect::Invalid => ensure(
                    s && c,
                    C,
                    rec.id(),
                    format!("invalid point accepted (server {s}, client {c})"),
                )?,
                _ if !tls_form => ensure(s && c, C, rec.id(), "a non-uncompressed point accepted")?,
                _ => {}
            }
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// X25519 public values that give the all-zero shared secret (Wycheproof
/// low-order cases, RFC 7748 §6.1) are refused with `InvalidPublicKey` on
/// both sides (RFC 8446 §7.4.2); every other 32-byte value is accepted (RFC
/// 7748 §5: non-canonical values are processed as given).
pub fn x25519_low_order(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "x25519_low_order";
    let mut n = 0usize;
    let g = group(p, NamedGroup::X25519, C)?;
    for rec in parse(C, vectors::WYCHEPROOF_X25519)? {
        let public = field(C, &rec, "public")?;
        let shared = field(C, &rec, "shared")?;
        let zero = shared.iter().all(|b| *b == 0);
        let server = g.accept(&public).map(|_| ());
        let client = g
            .start()
            .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?
            .finish(&public)
            .map(|_| ());
        if zero {
            ensure(
                server == Err(KxError::InvalidPublicKey)
                    && client == Err(KxError::InvalidPublicKey),
                C,
                rec.id(),
                format!("low-order point accepted (server {server:?}, client {client:?})"),
            )?;
        } else if rec.result() == Expect::Valid {
            ensure(
                server.is_ok() && client.is_ok(),
                C,
                rec.id(),
                format!("refused: {server:?} {client:?}"),
            )?;
        }
        n = n.saturating_add(1);
    }
    Ok(n)
}

// ------------------------------------------------------------------ ML-KEM

/// ML-KEM-768 on its own: lengths, agreement, implicit rejection and bad
/// ciphertext lengths. Skipped (0 cases) when the provider has no ML-KEM.
pub fn mlkem(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "mlkem";
    let alg = KemAlgorithm::MlKem768;
    let Some(kem) = p.kem(alg) else { return Ok(0) };
    let mut n = 0usize;
    ensure(kem.algorithm() == alg, C, "algorithm", "wrong algorithm")?;
    for i in 0..8usize {
        let dk = kem
            .generate()
            .map_err(|e| Failure::new(C, format!("run {i}"), e.to_string()))?;
        ensure(
            dk.encapsulation_key().len() == alg.encapsulation_key_len(),
            C,
            format!("run {i}"),
            "ek length",
        )?;
        check_encapsulation_key(alg, dk.encapsulation_key()).map_err(|e| {
            Failure::new(
                C,
                format!("run {i}"),
                format!("own ek fails the check: {e}"),
            )
        })?;
        let enc = kem
            .encapsulate(dk.encapsulation_key())
            .map_err(|e| Failure::new(C, format!("run {i}"), e.to_string()))?;
        ensure(
            enc.ciphertext().len() == alg.ciphertext_len(),
            C,
            format!("run {i}"),
            "ct length",
        )?;
        ensure(
            enc.secret().len() == alg.shared_secret_len(),
            C,
            format!("run {i}"),
            "ss length",
        )?;
        let ss = dk
            .decapsulate(enc.ciphertext())
            .map_err(|e| Failure::new(C, format!("run {i}"), e.to_string()))?;
        ensure(
            p.ct_eq(ss.secret_bytes(), enc.secret().secret_bytes()),
            C,
            format!("run {i}"),
            "secrets differ",
        )?;
        // implicit rejection: a modified ciphertext decapsulates to another secret
        let mut ct = enc.ciphertext().to_vec();
        if let Some(b) = ct.get_mut(i.saturating_mul(97)) {
            *b ^= 1;
        }
        let other = dk
            .decapsulate(&ct)
            .map_err(|e| Failure::new(C, format!("run {i}"), format!("implicit rejection: {e}")))?;
        ensure(
            !p.ct_eq(other.secret_bytes(), ss.secret_bytes()),
            C,
            format!("run {i}"),
            "modified ciphertext gave the same secret",
        )?;
        for len in [
            0,
            alg.ciphertext_len().saturating_sub(1),
            alg.ciphertext_len().saturating_add(1),
        ] {
            let mut ct = enc.ciphertext().to_vec();
            ct.resize(len, 0);
            ensure(
                matches!(dk.decapsulate(&ct), Err(KxError::BadShareLength { .. })),
                C,
                format!("ct of {len} bytes"),
                "not refused",
            )?;
        }
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// The FIPS 203 §7.2 encapsulation key check: NIST ACVP
/// `encapsulationKeyCheck` and Wycheproof `mlkem_768_encaps` keys, through
/// [`Kem::encapsulate`](crate::crypto::Kem::encapsulate), and through
/// [`check_encapsulation_key`] itself. Skipped for the provider part when it
/// has no ML-KEM.
pub fn mlkem_key_check(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "mlkem_key_check";
    let alg = KemAlgorithm::MlKem768;
    let kem = p.kem(alg);
    let mut n = 0usize;
    for text in [
        vectors::ACVP_MLKEM768_EK_CHECK,
        vectors::WYCHEPROOF_MLKEM768_ENCAPS,
    ] {
        for rec in parse(C, text)? {
            let ek = field(C, &rec, "ek")?;
            let ours = check_encapsulation_key(alg, &ek);
            let theirs = kem.map(|k| k.encapsulate(&ek).map(|_| ()));
            match rec.result() {
                Expect::Valid => {
                    ensure(
                        ours.is_ok(),
                        C,
                        rec.id(),
                        format!("check refused a valid key: {ours:?}"),
                    )?;
                    if let Some(r) = theirs {
                        ensure(
                            r.is_ok(),
                            C,
                            rec.id(),
                            format!("encapsulate refused a valid key: {r:?}"),
                        )?;
                    }
                }
                Expect::Invalid => {
                    ensure(
                        expect_invalid_share(ours),
                        C,
                        rec.id(),
                        "check accepted an invalid key",
                    )?;
                    if let Some(r) = theirs {
                        ensure(
                            expect_invalid_share(r),
                            C,
                            rec.id(),
                            format!("encapsulate: {r:?}"),
                        )?;
                    }
                }
                Expect::Acceptable => {}
            }
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// X25519MLKEM768 layout (RFC 10024 §4): ML-KEM first in the client share,
/// the server share and the shared secret. The client side is assembled by
/// hand from the provider's ML-KEM and X25519, so the check sees each part.
/// Skipped when the provider lacks the hybrid group or ML-KEM.
pub fn hybrid_layout(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "hybrid_layout";
    let (Some(hybrid), Some(kem)) = (
        p.kx_group(NamedGroup::X25519_MLKEM768),
        p.kem(KemAlgorithm::MlKem768),
    ) else {
        return Ok(0);
    };
    let x25519 = group(p, NamedGroup::X25519, C)?;
    let mut n = 0usize;
    for i in 0..8 {
        let case = format!("run {i}");
        // client share = ek || x25519 share
        let dk = kem
            .generate()
            .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
        let x = x25519
            .start()
            .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
        let share = [dk.encapsulation_key(), x.share()].concat();
        let accepted = hybrid
            .accept(&share)
            .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
        let (ct, xs) = accepted
            .share()
            .split_at_checked(1088)
            .ok_or_else(|| Failure::new(C, case.clone(), "server share too short"))?;
        ensure(xs.len() == 32, C, case.clone(), "server X25519 part length")?;
        let k = dk
            .decapsulate(ct)
            .map_err(|e| Failure::new(C, case.clone(), format!("ML-KEM part: {e}")))?;
        let xss = x
            .finish(xs)
            .map_err(|e| Failure::new(C, case.clone(), format!("X25519 part: {e}")))?;
        let want = [k.secret_bytes(), xss.secret_bytes()].concat();
        ensure(
            p.ct_eq(accepted.secret().secret_bytes(), &want),
            C,
            case.clone(),
            "shared secret is not ML-KEM secret || X25519 secret",
        )?;
        // and the hybrid client side agrees with a hand-made server side
        let pending = hybrid
            .start()
            .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
        let (ek, cx) = pending
            .share()
            .split_at_checked(1184)
            .ok_or_else(|| Failure::new(C, case.clone(), "client share too short"))?;
        let enc = kem
            .encapsulate(ek)
            .map_err(|e| Failure::new(C, case.clone(), format!("client ek: {e}")))?;
        let sx = x25519
            .accept(cx)
            .map_err(|e| Failure::new(C, case.clone(), format!("client X25519: {e}")))?;
        let server_share = [enc.ciphertext(), sx.share()].concat();
        let secret = pending
            .finish(&server_share)
            .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
        let want = [enc.secret().secret_bytes(), sx.secret().secret_bytes()].concat();
        ensure(
            p.ct_eq(secret.secret_bytes(), &want),
            C,
            case,
            "client secret is not ML-KEM || X25519",
        )?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// X25519MLKEM768 refuses a client share whose ML-KEM key fails the FIPS
/// 203 §7.2 check or whose X25519 part is a low-order point, and a server
/// share whose X25519 part is a low-order point (RFC 10024 §4.2, §4.3).
pub fn hybrid_invalid(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "hybrid_invalid";
    let Some(hybrid) = p.kx_group(NamedGroup::X25519_MLKEM768) else {
        return Ok(0);
    };
    let mut n = 0usize;
    let good = hybrid
        .start()
        .map_err(|e| Failure::new(C, "start", e.to_string()))?;
    let (good_ek, good_x) = good
        .share()
        .split_at_checked(1184)
        .ok_or_else(|| Failure::new(C, "start", "share too short"))?;
    // low-order X25519 values from the Wycheproof file (shared secret zero)
    let mut low_order: Vec<Vec<u8>> = Vec::new();
    for rec in parse(C, vectors::WYCHEPROOF_X25519)? {
        if field(C, &rec, "shared")?.iter().all(|b| *b == 0) {
            low_order.push(field(C, &rec, "public")?);
        }
    }
    for public in low_order.iter().take(8) {
        let share = [good_ek, public.as_slice()].concat();
        ensure(
            hybrid.accept(&share).map(|_| ()) == Err(KxError::InvalidPublicKey),
            C,
            "client low-order X25519",
            "accepted",
        )?;
        let accepted = hybrid
            .accept(good.share())
            .map_err(|e| Failure::new(C, "accept", e.to_string()))?;
        let ct = accepted.share().get(..1088).unwrap_or_default();
        let pending = hybrid
            .start()
            .map_err(|e| Failure::new(C, "start", e.to_string()))?;
        ensure(
            pending
                .finish(&[ct, public.as_slice()].concat())
                .map(|_| ())
                == Err(KxError::InvalidPublicKey),
            C,
            "server low-order X25519",
            "accepted",
        )?;
        n = n.saturating_add(2);
    }
    for rec in parse(C, vectors::ACVP_MLKEM768_EK_CHECK)? {
        if rec.result() != Expect::Invalid {
            continue;
        }
        let ek = field(C, &rec, "ek")?;
        let share = [ek.as_slice(), good_x].concat();
        let r = hybrid.accept(&share).map(|_| ());
        ensure(
            r == Err(KxError::InvalidPublicKey),
            C,
            rec.id(),
            format!("modulus-violating key: {r:?}"),
        )?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

// ------------------------------------------------------------------ signatures

/// NIST CAVP SigVer, Wycheproof ECDSA and Ed25519, and RFC 8032
/// verification.
pub fn signature_verify_kat(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "signature_verify_kat";
    let v = p.signature_verifier();
    let mut n = 0usize;
    for (scheme, text) in [
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            vectors::NIST_ECDSA_P256_SIGVER,
        ),
        (
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            vectors::NIST_ECDSA_P384_SIGVER,
        ),
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            vectors::NIST_ECDSA_P256_SIGGEN,
        ),
        (
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            vectors::NIST_ECDSA_P384_SIGGEN,
        ),
    ] {
        for rec in parse(C, text)? {
            let public = field(C, &rec, "public")?;
            let msg = field(C, &rec, "msg")?;
            let sig = der::ecdsa_signature(&field(C, &rec, "r")?, &field(C, &rec, "s")?);
            let r = v.verify(scheme, &public, &msg, &sig);
            match rec.result() {
                Expect::Valid => ensure(r.is_ok(), C, rec.id(), format!("{scheme:?}: {r:?}"))?,
                _ => ensure(
                    r == Err(CryptoError::BadSignature),
                    C,
                    rec.id(),
                    format!("{scheme:?}: {r:?}"),
                )?,
            }
            n = n.saturating_add(1);
        }
    }
    for (scheme, text) in [
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            vectors::WYCHEPROOF_ECDSA_P256,
        ),
        (
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            vectors::WYCHEPROOF_ECDSA_P384,
        ),
        (SignatureScheme::ED25519, vectors::WYCHEPROOF_ED25519),
        (SignatureScheme::ED25519, vectors::RFC8032_ED25519),
    ] {
        for rec in parse(C, text)? {
            let public = field(C, &rec, "public")?;
            let msg = field(C, &rec, "msg")?;
            let sig = field(C, &rec, "sig")?;
            let r = v.verify(scheme, &public, &msg, &sig);
            // Wycheproof calls signatures under a small-order Ed25519 key
            // "acceptable"; this crate's policy refuses such keys
            // (check_ed25519_public_key, docs/DESIGN.md §5.6), so they must
            // fail here. Mixed-order keys stay "acceptable".
            let expect = if rec.has_flag("SmallOrderPublicKey") {
                Expect::Invalid
            } else {
                rec.result()
            };
            match expect {
                Expect::Valid => ensure(r.is_ok(), C, rec.id(), format!("{scheme:?}: {r:?}"))?,
                Expect::Invalid => ensure(
                    r == Err(CryptoError::BadSignature),
                    C,
                    rec.id(),
                    format!("{scheme:?}: {r:?}"),
                )?,
                Expect::Acceptable => {}
            }
            n = n.saturating_add(1);
        }
    }
    Ok(n)
}

/// The scheme fixes the curve and hash (RFC 8446 §4.2.3); unsupported
/// schemes and malformed inputs are refused without panicking.
pub fn signature_verify_rules(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "signature_verify_rules";
    let v = p.signature_verifier();
    let mut n = 0usize;
    let p256 = parse(C, vectors::NIST_ECDSA_P256_SIGGEN)?;
    let p384 = parse(C, vectors::NIST_ECDSA_P384_SIGGEN)?;
    let ed = parse(C, vectors::RFC8032_ED25519)?;
    let (Some(a), Some(b), Some(e)) = (p256.first(), p384.first(), ed.first()) else {
        return Err(Failure::new(C, "vectors", "empty vector file"));
    };
    let sig_of = |r: &Record<'_>| -> Result<Vec<u8>, Failure> {
        Ok(der::ecdsa_signature(&field(C, r, "r")?, &field(C, r, "s")?))
    };
    // (scheme, public key, message, signature, case)
    type Case = (SignatureScheme, Vec<u8>, Vec<u8>, Vec<u8>, &'static str);
    let cases: Vec<Case> = vec![
        // P-256 signature under the P-384 scheme and the other way round
        (
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            field(C, a, "public")?,
            field(C, a, "msg")?,
            sig_of(a)?,
            "P-256 key, P-384 scheme",
        ),
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            field(C, b, "public")?,
            field(C, b, "msg")?,
            sig_of(b)?,
            "P-384 key, P-256 scheme",
        ),
        (
            SignatureScheme::ED25519,
            field(C, a, "public")?,
            field(C, a, "msg")?,
            sig_of(a)?,
            "ECDSA under Ed25519",
        ),
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            field(C, e, "public")?,
            field(C, e, "msg")?,
            field(C, e, "sig")?,
            "Ed25519 under ECDSA",
        ),
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            "all empty",
        ),
        (
            SignatureScheme::ED25519,
            vec![0; 32],
            Vec::new(),
            vec![0; 64],
            "zero key and signature",
        ),
        (
            SignatureScheme::ED25519,
            field(C, e, "public")?,
            field(C, e, "msg")?,
            field(C, e, "sig")?.get(..63).unwrap_or_default().to_vec(),
            "Ed25519 signature of 63 bytes",
        ),
        (
            SignatureScheme::ED25519,
            field(C, e, "public")?,
            field(C, e, "msg")?,
            [field(C, e, "sig")?, vec![0]].concat(),
            "Ed25519 signature of 65 bytes",
        ),
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            field(C, a, "public")?,
            field(C, a, "msg")?,
            [sig_of(a)?, vec![0]].concat(),
            "DER with a trailing byte",
        ),
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            field(C, a, "public")?
                .get(..33)
                .unwrap_or_default()
                .to_vec(),
            field(C, a, "msg")?,
            sig_of(a)?,
            "truncated key",
        ),
    ];
    let mut cases = cases;
    // The compressed form of a valid P-256 key, with a valid signature: the
    // same policy as for key shares (uncompressed only).
    let full = field(C, a, "public")?;
    let mut compressed = vec![2 | (full.last().copied().unwrap_or(0) & 1)];
    compressed.extend_from_slice(full.get(1..33).unwrap_or_default());
    cases.push((
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        compressed,
        field(C, a, "msg")?,
        sig_of(a)?,
        "compressed P-256 key",
    ));
    // A = identity, R = identity, S = 0 satisfies the cofactorless equation
    // [S]B = R + [k]A for every message; small-order keys are refused
    // (check_ed25519_public_key).
    let mut identity = vec![0u8; 32];
    if let Some(b) = identity.first_mut() {
        *b = 1;
    }
    let forged = [identity.as_slice(), &[0u8; 32]].concat();
    for msg in [b"".as_slice(), b"any message"] {
        cases.push((
            SignatureScheme::ED25519,
            identity.clone(),
            msg.to_vec(),
            forged.clone(),
            "identity key, (identity, 0) signature",
        ));
    }
    for (scheme, key, msg, sig, case) in &cases {
        let r = v.verify(*scheme, key, msg, sig);
        ensure(
            r == Err(CryptoError::BadSignature),
            C,
            *case,
            format!("{r:?}"),
        )?;
        n = n.saturating_add(1);
    }
    for scheme in [
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::ECDSA_SECP521R1_SHA512,
        SignatureScheme(0x0a0a),
    ] {
        let r = v.verify(scheme, &[4; 65], b"m", &[0; 70]);
        ensure(
            r == Err(CryptoError::UnsupportedAlgorithm),
            C,
            format!("{scheme:?}"),
            format!("{r:?}"),
        )?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// RFC 8032 §7.1: the key loaded from a PKCS #8 v1 wrapping of the seed has
/// the published public key and produces the published signatures (Ed25519
/// is deterministic).
pub fn ed25519_sign_kat(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "ed25519_sign_kat";
    let mut n = 0usize;
    for rec in parse(C, vectors::RFC8032_ED25519)? {
        let der = der::pkcs8_ed25519(&field(C, &rec, "private")?);
        let key = p
            .load_signing_key(PrivateKeyDer::Pkcs8(&der))
            .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?;
        ensure(
            key.scheme() == SignatureScheme::ED25519,
            C,
            rec.id(),
            "scheme",
        )?;
        ensure(
            key.public_key() == field(C, &rec, "public")?.as_slice(),
            C,
            rec.id(),
            "public key differs",
        )?;
        let sig = key
            .sign(&field(C, &rec, "msg")?)
            .map_err(|e| Failure::new(C, rec.id(), e.to_string()))?;
        ensure(
            sig == field(C, &rec, "sig")?,
            C,
            rec.id(),
            "signature differs",
        )?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

/// NIST CAVP SigGen keys loaded from SEC 1 and PKCS #8: the public key is
/// Q, and the key's own (randomized) signatures verify, differ from each
/// other, and do not verify for another message or under another key.
pub fn ecdsa_sign(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "ecdsa_sign";
    let v = p.signature_verifier();
    let mut n = 0usize;
    for (scheme, curve, text) in [
        (
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            der::OID_P256,
            vectors::NIST_ECDSA_P256_SIGGEN,
        ),
        (
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            der::OID_P384,
            vectors::NIST_ECDSA_P384_SIGGEN,
        ),
    ] {
        let recs = parse(C, text)?;
        for (i, rec) in recs.iter().enumerate() {
            let d = field(C, rec, "private")?;
            let q = field(C, rec, "public")?;
            let msg = field(C, rec, "msg")?;
            for (form, der) in [
                ("sec1", der::sec1(&d, curve, &q)),
                ("pkcs8", der::pkcs8_ec(&d, curve, &q)),
            ] {
                let input = if form == "sec1" {
                    PrivateKeyDer::Sec1(&der)
                } else {
                    PrivateKeyDer::Pkcs8(&der)
                };
                let case = format!("{} {form}", rec.id());
                let key = p
                    .load_signing_key(input)
                    .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
                ensure(key.scheme() == scheme, C, case.clone(), "scheme")?;
                ensure(
                    key.public_key() == q.as_slice(),
                    C,
                    case.clone(),
                    "public key is not Q",
                )?;
                let s1 = key
                    .sign(&msg)
                    .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
                let s2 = key
                    .sign(&msg)
                    .map_err(|e| Failure::new(C, case.clone(), e.to_string()))?;
                ensure(
                    s1 != s2,
                    C,
                    case.clone(),
                    "ECDSA signatures repeat (nonce reuse)",
                )?;
                for s in [&s1, &s2] {
                    ensure(
                        v.verify(scheme, &q, &msg, s).is_ok(),
                        C,
                        case.clone(),
                        "own signature does not verify",
                    )?;
                    ensure(
                        v.verify(scheme, &q, b"other", s).is_err(),
                        C,
                        case.clone(),
                        "verifies another message",
                    )?;
                }
                if let Some(other) = recs.get(i.saturating_add(1)) {
                    let q2 = field(C, other, "public")?;
                    ensure(
                        v.verify(scheme, &q2, &msg, &s1).is_err(),
                        C,
                        case.clone(),
                        "verifies under another key",
                    )?;
                }
                n = n.saturating_add(1);
            }
        }
    }
    Ok(n)
}

/// Keys that do not parse, or are of the wrong kind for the format, are
/// refused with `BadKey`.
pub fn signing_key_load(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "signing_key_load";
    let ed = parse(C, vectors::RFC8032_ED25519)?;
    let ec = parse(C, vectors::NIST_ECDSA_P256_SIGGEN)?;
    let (Some(e), Some(a)) = (ed.first(), ec.first()) else {
        return Err(Failure::new(C, "vectors", "empty vector file"));
    };
    let ed_der = der::pkcs8_ed25519(&field(C, e, "private")?);
    let d = field(C, a, "private")?;
    let q = field(C, a, "public")?;
    let sec1 = der::sec1(&d, der::OID_P256, &q);
    let mut wrong_q = q.clone();
    if let Some(b) = wrong_q.last_mut() {
        *b ^= 1;
    }
    let cases: Vec<(&str, PrivateKeyDer<'_>)> = vec![
        ("empty PKCS #8", PrivateKeyDer::Pkcs8(&[])),
        ("empty SEC 1", PrivateKeyDer::Sec1(&[])),
        (
            "garbage",
            PrivateKeyDer::Pkcs8(&[0x30, 0x03, 0x02, 0x01, 0x00]),
        ),
        ("Ed25519 as SEC 1", PrivateKeyDer::Sec1(&ed_der)),
        (
            "truncated PKCS #8",
            PrivateKeyDer::Pkcs8(
                ed_der
                    .get(..ed_der.len().saturating_sub(1))
                    .unwrap_or_default(),
            ),
        ),
        (
            "truncated SEC 1",
            PrivateKeyDer::Sec1(sec1.get(..sec1.len().saturating_sub(1)).unwrap_or_default()),
        ),
    ];
    let mut n = 0usize;
    for (case, key) in cases {
        let r = p.load_signing_key(key);
        ensure(
            matches!(r, Err(CryptoError::BadKey)),
            C,
            case,
            format!("{r:?}"),
        )?;
        n = n.saturating_add(1);
    }
    let mismatched = der::sec1(&d, der::OID_P256, &wrong_q);
    let r = p.load_signing_key(PrivateKeyDer::Sec1(&mismatched));
    ensure(
        matches!(r, Err(CryptoError::BadKey)),
        C,
        "SEC 1 with a public key that does not match",
        format!("{r:?}"),
    )?;
    Ok(n.saturating_add(1))
}

/// Whether `text` shows any of `secret`: the hex of any 4 consecutive bytes
/// (lower or upper case), or any 3 consecutive bytes as a decimal list
/// (`[1, 2, 3]` or `1, 2, 3`).
fn shows_secret(text: &str, secret: &[u8]) -> bool {
    let lower = text.to_lowercase();
    let hex_leak = secret.windows(4).any(|w| lower.contains(&encode_hex(w)));
    let dec_leak = secret.windows(3).any(|w| {
        let d: Vec<String> = w.iter().map(|b| b.to_string()).collect();
        text.contains(&d.join(", ")) || text.contains(&d.join(","))
    });
    hex_leak || dec_leak
}

/// Whether `text` looks like it prints raw bytes at all: a run of 16 or
/// more hex digits, or 4 or more numbers in a comma-separated list.
fn shows_bytes(text: &str) -> bool {
    let mut hex_run = 0usize;
    for c in text.chars() {
        hex_run = if c.is_ascii_hexdigit() {
            hex_run.saturating_add(1)
        } else {
            0
        };
        if hex_run >= 16 {
            return true;
        }
    }
    let mut numbers = 0usize;
    for part in text.split(',') {
        let t = part.trim().trim_start_matches('[').trim_end_matches(']');
        numbers = if !t.is_empty() && t.parse::<u16>().is_ok() {
            numbers.saturating_add(1)
        } else {
            0
        };
        if numbers >= 4 {
            return true;
        }
    }
    false
}

/// `Debug` of keys and secrets shows no key bytes. Each secret is fresh
/// random data (or a known private key from the vectors), and the output
/// must not contain its hex or decimal bytes; objects
/// whose secret is not visible through the traits (pending key exchanges,
/// ML-KEM decapsulation keys) must not print byte strings at all.
pub fn debug_redaction(p: &dyn CryptoProvider) -> Result<usize, Failure> {
    const C: &str = "debug_redaction";
    let mut key = [0u8; 32];
    p.fill_random(&mut key)
        .map_err(|e| Failure::new(C, "random", e.to_string()))?;
    let mut iv = [0u8; NONCE_LEN];
    p.fill_random(&mut iv)
        .map_err(|e| Failure::new(C, "random", e.to_string()))?;
    let mut n = 0usize;
    // (case, Debug text, the secret it must not show)
    let mut texts: Vec<(String, String, Vec<u8>)> = Vec::new();
    for id in ALL_AEADS {
        let k = aead(p, id, C)?
            .new_key(
                key.get(..id.key_len()).unwrap_or_default(),
                NonceMode::xor(&iv).map_err(|e| Failure::new(C, "iv", e.to_string()))?,
            )
            .map_err(|e| Failure::new(C, "aead", e.to_string()))?;
        let text = format!("{k:?}");
        texts.push((
            format!("{id:?} key"),
            text.clone(),
            key.get(..id.key_len()).unwrap_or_default().to_vec(),
        ));
        texts.push((format!("{id:?} key IV"), text, iv.to_vec()));
    }
    let mode = NonceMode::xor(&iv).map_err(|e| Failure::new(C, "iv", e.to_string()))?;
    texts.push(("NonceMode".into(), format!("{mode:?}"), iv.to_vec()));
    for id in [SnMaskId::Aes128, SnMaskId::Aes256, SnMaskId::ChaCha20] {
        let k = sn_mask(p, id, C)?
            .new_key(key.get(..id.key_len()).unwrap_or_default())
            .map_err(|e| Failure::new(C, "mask", e.to_string()))?;
        texts.push((
            format!("{id:?} mask key"),
            format!("{k:?}"),
            key.get(..id.key_len()).unwrap_or_default().to_vec(),
        ));
    }
    for alg in ALL_HASHES {
        if let Some(h) = p.hmac(alg) {
            let k = h.with_key(&key);
            texts.push((format!("{alg:?} HMAC key"), format!("{k:?}"), key.to_vec()));
            let tag = k.sign(&[b"m"]);
            texts.push((
                format!("{alg:?} Tag"),
                format!("{tag:?}"),
                tag.as_bytes().to_vec(),
            ));
        }
        if let Some(h) = p.hkdf(alg) {
            let prk = h.extract(None, &key);
            texts.push((
                format!("{alg:?} PRK"),
                format!("{prk:?}"),
                prk.secret_bytes().to_vec(),
            ));
        }
    }
    let s = Secret::new(&key).map_err(|e| Failure::new(C, "secret", e.to_string()))?;
    texts.push(("Secret".into(), format!("{s:?}"), key.to_vec()));
    let ss = crate::crypto::SharedSecret::new(&key)
        .map_err(|e| Failure::new(C, "shared", e.to_string()))?;
    texts.push(("SharedSecret".into(), format!("{ss:?}"), key.to_vec()));
    // signing keys from known private keys
    for rec in parse(C, vectors::RFC8032_ED25519)?.iter().take(2) {
        let seed = field(C, rec, "private")?;
        let der = der::pkcs8_ed25519(&seed);
        let k = p
            .load_signing_key(PrivateKeyDer::Pkcs8(&der))
            .map_err(|e| Failure::new(C, "ed25519", e.to_string()))?;
        texts.push(("Ed25519 SigningKey".into(), format!("{k:?}"), seed.clone()));
        texts.push((
            "PrivateKeyDer".into(),
            format!("{:?}", PrivateKeyDer::Pkcs8(&der)),
            seed,
        ));
    }
    for (curve, text) in [
        (der::OID_P256, vectors::NIST_ECDSA_P256_SIGGEN),
        (der::OID_P384, vectors::NIST_ECDSA_P384_SIGGEN),
    ] {
        for rec in parse(C, text)?.iter().take(2) {
            let d = field(C, rec, "private")?;
            let q = field(C, rec, "public")?;
            let der = der::sec1(&d, curve, &q);
            let k = p
                .load_signing_key(PrivateKeyDer::Sec1(&der))
                .map_err(|e| Failure::new(C, "ecdsa", e.to_string()))?;
            texts.push(("ECDSA SigningKey".into(), format!("{k:?}"), d));
        }
    }
    // shared secrets from real exchanges
    for g in p.kx_groups() {
        let pending = g
            .start()
            .map_err(|e| Failure::new(C, "kx", e.to_string()))?;
        let accepted = g
            .accept(pending.share())
            .map_err(|e| Failure::new(C, "kx", e.to_string()))?;
        texts.push((
            format!("{:?} KxAccepted", g.name()),
            format!("{:?}", accepted.secret()),
            accepted.secret().secret_bytes().to_vec(),
        ));
        let text = format!("{pending:?}");
        ensure(
            !shows_bytes(&text),
            C,
            format!("{:?} KxPending", g.name()),
            text,
        )?;
        n = n.saturating_add(1);
    }
    if let Some(kem) = p.kem(KemAlgorithm::MlKem768) {
        let dk = kem
            .generate()
            .map_err(|e| Failure::new(C, "kem", e.to_string()))?;
        let text = format!("{dk:?}");
        ensure(!shows_bytes(&text), C, "KemDecapsulationKey", text.clone())?;
        ensure(
            !shows_secret(&text, dk.encapsulation_key()),
            C,
            "KemDecapsulationKey",
            text,
        )?;
        let enc = kem
            .encapsulate(dk.encapsulation_key())
            .map_err(|e| Failure::new(C, "kem", e.to_string()))?;
        texts.push((
            "Encapsulated".into(),
            format!("{:?}", enc.secret()),
            enc.secret().secret_bytes().to_vec(),
        ));
        n = n.saturating_add(1);
    }
    for (case, text, secret) in &texts {
        ensure(!shows_secret(text, secret), C, case.clone(), text.clone())?;
        ensure(!shows_bytes(text), C, case.clone(), text.clone())?;
        n = n.saturating_add(1);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leak_detectors_catch_byte_renderings() {
        let secret = [0x12u8, 0xab, 0x34, 0xcd, 0x56];
        assert!(shows_secret("Key { k: 12ab34cd }", &secret));
        assert!(shows_secret("Key { k: AB34CD56 }", &secret));
        assert!(shows_secret("Key { k: [18, 171, 52] }", &secret));
        assert!(shows_secret("171,52,205", &secret));
        assert!(!shows_secret("Key { id: Aes128Gcm, .. }", &secret));
        assert!(shows_bytes("x 0123456789abcdef y"));
        assert!(shows_bytes("[1, 2, 3, 4]"));
        assert!(!shows_bytes("Secret { len: 32, .. }"));
        assert!(!shows_bytes(
            "AwsEcdhePending { group: NamedGroup(29), .. }"
        ));
    }
}
