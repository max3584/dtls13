//! Known-answer tests of the aws-lc-rs primitives that the provider traits
//! cannot express: static-key ECDH and X25519 (NIST CAVP, RFC 7748,
//! Wycheproof) and ML-KEM-768 decapsulation with the keys from NIST ACVP.
//! The traits only create ephemeral keys, so these tests call aws-lc-rs
//! directly with the same vector files as the conformance suite.
//!
//! The last tests record what aws-lc-rs itself checks, which the provider
//! module documents (`dtls13_crypto::aws_lc_rs`).

use aws_lc_rs::signature::KeyPair as _;
use aws_lc_rs::{agreement, kem, signature};
use dtls13_crypto::CryptoProvider as _;
use dtls13_crypto::conformance::vectors::{self, Expect, Record, records};

fn hex(rec: &Record<'_>, name: &str) -> Vec<u8> {
    rec.hex(name).unwrap_or_else(|e| panic!("{e}"))
}

/// A private scalar as a fixed-length big-endian string (the vector files
/// sometimes drop or add leading zero bytes).
fn scalar(bytes: &[u8], len: usize) -> Vec<u8> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    let trimmed = &bytes[start..];
    assert!(trimmed.len() <= len, "scalar too long");
    let mut out = vec![0u8; len - trimmed.len()];
    out.extend_from_slice(trimmed);
    out
}

fn agree(alg: &'static agreement::Algorithm, private: &[u8], peer: &[u8]) -> Result<Vec<u8>, ()> {
    let key = agreement::PrivateKey::from_private_key(alg, private).map_err(|_| ())?;
    agreement::agree(
        &key,
        agreement::UnparsedPublicKey::new(alg, peer),
        (),
        |ss| Ok(ss.to_vec()),
    )
}

#[test]
fn nist_cavp_ecdh_cdh() {
    let mut n = 0;
    for (alg, len, text) in [
        (&agreement::ECDH_P256, 32, vectors::NIST_ECDH_P256),
        (&agreement::ECDH_P384, 48, vectors::NIST_ECDH_P384),
    ] {
        for rec in records(text).unwrap() {
            let d = scalar(&hex(&rec, "private"), len);
            let key = agreement::PrivateKey::from_private_key(alg, &d).unwrap();
            assert_eq!(
                key.compute_public_key().unwrap().as_ref(),
                hex(&rec, "public").as_slice(),
                "{}",
                rec.id()
            );
            assert_eq!(
                agree(alg, &d, &hex(&rec, "peer")).unwrap(),
                hex(&rec, "shared"),
                "{}",
                rec.id()
            );
            n += 1;
        }
    }
    assert_eq!(n, 50);
}

#[test]
fn wycheproof_ecdh_ecpoint() {
    for (alg, len, text) in [
        (&agreement::ECDH_P256, 32, vectors::WYCHEPROOF_ECDH_P256),
        (&agreement::ECDH_P384, 48, vectors::WYCHEPROOF_ECDH_P384),
    ] {
        let mut valid = 0;
        for rec in records(text).unwrap() {
            let d = scalar(&hex(&rec, "private"), len);
            let r = agree(alg, &d, &hex(&rec, "public"));
            match rec.result() {
                Expect::Valid => {
                    assert_eq!(r.unwrap(), hex(&rec, "shared"), "{}", rec.id());
                    valid += 1;
                }
                Expect::Invalid => assert!(r.is_err(), "{} accepted", rec.id()),
                Expect::Acceptable => {
                    if let Ok(ss) = r {
                        assert_eq!(ss, hex(&rec, "shared"), "{}", rec.id());
                    }
                }
            }
        }
        assert!(valid > 300);
    }
}

#[test]
fn rfc7748_x25519() {
    for rec in records(vectors::RFC7748_X25519).unwrap() {
        if rec.has("iterations") {
            // §5.2: k = X25519(k, u), u = old k, starting from k = u = 9.
            let mut k = [0u8; 32];
            k[0] = 9;
            let mut u = k;
            for _ in 0..rec.number("iterations").unwrap() {
                let out: [u8; 32] = agree(&agreement::X25519, &k, &u)
                    .unwrap()
                    .try_into()
                    .unwrap();
                u = k;
                k = out;
            }
            assert_eq!(k.as_slice(), hex(&rec, "shared").as_slice(), "{}", rec.id());
            continue;
        }
        let private = hex(&rec, "private");
        assert_eq!(
            agree(&agreement::X25519, &private, &hex(&rec, "public")).unwrap(),
            hex(&rec, "shared"),
            "{}",
            rec.id()
        );
        if rec.has("own") {
            let key =
                agreement::PrivateKey::from_private_key(&agreement::X25519, &private).unwrap();
            assert_eq!(
                key.compute_public_key().unwrap().as_ref(),
                hex(&rec, "own").as_slice()
            );
        }
    }
}

#[test]
fn wycheproof_x25519() {
    let mut zero = 0;
    for rec in records(vectors::WYCHEPROOF_X25519).unwrap() {
        let shared = hex(&rec, "shared");
        let r = agree(
            &agreement::X25519,
            &hex(&rec, "private"),
            &hex(&rec, "public"),
        );
        if shared.iter().all(|b| *b == 0) {
            // AWS-LC refuses the all-zero result itself; the provider checks
            // it again (RFC 8446 §7.4.2).
            assert!(
                r.is_err(),
                "{}: AWS-LC accepted a low-order point",
                rec.id()
            );
            zero += 1;
        } else {
            assert_eq!(r.unwrap(), shared, "{}", rec.id());
        }
    }
    assert!(zero > 0);
}

#[test]
fn acvp_mlkem768_encapsulation_cases_decapsulate() {
    // FIPS 203 encapsulation cases give ek, dk, c and K: dk holds ek and
    // decapsulates c to K. (aws-lc-rs cannot derive ek from an imported dk:
    // `encapsulation_key()` fails for it, so ek is compared inside dk.) (aws-lc-rs has no API for deterministic
    // encapsulation from m, so c itself cannot be recomputed.)
    let mut n = 0;
    for rec in records(vectors::ACVP_MLKEM768_ENCAP).unwrap() {
        // FIPS 203 §7.1: dk = dk_PKE (384 k bytes) || ek || H(ek) || z.
        let dk_bytes = hex(&rec, "dk");
        assert_eq!(
            &dk_bytes[1152..1152 + 1184],
            hex(&rec, "ek").as_slice(),
            "{}",
            rec.id()
        );
        let dk = kem::DecapsulationKey::new(&kem::ML_KEM_768, &dk_bytes).unwrap();
        let c = hex(&rec, "c");
        let k = dk.decapsulate(kem::Ciphertext::from(c.as_slice())).unwrap();
        assert_eq!(k.as_ref(), hex(&rec, "k").as_slice(), "{}", rec.id());
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn acvp_mlkem768_decapsulation() {
    // Valid and modified ciphertexts; a modified one gives the implicit
    // rejection key (FIPS 203 Algorithm 18), not an error.
    let mut modified = 0;
    for rec in records(vectors::ACVP_MLKEM768_DECAP).unwrap() {
        let dk = kem::DecapsulationKey::new(&kem::ML_KEM_768, &hex(&rec, "dk")).unwrap();
        let c = hex(&rec, "c");
        let k = dk.decapsulate(kem::Ciphertext::from(c.as_slice())).unwrap();
        assert_eq!(k.as_ref(), hex(&rec, "k").as_slice(), "{}", rec.id());
        if rec.text("comment").unwrap().contains("modified") {
            modified += 1;
        }
    }
    assert!(modified > 0);
}

/// Documentation probe: aws-lc-rs 1.19 does not run the FIPS 203 §7.3
/// decapsulation key check on import. The provider never imports a
/// decapsulation key (it only generates them), so this pins the observed
/// behaviour; if aws-lc-rs starts checking, update docs/DESIGN.md §3.6.
#[test]
fn probe_aws_lc_rs_does_not_check_imported_decapsulation_keys() {
    let mut refused = 0;
    let mut invalid = 0;
    for rec in records(vectors::ACVP_MLKEM768_DK_CHECK).unwrap() {
        let r = kem::DecapsulationKey::new(&kem::ML_KEM_768, &hex(&rec, "dk"));
        match rec.result() {
            Expect::Valid => assert!(r.is_ok(), "{}", rec.id()),
            _ => {
                invalid += 1;
                refused += usize::from(r.is_err());
            }
        }
    }
    assert!(invalid > 0);
    assert_eq!(
        refused, 0,
        "aws-lc-rs now refuses {refused} of {invalid} keys failing FIPS 203 §7.3"
    );
}

#[test]
fn aws_lc_rs_checks_the_encapsulation_key_only_when_encapsulating() {
    // What the provider documents: EncapsulationKey::new checks only the
    // length; AWS-LC runs the FIPS 203 §7.2 modulus check inside
    // encapsulation. The provider adds its own check before either.
    let mut n = 0;
    for rec in records(vectors::ACVP_MLKEM768_EK_CHECK).unwrap() {
        let ek = hex(&rec, "ek");
        let imported = kem::EncapsulationKey::new(&kem::ML_KEM_768, &ek);
        assert!(
            imported.is_ok(),
            "{}: import refused a key of the right length",
            rec.id()
        );
        let enc = imported.unwrap().encapsulate();
        match rec.result() {
            Expect::Valid => assert!(enc.is_ok(), "{}", rec.id()),
            _ => {
                assert!(
                    enc.is_err(),
                    "{}: AWS-LC encapsulated to a modulus-violating key",
                    rec.id()
                );
                n += 1;
            }
        }
    }
    assert!(n > 0);
}

/// Documentation probe: AWS-LC's ECDH and ECDSA accept compressed points,
/// which TLS forbids for key shares (RFC 8446 §4.2.8.2), and its Ed25519
/// accepts a small-order public key. These are the reasons the provider
/// checks them itself (conformance checks `ecdhe_invalid_points` and
/// `signature_verify_rules`). If aws-lc-rs changes, update the provider
/// documentation and docs/DESIGN.md §3.6.
#[test]
fn probe_aws_lc_rs_accepts_what_this_crate_refuses() {
    let peer = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
    let public = peer.compute_public_key().unwrap();
    let full = public.as_ref();
    let mut compressed = vec![2 | (full[64] & 1)];
    compressed.extend_from_slice(&full[1..33]);
    let ours = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
    let r = agreement::agree(
        &ours,
        agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &compressed),
        (),
        |_| Ok(()),
    );
    assert!(r.is_ok(), "AWS-LC ECDH now refuses compressed points");

    // ECDSA verification with a compressed key
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 =
        signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap();
    let pair = signature::EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8.as_ref(),
    )
    .unwrap();
    let sig = pair.sign(&rng, b"m").unwrap();
    let full = pair.public_key().as_ref();
    let mut compressed = vec![2 | (full[64] & 1)];
    compressed.extend_from_slice(&full[1..33]);
    let r = signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &compressed)
        .verify(b"m", sig.as_ref());
    assert!(r.is_ok(), "AWS-LC ECDSA now refuses compressed keys");

    // Ed25519: A = identity, signature (R = identity, S = 0)
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut forged = [0u8; 64];
    forged[0] = 1;
    let r = signature::UnparsedPublicKey::new(&signature::ED25519, &identity)
        .verify(b"any message", &forged);
    assert!(r.is_ok(), "AWS-LC Ed25519 now refuses the identity key");
    // ... which the provider refuses
    let v = dtls13_crypto::aws_lc_rs::PROVIDER.signature_verifier();
    assert_eq!(
        v.verify(
            dtls13_codec::SignatureScheme::ED25519,
            &identity,
            b"any message",
            &forged
        ),
        Err(dtls13_crypto::CryptoError::BadSignature)
    );
}
