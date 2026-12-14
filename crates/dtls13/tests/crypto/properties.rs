//! Property tests against the aws-lc-rs provider: round trips at the
//! boundary lengths, tamper detection, HKDF prefixes, signatures, and the
//! FIPS 203 §7.2 check against AWS-LC's own.

use dtls13::codec::{NamedGroup, SignatureScheme};
use dtls13::crypto::aws_lc_rs::PROVIDER;
use dtls13::crypto::{
    AeadId, CryptoError, CryptoProvider, HashAlgorithm, KemAlgorithm, KxError, NONCE_LEN,
    NonceMode, PrivateKeyDer, TAG_LEN, check_encapsulation_key,
};
use proptest::prelude::*;

/// The largest DTLS 1.3 record plaintext: 2^14 bytes, the content type and
/// 255 bytes of padding (RFC 8446 §5.2, §5.4).
const MAX_INNER: usize = (1 << 14) + 256;

fn aead_ids() -> impl Strategy<Value = AeadId> {
    prop_oneof![
        Just(AeadId::Aes128Gcm),
        Just(AeadId::Aes256Gcm),
        Just(AeadId::ChaCha20Poly1305)
    ]
}

/// Lengths near every edge that matters: empty, one block, the 16-byte
/// ciphertext minimum of RFC 9147 §4.2.3, 2^14, the maximum and one more.
fn edge_len() -> impl Strategy<Value = usize> {
    prop_oneof![
        0usize..=48,
        Just(255usize),
        Just(256),
        (1usize << 14) - 2..=(1 << 14) + 2,
        MAX_INNER - 1..=MAX_INNER + 1,
        0usize..=4096,
    ]
}

fn aead_key(id: AeadId, seed: u8) -> Box<dyn dtls13::crypto::AeadKey> {
    let alg = PROVIDER
        .tls13_cipher_suites()
        .iter()
        .map(|s| s.aead())
        .find(|a| a.id() == id)
        .unwrap();
    let iv = NonceMode::xor(&[seed.wrapping_mul(3); NONCE_LEN]).unwrap();
    alg.new_key(&vec![seed; id.key_len()], iv).unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn aead_round_trip(id in aead_ids(), len in edge_len(), aad in proptest::collection::vec(any::<u8>(), 0..40), nonce in any::<u64>(), seed in any::<u8>()) {
        let key = aead_key(id, seed);
        let msg: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let mut buf = msg.clone();
        buf.resize(len + TAG_LEN, 0);
        prop_assert_eq!(key.seal_in_place(nonce, &aad, &mut buf, len).unwrap(), len + TAG_LEN);
        if len > 0 {
            prop_assert_ne!(&buf[..len], msg.as_slice());
        }
        let opened = key.open_in_place(nonce, &aad, &mut buf).unwrap();
        prop_assert_eq!(&*opened, msg.as_slice());
    }

    #[test]
    fn aead_any_bit_flip_fails(id in aead_ids(), len in 0usize..64, bit in any::<prop::sample::Index>(), seed in any::<u8>()) {
        let key = aead_key(id, seed);
        let nonce = u64::from(seed);
        let mut buf = vec![0x5a; len + TAG_LEN];
        key.seal_in_place(nonce, b"aad", &mut buf, len).unwrap();
        let i = bit.index(buf.len() * 8);
        buf[i / 8] ^= 1 << (i % 8);
        prop_assert_eq!(key.open_in_place(nonce, b"aad", &mut buf), Err(CryptoError::OpenFailed));
    }

    /// A record opens only with the sequence number it was sealed with.
    #[test]
    fn aead_other_seq_fails(id in aead_ids(), seq in any::<u64>(), other in any::<u64>(), seed in any::<u8>()) {
        prop_assume!(seq != other);
        let key = aead_key(id, seed);
        let mut buf = vec![1u8; 20 + TAG_LEN];
        key.seal_in_place(seq, b"", &mut buf, 20).unwrap();
        let mut copy = buf.clone();
        prop_assert_eq!(key.open_in_place(other, b"", &mut copy), Err(CryptoError::OpenFailed));
        prop_assert!(key.open_in_place(seq, b"", &mut buf).is_ok());
    }

    /// Sealing accepts a sequence number only if it is greater than every
    /// one sealed before (model: the running maximum).
    #[test]
    fn aead_seal_never_reuses_a_sequence_number(id in aead_ids(), seqs in proptest::collection::vec(prop_oneof![0u64..20, Just(u64::MAX), any::<u64>()], 1..30)) {
        let key = aead_key(id, 9);
        let mut last: Option<u64> = None;
        for seq in seqs {
            let mut buf = [0u8; TAG_LEN];
            let r = key.seal_in_place(seq, b"", &mut buf, 0);
            let allowed = last.is_none_or(|l| seq > l);
            if allowed {
                prop_assert!(r.is_ok());
                last = Some(seq);
            } else {
                prop_assert_eq!(r, Err(CryptoError::SequenceReused));
            }
        }
    }

    /// The XOR construction (RFC 8446 §5.3) and the DTLS 1.2 AES-GCM
    /// construction (RFC 5288 §3), against a direct model.
    #[test]
    fn nonce_constructions(iv in any::<[u8; NONCE_LEN]>(), salt in any::<[u8; 4]>(), seq in any::<u64>()) {
        let x = NonceMode::xor(&iv).unwrap().nonce(seq);
        let mut want = iv;
        for (i, b) in seq.to_be_bytes().iter().enumerate() {
            want[4 + i] ^= b;
        }
        prop_assert_eq!(x, want);
        let g = NonceMode::tls12_gcm(&salt).unwrap().nonce(seq);
        prop_assert_eq!(&g[..4], &salt[..]);
        prop_assert_eq!(&g[4..], &seq.to_be_bytes()[..]);
    }

    #[test]
    fn aead_open_never_panics(id in aead_ids(), data in proptest::collection::vec(any::<u8>(), 0..64)) {
        let key = aead_key(id, 1);
        let mut buf = data;
        prop_assert_eq!(key.open_in_place(0, b"", &mut buf), Err(CryptoError::OpenFailed));
    }

    #[test]
    fn hkdf_expand_is_prefix_consistent(sha384 in any::<bool>(), ikm in proptest::collection::vec(any::<u8>(), 0..80), info in proptest::collection::vec(any::<u8>(), 0..80), len in 0usize..=600) {
        let alg = if sha384 { HashAlgorithm::Sha384 } else { HashAlgorithm::Sha256 };
        let h = PROVIDER.hkdf(alg).unwrap();
        let prk = h.extract(None, &ikm);
        let mut long = vec![0u8; alg.max_expand_len()];
        h.expand(&prk, &[&info], &mut long).unwrap();
        let mut short = vec![0u8; len];
        h.expand(&prk, &[&info], &mut short).unwrap();
        prop_assert_eq!(&long[..len], short.as_slice());
    }

    #[test]
    fn hkdf_expand_limit(sha384 in any::<bool>(), extra in 1usize..1000) {
        let alg = if sha384 { HashAlgorithm::Sha384 } else { HashAlgorithm::Sha256 };
        let h = PROVIDER.hkdf(alg).unwrap();
        let prk = h.extract(Some(b"salt"), b"ikm");
        let mut out = vec![0u8; alg.max_expand_len() + extra];
        let refused = matches!(h.expand(&prk, &[], &mut out), Err(CryptoError::OutputTooLong { .. }));
        prop_assert!(refused);
    }

    #[test]
    fn signatures_round_trip(msg in proptest::collection::vec(any::<u8>(), 0..300)) {
        for key in signing_keys() {
            let sig = key.sign(&msg).unwrap();
            let v = PROVIDER.signature_verifier();
            prop_assert!(v.verify(key.scheme(), key.public_key(), &msg, &sig).is_ok());
            let mut other = msg.clone();
            other.push(0);
            prop_assert_eq!(v.verify(key.scheme(), key.public_key(), &other, &sig), Err(CryptoError::BadSignature));
            let mut bad = sig.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            prop_assert_eq!(v.verify(key.scheme(), key.public_key(), &msg, &bad), Err(CryptoError::BadSignature));
        }
    }

    #[test]
    fn verify_never_panics(scheme in any::<u16>(), key in proptest::collection::vec(any::<u8>(), 0..120), sig in proptest::collection::vec(any::<u8>(), 0..120)) {
        let r = PROVIDER.signature_verifier().verify(SignatureScheme(scheme), &key, b"message", &sig);
        prop_assert!(r.is_err());
    }

    #[test]
    fn kx_accept_never_panics(group in prop_oneof![Just(NamedGroup::X25519), Just(NamedGroup::SECP256R1), Just(NamedGroup::SECP384R1), Just(NamedGroup::X25519_MLKEM768)], share in proptest::collection::vec(any::<u8>(), 0..1300)) {
        let g = PROVIDER.kx_group(group).unwrap();
        // Random bytes of the right length may well be a valid X25519 value;
        // anything else must be refused with an illegal_parameter error.
        if let Err(e) = g.accept(&share) {
            prop_assert!(matches!(e, KxError::BadShareLength { .. } | KxError::InvalidPublicKey), "{e:?}");
        }
        if let Err(e) = g.start().unwrap().finish(&share) {
            prop_assert!(matches!(e, KxError::BadShareLength { .. } | KxError::InvalidPublicKey), "{e:?}");
        }
    }

    /// Our FIPS 203 §7.2 check agrees with the one AWS-LC runs inside
    /// encapsulation, for keys with coefficients on both sides of q.
    #[test]
    fn mlkem_check_matches_aws_lc(
        mut coeffs in proptest::collection::vec(0u16..3329, 768),
        bad in proptest::option::of((0usize..768, 3329u16..4096)),
        seed in any::<[u8; 32]>(),
    ) {
        if let Some((i, v)) = bad {
            coeffs[i] = v;
        }
        let mut ek = Vec::with_capacity(1184);
        for pair in coeffs.chunks(2) {
            let (a, b) = (pair[0], pair[1]);
            ek.push(a as u8);
            ek.push(((a >> 8) as u8) | (((b & 0x0f) as u8) << 4));
            ek.push((b >> 4) as u8);
        }
        ek.extend_from_slice(&seed);
        let ours = check_encapsulation_key(KemAlgorithm::MlKem768, &ek).is_ok();
        prop_assert_eq!(ours, bad.is_none());
        let aws = aws_lc_rs::kem::EncapsulationKey::new(&aws_lc_rs::kem::ML_KEM_768, &ek).unwrap().encapsulate().is_ok();
        prop_assert_eq!(ours, aws);
    }
}

fn signing_keys() -> Vec<std::sync::Arc<dyn dtls13::crypto::SigningKey>> {
    use aws_lc_rs::signature;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let p256 =
        signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .unwrap();
    let p384 =
        signature::EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, &rng)
            .unwrap();
    let ed = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    [p256.as_ref(), p384.as_ref(), ed.as_ref()]
        .into_iter()
        .map(|der| {
            PROVIDER
                .load_signing_key(PrivateKeyDer::Pkcs8(der))
                .unwrap()
        })
        .collect()
}

#[test]
fn signing_keys_have_the_expected_schemes() {
    let schemes: Vec<_> = signing_keys().iter().map(|k| k.scheme()).collect();
    assert_eq!(
        schemes,
        [
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            SignatureScheme::ED25519
        ]
    );
}

/// docs/DESIGN.md §9.1: client and server halves of X25519MLKEM768 agree for
/// 1000 random runs.
#[test]
fn hybrid_agrees_1000_times() {
    let g = PROVIDER.kx_group(NamedGroup::X25519_MLKEM768).unwrap();
    for i in 0..1000 {
        let pending = g.start().unwrap();
        assert_eq!(pending.share().len(), 1216);
        let accepted = g.accept(pending.share()).unwrap();
        assert_eq!(accepted.share().len(), 1120);
        let secret = pending.finish(accepted.share()).unwrap();
        assert_eq!(secret.len(), 64);
        assert!(
            PROVIDER.ct_eq(secret.secret_bytes(), accepted.secret().secret_bytes()),
            "run {i}"
        );
    }
}
