//! Known-answer tests of X25519MLKEM768 (RFC 10024 §4). RFC 10024 has no
//! test vectors, so the hybrid values are built from published vectors of
//! its two parts: the NIST ACVP ML-KEM-768 encapsulation cases (FIPS 203;
//! `ek`, `dk`, `c`, `K`) and the RFC 7748 §6.1 X25519 example (Alice and
//! Bob). For each case:
//!
//! - client share = `ek || Alice's public key` (1184 + 32 = 1216 bytes),
//! - server share = `c || Bob's public key` (1088 + 32 = 1120 bytes),
//! - shared secret = `K || X25519(a, B)` (32 + 32 = 64 bytes),
//!
//! ML-KEM first in all three (RFC 10024 §4.1 to §4.3).
//!
//! The server side runs the crate's hybrid with a KEM that returns the
//! vector's `(c, K)` for its `ek` (aws-lc-rs has no deterministic
//! encapsulation) and X25519 with Bob's key in aws-lc-rs. The client side
//! runs the real aws-lc-rs decapsulation of the vector's `dk` and X25519
//! with Alice's key. The provider's own hybrid group is then checked
//! against the same vectors (its random ciphertext is decapsulated with
//! the vector's `dk`), and its refusals: the FIPS 203 §7.2 key check (the
//! ACVP `encapsulationKeyCheck` cases), the X25519 small-order points of
//! RFC 7748 §6.1 (the all-zero check of RFC 10024 §4.3) and every wrong
//! length. OpenSSL 4.1.1 decapsulating the server's real shares is checked
//! by the interop tests of the handshake module (docs/DESIGN.md §9.5).

use std::fmt;

use aws_lc_rs::{agreement, kem};
use dtls13::codec::NamedGroup;
use dtls13::crypto::conformance::vectors::{self, Record, records};
use dtls13::crypto::{
    CryptoError, Encapsulated, Kem, KemAlgorithm, KemDecapsulationKey, KxAccepted, KxError,
    KxGroup, KxPending, SharedSecret, X25519MlKem768,
};

fn hex(rec: &Record<'_>, name: &str) -> Vec<u8> {
    rec.hex(name).unwrap_or_else(|e| panic!("{e}"))
}

fn x25519_case(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let rec = records(vectors::RFC7748_X25519)
        .unwrap()
        .into_iter()
        .find(|r| r.id() == name)
        .unwrap();
    (hex(&rec, "private"), hex(&rec, "own"), hex(&rec, "shared"))
}

// ------------------------------------------------------------ components

/// ML-KEM-768 that "encapsulates" to the vector's `ek` with the vector's
/// result, and whose decapsulation key is the vector's `dk` in aws-lc-rs.
struct VectorKem {
    ek: Vec<u8>,
    dk: Vec<u8>,
    c: Vec<u8>,
    k: Vec<u8>,
}

impl fmt::Debug for VectorKem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VectorKem")
    }
}

impl Kem for VectorKem {
    fn algorithm(&self) -> KemAlgorithm {
        KemAlgorithm::MlKem768
    }

    fn encapsulate(&self, ek: &[u8]) -> Result<Encapsulated, KxError> {
        assert_eq!(ek, self.ek.as_slice(), "the hybrid split the share wrongly");
        Ok(Encapsulated::new(
            self.c.clone(),
            SharedSecret::new(&self.k).unwrap(),
        ))
    }

    fn generate(&self) -> Result<Box<dyn KemDecapsulationKey>, CryptoError> {
        let dk = kem::DecapsulationKey::new(&kem::ML_KEM_768, &self.dk)
            .map_err(|_| CryptoError::BadKey)?;
        Ok(Box::new(VectorDk {
            dk,
            ek: self.ek.clone(),
        }))
    }
}

struct VectorDk {
    dk: kem::DecapsulationKey,
    ek: Vec<u8>,
}

impl fmt::Debug for VectorDk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VectorDk")
    }
}

impl KemDecapsulationKey for VectorDk {
    fn encapsulation_key(&self) -> &[u8] {
        &self.ek
    }

    fn decapsulate(&self, c: &[u8]) -> Result<SharedSecret, KxError> {
        let k = self
            .dk
            .decapsulate(kem::Ciphertext::from(c))
            .map_err(|_| KxError::DecapsulationFailed)?;
        Ok(SharedSecret::new(k.as_ref())?)
    }
}

/// X25519 with a fixed private key (aws-lc-rs).
struct FixedX25519 {
    private: Vec<u8>,
}

impl fmt::Debug for FixedX25519 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixedX25519")
    }
}

impl FixedX25519 {
    fn key(&self) -> agreement::PrivateKey {
        agreement::PrivateKey::from_private_key(&agreement::X25519, &self.private).unwrap()
    }

    fn public(&self) -> Vec<u8> {
        self.key().compute_public_key().unwrap().as_ref().to_vec()
    }

    fn agree(&self, peer: &[u8]) -> Result<SharedSecret, KxError> {
        agreement::agree(
            &self.key(),
            agreement::UnparsedPublicKey::new(&agreement::X25519, peer),
            KxError::InvalidPublicKey,
            |ss| Ok(SharedSecret::new(ss)?),
        )
    }
}

impl KxGroup for FixedX25519 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn accept(&self, client_share: &[u8]) -> Result<KxAccepted, KxError> {
        dtls13::crypto::check_ecdhe_share(NamedGroup::X25519, client_share)?;
        Ok(KxAccepted::new(self.public(), self.agree(client_share)?))
    }

    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError> {
        Ok(Box::new(FixedPending {
            share: self.public(),
            private: self.private.clone(),
        }))
    }
}

struct FixedPending {
    share: Vec<u8>,
    private: Vec<u8>,
}

impl fmt::Debug for FixedPending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixedPending")
    }
}

impl KxPending for FixedPending {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn share(&self) -> &[u8] {
        &self.share
    }

    fn agree(&self, server_share: &[u8]) -> Result<SharedSecret, KxError> {
        FixedX25519 {
            private: self.private.clone(),
        }
        .agree(server_share)
    }
}

/// A hybrid group from leaked components (the constructor takes
/// `&'static` references, as a provider's statics are).
fn hybrid(kem: VectorKem, x25519: FixedX25519) -> &'static X25519MlKem768 {
    let kem: &'static VectorKem = Box::leak(Box::new(kem));
    let x: &'static FixedX25519 = Box::leak(Box::new(x25519));
    Box::leak(Box::new(X25519MlKem768::new(kem, x)))
}

fn vector_kem(rec: &Record<'_>) -> VectorKem {
    VectorKem {
        ek: hex(rec, "ek"),
        dk: hex(rec, "dk"),
        c: hex(rec, "c"),
        k: hex(rec, "k"),
    }
}

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    [a, b].concat()
}

// ------------------------------------------------------------ the KATs

#[test]
fn server_side_known_answers() {
    // RFC 10024 §4.1, §4.2, §4.3: the server splits the client share at
    // 1184 bytes, answers with ciphertext || X25519 share, and the secret
    // is the ML-KEM secret, then the X25519 secret
    let (_, alice_public, x_shared) = x25519_case("6.1-alice");
    let (bob_private, bob_public, _) = x25519_case("6.1-bob");
    let mut n = 0;
    for rec in records(vectors::ACVP_MLKEM768_ENCAP).unwrap() {
        let v = vector_kem(&rec);
        let client_share = concat(&v.ek, &alice_public);
        assert_eq!(client_share.len(), 1216);
        let (c, k) = (v.c.clone(), v.k.clone());
        let group = hybrid(
            v,
            FixedX25519 {
                private: bob_private.clone(),
            },
        );
        let (share, secret) = group.accept(&client_share).unwrap().into_parts();
        assert_eq!(share.len(), 1120, "{}", rec.id());
        assert_eq!(share, concat(&c, &bob_public), "{}", rec.id());
        assert_eq!(secret.len(), 64);
        assert_eq!(secret.secret_bytes(), concat(&k, &x_shared), "{}", rec.id());
        n += 1;
    }
    assert_eq!(n, 25);
}

#[test]
fn client_side_known_answers() {
    // the client half: aws-lc-rs decapsulates the vector's c with its dk
    // (FIPS 203 Algorithm 18), X25519 with Alice's key and Bob's share
    let (alice_private, alice_public, x_shared) = x25519_case("6.1-alice");
    let (_, bob_public, _) = x25519_case("6.1-bob");
    let mut n = 0;
    for rec in records(vectors::ACVP_MLKEM768_ENCAP).unwrap() {
        let v = vector_kem(&rec);
        let (ek, c, k) = (v.ek.clone(), v.c.clone(), v.k.clone());
        let group = hybrid(
            v,
            FixedX25519 {
                private: alice_private.clone(),
            },
        );
        let pending = group.start().unwrap();
        assert_eq!(pending.group(), NamedGroup::X25519_MLKEM768);
        assert_eq!(pending.share(), concat(&ek, &alice_public), "{}", rec.id());
        let secret = pending.finish(&concat(&c, &bob_public)).unwrap();
        assert_eq!(secret.secret_bytes(), concat(&k, &x_shared), "{}", rec.id());
        n += 1;
    }
    assert_eq!(n, 25);
    // ACVP decapsulation cases, modified ciphertexts included (implicit
    // rejection: a pseudorandom K, no error)
    for rec in records(vectors::ACVP_MLKEM768_DECAP).unwrap() {
        let dk = hex(&rec, "dk");
        let v = VectorKem {
            ek: dk[1152..1152 + 1184].to_vec(),
            dk: dk.clone(),
            c: Vec::new(),
            k: Vec::new(),
        };
        let group = hybrid(
            v,
            FixedX25519 {
                private: alice_private.clone(),
            },
        );
        let secret = group
            .start()
            .unwrap()
            .finish(&concat(&hex(&rec, "c"), &bob_public))
            .unwrap();
        assert_eq!(
            secret.secret_bytes(),
            concat(&hex(&rec, "k"), &x_shared),
            "{}",
            rec.id()
        );
    }
}

#[test]
fn the_providers_hybrid_against_the_vectors() {
    // aws-lc-rs's X25519MLKEM768 as the server, with a vector ek and
    // Alice's key as the client share: decapsulating its ciphertext with
    // the vector's dk and agreeing with Alice's key give its secret
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let group = provider.kx_group(NamedGroup::X25519_MLKEM768).unwrap();
    let (alice_private, alice_public, _) = x25519_case("6.1-alice");
    let alice = FixedX25519 {
        private: alice_private,
    };
    for rec in records(vectors::ACVP_MLKEM768_ENCAP)
        .unwrap()
        .iter()
        .take(5)
    {
        let ek = hex(rec, "ek");
        let dk = kem::DecapsulationKey::new(&kem::ML_KEM_768, &hex(rec, "dk")).unwrap();
        let (share, secret) = group
            .accept(&concat(&ek, &alice_public))
            .unwrap()
            .into_parts();
        assert_eq!(share.len(), 1120);
        let (c, x) = share.split_at(1088);
        let k = dk.decapsulate(kem::Ciphertext::from(c)).unwrap();
        let xs = alice.agree(x).unwrap();
        assert_eq!(
            secret.secret_bytes(),
            concat(k.as_ref(), xs.secret_bytes()),
            "{}",
            rec.id()
        );
    }
    // and a full exchange between the provider's two halves
    for _ in 0..20 {
        let pending = group.start().unwrap();
        assert_eq!(pending.share().len(), 1216);
        let (share, server_secret) = group.accept(pending.share()).unwrap().into_parts();
        let client_secret = pending.finish(&share).unwrap();
        assert_eq!(server_secret.secret_bytes(), client_secret.secret_bytes());
    }
}

#[test]
fn the_providers_hybrid_refuses_bad_client_shares() {
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let group = provider.kx_group(NamedGroup::X25519_MLKEM768).unwrap();
    let (_, alice_public, _) = x25519_case("6.1-alice");
    let good_ek = hex(&records(vectors::ACVP_MLKEM768_ENCAP).unwrap()[0], "ek");
    // FIPS 203 §7.2 (RFC 10024 §4.2: illegal_parameter): the ACVP
    // encapsulationKeyCheck cases
    let mut invalid = 0;
    for rec in records(vectors::ACVP_MLKEM768_EK_CHECK).unwrap() {
        let r = group.accept(&concat(&hex(&rec, "ek"), &alice_public));
        match rec.text("result").unwrap() {
            "valid" => assert!(r.is_ok(), "{}", rec.id()),
            _ => {
                invalid += 1;
                let e = r.unwrap_err();
                assert_eq!(e, KxError::InvalidPublicKey, "{}", rec.id());
                assert_eq!(
                    e.alert(),
                    dtls13::codec::AlertDescription::ILLEGAL_PARAMETER
                );
            }
        }
    }
    assert_eq!(invalid, 5);
    // RFC 10024 §4.3, RFC 7748 §6.1: X25519 points of small order give
    // the all-zero secret, refused with illegal_parameter (u = 0, 1, the
    // two points of order 8, p - 1, p, p + 1, and the same with the top
    // bit set, which X25519 ignores)
    let p_minus = |d: u8| {
        let mut u = [0xffu8; 32];
        u[0] = 0xed - d;
        u[31] = 0x7f;
        u
    };
    let small: Vec<[u8; 32]> = vec![
        [0; 32],
        {
            let mut u = [0; 32];
            u[0] = 1;
            u
        },
        hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        p_minus(1),
        p_minus(0),
        {
            let mut u = p_minus(0);
            u[0] = 0xee;
            u
        },
        {
            let mut u = [0; 32];
            u[31] = 0x80;
            u
        },
    ];
    for u in small {
        assert_eq!(
            group.accept(&concat(&good_ek, &u)).unwrap_err(),
            KxError::InvalidPublicKey,
            "{u:02x?}"
        );
    }
    // every wrong length
    for len in [0, 32, 1184, 1215, 1217, 1120, 2432] {
        assert!(
            matches!(
                group.accept(&vec![1; len]),
                Err(KxError::BadShareLength { expected: 1216, .. })
            ),
            "{len}"
        );
    }
}

#[test]
fn the_providers_hybrid_client_refuses_bad_server_shares() {
    // RFC 10024 §4.2: the client checks the ciphertext length
    // (illegal_parameter); §4.3: the all-zero X25519 secret
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let group = provider.kx_group(NamedGroup::X25519_MLKEM768).unwrap();
    for len in [0, 1088, 1119, 1121, 1216] {
        let pending = group.start().unwrap();
        assert!(
            matches!(
                pending.finish(&vec![1; len]),
                Err(KxError::BadShareLength { expected: 1120, .. })
            ),
            "{len}"
        );
    }
    let pending = group.start().unwrap();
    let mut share = vec![7u8; 1088];
    share.extend_from_slice(&[0; 32]);
    assert_eq!(
        pending.finish(&share).unwrap_err(),
        KxError::InvalidPublicKey
    );
    // a ciphertext that is not the server's: implicit rejection, a secret
    // that differs (the handshake then fails at Finished)
    let pending = group.start().unwrap();
    let (mut share, server) = group.accept(pending.share()).unwrap().into_parts();
    share[0] ^= 1;
    let client = pending.finish(&share).unwrap();
    assert_ne!(client.secret_bytes(), server.secret_bytes());
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}
