//! The X25519MLKEM768 construction (RFC 10024 §4) with deterministic fake
//! components, so the share layout and the order of the shared secret are
//! checked byte for byte; and the error mapping. Needs no provider feature:
//! it also shows that a provider other than aws-lc-rs plugs in.

use std::fmt;

use dtls13_codec::{AlertDescription, CipherSuite, NamedGroup};
use dtls13_crypto::{
    AeadAlgorithm, AeadId, AeadKey, CryptoError, Encapsulated, Hash, HashAlgorithm, HashContext,
    HashOutput, Hkdf, Hmac, HmacKey, Kem, KemAlgorithm, KemDecapsulationKey, KxAccepted, KxError,
    KxGroup, KxPending, NONCE_LEN, NonceMode, SN_MASK_LEN, SN_SAMPLE_LEN, Secret, SharedSecret,
    SnMaskAlgorithm, SnMaskId, SnMaskKey, Tag, Tls13Suite, X25519MlKem768,
};

// Fake ML-KEM: ek = 0x11 * 1184, ct = 0x22 * 1088, ss = 0x33 * 32.
// Fake X25519: client share 0x44 * 32, server share 0x55 * 32, ss 0x66 * 32.

#[derive(Debug)]
struct FakeKem {
    ct_len: usize,
    fail_decap: bool,
    // the length of the secret the decapsulation key returns
    dk_ss_len: usize,
}

#[derive(Debug)]
struct FakeDk {
    fail: bool,
    ss_len: usize,
}

impl Kem for FakeKem {
    fn algorithm(&self) -> KemAlgorithm {
        KemAlgorithm::MlKem768
    }

    fn encapsulate(&self, ek: &[u8]) -> Result<Encapsulated, KxError> {
        // deliberately no FIPS 203 §7.2 check: the hybrid must do it
        assert_eq!(ek.len(), 1184);
        Ok(Encapsulated::new(
            vec![0x22; self.ct_len],
            SharedSecret::new(&[0x33; 32]).unwrap(),
        ))
    }

    fn generate(&self) -> Result<Box<dyn KemDecapsulationKey>, CryptoError> {
        Ok(Box::new(FakeDk {
            fail: self.fail_decap,
            ss_len: self.dk_ss_len,
        }))
    }
}

impl KemDecapsulationKey for FakeDk {
    fn encapsulation_key(&self) -> &[u8] {
        &[0x11; 1184]
    }

    fn decapsulate(&self, ct: &[u8]) -> Result<SharedSecret, KxError> {
        assert_eq!(
            ct,
            &[0x22; 1088][..],
            "the ML-KEM part comes first in the server share"
        );
        if self.fail {
            return Err(KxError::DecapsulationFailed);
        }
        Ok(SharedSecret::new(&vec![0x33; self.ss_len]).unwrap())
    }
}

#[derive(Debug)]
struct FakeX25519 {
    name: NamedGroup,
    // return an all-zero shared secret, as a provider that skips the
    // RFC 8446 §7.4.2 check would for a low-order point
    zero: bool,
}

#[derive(Debug)]
struct FakeXPending {
    zero: bool,
}

fn x25519_secret(zero: bool) -> SharedSecret {
    SharedSecret::new(&[if zero { 0 } else { 0x66 }; 32]).unwrap()
}

fn x25519_value(share: &[u8]) -> Result<(), KxError> {
    if share.len() != 32 {
        return Err(KxError::BadShareLength {
            expected: 32,
            len: share.len(),
        });
    }
    if share.iter().all(|b| *b == 0) {
        // stands in for a low-order point
        return Err(KxError::InvalidPublicKey);
    }
    Ok(())
}

impl KxGroup for FakeX25519 {
    fn name(&self) -> NamedGroup {
        self.name
    }

    fn accept(&self, client_share: &[u8]) -> Result<KxAccepted, KxError> {
        x25519_value(client_share)?;
        assert_eq!(
            client_share,
            &[0x44; 32][..],
            "the X25519 part comes last in the client share"
        );
        Ok(KxAccepted::new(vec![0x55; 32], x25519_secret(self.zero)))
    }

    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError> {
        Ok(Box::new(FakeXPending { zero: self.zero }))
    }
}

impl KxPending for FakeXPending {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn share(&self) -> &[u8] {
        &[0x44; 32]
    }

    fn finish(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, KxError> {
        x25519_value(server_share)?;
        assert_eq!(
            server_share,
            &[0x55; 32][..],
            "the X25519 part comes last in the server share"
        );
        Ok(x25519_secret(self.zero))
    }
}

static KEM: FakeKem = FakeKem {
    ct_len: 1088,
    fail_decap: false,
    dk_ss_len: 32,
};
static KEM_SHORT_CT: FakeKem = FakeKem {
    ct_len: 1087,
    fail_decap: false,
    dk_ss_len: 32,
};
static KEM_FAILING: FakeKem = FakeKem {
    ct_len: 1088,
    fail_decap: true,
    dk_ss_len: 32,
};
static X: FakeX25519 = FakeX25519 {
    name: NamedGroup::X25519,
    zero: false,
};
static X_ZERO: FakeX25519 = FakeX25519 {
    name: NamedGroup::X25519,
    zero: true,
};
static NOT_X: FakeX25519 = FakeX25519 {
    name: NamedGroup::SECP256R1,
    zero: false,
};
static HYBRID: X25519MlKem768 = X25519MlKem768::new(&KEM, &X);

#[test]
fn client_share_is_mlkem_then_x25519() {
    let pending = HYBRID.start().unwrap();
    assert_eq!(pending.group(), NamedGroup::X25519_MLKEM768);
    let share = pending.share();
    assert_eq!(share.len(), 1216);
    assert_eq!(&share[..1184], &[0x11; 1184][..]);
    assert_eq!(&share[1184..], &[0x44; 32][..]);
}

#[test]
fn server_share_and_secret_are_mlkem_then_x25519() {
    let client = [vec![0x11; 1184], vec![0x44; 32]].concat();
    let accepted = HYBRID.accept(&client).unwrap();
    assert_eq!(accepted.share().len(), 1120);
    assert_eq!(&accepted.share()[..1088], &[0x22; 1088][..]);
    assert_eq!(&accepted.share()[1088..], &[0x55; 32][..]);
    let secret = accepted.secret().secret_bytes();
    assert_eq!(secret.len(), 64);
    assert_eq!(
        &secret[..32],
        &[0x33; 32],
        "RFC 10024 §4.3: the ML-KEM secret comes first"
    );
    assert_eq!(&secret[32..], &[0x66; 32]);
}

#[test]
fn client_secret_is_mlkem_then_x25519() {
    let pending = HYBRID.start().unwrap();
    let server = [vec![0x22; 1088], vec![0x55; 32]].concat();
    let secret = pending.finish(&server).unwrap();
    assert_eq!(
        secret.secret_bytes(),
        [[0x33u8; 32], [0x66u8; 32]].concat().as_slice()
    );
}

#[test]
fn share_lengths_at_the_edges() {
    for len in [0, 1, 1184, 1215, 1217, 2000] {
        let share = vec![0x11; len];
        assert_eq!(
            HYBRID.accept(&share).unwrap_err(),
            KxError::BadShareLength {
                expected: 1216,
                len
            },
            "client share of {len}"
        );
    }
    for len in [0, 1, 1088, 1119, 1121] {
        let pending = HYBRID.start().unwrap();
        assert_eq!(
            pending.finish(&vec![0x22; len]).unwrap_err(),
            KxError::BadShareLength {
                expected: 1120,
                len
            },
            "server share of {len}"
        );
    }
}

#[test]
fn hybrid_runs_the_encapsulation_key_check_itself() {
    // The fake KEM does not check; the hybrid refuses a coefficient of q.
    let mut ek = vec![0u8; 1184];
    ek[0] = 0x01;
    ek[1] = 0x0d; // c0 = 0xd01 = 3329 = q
    let share = [ek, vec![0x44; 32]].concat();
    assert_eq!(
        HYBRID.accept(&share).unwrap_err(),
        KxError::InvalidPublicKey
    );
    // q - 1 passes the check, and then reaches the fake KEM
    let mut ek = vec![0x11u8; 1184];
    ek[0] = 0x00;
    ek[1] = 0x0d; // c0 = 0xd00 = 3328
    let share = [ek, vec![0x44; 32]].concat();
    assert!(HYBRID.accept(&share).is_ok());
}

#[test]
fn x25519_part_errors_pass_through() {
    let share = [vec![0x11; 1184], vec![0; 32]].concat();
    assert_eq!(
        HYBRID.accept(&share).unwrap_err(),
        KxError::InvalidPublicKey
    );
    let pending = HYBRID.start().unwrap();
    let server = [vec![0x22; 1088], vec![0; 32]].concat();
    assert_eq!(
        pending.finish(&server).unwrap_err(),
        KxError::InvalidPublicKey
    );
}

/// RFC 10024 §4.3: both sides check the X25519 part for the all-zero
/// secret themselves, even when the X25519 group does not.
#[test]
fn hybrid_refuses_an_all_zero_x25519_secret_on_both_sides() {
    static H: X25519MlKem768 = X25519MlKem768::new(&KEM, &X_ZERO);
    let client = [vec![0x11; 1184], vec![0x44; 32]].concat();
    assert_eq!(H.accept(&client).unwrap_err(), KxError::InvalidPublicKey);
    let pending = H.start().unwrap();
    let server = [vec![0x22; 1088], vec![0x55; 32]].concat();
    assert_eq!(
        pending.finish(&server).unwrap_err(),
        KxError::InvalidPublicKey
    );
}

/// The client requires a 32-byte ML-KEM secret, as the server does.
#[test]
fn client_refuses_an_ml_kem_secret_of_the_wrong_length() {
    for len in [1usize, 31, 33, 64] {
        let kem: &'static FakeKem = Box::leak(Box::new(FakeKem {
            ct_len: 1088,
            fail_decap: false,
            dk_ss_len: len,
        }));
        let h: &'static X25519MlKem768 = Box::leak(Box::new(X25519MlKem768::new(kem, &X)));
        let pending = h.start().unwrap();
        let server = [vec![0x22; 1088], vec![0x55; 32]].concat();
        let err = pending.finish(&server).unwrap_err();
        assert!(
            matches!(err, KxError::Crypto(CryptoError::InvalidLength { len: l, .. }) if l == len),
            "{len}: {err:?}"
        );
        assert_eq!(err.alert(), AlertDescription::INTERNAL_ERROR);
    }
}

#[test]
fn decapsulation_failure_is_internal_error() {
    static H: X25519MlKem768 = X25519MlKem768::new(&KEM_FAILING, &X);
    let pending = H.start().unwrap();
    let err = pending
        .finish(&[vec![0x22; 1088], vec![0x55; 32]].concat())
        .unwrap_err();
    assert_eq!(err, KxError::DecapsulationFailed);
    assert_eq!(err.alert(), AlertDescription::INTERNAL_ERROR);
}

#[test]
fn a_component_of_the_wrong_size_is_a_local_error() {
    static H: X25519MlKem768 = X25519MlKem768::new(&KEM_SHORT_CT, &X);
    let share = [vec![0x11; 1184], vec![0x44; 32]].concat();
    assert_eq!(
        H.accept(&share).unwrap_err(),
        KxError::Crypto(CryptoError::Unspecified)
    );
}

#[test]
fn mismatched_components_are_refused() {
    static H: X25519MlKem768 = X25519MlKem768::new(&KEM, &NOT_X);
    assert_eq!(H.start().unwrap_err(), CryptoError::UnsupportedAlgorithm);
    let share = [vec![0x11; 1184], vec![0x44; 32]].concat();
    assert_eq!(
        H.accept(&share).unwrap_err(),
        KxError::Crypto(CryptoError::UnsupportedAlgorithm)
    );
}

#[test]
fn hybrid_debug_shows_no_secrets() {
    let pending = HYBRID.start().unwrap();
    let text = format!("{pending:?} {HYBRID:?}");
    assert!(
        !text.contains("17, 17") && !text.contains("68, 68"),
        "{text}"
    );
}

#[test]
fn alerts() {
    assert_eq!(
        KxError::BadShareLength {
            expected: 1,
            len: 2
        }
        .alert(),
        AlertDescription::ILLEGAL_PARAMETER
    );
    assert_eq!(
        KxError::InvalidPublicKey.alert(),
        AlertDescription::ILLEGAL_PARAMETER
    );
    assert_eq!(
        KxError::DecapsulationFailed.alert(),
        AlertDescription::INTERNAL_ERROR
    );
    assert_eq!(
        KxError::Crypto(CryptoError::RandomFailed).alert(),
        AlertDescription::INTERNAL_ERROR
    );
    assert_eq!(
        CryptoError::BadSignature.alert(),
        AlertDescription::DECRYPT_ERROR
    );
    assert_eq!(
        CryptoError::OpenFailed.alert(),
        AlertDescription::BAD_RECORD_MAC
    );
    for e in [
        CryptoError::Unspecified,
        CryptoError::UnsupportedAlgorithm,
        CryptoError::BadKey,
        CryptoError::InvalidLength { what: "x", len: 1 },
        CryptoError::BufferTooSmall { needed: 1 },
        CryptoError::OutputTooLong {
            max: 1,
            requested: 2,
        },
        CryptoError::RandomFailed,
        CryptoError::SequenceReused,
    ] {
        assert_eq!(e.alert(), AlertDescription::INTERNAL_ERROR, "{e}");
        assert!(!e.to_string().is_empty());
    }
    let e: Box<dyn std::error::Error> = Box::new(KxError::Crypto(CryptoError::BadKey));
    assert!(e.source().is_some());
    assert!(KxError::InvalidPublicKey.to_string().contains("invalid"));
}

// ------------------------------------------------------------------ a suite of fakes

#[derive(Debug)]
struct Fake(HashAlgorithm);

impl Hash for Fake {
    fn algorithm(&self) -> HashAlgorithm {
        self.0
    }
    fn start(&self) -> Box<dyn HashContext> {
        unimplemented!()
    }
    fn hash(&self, _: &[u8]) -> HashOutput {
        HashOutput::new(&[0; 32]).unwrap()
    }
}

impl Hmac for Fake {
    fn hash(&self) -> HashAlgorithm {
        self.0
    }
    fn with_key(&self, _: &[u8]) -> Box<dyn HmacKey> {
        unimplemented!()
    }
}

impl Hkdf for Fake {
    fn hash(&self) -> HashAlgorithm {
        self.0
    }
    fn extract(&self, _: Option<&[u8]>, _: &[u8]) -> Secret {
        Secret::new(&[1; 32]).unwrap()
    }
    fn expand(&self, _: &Secret, _: &[&[u8]], _: &mut [u8]) -> Result<(), CryptoError> {
        Ok(())
    }
}

#[derive(Debug)]
struct FakeAead(AeadId);

impl AeadAlgorithm for FakeAead {
    fn id(&self) -> AeadId {
        self.0
    }
    fn new_key(&self, _: &[u8], _: NonceMode) -> Result<Box<dyn AeadKey>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm)
    }
}

#[derive(Debug)]
struct FakeMask(SnMaskId);

impl SnMaskAlgorithm for FakeMask {
    fn id(&self) -> SnMaskId {
        self.0
    }
    fn new_key(&self, _: &[u8]) -> Result<Box<dyn SnMaskKey>, CryptoError> {
        Err(CryptoError::UnsupportedAlgorithm)
    }
}

struct NoMask;

impl fmt::Debug for NoMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoMask")
    }
}

impl SnMaskKey for NoMask {
    fn mask(&self, _: &[u8; SN_SAMPLE_LEN]) -> Result<[u8; SN_MASK_LEN], CryptoError> {
        Ok([0; SN_MASK_LEN])
    }
}

static SHA256: Fake = Fake(HashAlgorithm::Sha256);
static SHA384: Fake = Fake(HashAlgorithm::Sha384);
static AES128: FakeAead = FakeAead(AeadId::Aes128Gcm);
static MASK128: FakeMask = FakeMask(SnMaskId::Aes128);
static MASK256: FakeMask = FakeMask(SnMaskId::Aes256);

#[test]
fn suite_validation() {
    let good = Tls13Suite::new(
        CipherSuite::TLS_AES_128_GCM_SHA256,
        &SHA256,
        &SHA256,
        &SHA256,
        &AES128,
        &MASK128,
    );
    assert_eq!(good.validate(), Ok(()));
    for bad in [
        // wrong mask for the AEAD
        Tls13Suite::new(
            CipherSuite::TLS_AES_128_GCM_SHA256,
            &SHA256,
            &SHA256,
            &SHA256,
            &AES128,
            &MASK256,
        ),
        // wrong hash for the code point
        Tls13Suite::new(
            CipherSuite::TLS_AES_128_GCM_SHA256,
            &SHA384,
            &SHA256,
            &SHA256,
            &AES128,
            &MASK128,
        ),
        Tls13Suite::new(
            CipherSuite::TLS_AES_128_GCM_SHA256,
            &SHA256,
            &SHA384,
            &SHA256,
            &AES128,
            &MASK128,
        ),
        Tls13Suite::new(
            CipherSuite::TLS_AES_128_GCM_SHA256,
            &SHA256,
            &SHA256,
            &SHA384,
            &AES128,
            &MASK128,
        ),
        // wrong AEAD for the code point
        Tls13Suite::new(
            CipherSuite::TLS_AES_256_GCM_SHA384,
            &SHA384,
            &SHA384,
            &SHA384,
            &AES128,
            &MASK128,
        ),
        // unsupported code points
        Tls13Suite::new(
            CipherSuite::TLS_AES_128_CCM_SHA256,
            &SHA256,
            &SHA256,
            &SHA256,
            &AES128,
            &MASK128,
        ),
        Tls13Suite::new(
            CipherSuite(0x0a0a),
            &SHA256,
            &SHA256,
            &SHA256,
            &AES128,
            &MASK128,
        ),
    ] {
        assert_eq!(
            bad.validate(),
            Err(CryptoError::UnsupportedAlgorithm),
            "{bad:?}"
        );
    }
    assert_eq!(
        format!("{:?}", NoMask.mask(&[0; SN_SAMPLE_LEN])),
        "Ok([0, 0])"
    );
    let _ = (NONCE_LEN, Tag::new(&[1]).unwrap());
}
