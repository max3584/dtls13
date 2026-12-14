//! The interop harness shared by the live OpenSSL tests (`openssl.rs`,
//! ignored by default, run by the interop workflow) and the replay of
//! their recordings (`recorded.rs`, every `cargo test`).
//!
//! A recording is the server side of one handshake with OpenSSL, as the
//! list of every call made on the acceptor and the connection (with its
//! time) and of everything that came out of them. Replaying a recording
//! makes the same calls on a fresh server and requires the same outputs,
//! byte for byte. For that the server must be deterministic, which it is
//! once its randomness is:
//!
//! - [`DeterministicProvider`]: aws-lc-rs with `fill_random` from a
//!   SHA-256 counter and ECDHE groups with fixed private keys (the
//!   server's share and the shared secret are then a function of the
//!   client's share);
//! - [`RecordedKem`]: ML-KEM encapsulation is randomized inside aws-lc-rs
//!   (no deterministic API), so the recording keeps each encapsulation
//!   (a digest of the client's encapsulation key, the ciphertext and the
//!   ML-KEM secret) and the replay returns them in order. The secret of a
//!   test handshake is no secret; OpenSSL decapsulated the ciphertext to
//!   the same secret, or the recorded handshake would not have
//!   completed. X25519MLKEM768 is then the crate's own hybrid of this KEM
//!   and the fixed X25519;
//! - [`RecordedSigner`]: ECDSA signatures are randomized, so the
//!   recording keeps the signatures the server made, and the replay
//!   returns them in order, after checking each one against the message
//!   the replayed server asks to sign (Ed25519 is deterministic anyway);
//! - the cookie keys and the wall clock are fixed (`cookie_keys`,
//!   `FixedTime(NOW_UNIX)`); monotonic time is the recorded offset from
//!   the start.
//!
//! Nothing of OpenSSL's side has to be deterministic: its datagrams are
//! recorded and fed back as they were.
#![allow(dead_code)]

use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::{agreement, digest};
use dtls13::cert::{CertifiedKey, ClientCertVerifier, WebPkiClientVerifier};
use dtls13::codec::{CipherSuite, DtlsVersion, NamedGroup, SignatureScheme};
use dtls13::crypto::{
    CryptoError, CryptoProvider, Encapsulated, Hash, HashAlgorithm, Hkdf, Hmac, Kem, KemAlgorithm,
    KemDecapsulationKey, KxAccepted, KxError, KxGroup, KxPending, PrivateKeyDer, SharedSecret,
    SignatureVerifier, SigningKey, Tls12Suite, Tls13Suite, X25519MlKem768, check_ecdhe_share,
    check_x25519_shared_secret,
};
use dtls13::server::{
    Accept, Acceptor, CookiePolicy, Event, Route, ServerConfig, ServerConnection,
};

use super::{FixedTime, NOW_UNIX, cert, cookie_keys, fixture, provider};

// ------------------------------------------------------------ the provider

/// aws-lc-rs with deterministic randomness and ECDHE (see the module
/// documentation). For tests only: the "random" values are public.
#[derive(Debug)]
pub struct DeterministicProvider {
    inner: Arc<dyn CryptoProvider>,
    counter: Mutex<u64>,
    groups: Vec<&'static dyn KxGroup>,
}

impl DeterministicProvider {
    /// With X25519MLKEM768 from `kem` and the fixed X25519 (the
    /// components are leaked: the hybrid takes `&'static` parts, as a
    /// provider's statics are).
    pub fn new(kem: RecordedKem) -> Arc<Self> {
        let kem: &'static RecordedKem = Box::leak(Box::new(kem));
        let hybrid: &'static X25519MlKem768 =
            Box::leak(Box::new(X25519MlKem768::new(kem, &DET_X25519)));
        Arc::new(Self {
            inner: provider(),
            counter: Mutex::new(0),
            groups: vec![hybrid, &DET_X25519, &DET_P256, &DET_P384],
        })
    }

    /// Without ML-KEM, its randomness starting at `seed`: a run picked
    /// by its seed (one that failed is replayed exactly).
    pub fn seeded(seed: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: provider(),
            counter: Mutex::new(seed << 32),
            groups: vec![&DET_X25519, &DET_P256, &DET_P384],
        })
    }
}

/// One ML-KEM encapsulation: SHA-256 of the encapsulation key, the
/// ciphertext and the shared secret.
pub type Encapsulation = (Vec<u8>, Vec<u8>, Vec<u8>);

/// ML-KEM-768 that records its encapsulations (live) or returns recorded
/// ones (replay); see the module documentation.
#[derive(Debug)]
pub struct RecordedKem {
    replay: bool,
    /// Live: those made, in order. Replay: those still to return.
    pub encapsulations: Arc<Mutex<Vec<Encapsulation>>>,
}

impl RecordedKem {
    pub fn new(replay: Option<Vec<Encapsulation>>) -> Self {
        Self {
            replay: replay.is_some(),
            encapsulations: Arc::new(Mutex::new(replay.unwrap_or_default())),
        }
    }
}

impl Kem for RecordedKem {
    fn algorithm(&self) -> KemAlgorithm {
        KemAlgorithm::MlKem768
    }

    fn encapsulate(&self, ek: &[u8]) -> Result<Encapsulated, KxError> {
        let digest = digest::digest(&digest::SHA256, ek).as_ref().to_vec();
        let real = provider().kem(KemAlgorithm::MlKem768).unwrap();
        let mut list = self.encapsulations.lock().unwrap();
        if self.replay {
            assert!(
                !list.is_empty(),
                "the replay asks for more encapsulations than recorded"
            );
            // the key check runs as it did live
            dtls13::crypto::check_encapsulation_key(KemAlgorithm::MlKem768, ek)?;
            let (d, ct, ss) = list.remove(0);
            assert_eq!(d, digest, "the replay encapsulates to another key");
            Ok(Encapsulated::new(ct, SharedSecret::new(&ss)?))
        } else {
            let e = real.encapsulate(ek)?;
            list.push((
                digest,
                e.ciphertext().to_vec(),
                e.secret().secret_bytes().to_vec(),
            ));
            Ok(e)
        }
    }

    fn generate(&self) -> Result<Box<dyn KemDecapsulationKey>, CryptoError> {
        provider().kem(KemAlgorithm::MlKem768).unwrap().generate()
    }
}

impl CryptoProvider for DeterministicProvider {
    fn tls13_cipher_suites(&self) -> &[&'static Tls13Suite] {
        self.inner.tls13_cipher_suites()
    }

    fn tls12_cipher_suites(&self) -> &[&'static Tls12Suite] {
        self.inner.tls12_cipher_suites()
    }

    fn kx_groups(&self) -> &[&'static dyn KxGroup] {
        &self.groups
    }

    fn kem(&self, alg: KemAlgorithm) -> Option<&'static dyn Kem> {
        self.inner.kem(alg)
    }

    fn hash(&self, alg: HashAlgorithm) -> Option<&'static dyn Hash> {
        self.inner.hash(alg)
    }

    fn hmac(&self, alg: HashAlgorithm) -> Option<&'static dyn Hmac> {
        self.inner.hmac(alg)
    }

    fn hkdf(&self, alg: HashAlgorithm) -> Option<&'static dyn Hkdf> {
        self.inner.hkdf(alg)
    }

    fn signature_verifier(&self) -> &dyn SignatureVerifier {
        self.inner.signature_verifier()
    }

    fn load_signing_key(&self, key: PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, CryptoError> {
        self.inner.load_signing_key(key)
    }

    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        let mut counter = self.counter.lock().unwrap();
        for chunk in out.chunks_mut(32) {
            let mut input = b"dtls13 interop replay".to_vec();
            input.extend_from_slice(&counter.to_be_bytes());
            *counter += 1;
            let d = digest::digest(&digest::SHA256, &input);
            chunk.copy_from_slice(&d.as_ref()[..chunk.len()]);
        }
        Ok(())
    }

    fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool {
        self.inner.ct_eq(a, b)
    }
}

/// An ECDHE group whose server key is fixed.
#[derive(Debug)]
pub struct FixedEcdhe {
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
    private: &'static [u8],
}

static DET_X25519: FixedEcdhe = FixedEcdhe {
    name: NamedGroup::X25519,
    alg: &agreement::X25519,
    private: &[0x11; 32],
};

static DET_P256: FixedEcdhe = FixedEcdhe {
    name: NamedGroup::SECP256R1,
    alg: &agreement::ECDH_P256,
    private: &[0x22; 32],
};

static DET_P384: FixedEcdhe = FixedEcdhe {
    name: NamedGroup::SECP384R1,
    alg: &agreement::ECDH_P384,
    private: &[0x33; 48],
};

impl KxGroup for FixedEcdhe {
    fn name(&self) -> NamedGroup {
        self.name
    }

    fn accept(&self, client_share: &[u8]) -> Result<KxAccepted, KxError> {
        check_ecdhe_share(self.name, client_share)?;
        let private = agreement::PrivateKey::from_private_key(self.alg, self.private)
            .map_err(|_| CryptoError::Unspecified)?;
        let share = private
            .compute_public_key()
            .map_err(|_| CryptoError::Unspecified)?
            .as_ref()
            .to_vec();
        let peer = agreement::UnparsedPublicKey::new(self.alg, client_share);
        let name = self.name;
        let secret = agreement::agree(&private, peer, KxError::InvalidPublicKey, |ss| {
            if name == NamedGroup::X25519 {
                check_x25519_shared_secret(ss)?;
            }
            Ok(SharedSecret::new(ss)?)
        })?;
        Ok(KxAccepted::new(share, secret))
    }

    /// The server's key pair of DTLS 1.2 (ServerKeyExchange): the same
    /// fixed private key.
    fn start(&self) -> Result<Box<dyn KxPending>, CryptoError> {
        let private = agreement::PrivateKey::from_private_key(self.alg, self.private)
            .map_err(|_| CryptoError::Unspecified)?;
        let share = private
            .compute_public_key()
            .map_err(|_| CryptoError::Unspecified)?
            .as_ref()
            .to_vec();
        Ok(Box::new(FixedPending {
            name: self.name,
            alg: self.alg,
            private: self.private,
            share,
        }))
    }
}

/// The fixed key pair of a [`FixedEcdhe`] group.
#[derive(Debug)]
pub struct FixedPending {
    name: NamedGroup,
    alg: &'static agreement::Algorithm,
    private: &'static [u8],
    share: Vec<u8>,
}

impl KxPending for FixedPending {
    fn group(&self) -> NamedGroup {
        self.name
    }

    fn share(&self) -> &[u8] {
        &self.share
    }

    fn agree(&self, peer: &[u8]) -> Result<SharedSecret, KxError> {
        check_ecdhe_share(self.name, peer)?;
        let private = agreement::PrivateKey::from_private_key(self.alg, self.private)
            .map_err(|_| CryptoError::Unspecified)?;
        let peer = agreement::UnparsedPublicKey::new(self.alg, peer);
        let name = self.name;
        agreement::agree(&private, peer, KxError::InvalidPublicKey, |ss| {
            if name == NamedGroup::X25519 {
                check_x25519_shared_secret(ss)?;
            }
            Ok(SharedSecret::new(ss)?)
        })
    }
}

// ------------------------------------------------------------ signatures

/// A signing key that records its signatures (live) or returns recorded
/// ones (replay).
#[derive(Debug)]
pub struct RecordedSigner {
    inner: Arc<dyn SigningKey>,
    replay: bool,
    /// Live: the signatures made, in order. Replay: those still to return.
    pub signatures: Signatures,
}

impl SigningKey for RecordedSigner {
    fn scheme(&self) -> SignatureScheme {
        self.inner.scheme()
    }

    fn public_key(&self) -> &[u8] {
        self.inner.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut sigs = self.signatures.lock().unwrap();
        if self.replay {
            assert!(
                !sigs.is_empty(),
                "the replay asks for more signatures than recorded"
            );
            let sig = sigs.remove(0);
            // the replayed server must sign what the recorded one signed
            provider()
                .signature_verifier()
                .verify(self.scheme(), self.public_key(), message, &sig)
                .expect("a recorded signature does not verify over the replayed transcript");
            Ok(sig)
        } else {
            let sig = self.inner.sign(message)?;
            sigs.push(sig.clone());
            Ok(sig)
        }
    }
}

/// The signatures a [`RecordedSigner`] made or has still to return.
pub type Signatures = Arc<Mutex<Vec<Vec<u8>>>>;

/// The server key `name` of the fixtures (with its root), signing
/// through a [`RecordedSigner`].
pub fn recorded_key(name: &str, replay: Option<Vec<Vec<u8>>>) -> (Arc<CertifiedKey>, Signatures) {
    let root = match name {
        "server-p384" => "root-p384",
        "server-ed25519" => "root-ed25519",
        _ => "root-p256",
    };
    let der = fixture(&format!("{name}.key.der"));
    let inner = provider()
        .load_signing_key(PrivateKeyDer::Pkcs8(&der))
        .unwrap();
    let signatures = Arc::new(Mutex::new(replay.clone().unwrap_or_default()));
    let signer = RecordedSigner {
        inner,
        replay: replay.is_some(),
        signatures: signatures.clone(),
    };
    let key = CertifiedKey::new(vec![cert(name), cert(root)], Arc::new(signer)).unwrap();
    (Arc::new(key), signatures)
}

// ------------------------------------------------------------ the cases

/// Client authentication asked by the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    None,
    Optional,
    Required,
}

/// What the harness does after the first echo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUpdates {
    None,
    /// The server updates its keys and requests the client's.
    Server,
    /// The client (`{keyup:req}` in s_client's advanced command mode).
    Client,
}

/// One interop case: the server's configuration, the client's command
/// line and what must come out.
#[derive(Clone, Copy, Debug)]
pub struct Case {
    pub name: &'static str,
    /// The version s_client is told to speak (`-dtls1_3`, `-dtls1_2`), and
    /// that must be negotiated. With `any_version` s_client gets `-dtls`
    /// (any version) instead.
    pub version: DtlsVersion,
    pub any_version: bool,
    /// The server's versions (None: the defaults, DTLS 1.3 and 1.2).
    pub server_versions: Option<&'static [DtlsVersion]>,
    pub server_key: &'static str,
    /// The server's groups in preference order (None: the defaults).
    pub groups: Option<&'static [NamedGroup]>,
    /// `CookiePolicy::WhenNeeded` instead of `Always`.
    pub cookie_when_needed: bool,
    pub client_auth: ClientAuth,
    /// The server's MTU (None: the default).
    pub mtu: Option<usize>,
    /// The arguments of `openssl s_client -dtls1_3` besides the address;
    /// `{fixtures}` is replaced by the fixture directory.
    pub client_args: &'static [&'static str],
    pub key_updates: KeyUpdates,
    /// Drop about one datagram in five, both ways, from this seed.
    pub loss_seed: Option<u64>,
    /// Datagrams to drop: (towards the server, index in that direction).
    pub drops: &'static [(bool, usize)],
    /// `with_empty_session_ticket` (on by default; `DTLS13_TICKET=0` turns
    /// it off for experiments).
    pub ticket: bool,
    /// What must be negotiated.
    pub suite: CipherSuite,
    pub group: NamedGroup,
    /// A HelloRetryRequest is expected.
    pub hello_retry: bool,
    /// A client certificate is expected to be accepted.
    pub client_cert: bool,
    /// A ClientHello is expected to come in fragments (the acceptor's
    /// pool, docs/DESIGN.md §7.2).
    pub fragmented_hello: bool,
    /// The pool sends ACKs for gaps in a streamed ClientHello1
    /// (`PoolTuning::ack_requests`), and at least one is expected.
    pub pool_acks: bool,
    /// After the first echo, records much longer than the MTU both ways:
    /// 2^14 bytes of text through s_client (which writes 2^14 - 1 bytes a
    /// record) and a record as long as OpenSSL takes from the server
    /// (docs/DESIGN.md §4.2).
    pub large_records: bool,
}

const BASE: Case = Case {
    name: "",
    version: DtlsVersion::Dtls13,
    any_version: false,
    server_versions: None,
    server_key: "server-p256",
    groups: None,
    cookie_when_needed: false,
    client_auth: ClientAuth::None,
    mtu: None,
    client_args: &[],
    key_updates: KeyUpdates::None,
    loss_seed: None,
    drops: &[],
    ticket: true,
    suite: CipherSuite::TLS_AES_128_GCM_SHA256,
    group: NamedGroup::X25519,
    hello_retry: true,
    client_cert: false,
    fragmented_hello: false,
    pool_acks: false,
    large_records: false,
};

/// Every case, run live by the interop workflow and replayed from its
/// recording by `cargo test`.
pub const CASES: &[Case] = &[
    // OpenSSL's defaults: X25519MLKEM768 first with a share, and an X25519
    // share; the server prefers the hybrid group (docs/DESIGN.md §7.4).
    // On the loopback the 1480-byte ClientHello is one datagram.
    Case {
        name: "defaults",
        group: NamedGroup::X25519_MLKEM768,
        ..BASE
    },
    // ... on a path with a 1500-byte MTU (s_client -mtu 1500, the server's
    // MTU 1472: UDP over IPv4 leaves 1472 bytes) the ClientHellos come in
    // two fragments, which the acceptor's pool reassembles (docs/DESIGN.md
    // §7.2)
    Case {
        name: "hybrid_mtu1500",
        mtu: Some(1472),
        client_args: &["-mtu", "1500"],
        group: NamedGroup::X25519_MLKEM768,
        fragmented_hello: true,
        ..BASE
    },
    // ... with the default MTU of the server (1200): its ServerHello, with
    // the 1120-byte share, is in two records
    Case {
        name: "hybrid_mtu1500_server_1200",
        client_args: &["-mtu", "1500"],
        group: NamedGroup::X25519_MLKEM768,
        fragmented_hello: true,
        ..BASE
    },
    // ... the first fragment of ClientHello1 lost: the pool joins the
    // second fragment with the first of the client's retransmission;
    // then the second fragment of ClientHello2 lost
    Case {
        name: "hybrid_lost_fragments",
        mtu: Some(1472),
        client_args: &["-mtu", "1500"],
        drops: &[(true, 0), (true, 5)],
        group: NamedGroup::X25519_MLKEM768,
        fragmented_hello: true,
        ..BASE
    },
    // ... the second fragment of ClientHello1 lost: the pool streams the
    // first (docs/DESIGN.md §7, "As implemented (streaming)"), and the
    // client's retransmission brings the rest
    Case {
        name: "hybrid_lost_tail",
        mtu: Some(1472),
        client_args: &["-mtu", "1500"],
        drops: &[(true, 1)],
        group: NamedGroup::X25519_MLKEM768,
        fragmented_hello: true,
        ..BASE
    },
    // ... on a 600-byte path, ClientHello1 in three fragments, the second
    // lost: the third is past the gap and dropped, and the client's
    // retransmission completes the hello. (With PoolTuning::ack_requests
    // the pool would ACK the first fragment here; OpenSSL 4.1.1 answers
    // that ACK with an unexpected_message alert, "dtls1_read_bytes:
    // unexpected record", so ACK requests are off by default. To see it:
    // DTLS13_POOL_ACKS=1.)
    Case {
        name: "hybrid_middle_fragment_lost",
        mtu: Some(572),
        client_args: &["-mtu", "600"],
        drops: &[(true, 1)],
        group: NamedGroup::X25519_MLKEM768,
        fragmented_hello: true,
        ..BASE
    },
    // ... random loss of one datagram in five both ways
    Case {
        name: "hybrid_loss",
        mtu: Some(1472),
        client_args: &["-mtu", "1500"],
        loss_seed: Some(11),
        group: NamedGroup::X25519_MLKEM768,
        fragmented_hello: true,
        ..BASE
    },
    // the hybrid group alone
    Case {
        name: "hybrid_only",
        client_args: &["-groups", "X25519MLKEM768"],
        group: NamedGroup::X25519_MLKEM768,
        ..BASE
    },
    // an X25519 share, X25519MLKEM768 listed: the cookie HelloRetryRequest
    // asks for the hybrid share (docs/DESIGN.md §7.3)
    Case {
        name: "hrr_to_hybrid",
        mtu: Some(1472),
        client_args: &["-groups", "X25519:X25519MLKEM768", "-mtu", "1500"],
        group: NamedGroup::X25519_MLKEM768,
        fragmented_hello: true,
        ..BASE
    },
    // a hybrid share alone, and a server without the hybrid group: the
    // HelloRetryRequest asks for a classical group
    Case {
        name: "hrr_from_hybrid",
        groups: Some(&[NamedGroup::X25519, NamedGroup::SECP256R1]),
        client_args: &["-groups", "X25519MLKEM768:P-256", "-mtu", "1500"],
        group: NamedGroup::SECP256R1,
        ..BASE
    },
    // each group, with the cookie exchange
    Case {
        name: "x25519_p256",
        client_args: &["-groups", "X25519"],
        ..BASE
    },
    Case {
        name: "secp256r1_p256",
        client_args: &["-groups", "P-256"],
        group: NamedGroup::SECP256R1,
        ..BASE
    },
    Case {
        name: "secp384r1_p384",
        server_key: "server-p384",
        client_args: &["-groups", "P-384"],
        group: NamedGroup::SECP384R1,
        ..BASE
    },
    // each server key type and suite
    Case {
        name: "ed25519_chacha20",
        server_key: "server-ed25519",
        client_args: &[
            "-groups",
            "X25519",
            "-ciphersuites",
            "TLS_CHACHA20_POLY1305_SHA256",
        ],
        suite: CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        ..BASE
    },
    Case {
        name: "p384_aes256",
        server_key: "server-p384",
        client_args: &[
            "-groups",
            "X25519",
            "-ciphersuites",
            "TLS_AES_256_GCM_SHA384",
        ],
        suite: CipherSuite::TLS_AES_256_GCM_SHA384,
        ..BASE
    },
    // a HelloRetryRequest that asks for another group (and has the cookie)
    Case {
        name: "hrr_group",
        client_args: &["-groups", "P-384:X25519"],
        ..BASE
    },
    // CookiePolicy::WhenNeeded: OpenSSL's default hello (1480 bytes with
    // its X25519MLKEM768 share) is large enough for the whole flight
    // within three times its size, so no HelloRetryRequest at all ...
    Case {
        name: "no_cookie",
        groups: Some(&[
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
            NamedGroup::SECP384R1,
        ]),
        cookie_when_needed: true,
        hello_retry: false,
        ..BASE
    },
    // ... while with the hybrid group (its 1120-byte ServerHello share)
    // twice the flight does not fit in three times that hello
    Case {
        name: "no_cookie_hybrid",
        cookie_when_needed: true,
        group: NamedGroup::X25519_MLKEM768,
        ..BASE
    },
    // ... but an X25519-only hello is not, and gets the cookie exchange
    // (the stall found here, docs/DESIGN.md §3.12, "As implemented (M9)")
    Case {
        name: "no_cookie_small_hello",
        cookie_when_needed: true,
        client_args: &["-groups", "X25519"],
        ..BASE
    },
    // ... nor is a 482-byte hello, whose three times holds the flight once
    // but not twice; with the datagram carrying the ServerHello lost, a
    // connection without a cookie would have stalled (the review's probe)
    Case {
        name: "no_cookie_once_not_twice",
        cookie_when_needed: true,
        client_args: &["-groups", "*secp384r1:*secp521r1:*X25519"],
        drops: &[(false, 1)],
        ..BASE
    },
    // client certificates
    Case {
        name: "client_auth_p256",
        client_auth: ClientAuth::Required,
        client_args: &[
            "-groups",
            "X25519",
            "-cert",
            "{fixtures}/client-p256.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-p256.key.der",
            "-keyform",
            "DER",
        ],
        client_cert: true,
        ..BASE
    },
    Case {
        name: "client_auth_ed25519",
        server_key: "server-ed25519",
        client_auth: ClientAuth::Required,
        client_args: &[
            "-groups",
            "X25519",
            "-cert",
            "{fixtures}/client-ed25519.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-ed25519.key.der",
            "-keyform",
            "DER",
        ],
        client_cert: true,
        ..BASE
    },
    Case {
        name: "client_auth_optional_none",
        client_auth: ClientAuth::Optional,
        client_args: &["-groups", "X25519"],
        ..BASE
    },
    // KeyUpdate both ways
    Case {
        name: "key_update_server",
        client_args: &["-groups", "X25519"],
        key_updates: KeyUpdates::Server,
        ..BASE
    },
    Case {
        name: "key_update_client",
        client_args: &["-groups", "X25519"],
        key_updates: KeyUpdates::Client,
        ..BASE
    },
    // small MTUs: the server's flight and the client's certificate flight
    // in many fragments
    Case {
        name: "mtu_fragments",
        client_auth: ClientAuth::Required,
        mtu: Some(200),
        client_args: &[
            "-groups",
            "X25519",
            "-mtu",
            "400",
            "-cert",
            "{fixtures}/client-p256.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-p256.key.der",
            "-keyform",
            "DER",
        ],
        client_cert: true,
        ..BASE
    },
    // lost datagrams, chosen: the server's whole first flight (the client
    // resends ClientHello2, the server its flight) ...
    Case {
        name: "lost_flight",
        client_args: &["-groups", "X25519"],
        drops: &[(false, 1), (false, 2)],
        ..BASE
    },
    // ... the datagram with the ServerHello while the next one, with the
    // Finished, arrives: OpenSSL 4.1.1's client then stalls after the
    // handshake unless a NewSessionTicket follows (the server's empty
    // ticket, docs/DESIGN.md §9.5) ...
    Case {
        name: "lost_server_hello",
        client_args: &["-groups", "X25519"],
        drops: &[(false, 1)],
        ..BASE
    },
    // ... the client's final flight (the server resends its flight on its
    // timer, the client its final flight) ...
    Case {
        name: "lost_finished",
        client_args: &["-groups", "X25519"],
        drops: &[(true, 2)],
        ..BASE
    },
    // ... the server's ACK of the final flight (the client resends it,
    // the server acknowledges it again, RFC 9147 §5.8.1) ...
    Case {
        name: "lost_final_ack",
        client_args: &["-groups", "X25519"],
        drops: &[(false, 3)],
        ..BASE
    },
    // ... and the server's KeyUpdate (resent on its timer, RFC 9147
    // §5.8.4). Not the client's ACK of it: OpenSSL 4.1.1 then stops
    // sending application data (docs/DESIGN.md §9.5, as found in M9).
    Case {
        name: "lost_key_update",
        client_args: &["-groups", "X25519"],
        key_updates: KeyUpdates::Server,
        drops: &[(false, 5)],
        ..BASE
    },
    // random loss both ways (one datagram in five), with a client
    // certificate
    Case {
        name: "loss",
        client_auth: ClientAuth::Required,
        client_args: &[
            "-groups",
            "X25519",
            "-cert",
            "{fixtures}/client-p256.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-p256.key.der",
            "-keyform",
            "DER",
        ],
        loss_seed: Some(7),
        client_cert: true,
        ..BASE
    },
    // DTLS 1.2 (M11): `s_client -dtls1_2`, the HelloVerifyRequest every
    // time (CookiePolicy::Always), extended master secret, the downgrade
    // sentinel (the server speaks DTLS 1.3 too)
    Case {
        name: "dtls12_defaults",
        ..BASE12
    },
    Case {
        name: "dtls12_secp256r1",
        client_args: &["-groups", "P-256"],
        group: NamedGroup::SECP256R1,
        ..BASE12
    },
    Case {
        name: "dtls12_p384",
        server_key: "server-p384",
        client_args: &["-groups", "P-384"],
        group: NamedGroup::SECP384R1,
        ..BASE12
    },
    Case {
        name: "dtls12_ed25519",
        server_key: "server-ed25519",
        ..BASE12
    },
    Case {
        name: "dtls12_aes256",
        client_args: &["-cipher", "ECDHE-ECDSA-AES256-GCM-SHA384"],
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ..BASE12
    },
    Case {
        name: "dtls12_chacha20",
        server_key: "server-ed25519",
        client_args: &["-cipher", "ECDHE-ECDSA-CHACHA20-POLY1305"],
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ..BASE12
    },
    // OpenSSL with any DTLS version against a DTLS 1.2-only server: DTLS
    // 1.2, without the sentinel (OpenSSL would refuse it, RFC 8446 §4.1.3)
    Case {
        name: "dtls12_server_only",
        any_version: true,
        server_versions: Some(&[DtlsVersion::Dtls12]),
        ..BASE12
    },
    // client certificates (RFC 5246 §7.4.4, §7.4.8; RFC 8422 §5.5, §5.8)
    Case {
        name: "dtls12_client_auth_p256",
        client_auth: ClientAuth::Required,
        client_args: &[
            "-cert",
            "{fixtures}/client-p256.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-p256.key.der",
            "-keyform",
            "DER",
        ],
        client_cert: true,
        ..BASE12
    },
    Case {
        name: "dtls12_client_auth_ed25519",
        server_key: "server-ed25519",
        client_auth: ClientAuth::Required,
        client_args: &[
            "-cert",
            "{fixtures}/client-ed25519.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-ed25519.key.der",
            "-keyform",
            "DER",
        ],
        client_cert: true,
        ..BASE12
    },
    Case {
        name: "dtls12_client_auth_optional_none",
        client_auth: ClientAuth::Optional,
        ..BASE12
    },
    // CookiePolicy::WhenNeeded: OpenSSL's DTLS 1.2 hello is too small for
    // flight 4 twice in three times its size, so the HelloVerifyRequest
    // still comes
    Case {
        name: "dtls12_when_needed",
        cookie_when_needed: true,
        ..BASE12
    },
    // small MTUs: flight 4 and the client's certificate flight in many
    // fragments (RFC 6347 §4.2.3)
    Case {
        name: "dtls12_mtu_fragments",
        client_auth: ClientAuth::Required,
        mtu: Some(200),
        client_args: &[
            "-mtu",
            "400",
            "-cert",
            "{fixtures}/client-p256.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-p256.key.der",
            "-keyform",
            "DER",
        ],
        client_cert: true,
        ..BASE12
    },
    // lost flights (RFC 6347 §4.2.4): flight 4 (the server resends it on
    // its timer), flight 5 (the client resends it), flight 6 (the client
    // resends flight 5, the server answers with flight 6 again)
    Case {
        name: "dtls12_lost_flight4",
        drops: &[(false, 1)],
        ..BASE12
    },
    Case {
        name: "dtls12_lost_flight5",
        drops: &[(true, 2)],
        ..BASE12
    },
    Case {
        name: "dtls12_lost_flight6",
        drops: &[(false, 2)],
        ..BASE12
    },
    // random loss both ways, with a client certificate
    Case {
        name: "dtls12_loss",
        client_auth: ClientAuth::Required,
        client_args: &[
            "-cert",
            "{fixtures}/client-p256.der",
            "-certform",
            "DER",
            "-key",
            "{fixtures}/client-p256.key.der",
            "-keyform",
            "DER",
        ],
        loss_seed: Some(5),
        client_cert: true,
        ..BASE12
    },
    // application data records much longer than the MTU, both ways (the
    // server's MTU 200, s_client's 400: the flights are fragmented, the
    // application data is not): up to 2^14 bytes, one record per datagram,
    // fragmented by IP on the loopback (docs/DESIGN.md §4.2); OpenSSL
    // writes its records the same way
    Case {
        name: "large_records",
        mtu: Some(200),
        client_args: &["-groups", "X25519", "-mtu", "400"],
        large_records: true,
        ..BASE
    },
    Case {
        name: "dtls12_large_records",
        mtu: Some(200),
        client_args: &["-mtu", "400"],
        large_records: true,
        ..BASE12
    },
];

/// A DTLS 1.2 case: `s_client -dtls1_2`, the first DTLS 1.2 suite and
/// X25519 by the server's preference.
const BASE12: Case = Case {
    version: DtlsVersion::Dtls12,
    suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    ..BASE
};

pub fn case(name: &str) -> &'static Case {
    CASES
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

/// The fixture directory of `dtls13::cert`.
pub fn fixture_dir() -> String {
    format!("{}/tests/cert/fixtures", env!("CARGO_MANIFEST_DIR"))
}

fn verifier(mandatory: bool) -> Arc<dyn ClientCertVerifier> {
    let roots = vec![cert("root-p256"), cert("root-p384"), cert("root-ed25519")];
    let b = WebPkiClientVerifier::builder(roots, provider());
    let b = if mandatory {
        b
    } else {
        b.allow_unauthenticated()
    };
    Arc::new(b.build().unwrap())
}

// ------------------------------------------------------------ the script

/// One line of a recording.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    // inputs (time in microseconds from the start)
    /// A datagram from the client, given to the server.
    In(u64, Vec<u8>),
    /// A datagram from the client lost on the way (not given; live only).
    LostIn(u64, Vec<u8>),
    /// `handle_timeout`.
    Timeout(u64),
    /// `send` of this application data.
    Send(u64, Vec<u8>),
    /// `key_update(request_peer)`.
    KeyUpdate(u64, bool),
    /// `close`.
    Close(u64),
    // outputs
    /// A datagram the server sent.
    Out(Vec<u8>),
    /// A datagram the server sent that was lost on the way (live only;
    /// compared like `Out`).
    LostOut(Vec<u8>),
    /// Application data the server received.
    Recv(Vec<u8>),
    /// An event of the connection or the acceptor, as text.
    Event(String),
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

impl Op {
    fn is_input(&self) -> bool {
        matches!(
            self,
            Op::In(..) | Op::Timeout(_) | Op::Send(..) | Op::KeyUpdate(..) | Op::Close(_)
        )
    }

    fn line(&self) -> String {
        match self {
            Op::In(t, d) => format!("in {t} {}", hex(d)),
            Op::LostIn(t, d) => format!("lost-in {t} {}", hex(d)),
            Op::Timeout(t) => format!("timeout {t}"),
            Op::Send(t, d) => format!("send {t} {}", hex(d)),
            Op::KeyUpdate(t, r) => format!("key-update {t} {}", u8::from(*r)),
            Op::Close(t) => format!("close {t}"),
            Op::Out(d) => format!("out {}", hex(d)),
            Op::LostOut(d) => format!("lost-out {}", hex(d)),
            Op::Recv(d) => format!("recv {}", hex(d)),
            Op::Event(e) => format!("event {e}"),
        }
    }

    fn parse(line: &str) -> Self {
        let mut it = line.splitn(3, ' ');
        let kind = it.next().unwrap();
        let a = it.next().unwrap_or("");
        let b = it.next().unwrap_or("");
        let t = || a.parse::<u64>().unwrap();
        match kind {
            "in" => Op::In(t(), unhex(b)),
            "lost-in" => Op::LostIn(t(), unhex(b)),
            "timeout" => Op::Timeout(t()),
            "send" => Op::Send(t(), unhex(b)),
            "key-update" => Op::KeyUpdate(t(), b == "1"),
            "close" => Op::Close(t()),
            "out" => Op::Out(unhex(a)),
            "lost-out" => Op::LostOut(unhex(a)),
            "recv" => Op::Recv(unhex(a)),
            "event" => Op::Event(line["event ".len()..].to_owned()),
            _ => panic!("unknown line {line:?}"),
        }
    }
}

/// A recording: its header lines and its operations.
#[derive(Clone, Debug, Default)]
pub struct Recording {
    pub case: String,
    /// `name = value` lines kept as they are (OpenSSL's version, the
    /// command line, the date).
    pub header: Vec<(String, String)>,
    pub signatures: Vec<Vec<u8>>,
    pub encapsulations: Vec<Encapsulation>,
    pub ops: Vec<Op>,
}

impl Recording {
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        s.push_str("# A DTLS handshake of OpenSSL's s_client with dtls13's server,\n");
        s.push_str("# recorded by tests/handshake/openssl.rs; replayed by\n");
        s.push_str("# tests/handshake/recorded.rs. See\n");
        s.push_str("# tests/handshake/vectors/openssl/README.md for the format.\n");
        let _ = writeln!(s, "case = {}", self.case);
        for (k, v) in &self.header {
            let _ = writeln!(s, "{k} = {v}");
        }
        for sig in &self.signatures {
            let _ = writeln!(s, "signature = {}", hex(sig));
        }
        for (d, ct, ss) in &self.encapsulations {
            let _ = writeln!(s, "encapsulation = {} {} {}", hex(d), hex(ct), hex(ss));
        }
        for op in &self.ops {
            s.push_str(&op.line());
            s.push('\n');
        }
        s
    }

    pub fn parse(text: &str) -> Self {
        let mut r = Recording::default();
        for line in text.lines() {
            let line = line.trim_end();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once(" = ") {
                match k {
                    "case" => r.case = v.to_owned(),
                    "signature" => r.signatures.push(unhex(v)),
                    "encapsulation" => {
                        let mut it = v.split(' ').map(unhex);
                        let (d, ct, ss) = (it.next(), it.next(), it.next());
                        r.encapsulations
                            .push((d.unwrap(), ct.unwrap(), ss.unwrap()));
                    }
                    _ => r.header.push((k.to_owned(), v.to_owned())),
                }
                continue;
            }
            r.ops.push(Op::parse(line));
        }
        r
    }
}

// ------------------------------------------------------------ the server side

/// The server side of one client: the acceptor, the connection, and the
/// log of everything done and seen, routed as docs/DESIGN.md §4.3 says.
pub struct ServerSide {
    pub acceptor: Acceptor,
    pub conn: Option<Box<ServerConnection>>,
    pub log: Vec<Op>,
    pub events: Vec<Event>,
    pub received: Vec<Vec<u8>>,
    pub signatures: Signatures,
    pub encapsulations: Arc<Mutex<Vec<Encapsulation>>>,
    pub hello_retries: usize,
    /// ClientHello fragments the acceptor kept in its pool.
    pub pending: usize,
    /// ACKs the pool sent for gaps in a ClientHello.
    pub pool_acks: usize,
    /// The last `key_update` was refused (the ticket is not acknowledged
    /// yet): the live test tries again.
    pub key_update_refused: bool,
    /// New connections through `Acceptor::validate` and
    /// `ValidatedHello::build` instead of `Acceptor::accept` (the output
    /// must be the same).
    pub deferred: bool,
    /// `ValidatedHello`s built (with `deferred`).
    pub built: usize,
    start: Instant,
    mtu: Option<usize>,
}

impl ServerSide {
    /// The server of `case`; `replay` has the recorded signatures and
    /// encapsulations.
    pub fn new(case: &Case, start: Instant, replay: Option<&Recording>) -> Self {
        let kem = RecordedKem::new(replay.map(|r| r.encapsulations.clone()));
        let encapsulations = kem.encapsulations.clone();
        let det = DeterministicProvider::new(kem);
        let (key, signatures) = recorded_key(case.server_key, replay.map(|r| r.signatures.clone()));
        let mut b = ServerConfig::builder_with_provider(det.clone())
            .with_single_cert(key)
            .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
        // the groups of the `mlkem` feature's DEFAULT_GROUPS unless the case
        // sets its own, so that the recordings replay without the feature
        b = b.with_groups(case.groups.unwrap_or(&[
            NamedGroup::X25519_MLKEM768,
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
            NamedGroup::SECP384R1,
        ]));
        match case.client_auth {
            ClientAuth::None => {}
            ClientAuth::Optional => b = b.with_client_cert_verifier(verifier(false)),
            ClientAuth::Required => b = b.with_client_cert_verifier(verifier(true)),
        }
        if let Some(m) = case.mtu {
            b = b.with_mtu(m);
        }
        if let Some(v) = case.server_versions {
            b = b.with_versions(v);
        }
        b = b.with_empty_session_ticket(
            case.ticket && std::env::var("DTLS13_TICKET").map_or(true, |v| v != "0"),
        );
        let config = Arc::new(b.build().unwrap());
        let policy = if case.cookie_when_needed {
            CookiePolicy::WhenNeeded(cookie_keys())
        } else {
            CookiePolicy::Always(cookie_keys())
        };
        let mut acceptor =
            Acceptor::with_config(config, policy).with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
        // DTLS13_POOL_ACKS=1 for experiments
        if case.pool_acks || std::env::var("DTLS13_POOL_ACKS").is_ok_and(|v| v == "1") {
            let mut pool = dtls13::server::PoolConfig::default();
            pool.tuning.ack_requests = true;
            acceptor = acceptor.with_pool_config(pool).unwrap();
        }
        Self {
            acceptor,
            conn: None,
            log: Vec::new(),
            events: Vec::new(),
            received: Vec::new(),
            signatures,
            encapsulations,
            hello_retries: 0,
            pending: 0,
            pool_acks: 0,
            key_update_refused: false,
            deferred: false,
            built: 0,
            start,
            mtu: case.mtu,
        }
    }

    fn at(&self, t: u64) -> Instant {
        self.start + Duration::from_micros(t)
    }

    /// The time `now` as an offset from the start.
    pub fn offset(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.start).as_micros() as u64
    }

    /// Applies one input and returns the datagrams the server sends.
    pub fn apply(&mut self, op: Op) -> Vec<Vec<u8>> {
        assert!(op.is_input() || matches!(op, Op::LostIn(..)), "{op:?}");
        self.log.push(op.clone());
        // any record (application data is not limited by the MTU)
        let mut out = vec![0u8; dtls13::server::MAX_RECORD_LEN];
        let mut sent = Vec::new();
        let now = match op {
            Op::In(t, _) | Op::Timeout(t) | Op::Send(t, _) | Op::KeyUpdate(t, _) | Op::Close(t) => {
                self.at(t)
            }
            _ => return sent,
        };
        match op {
            Op::In(_, mut d) => match Acceptor::route(&d, self.conn.as_deref()) {
                Route::Connection => {
                    let conn = self.conn.as_mut().unwrap();
                    let got: Vec<Vec<u8>> = conn
                        .handle_datagram(now, &mut d)
                        .map(<[u8]>::to_vec)
                        .collect();
                    for g in got {
                        self.log.push(Op::Recv(g.clone()));
                        self.received.push(g);
                    }
                }
                route => {
                    let peer = super::addr(1);
                    let r = match (route == Route::Accept, self.deferred) {
                        (true, false) => self.acceptor.accept(now, &peer, &d, &mut out),
                        (false, false) => self
                            .acceptor
                            .accept_requiring_cookie(now, &peer, &d, &mut out),
                        (true, true) => self.acceptor.validate(now, &peer, &d, &mut out),
                        (false, true) => self
                            .acceptor
                            .validate_requiring_cookie(now, &peer, &d, &mut out),
                    };
                    let r = match r {
                        Accept::Validated(v) => {
                            assert!(self.deferred);
                            assert_eq!(v.peer(), &peer);
                            let validated = v.hello().clone();
                            self.built += 1;
                            let r = v.build(now, &mut out);
                            if let Accept::New { hello, .. } = &r {
                                assert_eq!(hello, &validated);
                            }
                            r
                        }
                        r => r,
                    };
                    match r {
                        Accept::Reply(n) => {
                            self.hello_retries += 1;
                            sent.push(out[..n].to_vec());
                        }
                        Accept::New { mut conn, hello } => {
                            self.log.push(Op::Event(format!("new {hello:?}")));
                            if let Some(m) = self.mtu {
                                conn.set_mtu(m);
                            }
                            if route == Route::Accept || hello.may_replace_existing() {
                                self.conn = Some(conn);
                            }
                        }
                        Accept::Pending => self.pending += 1,
                        Accept::PendingAck(n) => {
                            self.pending += 1;
                            self.pool_acks += 1;
                            sent.push(out[..n].to_vec());
                        }
                        Accept::Drop(r) => self.log.push(Op::Event(format!("drop {r:?}"))),
                        other => panic!("{other:?}"),
                    }
                }
            },
            Op::Timeout(_) => {
                if let Some(c) = self.conn.as_mut()
                    && c.poll_timeout().is_some_and(|d| d <= now)
                {
                    c.handle_timeout(now);
                }
            }
            Op::Send(_, data) => {
                let c = self.conn.as_mut().unwrap();
                match c.send(now, &data, &mut out) {
                    Ok(n) => sent.push(out[..n].to_vec()),
                    Err(e) => self.log.push(Op::Event(format!("send failed {e:?}"))),
                }
            }
            Op::KeyUpdate(_, request) => {
                let r = self.conn.as_mut().unwrap().key_update(now, request);
                if let Err(e) = r {
                    self.log.push(Op::Event(format!("key_update failed {e:?}")));
                    self.key_update_refused = true;
                } else {
                    self.key_update_refused = false;
                }
            }
            Op::Close(_) => {
                self.conn.as_mut().unwrap().close(now);
            }
            _ => unreachable!(),
        }
        if let Some(c) = self.conn.as_mut() {
            while let Some(n) = c.poll_transmit(now, &mut out) {
                sent.push(out[..n].to_vec());
            }
            while let Some(e) = c.poll_event() {
                self.log.push(Op::Event(format!("{e:?}")));
                self.events.push(e);
            }
        }
        sent
    }

    /// Logs a datagram as sent (or lost on the way).
    pub fn sent(&mut self, d: Vec<u8>, lost: bool) {
        self.log
            .push(if lost { Op::LostOut(d) } else { Op::Out(d) });
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        self.conn.as_ref().and_then(|c| c.poll_timeout())
    }

    pub fn complete(&self) -> bool {
        self.events.contains(&Event::HandshakeComplete)
    }

    pub fn failure(&self) -> Option<&dtls13::server::Error> {
        self.events.iter().find_map(|e| match e {
            Event::Failed(err) => Some(err),
            _ => None,
        })
    }

    /// Checks what the case expects of a finished run.
    pub fn check(&self, case: &Case) {
        assert!(
            self.complete(),
            "{}: no handshake: {:?}",
            case.name,
            self.events
        );
        assert!(
            self.failure().is_none(),
            "{}: {:?}",
            case.name,
            self.failure()
        );
        let conn = self.conn.as_ref().unwrap();
        let n = conn.negotiated();
        assert_eq!(n.version, case.version, "{}", case.name);
        assert_eq!(n.cipher_suite, case.suite, "{}", case.name);
        assert_eq!(n.group, case.group, "{}", case.name);
        assert_eq!(
            self.hello_retries > 0,
            case.hello_retry,
            "{}: HelloRetryRequests {}",
            case.name,
            self.hello_retries
        );
        assert_eq!(
            conn.peer_certificates().is_some(),
            case.client_cert,
            "{}",
            case.name
        );
        if case.fragmented_hello {
            assert!(self.pending > 0, "{}: no fragmented ClientHello", case.name);
        }
        assert!(
            self.pool_acks == 0 || case.pool_acks,
            "{}: {} ACKs from the pool",
            case.name,
            self.pool_acks
        );
        assert!(
            !self.received.is_empty(),
            "{}: no application data",
            case.name
        );
        if case.key_updates != KeyUpdates::None {
            for dir in ["Receiving", "Sending"] {
                assert!(
                    self.events
                        .iter()
                        .any(|e| format!("{e:?}").contains(&format!("direction: {dir}"))),
                    "{}: no KeyUpdate {dir}: {:?}",
                    case.name,
                    self.events
                );
            }
        }
    }
}

/// Replays `rec` against a fresh server and compares every output.
pub fn replay(rec: &Recording) -> ServerSide {
    replay_with(rec, false)
}

/// As [`replay`], with the new connection made through
/// `Acceptor::validate` and `ValidatedHello::build` when `deferred`.
pub fn replay_with(rec: &Recording, deferred: bool) -> ServerSide {
    let case = case(&rec.case);
    let mut s = ServerSide::new(case, Instant::now(), Some(rec));
    s.deferred = deferred;
    let mut expected_outs = Vec::new();
    for op in &rec.ops {
        if op.is_input() || matches!(op, Op::LostIn(..)) {
            for d in s.apply(op.clone()) {
                expected_outs.push(d);
            }
        }
    }
    // the recorded log, with each datagram the server sent in place
    let mut got = Vec::new();
    let mut outs = expected_outs.into_iter();
    for op in &rec.ops {
        match op {
            Op::Out(_) | Op::LostOut(_) => {
                let d = outs.next().unwrap_or_default();
                got.push(match op {
                    Op::Out(_) => Op::Out(d),
                    _ => Op::LostOut(d),
                });
            }
            _ => {}
        }
    }
    assert!(outs.next().is_none(), "{}: the replay sent more", rec.case);
    let want: Vec<&Op> = rec
        .ops
        .iter()
        .filter(|o| matches!(o, Op::Out(_) | Op::LostOut(_)))
        .collect();
    assert_eq!(want.len(), got.len(), "{}", rec.case);
    for (i, (w, g)) in want.iter().zip(&got).enumerate() {
        assert_eq!(*w, g, "{}: datagram {i} of the server differs", rec.case);
    }
    // and the rest of the log: what was received and the events
    let strip = |ops: &[Op]| -> Vec<Op> {
        ops.iter()
            .filter(|o| matches!(o, Op::Recv(_) | Op::Event(_)))
            .cloned()
            .collect()
    };
    assert_eq!(strip(&rec.ops), strip(&s.log), "{}", rec.case);
    assert!(
        s.signatures.lock().unwrap().is_empty(),
        "{}: recorded signatures left over",
        rec.case
    );
    assert!(
        s.encapsulations.lock().unwrap().is_empty(),
        "{}: recorded encapsulations left over",
        rec.case
    );
    s
}
