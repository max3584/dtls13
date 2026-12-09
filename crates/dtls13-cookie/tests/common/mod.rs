//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dtls13_codec::{CipherSuite, NamedGroup, ProtocolVersion};
use dtls13_cookie::{
    ClientAddress, ClientHelloParams, CookieConfig, CookieKeys, CookieSecret, HrrState, UnixTime,
};
use dtls13_crypto::aws_lc_rs::PROVIDER;
use dtls13_crypto::{
    CryptoError, CryptoProvider, Hash, HashAlgorithm, Hkdf, Hmac, KxGroup, PrivateKeyDer,
    SignatureVerifier, SigningKey, Tls12Suite, Tls13Suite,
};

/// 2027-01-15T08:00:00Z, an ordinary moment.
pub const T0: UnixTime = UnixTime::from_secs(1_800_000_000);

pub fn provider() -> Arc<dyn CryptoProvider> {
    dtls13_crypto::aws_lc_rs::provider()
}

pub fn secret(b: u8) -> CookieSecret {
    CookieSecret::from_bytes([b; 32])
}

/// Manual keys with a fixed secret and key id 1.
pub fn keys() -> CookieKeys {
    keys_with(CookieConfig::default())
}

pub fn keys_with(config: CookieConfig) -> CookieKeys {
    CookieKeys::with_secret(provider(), config, &secret(0x11), 1).unwrap()
}

pub fn addr(s: &str) -> ClientAddress {
    ClientAddress::from(s.parse::<SocketAddr>().unwrap())
}

pub fn client() -> ClientAddress {
    addr("203.0.113.10:50000")
}

pub const HASH32: [u8; 32] = [0xa5; 32];
pub const HASH48: [u8; 48] = [0x3c; 48];

pub fn state() -> HrrState<'static> {
    HrrState {
        cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        selected_group: Some(NamedGroup::X25519),
        client_hello1_hash: &HASH32,
        extra: &[],
    }
}

pub fn mint13(
    keys: &CookieKeys,
    now: UnixTime,
    client: &ClientAddress,
    s: &HrrState<'_>,
) -> Vec<u8> {
    let mut out = vec![0u8; dtls13_cookie::MAX_DTLS13_COOKIE_LEN];
    let n = keys.mint_dtls13(now, client, s, &mut out).unwrap();
    out.truncate(n);
    out
}

pub const SUITES12: [u8; 6] = [0xc0, 0x2b, 0xc0, 0x2c, 0xcc, 0xa9];

pub fn hello() -> ClientHelloParams<'static> {
    ClientHelloParams {
        client_version: ProtocolVersion::DTLS1_2,
        random: [0x42; 32],
        session_id: &[],
        cipher_suites: &SUITES12,
        compression_methods: &[0],
    }
}

pub fn mint12(
    keys: &CookieKeys,
    now: UnixTime,
    client: &ClientAddress,
    h: &ClientHelloParams<'_>,
) -> Vec<u8> {
    let mut out = vec![0u8; 255];
    let n = keys.mint_dtls12(now, client, h, &mut out).unwrap();
    out.truncate(n);
    out
}

/// Reads a file of dtls13-codec's test vectors.
pub fn codec_vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../dtls13-codec/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// Parses hex (whitespace allowed).
pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The aws-lc-rs provider with every `ct_eq` call counted, and an option
/// to make HMAC-SHA256, HKDF-SHA256 or the random number generator
/// missing.
#[derive(Debug, Default)]
pub struct Recording {
    pub ct_eq_calls: AtomicUsize,
    pub no_hmac: bool,
    pub no_hkdf: bool,
    pub no_random: bool,
}

impl Recording {
    pub fn calls(&self) -> usize {
        self.ct_eq_calls.load(Ordering::SeqCst)
    }
}

impl CryptoProvider for Recording {
    fn tls13_cipher_suites(&self) -> &[&'static Tls13Suite] {
        PROVIDER.tls13_cipher_suites()
    }
    fn tls12_cipher_suites(&self) -> &[&'static Tls12Suite] {
        PROVIDER.tls12_cipher_suites()
    }
    fn kx_groups(&self) -> &[&'static dyn KxGroup] {
        PROVIDER.kx_groups()
    }
    fn hash(&self, alg: HashAlgorithm) -> Option<&'static dyn Hash> {
        PROVIDER.hash(alg)
    }
    fn hmac(&self, alg: HashAlgorithm) -> Option<&'static dyn Hmac> {
        if self.no_hmac {
            None
        } else {
            PROVIDER.hmac(alg)
        }
    }
    fn hkdf(&self, alg: HashAlgorithm) -> Option<&'static dyn Hkdf> {
        if self.no_hkdf {
            None
        } else {
            PROVIDER.hkdf(alg)
        }
    }
    fn signature_verifier(&self) -> &dyn SignatureVerifier {
        PROVIDER.signature_verifier()
    }
    fn load_signing_key(&self, key: PrivateKeyDer<'_>) -> Result<Arc<dyn SigningKey>, CryptoError> {
        PROVIDER.load_signing_key(key)
    }
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        if self.no_random {
            Err(CryptoError::RandomFailed)
        } else {
            PROVIDER.fill_random(out)
        }
    }
    fn ct_eq(&self, a: &[u8], b: &[u8]) -> bool {
        self.ct_eq_calls.fetch_add(1, Ordering::SeqCst);
        PROVIDER.ct_eq(a, b)
    }
}
