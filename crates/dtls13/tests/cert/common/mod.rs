//! Shared helpers: the fixtures of `tests/fixtures/` (made by
//! `tests/fixtures/generate.sh`) and the provider.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use dtls13::cert::CertifiedKey;
use dtls13::cert::pki_types::{CertificateDer, UnixTime};
use dtls13::crypto::{CryptoProvider, PrivateKeyDer, SigningKey};

/// The bytes of a fixture file.
pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/cert/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A fixture certificate, `<name>.der`.
pub fn cert(name: &str) -> CertificateDer<'static> {
    CertificateDer::from(fixture(&format!("{name}.der")))
}

/// The aws-lc-rs provider.
pub fn provider() -> Arc<dyn CryptoProvider> {
    dtls13::crypto::aws_lc_rs::provider()
}

/// The PKCS #8 key of a fixture, `<name>.key.der`.
pub fn signing_key(name: &str) -> Arc<dyn SigningKey> {
    provider()
        .load_signing_key(PrivateKeyDer::Pkcs8(&fixture(&format!("{name}.key.der"))))
        .unwrap()
}

/// A fixture leaf with its key and the given issuers.
pub fn certified(name: &str, issuers: &[&str]) -> Arc<CertifiedKey> {
    let mut chain = vec![cert(name)];
    chain.extend(issuers.iter().map(|i| cert(i)));
    Arc::new(CertifiedKey::new(chain, signing_key(name)).unwrap())
}

/// Seconds since the epoch as a `UnixTime`.
pub fn at(secs: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(secs))
}

/// 2026-01-01T00:00:00Z, the fixtures' notBefore.
pub const NOT_BEFORE: u64 = 1_767_225_600;
/// 2126-01-01T00:00:00Z, the fixtures' notAfter.
pub const NOT_AFTER: u64 = 4_922_899_200;
/// 2027-01-01T00:00:00Z, "now" for most tests.
pub const NOW: u64 = 1_798_761_600;

/// Hex to bytes.
pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}
