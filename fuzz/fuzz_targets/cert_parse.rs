//! Arbitrary bytes as a certificate: into the DER reader of `dtls13::cert`
//! (`CertInfo::parse`) and, as a one-certificate chain, into
//! `CertifiedKey::new` with a fixed key. Nothing may panic; whatever parses
//! must point inside the input; a chain is accepted only for the key's own
//! certificate.
#![no_main]

use std::sync::{Arc, OnceLock};

use dtls13::cert::{CertInfo, CertifiedKey};
use dtls13::crypto::aws_lc_rs::PROVIDER;
use dtls13::crypto::{CryptoProvider, PrivateKeyDer, SigningKey};
use libfuzzer_sys::fuzz_target;

const SERVER_CERT: &[u8] =
    include_bytes!("../../crates/dtls13/tests/cert/fixtures/server-p256.der");
const SERVER_KEY: &[u8] =
    include_bytes!("../../crates/dtls13/tests/cert/fixtures/server-p256.key.der");

fn key() -> Arc<dyn SigningKey> {
    static KEY: OnceLock<Arc<dyn SigningKey>> = OnceLock::new();
    KEY.get_or_init(|| {
        PROVIDER
            .load_signing_key(PrivateKeyDer::Pkcs8(SERVER_KEY))
            .unwrap()
    })
    .clone()
}

fn inside(outer: &[u8], inner: &[u8]) -> bool {
    let (o, i) = (outer.as_ptr() as usize, inner.as_ptr() as usize);
    i >= o && i + inner.len() <= o + outer.len()
}

fuzz_target!(|data: &[u8]| {
    if let Ok(info) = CertInfo::parse(data) {
        assert!(inside(data, info.issuer()));
        assert!(inside(data, info.subject()));
        assert!(inside(data, info.public_key()));
        let _ = info.allows_digital_signature();
        let _ = info.signature_algorithm().scheme(Some(info.key_type()));
        let _ = info.key_type().signature_scheme();
    }
    let built = CertifiedKey::new(vec![data.to_vec().into()], key());
    if built.is_ok() {
        // the key matches only its certificate's public key; another
        // certificate with the same key would have to be signed by the root
        let info = CertInfo::parse(data).unwrap();
        assert_eq!(
            info.public_key(),
            CertInfo::parse(SERVER_CERT).unwrap().public_key()
        );
    }
});
