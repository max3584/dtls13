//! Arbitrary client chains and CertificateVerify signatures into
//! `WebPkiClientVerifier` with the test PKI of the cert tests as trust
//! anchors. Input: a selector byte (scheme and version), then up to four
//! certificates, each with a two-byte length (the first is the end
//! entity), then the signature. Nothing may panic, a chain is accepted only
//! if its end-entity certificate is one of the valid fixtures (the fuzzer
//! cannot forge a CA's signature), and a signature only under a scheme
//! that fits the certificate's key.
#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use dtls13::cert::pki_types::{CertificateDer, UnixTime};
use dtls13::cert::{ClientCertVerifier, Side, WebPkiClientVerifier, tls13_signed_content};
use dtls13::codec::{DtlsVersion, SignatureScheme};
use libfuzzer_sys::fuzz_target;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("../../crates/dtls13/tests/cert/fixtures/", $name))
    };
}

const ROOTS: &[&[u8]] = &[
    fixture!("root-p256.der"),
    fixture!("root-p384.der"),
    fixture!("root-ed25519.der"),
];
/// The client certificates that verify against ROOTS (with their
/// intermediates where needed).
const VALID: &[&[u8]] = &[
    fixture!("client-p256.der"),
    fixture!("client-p384.der"),
    fixture!("client-ed25519.der"),
    fixture!("client-noeku.der"),
    fixture!("client-revoked.der"),
    fixture!("client-nc-ok.der"),
];

fn verifier() -> &'static WebPkiClientVerifier {
    static V: OnceLock<WebPkiClientVerifier> = OnceLock::new();
    V.get_or_init(|| {
        WebPkiClientVerifier::builder(
            ROOTS
                .iter()
                .map(|r| CertificateDer::from(r.to_vec()))
                .collect(),
            dtls13::crypto::aws_lc_rs::provider(),
        )
        .build()
        .unwrap()
    })
}

const SCHEMES: [SignatureScheme; 4] = [
    SignatureScheme::ECDSA_SECP256R1_SHA256,
    SignatureScheme::ECDSA_SECP384R1_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_RSAE_SHA256,
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, mut rest)) = data.split_first() else {
        return;
    };
    let mut certs = Vec::new();
    while certs.len() < 4 && rest.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        if rest.len() < 2 + len {
            break;
        }
        certs.push(CertificateDer::from(rest[2..2 + len].to_vec()));
        rest = &rest[2 + len..];
    }
    let Some((ee, intermediates)) = certs.split_first() else {
        return;
    };
    let v = verifier();
    // 2027-01-01, inside the fixtures' validity
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_798_761_600));
    if v.verify_client_cert(ee, intermediates, now).is_ok() {
        assert!(VALID.contains(&ee.as_ref()), "accepted an unknown chain");
    }
    let scheme = SCHEMES[usize::from(selector & 3)];
    let version = if selector & 4 == 0 {
        DtlsVersion::Dtls13
    } else {
        DtlsVersion::Dtls12
    };
    let content = tls13_signed_content(Side::Client, &[selector; 32]);
    if v.verify_signature(version, &content, ee, scheme, rest)
        .is_ok()
    {
        // (a forger who picks the public key can make an ECDSA signature
        // verify, so this is no forgery check) the scheme fits the key
        let info = dtls13::cert::CertInfo::parse(ee).unwrap();
        assert_eq!(info.key_type().signature_scheme(), Some(scheme));
    }
});
