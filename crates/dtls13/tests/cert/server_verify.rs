//! `WebPkiServerVerifier` (the client's side, M13) and
//! `danger::AcceptAnyServerCert` with the generated test PKI: chains,
//! validity times, the name checks (DNS names, wildcards, IP addresses,
//! never the common name), id-kp-serverAuth, key types, revocation and the
//! server's signature.

mod common;

use std::net::IpAddr;

use common::*;
use dtls13::cert::pki_types::{
    AlgorithmIdentifier, CertificateDer, CertificateRevocationListDer, InvalidSignature,
    ServerName, SignatureVerificationAlgorithm, alg_id,
};
use dtls13::cert::{
    CertError, ConfigError, ServerCertVerifier, Side, WebPkiServerVerifier, danger,
    tls13_signed_content,
};
use dtls13::codec::{AlertDescription, DtlsVersion, SignatureScheme};

fn verifier(roots: &[&str]) -> WebPkiServerVerifier {
    WebPkiServerVerifier::builder(roots.iter().map(|r| cert(r)).collect(), provider())
        .build()
        .unwrap()
}

fn all_roots() -> WebPkiServerVerifier {
    verifier(&["root-p256", "root-p384", "root-ed25519", "names-root"])
}

fn dns(name: &str) -> ServerName<'static> {
    ServerName::try_from(name.to_owned()).unwrap()
}

fn ip(addr: &str) -> ServerName<'static> {
    ServerName::from(addr.parse::<IpAddr>().unwrap())
}

fn check(
    v: &dyn ServerCertVerifier,
    leaf: &str,
    intermediates: &[&str],
    name: &ServerName<'_>,
    now: u64,
) -> Result<(), CertError> {
    let inter: Vec<CertificateDer<'static>> = intermediates.iter().map(|i| cert(i)).collect();
    v.verify_server_cert(&cert(leaf), &inter, name, at(now))
        .map(|_| ())
}

#[test]
fn valid_chains_and_names() {
    let v = all_roots();
    check(&v, "server-p256", &[], &dns("localhost"), NOW).unwrap();
    check(&v, "server-p256", &[], &dns("server.test"), NOW).unwrap();
    check(&v, "server-p384", &["inter-p384"], &dns("localhost"), NOW).unwrap();
    check(&v, "server-ed25519", &[], &dns("server.test"), NOW).unwrap();
    // DNS names compare without case (RFC 4343) and a wildcard covers
    // exactly one label (RFC 6125 §6.4.3)
    check(&v, "server-p256", &[], &dns("SERVER.Test"), NOW).unwrap();
    check(&v, "server-p256", &[], &dns("a.wild.test"), NOW).unwrap();
    assert_eq!(
        check(&v, "server-p256", &[], &dns("a.b.wild.test"), NOW),
        Err(CertError::NotValidForName)
    );
    assert_eq!(
        check(&v, "server-p256", &[], &dns("wild.test"), NOW),
        Err(CertError::NotValidForName)
    );
    // no EKU extension: any purpose (RFC 5280 §4.2.1.12)
    check(&v, "names-no-eku", &[], &dns("localhost"), NOW).unwrap();
}

#[test]
fn wrong_names_are_refused() {
    let v = all_roots();
    let e = check(&v, "server-p256", &[], &dns("other.test"), NOW).unwrap_err();
    assert_eq!(e, CertError::NotValidForName);
    assert_eq!(e.alert(), Some(AlertDescription::BAD_CERTIFICATE));
    // an IP address is never matched against DNS names
    assert_eq!(
        check(&v, "server-p256", &[], &ip("127.0.0.1"), NOW),
        Err(CertError::NotValidForName)
    );
    // the common name is never used: this certificate's CN is "localhost"
    // and it has no subjectAltName
    assert_eq!(
        check(&v, "names-cn-only", &[], &dns("localhost"), NOW),
        Err(CertError::NotValidForName)
    );
}

#[test]
fn ip_addresses() {
    let v = all_roots();
    check(&v, "names-ip", &[], &ip("127.0.0.1"), NOW).unwrap();
    check(&v, "names-ip", &[], &ip("::1"), NOW).unwrap();
    check(&v, "names-ip", &[], &dns("ip.test"), NOW).unwrap();
    for other in ["127.0.0.2", "::2", "10.0.0.1"] {
        assert_eq!(
            check(&v, "names-ip", &[], &ip(other), NOW),
            Err(CertError::NotValidForName),
            "{other}"
        );
    }
    // an address written as a DNS name is not a DNS name match either
    assert!(
        ServerName::try_from("127.0.0.1".to_owned())
            .is_ok_and(|n| matches!(n, ServerName::IpAddress(_)))
    );
}

#[test]
fn purpose_and_issuer() {
    let v = all_roots();
    // a client certificate (id-kp-clientAuth only) is not a server's
    assert_eq!(
        check(&v, "names-client-only", &[], &dns("localhost"), NOW),
        Err(CertError::InvalidPurpose)
    );
    assert_eq!(
        check(&v, "client-p256", &[], &dns("client.test"), NOW),
        Err(CertError::InvalidPurpose)
    );
    // an unknown issuer, and a chain whose intermediate is missing
    let only_p256 = verifier(&["root-p256"]);
    assert_eq!(
        check(&only_p256, "names-ip", &[], &ip("127.0.0.1"), NOW),
        Err(CertError::UnknownIssuer)
    );
    assert_eq!(
        check(&v, "server-p384", &[], &dns("localhost"), NOW),
        Err(CertError::UnknownIssuer)
    );
    // a key that may not sign (keyAgreement only)
    assert_eq!(
        check(&v, "server-nods", &[], &dns("localhost"), NOW),
        Err(CertError::InvalidPurpose)
    );
}

#[test]
fn validity_is_the_callers_time() {
    let v = all_roots();
    check(&v, "server-p256", &[], &dns("localhost"), NOT_BEFORE).unwrap();
    check(&v, "server-p256", &[], &dns("localhost"), NOT_AFTER).unwrap();
    assert_eq!(
        check(&v, "server-p256", &[], &dns("localhost"), NOT_BEFORE - 1),
        Err(CertError::NotValidYet)
    );
    assert_eq!(
        check(&v, "server-p256", &[], &dns("localhost"), NOT_AFTER + 1),
        Err(CertError::Expired)
    );
}

/// An RSA PKCS #1 SHA-256 chain algorithm on aws-lc-rs (the crate itself
/// never does RSA).
#[derive(Debug)]
struct RsaSha256;

impl SignatureVerificationAlgorithm for RsaSha256 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_key)
            .verify(message, signature)
            .map_err(|_| InvalidSignature)
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_PKCS1_SHA256
    }
}

static RSA_ALGS: &[&dyn SignatureVerificationAlgorithm] = &[&RsaSha256];

#[test]
fn rsa_cas_need_extra_algorithms() {
    // an ECDSA server certificate issued by an RSA root (the usual shape
    // with public CAs)
    let plain = verifier(&["root-rsa"]);
    assert_eq!(
        check(&plain, "server-p256-rsaca", &[], &dns("localhost"), NOW),
        Err(CertError::UnsupportedSignatureAlgorithm)
    );
    let with_rsa = WebPkiServerVerifier::builder(vec![cert("root-rsa")], provider())
        .with_extra_chain_algorithms(RSA_ALGS)
        .build()
        .unwrap();
    check(&with_rsa, "server-p256-rsaca", &[], &dns("localhost"), NOW).unwrap();
}

#[test]
fn revocation_lists() {
    // root-p256's CRL revokes client-revoked only: a server certificate it
    // does not list passes, with the CRL configured
    let v = WebPkiServerVerifier::builder(vec![cert("root-p256")], provider())
        .with_crls([CertificateRevocationListDer::from(fixture(
            "crl-root-p256.der",
        ))])
        .build()
        .unwrap();
    check(&v, "server-p256", &[], &dns("localhost"), NOW).unwrap();
    // a certificate under another root has no CRL: refused by default,
    // accepted when allowed
    let v = WebPkiServerVerifier::builder(vec![cert("root-p256"), cert("names-root")], provider())
        .with_crls([CertificateRevocationListDer::from(fixture(
            "crl-root-p256.der",
        ))])
        .only_check_end_entity_revocation()
        .build()
        .unwrap();
    assert_eq!(
        check(&v, "names-ip", &[], &ip("127.0.0.1"), NOW),
        Err(CertError::UnknownRevocationStatus)
    );
    let v = WebPkiServerVerifier::builder(vec![cert("root-p256"), cert("names-root")], provider())
        .with_crls([CertificateRevocationListDer::from(fixture(
            "crl-root-p256.der",
        ))])
        .allow_unknown_revocation_status()
        .build()
        .unwrap();
    check(&v, "names-ip", &[], &ip("127.0.0.1"), NOW).unwrap();
    // the expired CRL with expiry enforced
    let v = WebPkiServerVerifier::builder(vec![cert("root-p256")], provider())
        .with_crls([CertificateRevocationListDer::from(fixture(
            "crl-root-p256-expired.der",
        ))])
        .enforce_revocation_expiration()
        .build()
        .unwrap();
    assert_eq!(
        check(&v, "server-p256", &[], &dns("localhost"), NOW),
        Err(CertError::ExpiredRevocationList)
    );
}

#[test]
fn configuration_errors() {
    let e = WebPkiServerVerifier::builder(Vec::new(), provider())
        .build()
        .unwrap_err();
    assert_eq!(e, CertError::Config(ConfigError::NoTrustAnchors));
    let e = WebPkiServerVerifier::builder(vec![CertificateDer::from(vec![1, 2, 3])], provider())
        .build()
        .unwrap_err();
    assert_eq!(e, CertError::Config(ConfigError::BadTrustAnchor));
    let e = WebPkiServerVerifier::builder(vec![cert("root-p256")], provider())
        .with_crls([CertificateRevocationListDer::from(vec![0x30, 0])])
        .build()
        .unwrap_err();
    assert_eq!(e, CertError::Config(ConfigError::BadRevocationList));
}

#[test]
fn rsa_server_keys_are_refused() {
    // the server's key makes the CertificateVerify, which this project
    // never verifies with RSA (docs/DESIGN.md §2); client-rsa stands in
    // for an RSA server certificate
    let v = all_roots();
    assert_eq!(
        check(&v, "client-rsa", &[], &dns("client.test"), NOW),
        Err(CertError::UnsupportedCertificate)
    );
    let any = danger::AcceptAnyServerCert::new(provider());
    assert_eq!(
        check(&any, "client-rsa", &[], &dns("client.test"), NOW),
        Err(CertError::UnsupportedCertificate)
    );
}

#[test]
fn the_servers_signature() {
    let v = all_roots();
    for (leaf, scheme) in [
        ("server-p256", SignatureScheme::ECDSA_SECP256R1_SHA256),
        ("server-p384", SignatureScheme::ECDSA_SECP384R1_SHA384),
        ("server-ed25519", SignatureScheme::ED25519),
    ] {
        let key = signing_key(leaf);
        let content = tls13_signed_content(Side::Server, &[7; 32]);
        let sig = key.sign(&content).unwrap();
        let ee = cert(leaf);
        v.verify_signature(DtlsVersion::Dtls13, &content, &ee, scheme, &sig)
            .unwrap();
        // the client's context string does not verify
        let client = tls13_signed_content(Side::Client, &[7; 32]);
        assert_eq!(
            v.verify_signature(DtlsVersion::Dtls13, &client, &ee, scheme, &sig),
            Err(CertError::BadSignature)
        );
        // a scheme that does not fit the key
        let other = if scheme == SignatureScheme::ED25519 {
            SignatureScheme::ECDSA_SECP256R1_SHA256
        } else {
            SignatureScheme::ED25519
        };
        assert!(
            v.verify_signature(DtlsVersion::Dtls13, &content, &ee, other, &sig)
                .is_err()
        );
    }
    assert_eq!(v.supported_schemes(), dtls13::crypto::SUPPORTED_SCHEMES);
}

#[test]
fn accept_any_skips_chain_and_name_but_not_the_signature() {
    let any = danger::AcceptAnyServerCert::new(provider());
    // untrusted issuer, wrong name, long expired: all accepted
    check(&any, "client-untrusted", &[], &dns("nowhere.test"), NOW).unwrap();
    check(&any, "server-p256", &[], &ip("192.0.2.1"), NOT_AFTER + 10).unwrap();
    // garbage is still refused
    assert_eq!(
        any.verify_server_cert(
            &CertificateDer::from(vec![0x30, 0x03, 1, 2, 3]),
            &[],
            &dns("x.test"),
            at(NOW)
        )
        .unwrap_err()
        .alert(),
        Some(AlertDescription::BAD_CERTIFICATE)
    );
    // the signature is checked as usual
    let key = signing_key("server-p256");
    let content = tls13_signed_content(Side::Server, &[9; 32]);
    let mut sig = key.sign(&content).unwrap();
    let ee = cert("server-p256");
    any.verify_signature(
        DtlsVersion::Dtls13,
        &content,
        &ee,
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        &sig,
    )
    .unwrap();
    let n = sig.len() - 3;
    sig[n] ^= 1;
    assert_eq!(
        any.verify_signature(
            DtlsVersion::Dtls13,
            &content,
            &ee,
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            &sig
        ),
        Err(CertError::BadSignature)
    );
    assert!(format!("{any:?}").contains("AcceptAnyServerCert"));
}
