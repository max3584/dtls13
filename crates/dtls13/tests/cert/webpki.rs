//! `WebPkiClientVerifier` with the generated test PKI: valid chains,
//! validity times passed in by the caller, unknown issuers, extended key
//! usage, revocation, name constraints, key types, and the client's
//! CertificateVerify.

mod common;

use std::sync::Arc;

use common::*;
use dtls13::cert::pki_types::{
    AlgorithmIdentifier, CertificateDer, CertificateRevocationListDer, InvalidSignature,
    SignatureVerificationAlgorithm, alg_id,
};
use dtls13::cert::{
    CertError, CertInfo, ClientCertVerifier, ConfigError, Disposition, Side, WebPkiClientVerifier,
    tls13_signed_content,
};
use dtls13::codec::{AlertDescription, DtlsVersion, SignatureScheme};

fn verifier(roots: &[&str]) -> WebPkiClientVerifier {
    WebPkiClientVerifier::builder(roots.iter().map(|r| cert(r)).collect(), provider())
        .build()
        .unwrap()
}

fn all_roots() -> WebPkiClientVerifier {
    verifier(&["root-p256", "root-p384", "root-ed25519"])
}

fn check(
    v: &WebPkiClientVerifier,
    leaf: &str,
    intermediates: &[&str],
    now: u64,
) -> Result<(), CertError> {
    let inter: Vec<CertificateDer<'static>> = intermediates.iter().map(|i| cert(i)).collect();
    v.verify_client_cert(&cert(leaf), &inter, at(now))
        .map(|_| ())
}

#[test]
fn valid_chains() {
    let v = all_roots();
    check(&v, "client-p256", &[], NOW).unwrap();
    check(&v, "client-p384", &["inter-p384"], NOW).unwrap();
    check(&v, "client-ed25519", &[], NOW).unwrap();
    // extra, unrelated intermediates do not matter
    check(&v, "client-p256", &["inter-p384", "inter-nc"], NOW).unwrap();
    // no EKU extension: any purpose (RFC 5280 §4.2.1.12)
    check(&v, "client-noeku", &[], NOW).unwrap();
    // the root itself among the intermediates
    check(&v, "client-p384", &["inter-p384", "root-p384"], NOW).unwrap();
}

/// The time is the caller's (sans-I/O): the same certificate is valid,
/// expired or not yet valid depending on `now`. RFC 5280 §4.1.2.5: the
/// validity period "is the period of time from notBefore through notAfter,
/// inclusive".
#[test]
fn validity_at_the_callers_time() {
    let v = all_roots();
    check(&v, "client-p256", &[], NOT_BEFORE).unwrap();
    check(&v, "client-p256", &[], NOT_AFTER).unwrap();
    assert_eq!(
        check(&v, "client-p256", &[], NOT_BEFORE - 1),
        Err(CertError::NotValidYet)
    );
    assert_eq!(
        check(&v, "client-p256", &[], NOT_AFTER + 1),
        Err(CertError::Expired)
    );
    assert_eq!(
        check(&v, "client-p256", &[], 0),
        Err(CertError::NotValidYet)
    );
    assert_eq!(
        check(&v, "client-p384", &["inter-p384"], NOT_AFTER + 86_400),
        Err(CertError::Expired)
    );
    assert_eq!(
        CertError::Expired.alert(),
        Some(AlertDescription::CERTIFICATE_EXPIRED)
    );
    assert_eq!(
        CertError::NotValidYet.alert(),
        Some(AlertDescription::CERTIFICATE_EXPIRED)
    );
}

#[test]
fn unknown_issuer() {
    let v = all_roots();
    // issued by a root that is not trusted
    assert_eq!(
        check(&v, "client-untrusted", &[], NOW),
        Err(CertError::UnknownIssuer)
    );
    // the intermediate is missing
    assert_eq!(
        check(&v, "client-p384", &[], NOW),
        Err(CertError::UnknownIssuer)
    );
    // only root-p256 trusted
    let v = verifier(&["root-p256"]);
    assert_eq!(
        check(&v, "client-p384", &["inter-p384"], NOW),
        Err(CertError::UnknownIssuer)
    );
    assert_eq!(
        check(&v, "client-ed25519", &[], NOW),
        Err(CertError::UnknownIssuer)
    );
    assert_eq!(
        CertError::UnknownIssuer.alert(),
        Some(AlertDescription::UNKNOWN_CA)
    );
}

/// A client certificate must allow id-kp-clientAuth when it has an EKU
/// extension (RFC 5280 §4.2.1.12: "the certificate MUST only be used for
/// one of the purposes indicated").
#[test]
fn wrong_extended_key_usage() {
    let v = all_roots();
    assert_eq!(
        check(&v, "client-serverauth", &[], NOW),
        Err(CertError::InvalidPurpose)
    );
    // a server certificate is not a client certificate
    assert_eq!(
        check(&v, "server-p256", &[], NOW),
        Err(CertError::InvalidPurpose)
    );
    assert_eq!(
        CertError::InvalidPurpose.alert(),
        Some(AlertDescription::UNSUPPORTED_CERTIFICATE)
    );
}

/// RFC 5280 §4.2.1.10: names in the leaf must be within the permitted
/// subtrees of an issuer's name constraints.
/// rustls-webpki does not check the end entity's key usage; the verifier
/// does: a client key must be allowed to sign (RFC 5280 §4.2.1.3), whatever
/// its extended key usage says.
#[test]
fn key_usage_without_digital_signature() {
    let v = all_roots();
    for name in ["client-keyagreement", "client-certsign"] {
        assert_eq!(
            check(&v, name, &[], NOW),
            Err(CertError::InvalidPurpose),
            "{name}"
        );
        let key = signing_key(name);
        let content = tls13_signed_content(Side::Client, &[5; 32]);
        let sig = key.sign(&content).unwrap();
        assert_eq!(
            v.verify_signature(
                DtlsVersion::Dtls13,
                &content,
                &cert(name),
                key.scheme(),
                &sig
            ),
            Err(CertError::InvalidPurpose)
        );
    }
}

#[test]
fn name_constraints() {
    let v = all_roots();
    check(&v, "client-nc-ok", &["inter-nc"], NOW).unwrap();
    assert_eq!(
        check(&v, "client-nc-bad", &["inter-nc"], NOW),
        Err(CertError::NameConstraintViolation)
    );
    assert_eq!(
        CertError::NameConstraintViolation.alert(),
        Some(AlertDescription::BAD_CERTIFICATE)
    );
}

/// docs/DESIGN.md §2: no RSA. An RSA client key is an unsupported
/// certificate; an RSA CA's signature is unsupported unless the user adds
/// an algorithm for it.
#[test]
fn rsa_keys_and_signatures() {
    let v = verifier(&["root-p256", "root-rsa"]);
    assert_eq!(
        check(&v, "client-rsa", &[], NOW),
        Err(CertError::UnsupportedCertificate)
    );
    assert_eq!(
        check(&v, "client-by-rsa", &[], NOW),
        Err(CertError::UnsupportedSignatureAlgorithm)
    );
    assert_eq!(
        CertError::UnsupportedCertificate.alert(),
        Some(AlertDescription::UNSUPPORTED_CERTIFICATE)
    );
}

/// An RSA PKCS #1 SHA-256 chain algorithm on aws-lc-rs, for the test of
/// `with_extra_chain_algorithms`.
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
fn extra_chain_algorithms() {
    let v = WebPkiClientVerifier::builder(vec![cert("root-rsa")], provider())
        .with_extra_chain_algorithms(RSA_ALGS)
        .build()
        .unwrap();
    check(&v, "client-by-rsa", &[], NOW).unwrap();
    // the client's own key still may not be RSA
    let v = WebPkiClientVerifier::builder(vec![cert("root-p256")], provider())
        .with_extra_chain_algorithms(RSA_ALGS)
        .build()
        .unwrap();
    assert_eq!(
        check(&v, "client-rsa", &[], NOW),
        Err(CertError::UnsupportedCertificate)
    );
    // and the CertificateVerify schemes stay the provider's
    assert!(
        !v.supported_schemes()
            .iter()
            .any(|s| s.0 >> 8 == 4 && s.0 & 0xff == 1)
    );
}

fn crl(name: &str) -> CertificateRevocationListDer<'static> {
    CertificateRevocationListDer::from(fixture(name))
}

#[test]
fn revocation() {
    let build = |f: fn(
        dtls13::cert::WebPkiClientVerifierBuilder,
    ) -> dtls13::cert::WebPkiClientVerifierBuilder| {
        f(
            WebPkiClientVerifier::builder(vec![cert("root-p256"), cert("root-p384")], provider())
                .with_crls([crl("crl-root-p256.der")]),
        )
        .build()
        .unwrap()
    };
    let v = build(|b| b);
    assert_eq!(
        check(&v, "client-revoked", &[], NOW),
        Err(CertError::Revoked)
    );
    check(&v, "client-p256", &[], NOW).unwrap();
    // no CRL covers inter-p384's chain: unknown, refused by default
    assert_eq!(
        check(&v, "client-p384", &["inter-p384"], NOW),
        Err(CertError::UnknownRevocationStatus)
    );
    let v = build(|b| b.allow_unknown_revocation_status());
    check(&v, "client-p384", &["inter-p384"], NOW).unwrap();
    assert_eq!(
        check(&v, "client-revoked", &[], NOW),
        Err(CertError::Revoked)
    );
    // end-entity only: the same, since the CRL is for the leaf's issuer
    let v = build(|b| b.only_check_end_entity_revocation());
    assert_eq!(
        check(&v, "client-revoked", &[], NOW),
        Err(CertError::Revoked)
    );
    // inter-nc is issued by root-p256, which the CRL covers, and is not
    // revoked; the leaf below it has no CRL
    let v = build(|b| b.only_check_end_entity_revocation());
    assert_eq!(
        check(&v, "client-nc-ok", &["inter-nc"], NOW),
        Err(CertError::UnknownRevocationStatus)
    );
    let v = build(|b| {
        b.only_check_end_entity_revocation()
            .allow_unknown_revocation_status()
    });
    check(&v, "client-nc-ok", &["inter-nc"], NOW).unwrap();

    assert_eq!(
        CertError::Revoked.alert(),
        Some(AlertDescription::CERTIFICATE_REVOKED)
    );
    assert_eq!(
        CertError::UnknownRevocationStatus.alert(),
        Some(AlertDescription::CERTIFICATE_UNKNOWN)
    );
}

#[test]
fn expired_revocation_list() {
    let make = |enforce: bool| {
        let b = WebPkiClientVerifier::builder(vec![cert("root-p256")], provider())
            .with_crls([crl("crl-root-p256-expired.der")]);
        if enforce {
            b.enforce_revocation_expiration()
        } else {
            b
        }
        .build()
        .unwrap()
    };
    // nextUpdate is 2026-06-01; ignored by default
    check(&make(false), "client-p256", &[], NOW).unwrap();
    // it revokes nothing: client-revoked passes with this list
    check(&make(false), "client-revoked", &[], NOW).unwrap();
    assert_eq!(
        check(&make(true), "client-p256", &[], NOW),
        Err(CertError::ExpiredRevocationList)
    );
    check(&make(true), "client-p256", &[], NOT_BEFORE + 86_400).unwrap();
}

#[test]
fn malformed_and_misused_certificates() {
    let v = all_roots();
    let bad = |der: Vec<u8>| v.verify_client_cert(&CertificateDer::from(der), &[], at(NOW));
    assert_eq!(bad(vec![]), Err(CertError::BadEncoding));
    assert_eq!(bad(vec![0x30, 0x00]), Err(CertError::BadEncoding));
    let mut t = fixture("client-p256.der");
    t.truncate(t.len() - 3);
    assert_eq!(bad(t), Err(CertError::BadEncoding));
    // a flipped bit in the signature
    let mut s = fixture("client-p256.der");
    let n = s.len();
    s[n - 5] ^= 1;
    assert_eq!(bad(s), Err(CertError::BadChainSignature));
    assert_eq!(
        CertError::BadChainSignature.alert(),
        Some(AlertDescription::BAD_CERTIFICATE)
    );
    // a CA certificate as the client's: its key usage (keyCertSign,
    // cRLSign) is refused before rustls-webpki sees it is a CA
    assert_eq!(
        check(&v, "inter-p384", &[], NOW),
        Err(CertError::InvalidPurpose)
    );
    // garbage intermediates are skipped, not fatal
    let junk = CertificateDer::from(vec![0x30, 0x01, 0x00]);
    v.verify_client_cert(&cert("client-p256"), &[junk], at(NOW))
        .unwrap();
}

#[test]
fn builder_options() {
    let v = all_roots();
    assert!(v.offer_client_auth());
    assert!(v.client_auth_mandatory());
    assert_eq!(
        v.supported_schemes(),
        &[
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            SignatureScheme::ED25519
        ]
    );
    // the hints are the roots' subjects, as whole DER Names
    let hints: Vec<Vec<u8>> = v
        .root_hint_subjects()
        .iter()
        .map(|d| d.as_bytes().to_vec())
        .collect();
    let want: Vec<Vec<u8>> = ["root-p256", "root-p384", "root-ed25519"]
        .iter()
        .map(|r| CertInfo::parse(&cert(r)).unwrap().subject().to_vec())
        .collect();
    assert_eq!(hints, want);
    assert_eq!(hints[0][0], 0x30);
    assert_eq!(v.root_hint_subjects()[0].as_codec().0, hints[0].as_slice());
    assert!(format!("{v:?}").contains("WebPkiClientVerifier"));

    let roots = || vec![cert("root-p256"), cert("root-p256")];
    let v = WebPkiClientVerifier::builder(roots(), provider())
        .build()
        .unwrap();
    assert_eq!(v.root_hint_subjects().len(), 1, "duplicates are sent once");
    let v = WebPkiClientVerifier::builder(roots(), provider())
        .without_root_hints()
        .allow_unauthenticated()
        .build()
        .unwrap();
    assert!(v.root_hint_subjects().is_empty());
    assert!(v.offer_client_auth() && !v.client_auth_mandatory());
    let v = WebPkiClientVerifier::builder(roots(), provider())
        .never_request()
        .build()
        .unwrap();
    assert!(!v.offer_client_auth() && !v.client_auth_mandatory());
}

#[test]
fn builder_refuses_bad_configuration() {
    let err = |b: dtls13::cert::WebPkiClientVerifierBuilder| match b.build() {
        Err(e) => {
            assert_eq!(e.disposition(), Disposition::Refused);
            assert_eq!(e.alert(), None);
            e
        }
        Ok(v) => panic!("{v:?}"),
    };
    assert_eq!(
        err(WebPkiClientVerifier::builder(vec![], provider())),
        CertError::Config(ConfigError::NoTrustAnchors)
    );
    assert_eq!(
        err(WebPkiClientVerifier::builder(
            vec![vec![1, 2, 3].into()],
            provider()
        )),
        CertError::Config(ConfigError::BadTrustAnchor)
    );
    assert_eq!(
        err(
            WebPkiClientVerifier::builder(vec![cert("root-p256")], provider())
                .with_crls([CertificateRevocationListDer::from(vec![0x30, 0x00])])
        ),
        CertError::Config(ConfigError::BadRevocationList)
    );
}

/// The client's CertificateVerify through the verifier, both versions,
/// with every key type (docs/DESIGN.md §9.1: "CertificateVerify with every
/// supported scheme and with mismatching scheme/key; an Ed25519 client
/// certificate in 1.2").
#[test]
fn client_certificate_verify() {
    let v = all_roots();
    for (name, scheme) in [
        ("client-p256", SignatureScheme::ECDSA_SECP256R1_SHA256),
        ("client-p384", SignatureScheme::ECDSA_SECP384R1_SHA384),
        ("client-ed25519", SignatureScheme::ED25519),
    ] {
        let key = signing_key(name);
        let c = cert(name);
        let content = tls13_signed_content(Side::Client, &[9; 32]);
        let sig = key.sign(&content).unwrap();
        v.verify_signature(DtlsVersion::Dtls13, &content, &c, scheme, &sig)
            .unwrap();
        // the server's context string does not verify
        let server = tls13_signed_content(Side::Server, &[9; 32]);
        assert_eq!(
            v.verify_signature(DtlsVersion::Dtls13, &server, &c, scheme, &sig),
            Err(CertError::BadSignature)
        );
        // DTLS 1.2 signs the handshake messages
        let msgs = vec![0x42; 700];
        let sig12 = key.sign(&msgs).unwrap();
        v.verify_signature(DtlsVersion::Dtls12, &msgs, &c, scheme, &sig12)
            .unwrap();
        // every other scheme is refused before any signature check
        for other in v.supported_schemes().iter().filter(|s| **s != scheme) {
            assert_eq!(
                v.verify_signature(DtlsVersion::Dtls13, &content, &c, *other, &sig),
                Err(CertError::UnsupportedSignatureScheme)
            );
        }
    }
    // a scheme the verifier never offered
    let c = cert("client-p256");
    assert_eq!(
        v.verify_signature(
            DtlsVersion::Dtls12,
            b"m",
            &c,
            SignatureScheme::RSA_PKCS1_SHA256,
            &[0; 64]
        ),
        Err(CertError::UnsupportedSignatureScheme)
    );
}

#[test]
fn verifier_is_shareable() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<WebPkiClientVerifier>();
    let v: Arc<dyn ClientCertVerifier> = Arc::new(all_roots());
    let t = std::thread::spawn(move || {
        v.verify_client_cert(&cert("client-p256"), &[], at(NOW))
            .is_ok()
    });
    assert!(t.join().unwrap());
}
