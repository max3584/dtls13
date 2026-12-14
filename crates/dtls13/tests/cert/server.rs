//! The server's certificate: building a `CertifiedKey`, the Certificate
//! bodies, how a key fits a ClientHello (RFC 8446 §4.4.2.2, RFC 8422 §5.3),
//! and the resolvers.

mod common;

use std::sync::Arc;

use common::*;
use dtls13::cert::{
    CertError, CertInfo, CertifiedKey, ClientHelloInfo, ConfigError, ECDSA_SHA1, KeyType,
    ResolvesServerCert, SniCertResolver, StaticCertResolver, Suitability, choose_key,
};
use dtls13::codec::{
    Certificate, Certificate12, Decode, DistinguishedName, DtlsVersion, NamedGroup, SignatureScheme,
};
use dtls13::crypto::PrivateKeyDer;

const P256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
const P384: SignatureScheme = SignatureScheme::ECDSA_SECP384R1_SHA384;
const ED: SignatureScheme = SignatureScheme::ED25519;
const ALL: &[SignatureScheme] = &[P256, P384, ED];
const V13: DtlsVersion = DtlsVersion::Dtls13;
const V12: DtlsVersion = DtlsVersion::Dtls12;

fn config_err(r: Result<CertifiedKey, CertError>) -> ConfigError {
    match r {
        Err(CertError::Config(c)) => c,
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_key_type_builds() {
    for (name, issuers, scheme, kt) in [
        ("server-p256", &[][..], P256, KeyType::EcdsaP256),
        ("server-p384", &["inter-p384"][..], P384, KeyType::EcdsaP384),
        ("server-ed25519", &[][..], ED, KeyType::Ed25519),
    ] {
        let k = certified(name, issuers);
        assert_eq!(k.scheme(), scheme, "{name}");
        assert_eq!(k.key_type(), kt);
        assert_eq!(k.chain().len(), issuers.len() + 1);
        assert_eq!(k.end_entity(), &cert(name));
        assert_eq!(k.key().scheme(), scheme);
        assert!(format!("{k:?}").contains("CertifiedKey"));
    }
}

#[test]
fn keys_load_from_pkcs8_and_sec1() {
    let p = provider();
    let pkcs8 = fixture("server-p256.key.der");
    let a = CertifiedKey::from_der(vec![cert("server-p256")], PrivateKeyDer::Pkcs8(&pkcs8), &*p)
        .unwrap();
    let sec1 = fixture("server-p256.sec1.der");
    let b =
        CertifiedKey::from_der(vec![cert("server-p256")], PrivateKeyDer::Sec1(&sec1), &*p).unwrap();
    assert_eq!(a.key().public_key(), b.key().public_key());
}

/// A key that is not the certificate's: refused when the key is built.
#[test]
fn mismatched_key_and_certificate() {
    // same type, other key
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![cert("server-p256")],
            signing_key("client-p256")
        )),
        ConfigError::KeyMismatch
    );
    // other type
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![cert("server-p256")],
            signing_key("server-p384")
        )),
        ConfigError::KeyMismatch
    );
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![cert("server-ed25519")],
            signing_key("client-ed25519")
        )),
        ConfigError::KeyMismatch
    );
    // the chain in the wrong order: the intermediate first
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![cert("inter-p384"), cert("server-p384")],
            signing_key("server-p384")
        )),
        ConfigError::KeyMismatch
    );
}

/// RFC 8446 §4.4.2.2: "the digitalSignature bit MUST be set if the Key
/// Usage extension is present".
#[test]
fn key_usage_without_digital_signature_is_refused() {
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![cert("server-nods")],
            signing_key("server-nods")
        )),
        ConfigError::NoDigitalSignature
    );
}

/// RSA is a non-goal (docs/DESIGN.md §2): an RSA certificate or key is
/// refused.
#[test]
fn rsa_is_refused() {
    let p = provider();
    let key = fixture("client-rsa.key.der");
    assert_eq!(
        config_err(CertifiedKey::from_der(
            vec![cert("client-rsa")],
            PrivateKeyDer::Pkcs8(&key),
            &*p
        )),
        ConfigError::UnsupportedKey
    );
    // an RSA certificate with an EC key
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![cert("client-rsa")],
            signing_key("server-p256")
        )),
        ConfigError::UnsupportedKey
    );
}

#[test]
fn empty_and_malformed_chains() {
    assert_eq!(
        config_err(CertifiedKey::new(vec![], signing_key("server-p256"))),
        ConfigError::EmptyChain
    );
    let mut bad = fixture("server-p256.der");
    bad.truncate(bad.len() - 1);
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![bad.into()],
            signing_key("server-p256")
        )),
        ConfigError::BadCertificate
    );
    // a malformed intermediate is refused too
    assert_eq!(
        config_err(CertifiedKey::new(
            vec![cert("server-p384"), vec![0x30, 0x00].into()],
            signing_key("server-p384")
        )),
        ConfigError::BadCertificate
    );
}

/// The Certificate bodies decode with the codec to the chain, in order: DTLS
/// 1.3 with an empty certificate_request_context and no extensions (RFC 8446
/// §4.4.2), DTLS 1.2 as a plain list (RFC 5246 §7.4.2).
#[test]
fn certificate_bodies() {
    let k = certified("server-p384", &["inter-p384"]);
    let b13 = k.certificate_body(V13);
    let c = Certificate::decode_exact(b13).unwrap();
    assert!(c.certificate_request_context.is_empty());
    let entries: Vec<_> = c.certificate_list.iter().collect();
    assert_eq!(entries.len(), 2);
    for (e, want) in entries.iter().zip(k.chain()) {
        assert_eq!(e.cert_data, want.as_ref());
        assert!(e.extensions.iter().next().is_none());
    }
    let b12 = k.certificate_body(V12);
    let c = Certificate12::decode_exact(b12).unwrap();
    let certs: Vec<_> = c.certificate_list.iter().map(|a| a.0.to_vec()).collect();
    assert_eq!(
        certs,
        vec![cert("server-p384").to_vec(), cert("inter-p384").to_vec()]
    );
    // shared, not rebuilt
    assert!(Arc::ptr_eq(b13, k.certificate_body(V13)));
}

/// RFC 8446 §4.4.2.2: the key "MUST be compatible with the selected
/// authentication algorithm from the client's "signature_algorithms"
/// extension".
#[test]
fn the_key_scheme_must_be_offered() {
    let k = certified("server-p256", &[]);
    for version in [V13, V12] {
        assert!(
            k.suitability(&ClientHelloInfo::new(version, &[P256]))
                .is_some()
        );
        assert!(
            k.suitability(&ClientHelloInfo::new(version, &[P384, ED]))
                .is_none()
        );
        // an absent extension: missing_extension in 1.3 (RFC 8446 §4.2.3),
        // {sha1,ecdsa} in 1.2 (RFC 5246 §7.4.1.4.1), which is not used
        assert!(k.suitability(&ClientHelloInfo::new(version, &[])).is_none());
    }
    // GREASE and unknown values in the list are ignored
    let grease = [SignatureScheme(0x0a0a), SignatureScheme(0xfe00), P256];
    assert!(k.suitability(&ClientHelloInfo::new(V13, &grease)).is_some());
}

/// RFC 8422 §5.3: "If the client has used a Supported Elliptic Curves
/// Extension, the public key in the server's certificate MUST respect the
/// client's choice of elliptic curves." DTLS 1.2 only; TLS 1.3 ties the
/// curve to the signature scheme instead.
#[test]
fn dtls12_ecdsa_curve_must_be_in_supported_groups() {
    let k256 = certified("server-p256", &[]);
    let k384 = certified("server-p384", &["inter-p384"]);
    let ed = certified("server-ed25519", &[]);
    let only_x25519_p384 = [NamedGroup::X25519, NamedGroup::SECP384R1];
    let h12 = ClientHelloInfo::new(V12, ALL).with_supported_groups(&only_x25519_p384);
    assert!(k256.suitability(&h12).is_none());
    assert!(k384.suitability(&h12).is_some());
    assert!(ed.suitability(&h12).is_some()); // Ed25519 is not a NamedCurve
    let h13 = ClientHelloInfo::new(V13, ALL).with_supported_groups(&only_x25519_p384);
    assert!(k256.suitability(&h13).is_some());
    // without the extension, any curve
    assert!(k256.suitability(&ClientHelloInfo::new(V12, ALL)).is_some());
}

/// RFC 8446 §4.2.3: "If no "signature_algorithms_cert" extension is
/// present, then the "signature_algorithms" extension also applies to
/// signatures appearing in certificates." And §4.4.2.2: the server sends
/// a chain the client did not advertise only as a fallback.
#[test]
fn chain_signatures_and_signature_algorithms_cert() {
    // server-p384 is signed by inter-p384 (P-384, SHA-384), whose own
    // signature by root-p384 (SHA-384, issuer not sent) is validated too
    let k = certified("server-p384", &["inter-p384"]);
    let full = Suitability {
        chain_advertised: true,
        known_authority: false,
    };
    let fallback = Suitability {
        chain_advertised: false,
        known_authority: false,
    };
    assert_eq!(
        k.suitability(&ClientHelloInfo::new(V13, &[P384])),
        Some(full)
    );
    let h = ClientHelloInfo::new(V13, &[P384]).with_signature_schemes_cert(&[ED]);
    assert_eq!(k.suitability(&h), Some(fallback));
    let h = ClientHelloInfo::new(V13, &[P384]).with_signature_schemes_cert(&[P384, ED]);
    assert_eq!(k.suitability(&h), Some(full));
    // signature_algorithms_cert does not change the CertificateVerify rule
    let h = ClientHelloInfo::new(V13, &[ED]).with_signature_schemes_cert(&[P384]);
    assert_eq!(k.suitability(&h), None);

    // a self-signed root at the end is not validated (RFC 8446 §4.2.3:
    // "The signatures on certificates that are self-signed or certificates
    // that are trust anchors are not validated")
    let with_root = certified("server-p384", &["inter-p384", "root-p384"]);
    assert_eq!(
        with_root.suitability(&ClientHelloInfo::new(V13, &[P384])),
        Some(full)
    );

    // a P-256 leaf signed with RSA: only a fallback for a client without RSA
    let k = certified("server-p256-rsaca", &[]);
    assert_eq!(
        k.suitability(&ClientHelloInfo::new(V13, &[P256])),
        Some(fallback)
    );
    let h = ClientHelloInfo::new(V13, &[P256, SignatureScheme::RSA_PKCS1_SHA256]);
    assert_eq!(k.suitability(&h), Some(full));
}

/// A P-256 leaf signed by a P-384 issuer with SHA-256 has no TLS 1.3 scheme
/// (ecdsa_secp256r1_sha256 names P-256), but in DTLS 1.2 the value is
/// {sha256, ecdsa} and covers it (RFC 8446 §4.2.3: "the old semantics did
/// not constrain the signing curve").
#[test]
fn issuer_curve_matters_only_in_dtls13() {
    let k = certified("server-p256-p384sha256", &["inter-p384"]);
    let both = [P256, P384];
    let s13 = k.suitability(&ClientHelloInfo::new(V13, &both)).unwrap();
    assert!(!s13.chain_advertised);
    let s12 = k.suitability(&ClientHelloInfo::new(V12, &both)).unwrap();
    assert!(s12.chain_advertised);
}

/// RFC 8446 §4.4.2.2: the fallback chain "SHOULD NOT use the deprecated
/// SHA-1 hash algorithm in general, but MAY do so if the client's
/// advertisement permits it, and MUST NOT do so otherwise."
#[test]
fn sha1_chain_only_when_advertised() {
    let k = certified("server-p256-sha1", &[]);
    assert_eq!(
        CertInfo::parse(k.end_entity())
            .unwrap()
            .signature_algorithm(),
        dtls13::cert::CertSignatureAlgorithm::EcdsaSha1
    );
    assert_eq!(k.suitability(&ClientHelloInfo::new(V13, &[P256])), None);
    let h = ClientHelloInfo::new(V13, &[P256, ECDSA_SHA1]);
    assert_eq!(
        k.suitability(&h),
        Some(Suitability {
            chain_advertised: true,
            known_authority: false
        })
    );
    // and in signature_algorithms_cert
    let h = ClientHelloInfo::new(V13, &[P256]).with_signature_schemes_cert(&[ECDSA_SHA1]);
    assert!(k.suitability(&h).is_some());
    // the RSA SHA-1 scheme does not permit an ECDSA SHA-1 signature
    let h = ClientHelloInfo::new(V13, &[P256, dtls13::cert::RSA_PKCS1_SHA1]);
    assert_eq!(k.suitability(&h), None);
}

/// RFC 8446 §4.2.4: certificate_authorities "SHOULD be used by the
/// receiving endpoint to guide certificate selection".
#[test]
fn certificate_authorities_guide_selection() {
    let a = certified("server-p256", &[]);
    let b = certified("server-p384", &["inter-p384"]);
    let root_p384 = CertInfo::parse(&cert("root-p384"))
        .unwrap()
        .subject()
        .to_vec();
    let cas = [DistinguishedName(&root_p384)];
    let h = ClientHelloInfo::new(V13, ALL).with_certificate_authorities(&cas);
    assert!(b.suitability(&h).unwrap().known_authority);
    assert!(!a.suitability(&h).unwrap().known_authority);
    let keys = [a.clone(), b.clone()];
    assert!(Arc::ptr_eq(choose_key(&keys, &h).unwrap(), &b));
    // without the hint, the first (the server's preference)
    let h = ClientHelloInfo::new(V13, ALL);
    assert!(Arc::ptr_eq(choose_key(&keys, &h).unwrap(), &a));
    // an advertised chain beats a known authority
    let rsa = certified("server-p256-rsaca", &[]);
    let rsa_root = CertInfo::parse(&cert("root-rsa"))
        .unwrap()
        .subject()
        .to_vec();
    let cas = [DistinguishedName(&rsa_root)];
    let h = ClientHelloInfo::new(V13, ALL).with_certificate_authorities(&cas);
    let keys = [rsa.clone(), a.clone()];
    assert!(Arc::ptr_eq(choose_key(&keys, &h).unwrap(), &a));
}

#[test]
fn choose_key_prefers_fit_then_order() {
    let p256 = certified("server-p256", &[]);
    let ed = certified("server-ed25519", &[]);
    let keys = [p256.clone(), ed.clone()];
    let pick = |offered: &[SignatureScheme]| {
        choose_key(&keys, &ClientHelloInfo::new(V13, offered)).cloned()
    };
    assert!(Arc::ptr_eq(&pick(&[ED, P256]).unwrap(), &p256));
    assert!(Arc::ptr_eq(&pick(&[ED]).unwrap(), &ed));
    assert!(pick(&[P384]).is_none());
    assert!(choose_key(&[], &ClientHelloInfo::new(V13, ALL)).is_none());
}

#[test]
fn static_resolver() {
    let p256 = certified("server-p256", &[]);
    let ed = certified("server-ed25519", &[]);
    let r = StaticCertResolver::new(p256.clone());
    assert!(r.resolve(&ClientHelloInfo::new(V13, &[ED])).is_none());
    let r = StaticCertResolver::with_keys(vec![p256.clone(), ed.clone()]).unwrap();
    let got = r
        .resolve(&ClientHelloInfo::new(V13, &[ED]).with_server_name("anything.test"))
        .unwrap();
    assert!(Arc::ptr_eq(&got, &ed));
    assert!(matches!(
        StaticCertResolver::with_keys(vec![]),
        Err(CertError::Config(ConfigError::EmptyChain))
    ));
}

#[test]
fn sni_resolver() {
    let p256 = certified("server-p256", &[]);
    let p384 = certified("server-p384", &["inter-p384"]);
    let ed = certified("server-ed25519", &[]);
    let mut r = SniCertResolver::new();
    r.add("localhost", vec![p256.clone()]).unwrap();
    // a name covered by the wildcard *.wild.test
    r.add("a.wild.test", vec![p384.clone()]).unwrap();
    let get = |r: &SniCertResolver, name: Option<&str>| {
        let mut h = ClientHelloInfo::new(V13, ALL);
        if let Some(n) = name {
            h = h.with_server_name(n);
        }
        r.resolve(&h)
    };
    assert!(Arc::ptr_eq(&get(&r, Some("localhost")).unwrap(), &p256));
    // ASCII case and a trailing dot do not matter
    assert!(Arc::ptr_eq(&get(&r, Some("LocalHost.")).unwrap(), &p256));
    assert!(Arc::ptr_eq(&get(&r, Some("A.Wild.Test")).unwrap(), &p384));
    // no name, an unknown name: the default, here none
    assert!(get(&r, None).is_none());
    assert!(get(&r, Some("unknown.test")).is_none());
    r.set_default(vec![ed.clone()]);
    assert!(Arc::ptr_eq(&get(&r, None).unwrap(), &ed));
    assert!(Arc::ptr_eq(&get(&r, Some("unknown.test")).unwrap(), &ed));
    // a known name whose keys do not fit is not served the default
    let h = ClientHelloInfo::new(V13, &[ED]).with_server_name("localhost");
    assert!(r.resolve(&h).is_none());
}

#[test]
fn sni_resolver_refuses_bad_names() {
    let p256 = certified("server-p256", &[]);
    let mut r = SniCertResolver::new();
    let refused = |r: &mut SniCertResolver, name: &str| match r.add(name, vec![p256.clone()]) {
        Err(CertError::Config(e)) => e,
        other => panic!("{name}: {other:?}"),
    };
    // the certificate does not cover the name (checked with rustls-webpki)
    #[cfg(feature = "webpki")]
    assert_eq!(refused(&mut r, "example.test"), ConfigError::BadServerName);
    // an IP address is not a HostName (RFC 6066 §3)
    assert_eq!(refused(&mut r, "192.0.2.1"), ConfigError::BadServerName);
    assert_eq!(refused(&mut r, "bad name"), ConfigError::BadServerName);
    assert_eq!(refused(&mut r, ""), ConfigError::BadServerName);
    r.add("server.test", vec![p256.clone()]).unwrap();
    assert_eq!(
        refused(&mut r, "SERVER.test."),
        ConfigError::DuplicateServerName
    );
    assert!(matches!(
        r.add("localhost", vec![]),
        Err(CertError::Config(ConfigError::EmptyChain))
    ));
}
