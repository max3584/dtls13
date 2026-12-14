//! `CertInfo`: the fields read from every fixture, cross-checked with the
//! keys OpenSSL generated, and malformed DER (every truncation, trailing
//! data, changed tags) refused without a panic.

mod common;

use common::*;
use dtls13::cert::{CertError, CertInfo, CertSignatureAlgorithm as A, KeyType};

const CERTS: &[(&str, KeyType, A)] = &[
    ("root-p256", KeyType::EcdsaP256, A::EcdsaSha256),
    ("root-p384", KeyType::EcdsaP384, A::EcdsaSha384),
    ("root-ed25519", KeyType::Ed25519, A::Ed25519),
    ("root-rsa", KeyType::Rsa, A::RsaPkcs1Sha256),
    ("inter-p384", KeyType::EcdsaP384, A::EcdsaSha384),
    ("inter-nc", KeyType::EcdsaP256, A::EcdsaSha256),
    ("server-p256", KeyType::EcdsaP256, A::EcdsaSha256),
    ("server-p384", KeyType::EcdsaP384, A::EcdsaSha384),
    ("server-ed25519", KeyType::Ed25519, A::Ed25519),
    ("server-p256-sha1", KeyType::EcdsaP256, A::EcdsaSha1),
    ("server-p256-rsaca", KeyType::EcdsaP256, A::RsaPkcs1Sha256),
    ("client-rsa", KeyType::Rsa, A::EcdsaSha256),
    ("client-ed25519", KeyType::Ed25519, A::Ed25519),
];

#[test]
fn fixture_fields() {
    for (name, kt, alg) in CERTS {
        let der = cert(name);
        let info = CertInfo::parse(&der).unwrap();
        assert_eq!(info.key_type(), *kt, "{name}");
        assert_eq!(info.signature_algorithm(), *alg, "{name}");
        assert_eq!(info.is_self_issued(), name.starts_with("root-"), "{name}");
        // the names are whole DER SEQUENCEs inside the certificate
        for n in [info.issuer(), info.subject()] {
            assert_eq!(n[0], 0x30);
            assert!(der.windows(n.len()).any(|w| w == n));
        }
        // the public key is inside the certificate too
        assert!(
            der.windows(info.public_key().len())
                .any(|w| w == info.public_key())
        );
        assert_eq!(
            info.public_key().len(),
            match kt {
                KeyType::EcdsaP256 => 65,
                KeyType::EcdsaP384 => 97,
                KeyType::Ed25519 => 32,
                _ => info.public_key().len(),
            }
        );
    }
}

/// The public key read from the certificate is the one of the private key
/// OpenSSL generated with it.
#[test]
fn public_keys_match_the_private_keys() {
    for name in [
        "server-p256",
        "server-p384",
        "server-ed25519",
        "client-p384",
        "client-ed25519",
    ] {
        let info_key = CertInfo::parse(&cert(name)).unwrap().public_key().to_vec();
        assert_eq!(
            signing_key(name).public_key(),
            info_key.as_slice(),
            "{name}"
        );
    }
}

/// The issuer of a certificate is the subject of the certificate that
/// issued it.
#[test]
fn issuer_and_subject_chain_up() {
    for (leaf, issuer) in [
        ("server-p384", "inter-p384"),
        ("inter-p384", "root-p384"),
        ("client-nc-ok", "inter-nc"),
        ("inter-nc", "root-p256"),
    ] {
        let a = CertInfo::parse(&cert(leaf)).unwrap().issuer().to_vec();
        let b = CertInfo::parse(&cert(issuer)).unwrap().subject().to_vec();
        assert_eq!(a, b, "{leaf}");
    }
}

/// RFC 5280 §4.2.1.3; RFC 8446 §4.4.2.2.
#[test]
fn digital_signature_bit() {
    assert!(
        CertInfo::parse(&cert("server-p256"))
            .unwrap()
            .allows_digital_signature()
    );
    assert!(
        !CertInfo::parse(&cert("server-nods"))
            .unwrap()
            .allows_digital_signature()
    );
    // roots have keyCertSign and cRLSign only
    assert!(
        !CertInfo::parse(&cert("root-p256"))
            .unwrap()
            .allows_digital_signature()
    );
}

#[test]
fn every_truncation_is_refused() {
    for (name, _, _) in CERTS {
        let der = cert(name).to_vec();
        for len in 0..der.len() {
            assert_eq!(
                CertInfo::parse(&der[..len]),
                Err(CertError::BadEncoding),
                "{name} {len}"
            );
        }
    }
}

#[test]
fn trailing_data_and_changed_tags_are_refused() {
    let der = cert("server-p256").to_vec();
    let mut long = der.clone();
    long.push(0);
    assert_eq!(CertInfo::parse(&long), Err(CertError::BadEncoding));
    // the outer SEQUENCE as a SET
    let mut t = der.clone();
    t[0] = 0x31;
    assert_eq!(CertInfo::parse(&t), Err(CertError::BadEncoding));
    // every single-byte change parses or is refused, never panics; and a
    // change in the outer signature algorithm makes it differ from the inner
    for i in 0..der.len() {
        for x in [0x01, 0x80, 0xff] {
            let mut m = der.clone();
            m[i] ^= x;
            let _ = CertInfo::parse(&m);
        }
    }
}

/// RFC 5280 §4.1.1.2: the outer signatureAlgorithm "MUST contain the same
/// algorithm identifier as the signature field in the sequence
/// tbsCertificate".
#[test]
fn inner_and_outer_algorithms_must_agree() {
    let der = cert("server-p256").to_vec();
    // ecdsa-with-SHA256 OID: 2a 86 48 ce 3d 04 03 02; it appears twice
    let oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let pos: Vec<usize> = (0..der.len() - oid.len())
        .filter(|&i| der[i..i + 8] == oid)
        .collect();
    assert_eq!(pos.len(), 2);
    let mut m = der.clone();
    m[pos[1] + 7] = 0x03; // the outer one becomes ecdsa-with-SHA384
    assert_eq!(CertInfo::parse(&m), Err(CertError::BadEncoding));
}
