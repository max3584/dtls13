//! Handshake signatures: what is signed (RFC 8446 §4.4.3, RFC 8422 §5.4),
//! known answers from RFC 8446, RFC 8448, OpenSSL and dimpl, and the
//! checks of a peer's signature.

mod common;

use common::*;
use dtls13_cert::{
    CLIENT_CONTEXT, CertError, ECDSA_SHA1, RSA_PKCS1_SHA1, SERVER_CONTEXT, Side,
    dtls12_server_key_exchange_content, select_scheme, tls13_signed_content, usable_for_handshake,
    verify_signature,
};
use dtls13_codec::{
    Certificate12, ClientHello, ContentType, Decode, DtlsVersion, Encode, HandshakeType, RawRecord,
    ServerHello, ServerKeyExchange, SignatureScheme, handshake_fragments, records,
};
use dtls13_crypto::{CryptoProvider, HashAlgorithm};

const P256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
const P384: SignatureScheme = SignatureScheme::ECDSA_SECP384R1_SHA384;
const ED: SignatureScheme = SignatureScheme::ED25519;
const ALL: &[SignatureScheme] = &[P256, P384, ED];
const V13: DtlsVersion = DtlsVersion::Dtls13;
const V12: DtlsVersion = DtlsVersion::Dtls12;

/// RFC 8446 §4.4.3: "For example, if the transcript hash was 32 bytes of 01
/// (this length would make sense for SHA-256), the content covered by the
/// digital signature for a server CertificateVerify would be:" (the bytes
/// below, copied from the RFC).
#[test]
fn rfc8446_example_content() {
    let want = hex(
        "2020202020202020202020202020202020202020202020202020202020202020
         2020202020202020202020202020202020202020202020202020202020202020
         544c5320312e332c207365727665722043657274696669636174655665726966
         79
         00
         0101010101010101010101010101010101010101010101010101010101010101",
    );
    assert_eq!(tls13_signed_content(Side::Server, &[1; 32]), want);
    // the same content as tests/fixtures/generate.sh built with printf
    assert_eq!(fixture("cv-server-hash01.content"), want);
    // the client's differs only in the context string
    let client = tls13_signed_content(Side::Client, &[1; 32]);
    assert_eq!(&client[64..64 + CLIENT_CONTEXT.len()], CLIENT_CONTEXT);
    assert_eq!(client.len(), want.len());
    assert_eq!(SERVER_CONTEXT, b"TLS 1.3, server CertificateVerify");
    assert_eq!(CLIENT_CONTEXT, b"TLS 1.3, client CertificateVerify");
}

/// A field of the dtls13-keys RFC 8448 extract (first occurrence).
fn rfc8448_field(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../dtls13-keys/tests/vectors/rfc8448_s3.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).unwrap();
    let prefix = format!("{name} = ");
    let line = text.lines().find(|l| l.starts_with(&prefix)).unwrap();
    hex(&line[prefix.len()..])
}

fn vector_field(file: &str, name: &str) -> Vec<u8> {
    let path = format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap();
    let prefix = format!("{name} = ");
    let line = text.lines().find(|l| l.starts_with(&prefix)).unwrap();
    hex(&line[prefix.len()..])
}

/// MGF1 with SHA-256 (RFC 8017 §B.2.1).
fn mgf1_sha256(p: &dyn CryptoProvider, seed: &[u8], len: usize) -> Vec<u8> {
    let h = p.hash(HashAlgorithm::Sha256).unwrap();
    let mut out = Vec::new();
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(h.hash(&input).as_bytes());
        counter += 1;
    }
    out.truncate(len);
    out
}

/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2) with SHA-256, MGF1-SHA-256 and a
/// 32-byte salt ("The length of the Salt MUST be equal to the length of the
/// output of the digest algorithm", RFC 8446 §4.2.3).
fn emsa_pss_verify_sha256(
    p: &dyn CryptoProvider,
    message: &[u8],
    em: &[u8],
    em_bits: usize,
) -> bool {
    let h = p.hash(HashAlgorithm::Sha256).unwrap();
    let (h_len, s_len, em_len) = (32, 32, em.len());
    let m_hash = h.hash(message);
    if em_len < h_len + s_len + 2 || em[em_len - 1] != 0xbc {
        return false;
    }
    let masked_db = &em[..em_len - h_len - 1];
    let hh = &em[em_len - h_len - 1..em_len - 1];
    let top_bits = 8 * em_len - em_bits;
    if masked_db[0] >> (8 - top_bits) != 0 {
        return false;
    }
    let mask = mgf1_sha256(p, hh, masked_db.len());
    let mut db: Vec<u8> = masked_db.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    db[0] &= 0xff >> top_bits;
    let ps_len = em_len - h_len - s_len - 2;
    if db[..ps_len].iter().any(|b| *b != 0) || db[ps_len] != 1 {
        return false;
    }
    let salt = &db[db.len() - s_len..];
    let mut m_prime = vec![0u8; 8];
    m_prime.extend_from_slice(m_hash.as_bytes());
    m_prime.extend_from_slice(salt);
    h.hash(&m_prime).as_bytes() == hh
}

/// RFC 8448 §3: the server's CertificateVerify (rsa_pss_rsae_sha256) signs
/// what `tls13_signed_content` builds from Transcript-Hash(ClientHello ..
/// Certificate). The RSA public-key operation is done by
/// tests/vectors/tools/rfc8448_pss.py (RSA is not in the providers); the
/// PSS encoding is checked here against SHA-256 of our content, and fails
/// for the client's context or another transcript.
#[test]
fn rfc8448_server_certificate_verify() {
    let p = provider();
    let sha256 = p.hash(HashAlgorithm::Sha256).unwrap();
    let mut transcript = Vec::new();
    for m in [
        "ClientHello",
        "ServerHello",
        "EncryptedExtensions",
        "Certificate",
    ] {
        transcript.extend(rfc8448_field(m));
    }
    let hash = sha256.hash(&transcript);
    let em = vector_field("rfc8448_s3_pss.txt", "em");
    // the modulus in the vector file is the one in the RFC's Certificate
    let n = vector_field("rfc8448_s3_pss.txt", "n");
    let cert_msg = rfc8448_field("Certificate");
    assert!(cert_msg.windows(n.len()).any(|w| w == n.as_slice()));
    // the CertificateVerify names rsa_pss_rsae_sha256
    let cv = rfc8448_field("CertificateVerify");
    assert_eq!(&cv[4..6], &[0x08, 0x04]);

    let content = tls13_signed_content(Side::Server, hash.as_bytes());
    assert!(emsa_pss_verify_sha256(&*p, &content, &em, 1023));
    let wrong_side = tls13_signed_content(Side::Client, hash.as_bytes());
    assert!(!emsa_pss_verify_sha256(&*p, &wrong_side, &em, 1023));
    let mut other = hash.as_bytes().to_vec();
    other[0] ^= 1;
    let wrong_hash = tls13_signed_content(Side::Server, &other);
    assert!(!emsa_pss_verify_sha256(&*p, &wrong_hash, &em, 1023));
}

/// OpenSSL made these signatures over the RFC 8446 §4.4.3 content
/// (tests/fixtures/generate.sh). Ed25519 is deterministic (RFC 8032 §5.1.6),
/// so our provider must produce the same bytes; the ECDSA ones must verify.
#[test]
fn openssl_signatures_cross_check() {
    let p = provider();
    let v = p.signature_verifier();
    let server32 = tls13_signed_content(Side::Server, &[1; 32]);
    let client32 = tls13_signed_content(Side::Client, &[1; 32]);
    let client48 = tls13_signed_content(Side::Client, &[2; 48]);

    let ed_server = signing_key("server-ed25519");
    assert_eq!(
        ed_server.sign(&server32).unwrap(),
        fixture("cv-ed25519-server.sig")
    );
    let ed_client = signing_key("client-ed25519");
    assert_eq!(
        ed_client.sign(&client32).unwrap(),
        fixture("cv-ed25519-client.sig")
    );

    for (cert_name, scheme, content, sig) in [
        ("server-ed25519", ED, &server32, "cv-ed25519-server.sig"),
        ("client-ed25519", ED, &client32, "cv-ed25519-client.sig"),
        ("client-p256", P256, &client32, "cv-p256-client.sig"),
        ("client-p384", P384, &client48, "cv-p384-client.sig"),
    ] {
        let sig = fixture(sig);
        verify_signature(v, V13, ALL, &cert(cert_name), scheme, content, &sig).unwrap();
        // the other side's content does not verify
        let other = if content == &server32 {
            &client32
        } else {
            &server32
        };
        assert_eq!(
            verify_signature(v, V13, ALL, &cert(cert_name), scheme, other, &sig),
            Err(CertError::BadSignature),
            "{cert_name}"
        );
    }
}

/// Sign and verify with every key, side and version.
#[test]
fn sign_then_verify_everywhere() {
    let p = provider();
    let v = p.signature_verifier();
    for (name, issuers) in [
        ("server-p256", &[][..]),
        ("server-p384", &["inter-p384"][..]),
        ("server-ed25519", &[][..]),
    ] {
        let k = certified(name, issuers);
        for side in [Side::Server, Side::Client] {
            for hash_len in [32, 48] {
                let hash = vec![0x5a; hash_len];
                let (scheme, sig) = k.sign_certificate_verify(side, &hash).unwrap();
                assert_eq!(scheme, k.scheme());
                let content = tls13_signed_content(side, &hash);
                verify_signature(v, V13, ALL, k.end_entity(), scheme, &content, &sig).unwrap();
                // a flipped bit anywhere in the signature fails
                for i in [0, sig.len() / 2, sig.len() - 1] {
                    let mut bad = sig.clone();
                    bad[i] ^= 0x10;
                    assert_eq!(
                        verify_signature(v, V13, ALL, k.end_entity(), scheme, &content, &bad),
                        Err(CertError::BadSignature)
                    );
                }
            }
        }
        // DTLS 1.2: the handshake messages as they are
        let messages = b"ClientHello..ClientKeyExchange".repeat(40);
        let sig = k.sign(&messages).unwrap();
        verify_signature(v, V12, ALL, k.end_entity(), k.scheme(), &messages, &sig).unwrap();
        assert_eq!(
            verify_signature(
                v,
                V12,
                ALL,
                k.end_entity(),
                k.scheme(),
                &messages[1..],
                &sig
            ),
            Err(CertError::BadSignature)
        );
    }
}

/// RFC 8446 §4.4.3: the scheme "MUST be one of those present in the
/// supported_signature_algorithms field" and "MUST be compatible with the
/// key in the sender's end-entity certificate".
#[test]
fn scheme_must_be_offered_and_fit_the_key() {
    let p = provider();
    let v = p.signature_verifier();
    let k = signing_key("client-p384");
    let content = tls13_signed_content(Side::Client, &[3; 48]);
    let sig = k.sign(&content).unwrap();
    let c = cert("client-p384");
    // not offered
    assert_eq!(
        verify_signature(v, V13, &[P256, ED], &c, P384, &content, &sig),
        Err(CertError::UnsupportedSignatureScheme)
    );
    // offered but not the key's: a P-384 key under ecdsa_secp256r1_sha256
    assert_eq!(
        verify_signature(v, V13, ALL, &c, P256, &content, &sig),
        Err(CertError::UnsupportedSignatureScheme)
    );
    assert_eq!(
        verify_signature(v, V13, ALL, &c, ED, &content, &sig),
        Err(CertError::UnsupportedSignatureScheme)
    );
    // in DTLS 1.2 ecdsa_secp256r1_sha256 is {sha256, ecdsa} and fits a
    // P-384 key, but this signature was made with SHA-384
    assert_eq!(
        verify_signature(v, V12, ALL, &c, P256, &content, &sig),
        Err(CertError::BadSignature)
    );
    // Ed25519 still does not fit an ECDSA key in DTLS 1.2
    assert_eq!(
        verify_signature(v, V12, ALL, &c, ED, &content, &sig),
        Err(CertError::UnsupportedSignatureScheme)
    );
    // RSA and SHA-1 schemes are never accepted, even when "offered"
    let rsa = cert("client-rsa");
    for s in [
        SignatureScheme::RSA_PSS_RSAE_SHA256,
        SignatureScheme::RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA1,
    ] {
        assert_eq!(
            verify_signature(v, V12, &[s], &rsa, s, &content, &sig),
            Err(CertError::UnsupportedSignatureScheme)
        );
    }
    // a certificate that does not parse
    assert_eq!(
        verify_signature(
            v,
            V13,
            ALL,
            &[0x30, 0x03, 0x02, 0x01, 0x00],
            P384,
            &content,
            &sig
        ),
        Err(CertError::BadEncoding)
    );
    // the alerts
    assert_eq!(
        CertError::UnsupportedSignatureScheme.alert(),
        Some(dtls13_codec::AlertDescription::ILLEGAL_PARAMETER)
    );
    assert_eq!(
        CertError::BadSignature.alert(),
        Some(dtls13_codec::AlertDescription::DECRYPT_ERROR)
    );
}

/// An Ed25519 client certificate in DTLS 1.2 (RFC 8422 §5.1.3: ed25519 is
/// (8,7) in signature_algorithms; §5.8: "rawdata = handshake_messages").
#[test]
fn ed25519_in_dtls12() {
    let p = provider();
    let k = signing_key("client-ed25519");
    let messages = b"\x01\x00\x00\x10handshake messages".to_vec();
    let sig = k.sign(&messages).unwrap();
    verify_signature(
        p.signature_verifier(),
        V12,
        ALL,
        &cert("client-ed25519"),
        ED,
        &messages,
        &sig,
    )
    .unwrap();
    assert!(usable_for_handshake(V12, ED));
}

/// RFC 8446 §4.4.3 and §4.2.3, RFC 5246 §7.4.1.4.1.
#[test]
fn usable_schemes_per_version() {
    use SignatureScheme as S;
    for s in [
        P256,
        P384,
        S::ECDSA_SECP521R1_SHA512,
        ED,
        S::ED448,
        S::RSA_PSS_RSAE_SHA256,
        S::RSA_PSS_PSS_SHA384,
    ] {
        assert!(usable_for_handshake(V13, s), "{s:?}");
        assert!(usable_for_handshake(V12, s), "{s:?}");
    }
    // "RSA signatures MUST use an RSASSA-PSS algorithm" in 1.3, not in 1.2
    for s in [
        S::RSA_PKCS1_SHA256,
        S::RSA_PKCS1_SHA384,
        S::RSA_PKCS1_SHA512,
    ] {
        assert!(!usable_for_handshake(V13, s));
        assert!(usable_for_handshake(V12, s));
    }
    // SHA-1 (0x0201, 0x0203), MD5 (0x01xx), SHA-224 (0x03xx), DSA (0xxx02)
    for v in [
        0x0201, 0x0203, 0x0101, 0x0103, 0x0301, 0x0303, 0x0402, 0x0502,
    ] {
        assert!(!usable_for_handshake(V13, S(v)), "{v:#x}");
        assert!(!usable_for_handshake(V12, S(v)), "{v:#x}");
    }
    assert_eq!(RSA_PKCS1_SHA1, S(0x0201));
    assert_eq!(ECDSA_SHA1, S(0x0203));
}

#[test]
fn select_scheme_takes_our_order() {
    assert_eq!(select_scheme(V13, &[ED, P256], &[P256, ED]), Some(ED));
    assert_eq!(select_scheme(V13, &[P384, P256], &[P256, ED]), Some(P256));
    assert_eq!(select_scheme(V13, ALL, &[]), None);
    assert_eq!(select_scheme(V13, &[], ALL), None);
    let pkcs1 = SignatureScheme::RSA_PKCS1_SHA256;
    assert_eq!(
        select_scheme(V13, &[pkcs1, P256], &[pkcs1, P256]),
        Some(P256)
    );
    assert_eq!(
        select_scheme(V12, &[pkcs1, P256], &[pkcs1, P256]),
        Some(pkcs1)
    );
    assert_eq!(select_scheme(V12, &[ECDSA_SHA1], &[ECDSA_SHA1]), None);
}

/// The unprotected, unfragmented handshake messages of a datagram.
fn messages(datagram: &[u8]) -> Vec<(HandshakeType, Vec<u8>)> {
    let mut out = Vec::new();
    for rec in records(datagram) {
        if let RawRecord::Plaintext(p) = rec.unwrap()
            && p.content_type == ContentType::HANDSHAKE
            && p.epoch == 0
        {
            for f in handshake_fragments(p.fragment) {
                let f = f.unwrap();
                assert_eq!(f.fragment_offset, 0);
                assert_eq!(f.fragment.len(), f.length as usize);
                out.push((f.msg_type, f.fragment.to_vec()));
            }
        }
    }
    out
}

fn codec_vector(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../dtls13-codec/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// dimpl 0.9.0 (an independent implementation, MIT / Apache-2.0) as a DTLS
/// 1.2 server signed its ServerKeyExchange over `ClientHello.random +
/// ServerHello.random + ServerKeyExchange.params` (RFC 8422 §5.4) with its
/// ECDSA P-256 certificate. The capture is dtls13-codec's
/// (tests/vectors/README.md there).
#[test]
fn dimpl_dtls12_server_key_exchange() {
    let hello = messages(&codec_vector("dimpl-0.9.0_dtls12_02_c2s.bin"));
    let (t, ch) = &hello[0];
    assert_eq!(*t, HandshakeType::CLIENT_HELLO);
    let client_random = ClientHello::decode_exact(ch).unwrap().random;

    let flight = messages(&codec_vector("dimpl-0.9.0_dtls12_03_s2c.bin"));
    let body = |ty| {
        flight
            .iter()
            .find(|(t, _)| *t == ty)
            .map(|(_, b)| b.clone())
            .unwrap()
    };
    let server_random = ServerHello::decode_exact(&body(HandshakeType::SERVER_HELLO))
        .unwrap()
        .random;
    let cert_body = body(HandshakeType::CERTIFICATE);
    let certs = Certificate12::decode_exact(&cert_body).unwrap();
    let ee = certs.certificate_list.iter().next().unwrap().0.to_vec();
    let ske_body = body(HandshakeType::SERVER_KEY_EXCHANGE);
    let ske = ServerKeyExchange::decode_exact(&ske_body).unwrap();
    let params = ske.params.encode_to_vec().unwrap();
    assert_eq!(&ske_body[..params.len()], params.as_slice());

    let content = dtls12_server_key_exchange_content(&client_random, &server_random, &params);
    let p = provider();
    let v = p.signature_verifier();
    let sig = ske.signed_params.signature;
    assert_eq!(ske.signed_params.algorithm, P256);
    verify_signature(v, V12, ALL, &ee, P256, &content, sig).unwrap();
    // swapping the randoms (or any change) breaks it
    let swapped = dtls12_server_key_exchange_content(&server_random, &client_random, &params);
    assert_eq!(
        verify_signature(v, V12, ALL, &ee, P256, &swapped, sig),
        Err(CertError::BadSignature)
    );
    // the same signature is not a DTLS 1.3 CertificateVerify of anything
    // here, and dimpl's key is a P-256 key
    assert_eq!(
        dtls13_cert::CertInfo::parse(&ee).unwrap().key_type(),
        dtls13_cert::KeyType::EcdsaP256
    );
}

/// RFC 8446 §4.2.3: "ECDSA signature schemes align with TLS 1.2's ECDSA
/// hash/signature pairs. However, the old semantics did not constrain the
/// signing curve. If TLS 1.2 is negotiated, implementations MUST be
/// prepared to accept a signature that uses any curve that they advertised
/// in the "supported_groups" extension." OpenSSL signed with a P-384 key
/// and SHA-256, and with a P-256 key and SHA-384 (tests/fixtures/generate.sh).
#[test]
fn dtls12_ecdsa_does_not_bind_the_curve() {
    let p = provider();
    let v = p.signature_verifier();
    let msgs = fixture("dtls12-messages.bin");
    let p384_sha256 = fixture("dtls12-p384-sha256.sig");
    let p256_sha384 = fixture("dtls12-p256-sha384.sig");
    let c384 = cert("client-p384");
    let c256 = cert("client-p256");
    verify_signature(v, V12, ALL, &c384, P256, &msgs, &p384_sha256).unwrap();
    verify_signature(v, V12, ALL, &c256, P384, &msgs, &p256_sha384).unwrap();
    // the hash is the scheme's
    assert_eq!(
        verify_signature(v, V12, ALL, &c384, P384, &msgs, &p384_sha256),
        Err(CertError::BadSignature)
    );
    // only when offered
    assert_eq!(
        verify_signature(v, V12, &[P384, ED], &c384, P256, &msgs, &p384_sha256),
        Err(CertError::UnsupportedSignatureScheme)
    );
    // DTLS 1.3 keeps the curve bound
    assert_eq!(
        verify_signature(v, V13, ALL, &c384, P256, &msgs, &p384_sha256),
        Err(CertError::UnsupportedSignatureScheme)
    );
    assert_eq!(
        verify_signature(v, V13, ALL, &c256, P384, &msgs, &p256_sha384),
        Err(CertError::UnsupportedSignatureScheme)
    );
    // through the verifier as well
    #[cfg(feature = "webpki")]
    {
        use dtls13_cert::{ClientCertVerifier, WebPkiClientVerifier};
        let w = WebPkiClientVerifier::builder(vec![cert("root-p256")], p.clone())
            .build()
            .unwrap();
        w.verify_signature(V12, &msgs, &c384, P256, &p384_sha256)
            .unwrap();
        w.verify_signature(V12, &msgs, &c256, P384, &p256_sha384)
            .unwrap();
        assert_eq!(
            w.verify_signature(V13, &msgs, &c384, P256, &p384_sha256),
            Err(CertError::UnsupportedSignatureScheme)
        );
    }
}

/// A key whose key usage does not allow digitalSignature cannot make a
/// CertificateVerify (RFC 5280 §4.2.1.3).
#[test]
fn key_usage_must_allow_signing() {
    let p = provider();
    let v = p.signature_verifier();
    for name in ["client-keyagreement", "client-certsign"] {
        let k = signing_key(name);
        let content = tls13_signed_content(Side::Client, &[4; 32]);
        let sig = k.sign(&content).unwrap();
        for version in [V13, V12] {
            assert_eq!(
                verify_signature(v, version, ALL, &cert(name), P256, &content, &sig),
                Err(CertError::InvalidPurpose),
                "{name}"
            );
        }
    }
}
