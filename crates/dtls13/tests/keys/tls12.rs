//! The DTLS 1.2 PRF, extended master secret, key block, Finished and
//! exporters.
//!
//! - tests/vectors/tls12_prf_birr-pixton.txt: the published TLS 1.2 PRF
//!   vectors (IETF TLS list, 2009).
//! - tests/vectors/tls12_prf.txt: tools/derive.py (Python hmac/hashlib),
//!   checked by the script against `openssl kdf TLS1-PRF` as well.
//! - tests/dimpl.rs checks the same code against recorded dimpl
//!   handshakes.

mod common;

use common::*;
use dtls13::codec::HandshakeType;
use dtls13::crypto::{HashAlgorithm, Secret, SharedSecret, Tls12Suite};
use dtls13::keys::*;

#[test]
fn prf_birr_pixton_vectors() {
    let v = records("tls12_prf_birr-pixton.txt");
    assert_eq!(v.len(), 2);
    for r in v {
        let alg = match r.str("hash") {
            "sha256" => HashAlgorithm::Sha256,
            "sha384" => HashAlgorithm::Sha384,
            other => panic!("{other}"),
        };
        let hmac = provider().hmac(alg).unwrap();
        let want = r.hex("output");
        let mut out = vec![0u8; want.len()];
        prf_tls12(
            hmac,
            &r.hex("secret"),
            &r.hex("label"),
            &[&r.hex("seed")],
            &mut out,
        )
        .unwrap();
        assert_eq!(to_hex(&out), to_hex(&want), "{}", r.str("hash"));
        // the seed in parts is the same as the seed joined
        let seed = r.hex("seed");
        let (a, b) = seed.split_at(5);
        let mut parts = vec![0u8; want.len()];
        prf_tls12(
            hmac,
            &r.hex("secret"),
            &r.hex("label"),
            &[a, &[], b],
            &mut parts,
        )
        .unwrap();
        assert_eq!(parts, want);
        // every prefix of the output is the output for that length
        for len in [0, 1, 31, 32, 33, 47, 48, 49, want.len() - 1] {
            let mut short = vec![0u8; len];
            prf_tls12(
                hmac,
                &r.hex("secret"),
                &r.hex("label"),
                &[&seed],
                &mut short,
            )
            .unwrap();
            assert_eq!(short, want[..len]);
        }
    }
}

fn vectors() -> Vec<Record> {
    let v = records("tls12_prf.txt");
    assert_eq!(v.len(), 3, "one vector per cipher suite");
    v
}

const MESSAGES: [(&str, Side, HandshakeType); 6] = [
    ("client_hello", Side::Client, HandshakeType::CLIENT_HELLO),
    ("server_hello", Side::Server, HandshakeType::SERVER_HELLO),
    ("certificate", Side::Server, HandshakeType::CERTIFICATE),
    (
        "server_key_exchange",
        Side::Server,
        HandshakeType::SERVER_KEY_EXCHANGE,
    ),
    (
        "server_hello_done",
        Side::Server,
        HandshakeType::SERVER_HELLO_DONE,
    ),
    (
        "client_key_exchange",
        Side::Client,
        HandshakeType::CLIENT_KEY_EXCHANGE,
    ),
];

fn randoms(v: &Record) -> ([u8; 32], [u8; 32]) {
    (
        v.hex("client_random").try_into().unwrap(),
        v.hex("server_random").try_into().unwrap(),
    )
}

/// The keys from `key_block` seal like keys built here from the raw key
/// block: client_write_key, server_write_key, client_write_IV,
/// server_write_IV (RFC 5246 §6.3).
fn check_key_block(suite: &'static Tls12Suite, keys: Tls12Keys, block: &[u8]) {
    let key_len = suite.aead().id().key_len();
    let iv_len = suite.fixed_iv_len();
    assert_eq!(block.len(), 2 * key_len + 2 * iv_len);
    let (ck, rest) = block.split_at(key_len);
    let (sk, rest) = rest.split_at(key_len);
    let (civ, siv) = rest.split_at(iv_len);
    let client = suite
        .aead()
        .new_key(ck, suite.nonce_mode(civ).unwrap())
        .unwrap();
    let server = suite
        .aead()
        .new_key(sk, suite.nonce_mode(siv).unwrap())
        .unwrap();
    // DTLS 1.2 passes epoch || seq (RFC 5288 §3, RFC 7905 §2)
    for seq in [1u64 << 48, (1 << 48) | 1, (3 << 48) | 0xffff_ffff] {
        let aad = [0x17u8; 13];
        let pt = b"DTLS 1.2 record";
        // the client's write key seals like client_write_key/IV
        assert_eq!(
            seal(keys.write.as_ref(), seq, &aad, pt),
            seal(client.as_ref(), seq, &aad, pt)
        );
        // the read key opens what server_write_key/IV sealed
        let mut buf = seal(server.as_ref(), seq, &aad, pt);
        assert_eq!(keys.read.open_in_place(seq, &aad, &mut buf).unwrap(), pt);
    }
    // the two directions differ
    let a = seal(client.as_ref(), 4 << 48, b"", b"x");
    let b = seal(server.as_ref(), 4 << 48, b"", b"x");
    assert_ne!(a, b);
}

#[test]
fn extended_master_secret_key_block_finished_exporters() {
    let provider = provider();
    for v in vectors() {
        let name = v.str("name").to_string();
        let suite = suite12(code(v.str("suite")));
        let mut t = Transcript12::new(suite);
        for (field, sender, msg_type) in MESSAGES {
            let m = v.hex(field);
            let seq = u16::from_be_bytes([m[0], m[1]]);
            t.add(sender, msg_type, seq, &m[2..]).unwrap();
        }
        let session_hash = t.current();
        assert_eq!(session_hash.as_bytes(), v.hex("session_hash"), "{name}");

        let pre_master = SharedSecret::new(&v.hex("pre_master")).unwrap();
        let mut ms = MasterSecret12::extended(suite, &pre_master, &session_hash).unwrap();
        assert_eq!(
            ms.dangerous_secret().secret_bytes(),
            v.hex("master_secret"),
            "{name}"
        );

        let (cr, sr) = randoms(&v);
        // the raw key block through the public PRF, then the keys
        let want = v.hex("key_block");
        let mut block = vec![0u8; want.len()];
        prf_tls12(
            suite.hmac(),
            ms.dangerous_secret().secret_bytes(),
            b"key expansion",
            &[&sr, &cr],
            &mut block,
        )
        .unwrap();
        assert_eq!(block, want, "{name}");
        check_key_block(suite, ms.key_block(Side::Client, &cr, &sr).unwrap(), &want);
        // the keys come out once
        assert_eq!(
            ms.key_block(Side::Server, &cr, &sr).unwrap_err(),
            KeyError::WrongState(Misuse::WriteKeysTaken)
        );

        let cf = ms
            .finished_verify_data(Side::Client, &session_hash)
            .unwrap();
        assert_eq!(cf.as_bytes(), v.hex("client_finished"), "{name}");
        assert_eq!(cf.len(), VERIFY_DATA_LEN);
        ms.verify_finished(provider, Side::Client, &session_hash, cf.as_bytes())
            .unwrap();
        t.add(Side::Client, HandshakeType::FINISHED, 3, cf.as_bytes())
            .unwrap();
        let server_hash = t.current();
        assert_eq!(
            server_hash.as_bytes(),
            v.hex("server_finished_hash"),
            "{name}"
        );
        let sf = ms.finished_verify_data(Side::Server, &server_hash).unwrap();
        assert_eq!(sf.as_bytes(), v.hex("server_finished"), "{name}");
        // the client's value does not verify as the server's
        assert_eq!(
            ms.verify_finished(provider, Side::Server, &server_hash, cf.as_bytes()),
            Err(KeyError::BadFinished)
        );

        let labels = v.all("export_label");
        let contexts = v.all("export_context");
        let outputs = v.all("export");
        assert_eq!(labels.len(), 3);
        for ((label, context), want) in labels.iter().zip(&contexts).zip(&outputs) {
            let context = (*context != "none").then(|| hex(context));
            let want = hex(want);
            let mut out = vec![0u8; want.len()];
            ms.export(&hex(label), &cr, &sr, context.as_deref(), &mut out)
                .unwrap();
            assert_eq!(out, want, "{name} exporter {context:?}");
        }
        // no context and an empty context differ in DTLS 1.2 (RFC 5705 §4)
        assert_ne!(outputs[1], outputs[2]);

        // from_secret is the same master secret
        let again = MasterSecret12::dangerous_from_secret(
            suite,
            Secret::new(&v.hex("master_secret")).unwrap(),
        )
        .unwrap();
        let cf2 = again
            .finished_verify_data(Side::Client, &session_hash)
            .unwrap();
        assert_eq!(cf2.as_bytes(), cf.as_bytes());
    }
}

/// RFC 6347 §4.2.6: the DTLS 1.2 transcript includes message_seq and the
/// fragment fields as one fragment; a different message_seq changes it, and
/// the result is not the TLS-style DTLS 1.3 transcript.
#[test]
fn dtls12_transcript_includes_the_dtls_fields() {
    let suite = suite12(0xc02b);
    let body = b"hello";
    let mut a = Transcript12::new(suite);
    a.add(Side::Client, HandshakeType::CLIENT_HELLO, 1, body)
        .unwrap();
    let mut b = Transcript12::new(suite);
    b.add(Side::Client, HandshakeType::CLIENT_HELLO, 2, body)
        .unwrap();
    assert_ne!(a.current(), b.current());
    // the exact bytes: type, length, message_seq, offset 0, fragment length
    let mut expected = vec![1, 0, 0, 5, 0, 1, 0, 0, 0, 0, 0, 5];
    expected.extend_from_slice(body);
    assert_eq!(a.current(), suite.hash().hash(&expected));
    let mut t13 = Transcript::new(suite13(0x1301));
    t13.add(HandshakeType::CLIENT_HELLO, body).unwrap();
    assert_ne!(t13.current(), a.current());
    assert_eq!(a.finish(), suite.hash().hash(&expected));
}
