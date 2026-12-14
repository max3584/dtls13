//! The DTLS 1.3 key schedule with the "dtls13" prefix against
//! tests/vectors/dtls13_schedule.txt, which tools/derive.py computes from
//! the RFC text with Python's hmac and hashlib (no code of this crate). No
//! published DTLS 1.3 vectors exist; tests/dimpl.rs checks the same
//! schedule against recorded dimpl handshakes.

mod common;

use common::*;
use dtls13::codec::HandshakeType;
use dtls13::crypto::{NonceMode, Secret, SharedSecret, Tls13Suite};
use dtls13::keys::*;

fn vectors() -> Vec<Record> {
    let v = records("dtls13_schedule.txt");
    assert_eq!(v.len(), 3, "one vector per cipher suite");
    v
}

/// Checks the record protection keys of `secret` against the raw key, IV
/// and sn_key of the vector, through what the record layer sees: the
/// provider keys built here from the raw bytes must seal and mask exactly
/// like the keys from [`TrafficSecret::keys`].
fn check_keys(suite: &'static Tls13Suite, secret: &mut TrafficSecret, v: &Record, prefix: &str) {
    let key = v.hex(&format!("{prefix}_key"));
    let iv = v.hex(&format!("{prefix}_iv"));
    let sn_key = v.hex(&format!("{prefix}_sn_key"));
    // the raw values through the public Expand-Label
    let hkdf = suite.hkdf();
    for (label, want) in [(&b"key"[..], &key), (b"iv", &iv), (b"sn", &sn_key)] {
        let mut out = vec![0u8; want.len()];
        hkdf_expand_label(
            hkdf,
            LabelPrefix::DTLS13,
            secret.dangerous_secret(),
            label,
            b"",
            &mut out,
        )
        .unwrap();
        assert_eq!(&out, want, "{} {prefix} {:?}", v.str("name"), label);
    }
    // the provider keys: the write keys seal like the reference, the read
    // keys open what the reference sealed
    let keys = secret.write_keys().unwrap();
    let read = secret.read_keys().unwrap();
    assert_eq!(keys.epoch(), secret.epoch());
    assert_eq!(read.epoch(), secret.epoch());
    let reference = suite
        .aead()
        .new_key(&key, NonceMode::xor(&iv).unwrap())
        .unwrap();
    for seq in [0u64, 1, 0x1234_5678_9abc] {
        let aad = seq.to_be_bytes();
        let pt = b"DTLS 1.3 record";
        let sealed = seal(reference.as_ref(), seq, &aad, pt);
        assert_eq!(
            seal(keys.aead.as_ref(), seq, &aad, pt),
            sealed,
            "{} {prefix} seq {seq}",
            v.str("name")
        );
        let mut buf = sealed.clone();
        assert_eq!(read.aead.open_in_place(seq, &aad, &mut buf).unwrap(), pt);
    }
    let mask = suite.sn_mask().new_key(&sn_key).unwrap();
    for sample in [[0u8; 16], [0x5a; 16], *b"0123456789abcdef"] {
        assert_eq!(
            keys.sn_mask.mask(&sample).unwrap(),
            mask.mask(&sample).unwrap(),
            "{} {prefix}",
            v.str("name")
        );
        assert_eq!(
            read.sn_mask.mask(&sample).unwrap(),
            mask.mask(&sample).unwrap(),
            "{} {prefix}",
            v.str("name")
        );
    }
}

fn transcript_hello(v: &Record, suite: &'static Tls13Suite) -> Transcript {
    let mut t = Transcript::new(suite);
    if let Some(ch1) = v.get("client_hello1") {
        t.add(HandshakeType::CLIENT_HELLO, &hex(ch1)).unwrap();
        assert_eq!(
            t.client_hello1_hash().unwrap().as_bytes(),
            v.hex("client_hello1_hash")
        );
        t.add_hello_retry_request(&v.hex("hello_retry_request"))
            .unwrap();
    }
    t.add(HandshakeType::CLIENT_HELLO, &v.hex("client_hello"))
        .unwrap();
    t.add(HandshakeType::SERVER_HELLO, &v.hex("server_hello"))
        .unwrap();
    t
}

#[test]
fn full_schedule_for_every_suite() {
    let provider = provider();
    for v in vectors() {
        let name = v.str("name").to_string();
        let suite = suite13(code(v.str("suite")));
        let mut t = transcript_hello(&v, suite);
        let hello_hash = t.current();
        assert_eq!(hello_hash.as_bytes(), v.hex("hello_hash"), "{name}");

        let shared = SharedSecret::new(&v.hex("shared_secret")).unwrap();
        let (schedule, mut hs) = KeySchedule::new(suite, LabelPrefix::DTLS13)
            .unwrap()
            .into_handshake(&shared, &hello_hash)
            .unwrap();
        assert_eq!(
            hs.client.dangerous_secret().secret_bytes(),
            v.hex("c_hs_traffic"),
            "{name}"
        );
        assert_eq!(
            hs.server.dangerous_secret().secret_bytes(),
            v.hex("s_hs_traffic"),
            "{name}"
        );
        check_keys(suite, &mut hs.client, &v, "c_hs");
        check_keys(suite, &mut hs.server, &v, "s_hs");

        t.add(
            HandshakeType::ENCRYPTED_EXTENSIONS,
            &v.hex("encrypted_extensions"),
        )
        .unwrap();
        t.add(HandshakeType::CERTIFICATE, &v.hex("certificate"))
            .unwrap();
        t.add(
            HandshakeType::CERTIFICATE_VERIFY,
            &v.hex("certificate_verify"),
        )
        .unwrap();
        let sf_hash = t.current();
        assert_eq!(sf_hash.as_bytes(), v.hex("server_finished_hash"), "{name}");
        let sf = hs.server.finished_verify_data(&sf_hash).unwrap();
        assert_eq!(sf.as_bytes(), v.hex("server_finished"), "{name}");
        hs.server
            .verify_finished(provider, &sf_hash, &v.hex("server_finished"))
            .unwrap();
        t.add(HandshakeType::FINISHED, sf.as_bytes()).unwrap();
        let handshake_hash = t.current();
        assert_eq!(handshake_hash.as_bytes(), v.hex("handshake_hash"), "{name}");
        let cf = hs.client.finished_verify_data(&handshake_hash).unwrap();
        assert_eq!(cf.as_bytes(), v.hex("client_finished"), "{name}");

        let (mut app, exporter) = schedule.into_application(&handshake_hash).unwrap();
        assert_eq!(
            app.client.dangerous_secret().secret_bytes(),
            v.hex("c_ap_traffic"),
            "{name}"
        );
        assert_eq!(
            app.server.dangerous_secret().secret_bytes(),
            v.hex("s_ap_traffic"),
            "{name}"
        );
        assert_eq!(
            exporter.dangerous_secret().secret_bytes(),
            v.hex("exp_master"),
            "{name}"
        );
        check_keys(suite, &mut app.client, &v, "c_ap");
        check_keys(suite, &mut app.server, &v, "s_ap");

        // three KeyUpdates each way: epochs 4, 5, 6
        for (side, mut secret) in [("c", app.client), ("s", app.server)] {
            for n in 1..=3u64 {
                secret = secret.into_next().unwrap();
                assert_eq!(secret.epoch(), 3 + n);
                assert_eq!(
                    secret.dangerous_secret().secret_bytes(),
                    v.hex(&format!("{side}_ap_traffic_{n}")),
                    "{name} {side} update {n}"
                );
            }
            check_keys(suite, &mut secret, &v, &format!("{side}_ap_3"));
        }

        let labels = v.all("export_label");
        let contexts = v.all("export_context");
        let outputs = v.all("export");
        assert_eq!(labels.len(), 2);
        for ((label, context), want) in labels.iter().zip(&contexts).zip(&outputs) {
            let want = hex(want);
            let mut out = vec![0u8; want.len()];
            exporter
                .export(&hex(label), &hex(context), &mut out)
                .unwrap();
            assert_eq!(out, want, "{name} exporter");
        }
    }
}

/// The stateless HelloRetryRequest path rebuilds the same transcript from
/// Hash(ClientHello1) alone.
#[test]
fn stateless_retry_gives_the_same_hello_hash() {
    let v = &vectors()[0];
    let suite = suite13(code(v.str("suite")));
    let ch1 = ClientHello1Hash::new(suite, &v.hex("client_hello1_hash")).unwrap();
    let mut t = Transcript::after_hello_retry(suite, &ch1, &v.hex("hello_retry_request")).unwrap();
    t.add(HandshakeType::CLIENT_HELLO, &v.hex("client_hello"))
        .unwrap();
    t.add(HandshakeType::SERVER_HELLO, &v.hex("server_hello"))
        .unwrap();
    assert_eq!(t.finish().as_bytes(), v.hex("hello_hash"));
}

/// Key separation (RFC 9147 §5.9): the same inputs with the TLS 1.3 prefix
/// give different secrets, and every derived value differs.
#[test]
fn the_tls13_prefix_gives_different_keys() {
    for v in vectors() {
        let suite = suite13(code(v.str("suite")));
        let shared = SharedSecret::new(&v.hex("shared_secret")).unwrap();
        let hello = hash_output(&v.hex("hello_hash"));
        let (_, tls) = KeySchedule::new(suite, LabelPrefix::TLS13)
            .unwrap()
            .into_handshake(&shared, &hello)
            .unwrap();
        let (_, dtls) = KeySchedule::new(suite, LabelPrefix::DTLS13)
            .unwrap()
            .into_handshake(&shared, &hello)
            .unwrap();
        assert_ne!(
            tls.client.dangerous_secret().secret_bytes(),
            dtls.client.dangerous_secret().secret_bytes()
        );
        assert_ne!(
            tls.server.dangerous_secret().secret_bytes(),
            dtls.server.dangerous_secret().secret_bytes()
        );
        assert_eq!(
            dtls.client.dangerous_secret().secret_bytes(),
            v.hex("c_hs_traffic")
        );
    }
}

/// `from_secret` reproduces the schedule's own secrets (the key log path).
#[test]
fn from_secret_matches_the_schedule() {
    for v in vectors() {
        let suite = suite13(code(v.str("suite")));
        let mut s = TrafficSecret::dangerous_from_secret(
            suite,
            LabelPrefix::DTLS13,
            Secret::new(&v.hex("c_ap_traffic")).unwrap(),
            3,
        )
        .unwrap();
        check_keys(suite, &mut s, &v, "c_ap");
        let e = Exporter::dangerous_from_secret(
            suite,
            LabelPrefix::DTLS13,
            Secret::new(&v.hex("exp_master")).unwrap(),
        )
        .unwrap();
        let want = hex(v.all("export")[0]);
        let mut out = vec![0u8; want.len()];
        e.export(b"EXTRACTOR-dtls_srtp", b"", &mut out).unwrap();
        assert_eq!(out, want);
    }
}
