//! The TLS 1.3 example handshakes of RFC 8448, with the "tls13 " prefix:
//! §3 (simple 1-RTT) and §5 (HelloRetryRequest). The values come from
//! tests/vectors/rfc8448_s3.txt and rfc8448_s5.txt, extracted from the RFC
//! text by tests/vectors/tools/rfc8448.py; each record names its RFC line.

mod common;

use common::*;
use dtls13::crypto::{HashOutput, SharedSecret, Tls13Suite};
use dtls13::keys::*;

struct Steps(Vec<Record>);

impl Steps {
    fn load(name: &str) -> Self {
        Self(records(name))
    }

    /// The `nth` step (from 0) of `role` whose description starts with
    /// `prefix`.
    fn find(&self, role: &str, prefix: &str, nth: usize) -> &Record {
        self.0
            .iter()
            .filter(|r| r.get("role") == Some(role) && r.str("step").starts_with(prefix))
            .nth(nth)
            .unwrap_or_else(|| panic!("no step {role} {prefix} #{nth}"))
    }

    fn field(&self, role: &str, prefix: &str, nth: usize, field: &str) -> Vec<u8> {
        self.find(role, prefix, nth).hex(field)
    }
}

/// RFC 8448 §3 and §5 use TLS_AES_128_GCM_SHA256 (ServerHello cipher_suite
/// 0x1301).
fn suite() -> &'static Tls13Suite {
    suite13(0x1301)
}

/// Every HKDF-Expand-Label step of a section: decode the printed `info`
/// (HkdfLabel) into length, label and context, recompute with
/// `hkdf_expand_label` and compare with `expanded`. This checks the
/// HkdfLabel encoding byte for byte, since the RFC prints it.
fn every_expand_label(steps: &Steps) -> usize {
    let hkdf = suite().hkdf();
    let mut n = 0;
    for r in &steps.0 {
        for (info_name, out_name) in [
            ("info", "expanded"),
            ("key_info", "key_expanded"),
            ("iv_info", "iv_expanded"),
        ] {
            let Some(info) = r.get(info_name) else {
                continue;
            };
            let info = hex(info);
            let expected = r.hex(out_name);
            let prk = dtls13::crypto::Secret::new(&r.hex("PRK")).unwrap();
            let len = u16::from_be_bytes([info[0], info[1]]) as usize;
            let label_len = info[2] as usize;
            let full_label = &info[3..3 + label_len];
            let context_len = info[3 + label_len] as usize;
            let context = &info[4 + label_len..];
            assert_eq!(context.len(), context_len, "{}", r.comment);
            assert_eq!(len, expected.len(), "{}", r.comment);
            let label = full_label
                .strip_prefix(b"tls13 ")
                .unwrap_or_else(|| panic!("{}: label without prefix", r.comment));
            let mut out = vec![0u8; len];
            hkdf_expand_label(hkdf, LabelPrefix::TLS13, &prk, label, context, &mut out).unwrap();
            assert_eq!(to_hex(&out), to_hex(&expected), "{}", r.comment);
            // Derive-Secret is HKDF-Expand-Label with a transcript hash
            if context.len() == 32 && len == 32 {
                let s = derive_secret(
                    hkdf,
                    LabelPrefix::TLS13,
                    &prk,
                    label,
                    &HashOutput::new(context).unwrap(),
                )
                .unwrap();
                assert_eq!(to_hex(s.secret_bytes()), to_hex(&expected), "{}", r.comment);
            }
            n += 1;
        }
    }
    n
}

#[test]
fn s3_every_hkdf_expand_label_step() {
    // Derive-Secret: "derived" (twice, and repeated once by the client),
    // c/s hs traffic, c/s ap traffic, exp master, res master; the
    // resumption secret; two finished keys; four key/iv pairs. Counted so
    // that none is skipped.
    let n = every_expand_label(&Steps::load("rfc8448_s3.txt"));
    assert_eq!(n, 20, "steps with an info field in §3");
}

#[test]
fn s5_every_hkdf_expand_label_step() {
    let n = every_expand_label(&Steps::load("rfc8448_s5.txt"));
    assert_eq!(n, 19, "steps with an info field in §5");
}

/// The message bytes of a section, in transcript order, by step.
fn message(steps: &Steps, role: &str, prefix: &str, nth: usize, field: &str) -> Vec<u8> {
    steps.field(role, prefix, nth, field)
}

/// Seals the record of a "send ... record" step and compares it with the
/// RFC's `complete record`: header as AAD, `payload || content type` as
/// the TLSInnerPlaintext (RFC 8446 §5.2).
fn check_record(record: &Record, keys: &WriteKeys, seq: u64, content_type: u8) {
    let complete = record.hex("complete_record");
    assert_eq!(
        complete[0], 0x17,
        "{}: not a protected record",
        record.comment
    );
    let (header, ciphertext) = complete.split_at(5);
    let mut inner = record.hex("payload");
    inner.push(content_type);
    assert_eq!(
        to_hex(&seal(keys.aead.as_ref(), seq, header, &inner)),
        to_hex(ciphertext),
        "{}",
        record.comment
    );
    let mut buf = ciphertext.to_vec();
    assert_eq!(
        keys.aead.open_in_place(seq, header, &mut buf).unwrap(),
        inner
    );
}

#[test]
fn s3_simple_handshake_through_the_api() {
    let s = Steps::load("rfc8448_s3.txt");
    let provider = provider();
    let ch = message(&s, "client", "construct a ClientHello", 0, "ClientHello");
    let sh = message(&s, "server", "construct a ServerHello", 0, "ServerHello");
    let ee = message(
        &s,
        "server",
        "construct an EncryptedExtensions",
        0,
        "EncryptedExtensions",
    );
    let cert = message(&s, "server", "construct a Certificate ", 0, "Certificate");
    let cv = message(
        &s,
        "server",
        "construct a CertificateVerify",
        0,
        "CertificateVerify",
    );
    let sfin = message(&s, "server", "construct a Finished", 0, "Finished");
    let cfin = message(&s, "client", "construct a Finished", 0, "Finished");

    let mut t = Transcript::new(suite());
    t.add_message(&ch).unwrap();
    t.add_message(&sh).unwrap();
    let hello_hash = t.current();
    let c_hs = s.find("server", "derive secret \"tls13 c hs traffic\"", 0);
    assert_eq!(hello_hash.as_bytes(), c_hs.hex("hash"));

    let shared =
        SharedSecret::new(&s.field("server", "extract secret \"handshake\"", 0, "IKM")).unwrap();
    let schedule = KeySchedule::new(suite(), LabelPrefix::TLS13).unwrap();
    let (schedule, mut hs) = schedule.into_handshake(&shared, &hello_hash).unwrap();
    assert_eq!(
        hs.client.dangerous_secret().secret_bytes(),
        c_hs.hex("expanded")
    );
    assert_eq!(
        hs.server.dangerous_secret().secret_bytes(),
        s.field(
            "server",
            "derive secret \"tls13 s hs traffic\"",
            0,
            "expanded"
        )
    );
    assert_eq!(hs.client.epoch(), 2);
    assert!(hs.server.is_handshake());

    // server handshake keys: the RFC's key and iv, and its encrypted flight
    let keys_step = s.find("server", "derive write traffic keys for handshake data", 0);
    assert_eq!(
        keys_step.hex("PRK"),
        hs.server.dangerous_secret().secret_bytes()
    );
    let server_hs_keys = hs.server.write_keys().unwrap();
    assert_eq!(server_hs_keys.epoch(), 2);

    t.add_message(&ee).unwrap();
    t.add_message(&cert).unwrap();
    t.add_message(&cv).unwrap();
    let fin = s.find("server", "calculate finished", 0);
    let vd = hs.server.finished_verify_data(&t.current()).unwrap();
    assert_eq!(vd.as_bytes(), fin.hex("finished"));
    assert_eq!(&sfin[4..], fin.hex("finished"));
    hs.server
        .verify_finished(provider, &t.current(), &sfin[4..])
        .unwrap();
    t.add_message(&sfin).unwrap();

    // the server's flight EE..Finished in one record, server hs key, seq 0
    check_record(
        s.find("server", "send handshake record", 1),
        &server_hs_keys,
        0,
        0x16,
    );

    let handshake_hash = t.current();
    let c_ap = s.find("server", "derive secret \"tls13 c ap traffic\"", 0);
    assert_eq!(handshake_hash.as_bytes(), c_ap.hex("hash"));

    // the client's Finished over CH..server Finished
    let cfin_step = s.find("client", "calculate finished", 1);
    let cvd = hs.client.finished_verify_data(&handshake_hash).unwrap();
    assert_eq!(cvd.as_bytes(), cfin_step.hex("finished"));
    assert_eq!(&cfin[4..], cfin_step.hex("finished"));
    hs.client
        .verify_finished(provider, &handshake_hash, &cfin[4..])
        .unwrap();
    // record 0 of the client is its plaintext ClientHello
    check_record(
        s.find("client", "send handshake record", 1),
        &hs.client.write_keys().unwrap(),
        0,
        0x16,
    );

    let (mut app, exporter) = schedule.into_application(&handshake_hash).unwrap();
    assert_eq!(
        app.client.dangerous_secret().secret_bytes(),
        c_ap.hex("expanded")
    );
    assert_eq!(
        app.server.dangerous_secret().secret_bytes(),
        s.field(
            "server",
            "derive secret \"tls13 s ap traffic\"",
            0,
            "expanded"
        )
    );
    assert_eq!(
        exporter.dangerous_secret().secret_bytes(),
        s.field(
            "server",
            "derive secret \"tls13 exp master\"",
            0,
            "expanded"
        )
    );
    assert_eq!(app.client.epoch(), 3);
    assert!(!app.client.is_handshake());

    // the transcript through the client Finished is the resumption hash
    t.add_message(&cfin).unwrap();
    assert_eq!(
        t.current().as_bytes(),
        s.field("client", "derive secret \"tls13 res master\"", 0, "hash")
    );

    // application records: NewSessionTicket (server, seq 0), data both
    // ways, the alerts
    let server_app = app.server.write_keys().unwrap();
    let client_app = app.client.write_keys().unwrap();
    check_record(
        s.find("server", "send handshake record", 2),
        &server_app,
        0,
        0x16,
    );
    check_record(
        s.find("client", "send application_data record", 0),
        &client_app,
        0,
        0x17,
    );
    check_record(
        s.find("server", "send application_data record", 0),
        &server_app,
        1,
        0x17,
    );
    check_record(
        s.find("client", "send alert record", 0),
        &client_app,
        1,
        0x15,
    );
    check_record(
        s.find("server", "send alert record", 0),
        &server_app,
        2,
        0x15,
    );
}

/// RFC 8448 §5: ClientHello1 is replaced by message_hash (RFC 8446
/// §4.4.1). Both the stateful replacement and the stateless restart from
/// the hash give the RFC's transcript hash.
#[test]
fn s5_hello_retry_request_transcript_and_schedule() {
    let s = Steps::load("rfc8448_s5.txt");
    let provider = provider();
    let ch1 = message(&s, "client", "construct a ClientHello", 0, "ClientHello");
    let hrr = message(&s, "server", "construct a ServerHello", 0, "ServerHello");
    let ch2 = message(&s, "client", "construct a ClientHello", 1, "ClientHello");
    let sh = message(&s, "server", "construct a ServerHello", 1, "ServerHello");
    let ee = message(
        &s,
        "server",
        "construct an EncryptedExtensions",
        0,
        "EncryptedExtensions",
    );
    let cert = message(&s, "server", "construct a Certificate ", 0, "Certificate");
    let cv = message(
        &s,
        "server",
        "construct a CertificateVerify",
        0,
        "CertificateVerify",
    );
    let sfin = message(&s, "server", "construct a Finished", 0, "Finished");
    let cfin = message(&s, "client", "construct a Finished", 0, "Finished");
    // the HelloRetryRequest is a ServerHello with the special random
    // (RFC 8446 §4.1.3)
    assert_eq!(
        to_hex(&hrr[6..38]),
        "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
    );
    let c_hs = s.find("server", "derive secret \"tls13 c hs traffic\"", 0);
    let expected_hello_hash = c_hs.hex("hash");

    // stateful: ClientHello1, then the HelloRetryRequest in one step
    let mut t = Transcript::new(suite());
    t.add_message(&ch1).unwrap();
    let ch1_hash = t.client_hello1_hash().unwrap();
    assert_eq!(ch1_hash.as_bytes(), suite().hash().hash(&ch1).as_bytes());
    assert_eq!(ch1_hash.suite(), suite().suite());
    // the HelloRetryRequest cannot go in as a plain message
    assert_eq!(
        t.add_message(&hrr),
        Err(KeyError::WrongState(Misuse::HelloRetryRequestViaAdd))
    );
    t.add_hello_retry_request(&hrr[4..]).unwrap();
    t.add_message(&ch2).unwrap();
    t.add_message(&sh).unwrap();
    assert_eq!(t.current().as_bytes(), expected_hello_hash);

    // stateless: the server kept only Hash(ClientHello1) and the suite in
    // the cookie, and rebuilt the HelloRetryRequest
    let restored = ClientHello1Hash::new(suite(), ch1_hash.as_bytes()).unwrap();
    let mut stateless = Transcript::after_hello_retry(suite(), &restored, &hrr[4..]).unwrap();
    stateless.add_message(&ch2).unwrap();
    stateless.add_message(&sh).unwrap();
    assert_eq!(stateless.current(), t.current());

    // without the replacement the hash differs (the test would catch a
    // transcript that forgot message_hash)
    let plain = suite().hash().hash(&[&ch1[..], &hrr, &ch2, &sh].concat());
    assert_ne!(plain.as_bytes(), expected_hello_hash);

    let shared =
        SharedSecret::new(&s.field("server", "extract secret \"handshake\"", 0, "IKM")).unwrap();
    let (schedule, mut hs) = KeySchedule::new(suite(), LabelPrefix::TLS13)
        .unwrap()
        .into_handshake(&shared, &t.current())
        .unwrap();
    assert_eq!(
        hs.client.dangerous_secret().secret_bytes(),
        c_hs.hex("expanded")
    );
    assert_eq!(
        hs.server.dangerous_secret().secret_bytes(),
        s.field(
            "server",
            "derive secret \"tls13 s hs traffic\"",
            0,
            "expanded"
        )
    );

    for m in [&ee, &cert, &cv] {
        t.add_message(m).unwrap();
    }
    let fin = s.find("server", "calculate finished", 0);
    assert_eq!(
        hs.server
            .finished_verify_data(&t.current())
            .unwrap()
            .as_bytes(),
        fin.hex("finished")
    );
    t.add_message(&sfin).unwrap();
    // the server's records: HelloRetryRequest, ServerHello, then the flight
    check_record(
        s.find("server", "send handshake record", 2),
        &hs.server.write_keys().unwrap(),
        0,
        0x16,
    );
    let handshake_hash = t.current();
    let c_ap = s.find("server", "derive secret \"tls13 c ap traffic\"", 0);
    assert_eq!(handshake_hash.as_bytes(), c_ap.hex("hash"));
    hs.client
        .verify_finished(provider, &handshake_hash, &cfin[4..])
        .unwrap();
    // the client's records: ClientHello1, ClientHello2, then Finished
    check_record(
        s.find("client", "send handshake record", 2),
        &hs.client.write_keys().unwrap(),
        0,
        0x16,
    );

    let (mut app, exporter) = schedule.into_application(&handshake_hash).unwrap();
    assert_eq!(
        app.client.dangerous_secret().secret_bytes(),
        c_ap.hex("expanded")
    );
    assert_eq!(
        app.server.dangerous_secret().secret_bytes(),
        s.field(
            "server",
            "derive secret \"tls13 s ap traffic\"",
            0,
            "expanded"
        )
    );
    assert_eq!(
        exporter.dangerous_secret().secret_bytes(),
        s.field(
            "server",
            "derive secret \"tls13 exp master\"",
            0,
            "expanded"
        )
    );
    t.add_message(&cfin).unwrap();
    assert_eq!(
        t.current().as_bytes(),
        s.field("client", "derive secret \"tls13 res master\"", 0, "hash")
    );
    let client_app = app.client.write_keys().unwrap();
    let server_app = app.server.write_keys().unwrap();
    // §5 ends with an alert from each side, the first application records
    check_record(
        s.find("client", "send alert record", 0),
        &client_app,
        0,
        0x15,
    );
    check_record(
        s.find("server", "send alert record", 0),
        &server_app,
        0,
        0x15,
    );
}

#[test]
fn s3_extract_steps_match_the_provider() {
    // Not this crate's code, but the RFC's inputs to it: the salt and IKM of
    // every extract step give the printed secret.
    for name in ["rfc8448_s3.txt", "rfc8448_s5.txt"] {
        let s = Steps::load(name);
        let mut n = 0;
        for r in
            s.0.iter()
                .filter(|r| r.str("step").starts_with("extract secret"))
        {
            let Some(secret) = r.get("secret") else {
                continue;
            };
            let salt = r.hex("salt");
            let prk = suite()
                .hkdf()
                .extract((!salt.is_empty()).then_some(&salt[..]), &r.hex("IKM"));
            assert_eq!(to_hex(prk.secret_bytes()), secret, "{}", r.comment);
            n += 1;
        }
        assert_eq!(n, 3, "{name}");
    }
}
