//! Real hellos: the stateless HelloRetryRequest of RFC 8448 §5 and of the
//! dimpl 0.9.0 DTLS 1.3 capture, and the DTLS 1.2 ClientHello pairs of the
//! OpenSSL 3.5.7 and dimpl 0.9.0 captures (`dtls13::codec`'s test vectors,
//! see `crates/dtls13/tests/codec/vectors/README.md`).
//!
//! The DTLS 1.3 tests check the coordination with `dtls13::keys`
//! (docs/DESIGN.md §3.9, "Cookie binding for DTLS 1.3"): a server that
//! keeps only the cookie rebuilds the same transcript as one that kept
//! ClientHello1 (RFC 8446 §4.4.1, RFC 9846 §4.1: "to allow the server to
//! do a stateless HelloRetryRequest by storing just the hash of
//! ClientHello1 in the cookie").

mod common;

use common::*;
use dtls13::codec::{
    ClientHello, ContentType, Decode, Encode, Extension, ExtensionType, Extensions,
    HELLO_RETRY_REQUEST_RANDOM, HandshakeType, ProtocolVersion, RawRecord, ServerHello, Writer,
    handshake_fragments, records,
};
use dtls13::cookie::{ClientHelloParams, CookieError, HrrState};
use dtls13::keys::{ClientHello1Hash, Transcript};

/// The complete, unfragmented handshake messages of a datagram's
/// plaintext epoch-0 records.
fn messages(datagram: &[u8]) -> Vec<(HandshakeType, Vec<u8>)> {
    let mut out = Vec::new();
    for rec in records(datagram) {
        if let RawRecord::Plaintext(p) = rec.unwrap()
            && p.content_type == ContentType::HANDSHAKE
        {
            for f in handshake_fragments(p.fragment) {
                let f = f.unwrap();
                assert_eq!(f.fragment_offset, 0);
                assert_eq!(f.fragment.len(), f.length as usize, "unfragmented");
                out.push((f.msg_type, f.fragment.to_vec()));
            }
        }
    }
    out
}

/// A TLS handshake message from an RFC 8448 `.hex` file, without its
/// 4-byte header.
fn rfc8448_body(name: &str) -> Vec<u8> {
    let text = String::from_utf8(codec_vector(name)).unwrap();
    let msg = hex(&text);
    assert_eq!(
        msg.len() - 4,
        usize::from(msg[1]) << 16 | usize::from(msg[2]) << 8 | usize::from(msg[3])
    );
    msg[4..].to_vec()
}

/// The stateful and the stateless (cookie) paths through a
/// HelloRetryRequest give the same transcript, before and after
/// ClientHello2.
fn check_stateless_retry(name: &str, ch1: &[u8], hrr: &[u8], ch2: &[u8]) {
    let sh = ServerHello::decode_exact(hrr).unwrap();
    assert!(sh.is_hello_retry_request(), "{name}");
    let p = provider();
    let suite = p.tls13_suite(sh.cipher_suite).unwrap();
    let selected_group = match sh.extensions().get(ExtensionType::KEY_SHARE) {
        Some(Extension::KeyShareHelloRetryRequest(g)) => Some(g),
        None => None,
        other => panic!("{name}: {other:?}"),
    };

    // stateful: ClientHello1 kept until the HelloRetryRequest
    let mut stateful = Transcript::new(suite);
    stateful.add(HandshakeType::CLIENT_HELLO, ch1).unwrap();
    let ch1_hash = stateful.client_hello1_hash().unwrap();
    stateful.add_hello_retry_request(hrr).unwrap();

    // stateless: everything goes into the cookie
    let keys = keys();
    let state = HrrState {
        cipher_suite: ch1_hash.suite(),
        selected_group,
        client_hello1_hash: ch1_hash.as_bytes(),
        extra: &[],
    };
    let cookie = mint13(&keys, T0, &client(), &state);
    // the server keeps nothing: from here on only the cookie is used

    // ClientHello2 arrives with the cookie, a second later
    let back = keys
        .verify_dtls13(T0.saturating_add_secs(1), &client(), &cookie)
        .unwrap();
    assert_eq!(back.cipher_suite, sh.cipher_suite, "{name}");
    assert_eq!(back.selected_group, selected_group, "{name}");
    let restored = ClientHello1Hash::new(
        p.tls13_suite(back.cipher_suite).unwrap(),
        back.client_hello1_hash,
    )
    .unwrap();
    let mut stateless = Transcript::after_hello_retry(suite, &restored, hrr).unwrap();
    assert_eq!(stateless.current(), stateful.current(), "{name}");
    stateful.add(HandshakeType::CLIENT_HELLO, ch2).unwrap();
    stateless.add(HandshakeType::CLIENT_HELLO, ch2).unwrap();
    assert_eq!(stateless.current(), stateful.current(), "{name}");

    // from another port the cookie is refused, and nothing is restored
    assert_eq!(
        keys.verify_dtls13(T0, &addr("203.0.113.10:50002"), &cookie),
        Err(CookieError::BadTag)
    );
}

/// RFC 8448 §5 ("HelloRetryRequest"): TLS 1.3 messages, whose transcript
/// is computed like DTLS 1.3's (RFC 9147 §5.2).
#[test]
fn rfc8448_hello_retry_request() {
    let ch1 = rfc8448_body("rfc8448_s5_client_hello1.hex");
    let hrr = rfc8448_body("rfc8448_s5_hello_retry_request.hex");
    let ch2 = rfc8448_body("rfc8448_s5_client_hello2.hex");
    check_stateless_retry("RFC 8448 §5", &ch1, &hrr, &ch2);
    // the RFC's HelloRetryRequest carries a cookie of its own, of the
    // same order of size as ours (and it is not one of ours)
    let sh = ServerHello::decode_exact(&hrr).unwrap();
    let Some(Extension::Cookie(theirs)) = sh.extensions().get(ExtensionType::COOKIE) else {
        panic!("no cookie");
    };
    assert_eq!(theirs.len(), 114);
    assert!(
        keys()
            .verify_dtls13(T0, &client(), theirs)
            .unwrap_err()
            .is_invalid()
    );
}

/// dimpl 0.9.0, DTLS 1.3: ClientHello1, HelloRetryRequest, ClientHello2.
#[test]
fn dimpl_dtls13_hello_retry_request() {
    let ch1 = messages(&codec_vector("dimpl-0.9.0_dtls13_00_c2s.bin"));
    let hrr = messages(&codec_vector("dimpl-0.9.0_dtls13_01_s2c.bin"));
    let ch2 = messages(&codec_vector("dimpl-0.9.0_dtls13_02_c2s.bin"));
    assert_eq!(ch1[0].0, HandshakeType::CLIENT_HELLO);
    assert_eq!(hrr[0].0, HandshakeType::SERVER_HELLO);
    assert_eq!(ch2[0].0, HandshakeType::CLIENT_HELLO);
    check_stateless_retry("dimpl dtls13", &ch1[0].1, &hrr[0].1, &ch2[0].1);
}

/// A HelloRetryRequest that carries our cookie, encoded and decoded with
/// `dtls13::codec` as a client would copy it (RFC 8446 §4.2.2: "the client
/// MUST copy the contents of the extension received in the
/// HelloRetryRequest into a "cookie" extension in the new ClientHello"),
/// verifies, and the state rebuilds the same HelloRetryRequest bytes
/// (docs/DESIGN.md §3.9: "the HelloRetryRequest is a deterministic
/// function of the cookie content").
#[test]
fn hello_retry_request_round_trip_on_the_wire() {
    fn build_hrr(state: &HrrState<'_>, cookie: &[u8]) -> Vec<u8> {
        let mut exts = vec![Extension::SelectedVersion(ProtocolVersion::DTLS1_3)];
        if let Some(g) = state.selected_group {
            exts.push(Extension::KeyShareHelloRetryRequest(g));
        }
        exts.push(Extension::Cookie(cookie));
        let hrr = ServerHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random: HELLO_RETRY_REQUEST_RANDOM,
            legacy_session_id_echo: &[], // RFC 9147 §5: never echoed
            cipher_suite: state.cipher_suite,
            legacy_compression_method: 0,
            extensions: Some(Extensions::new(&exts)),
        };
        let mut out = vec![0u8; hrr.encoded_len().unwrap()];
        hrr.encode(&mut Writer::new(&mut out)).unwrap();
        out
    }
    let keys = keys();
    for s in [
        state(),
        HrrState {
            selected_group: None,
            ..state()
        },
    ] {
        let cookie = mint13(&keys, T0, &client(), &s);
        let sent = build_hrr(&s, &cookie);
        let hrr = ServerHello::decode_exact(&sent).unwrap();
        let Some(Extension::Cookie(echoed)) = hrr.extensions().get(ExtensionType::COOKIE) else {
            panic!("no cookie");
        };
        let back = keys.verify_dtls13(T0, &client(), echoed).unwrap();
        assert_eq!(build_hrr(&back, echoed), sent);
    }
}

fn client_hello_params(datagram: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let msgs = messages(datagram);
    assert_eq!(msgs[0].0, HandshakeType::CLIENT_HELLO);
    let body = msgs[0].1.clone();
    let ch = ClientHello::decode_exact(&body).unwrap();
    (body.clone(), ch.cookie.to_vec())
}

/// RFC 6347 §4.2.1: "the client MUST use the same parameter values
/// (version, random, session_id, cipher_suites, compression_method) as it
/// did in the original ClientHello". A cookie minted for the first
/// ClientHello of a real client verifies with its second one; a
/// ClientHello of another connection does not.
#[test]
fn dtls12_client_hello_pairs() {
    let keys = keys();
    for (first, second) in [
        (
            "openssl-3.5.7_dtls12_clienthello1.bin",
            "openssl-3.5.7_dtls12_clienthello2_cookie.bin",
        ),
        (
            "dimpl-0.9.0_dtls12_00_c2s.bin",
            "dimpl-0.9.0_dtls12_02_c2s.bin",
        ),
    ] {
        let (b1, cookie1) = client_hello_params(&codec_vector(first));
        let (b2, cookie2) = client_hello_params(&codec_vector(second));
        assert!(cookie1.is_empty(), "{first}: no cookie yet");
        assert!(!cookie2.is_empty(), "{second}: the server's cookie");
        let ch1 = ClientHello::decode_exact(&b1).unwrap();
        let ch2 = ClientHello::decode_exact(&b2).unwrap();
        let p1 = ClientHelloParams::from_client_hello(&ch1).unwrap();
        let p2 = ClientHelloParams::from_client_hello(&ch2).unwrap();
        assert_eq!(p1, p2, "{first}");
        assert_eq!(p1.client_version, ProtocolVersion::DTLS1_2);

        let ours = mint12(&keys, T0, &client(), &p1);
        assert_eq!(keys.verify_dtls12(T0, &client(), &p2, &ours), Ok(()));
        // the other implementation's own cookie is not ours
        assert!(
            keys.verify_dtls12(T0, &client(), &p2, &cookie2)
                .unwrap_err()
                .is_invalid()
        );

        let (b3, _) =
            client_hello_params(&codec_vector("openssl-3.5.7_dtls12_clienthello_alpn.bin"));
        let ch3 = ClientHello::decode_exact(&b3).unwrap();
        let p3 = ClientHelloParams::from_client_hello(&ch3).unwrap();
        assert_eq!(
            keys.verify_dtls12(T0, &client(), &p3, &ours),
            Err(CookieError::BadTag)
        );
    }
}
