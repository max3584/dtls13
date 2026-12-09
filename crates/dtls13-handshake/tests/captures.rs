//! ClientHellos recorded from an independent implementation, dimpl 0.9.0
//! (MIT / Apache-2.0; the captures of dtls13-codec,
//! `../dtls13-codec/tests/vectors/README.md`): the acceptor answers
//! dimpl's ClientHello1 with a HelloRetryRequest it can use, and refuses
//! dimpl's ClientHello2, whose cookie came from dimpl's server, with
//! illegal_parameter (RFC 9147 §5.1).

mod common;

use std::time::Instant;

use common::*;
use dtls13_codec::{
    AlertDescription, Decode, Extension, ExtensionType, HandshakeType, ServerHello,
};
use dtls13_handshake::{Accept, Acceptor};

fn capture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../dtls13-codec/tests/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn dimpl_client_hello1_gets_a_hello_retry_request() {
    let ch1 = capture("dimpl-0.9.0_dtls13_00_c2s.bin");
    assert!(Acceptor::is_client_hello(&ch1));
    let mut a = acceptor(server_config());
    let mut out = vec![0u8; 2048];
    let r = a.accept(Instant::now(), &client_address(), &ch1, &mut out);
    let Accept::Reply(n) = r else { panic!("{r:?}") };
    let (seq, mseq, t, body) = plain_handshake(&out[..n]).unwrap();
    assert_eq!((seq, mseq, t), (0, 0, HandshakeType::SERVER_HELLO));
    let hrr = ServerHello::decode_exact(&body).unwrap();
    assert!(hrr.is_hello_retry_request());
    // dimpl offers an X25519 share: a cookie-only HelloRetryRequest
    assert!(matches!(
        hrr.extensions().get(ExtensionType::COOKIE),
        Some(Extension::Cookie(_))
    ));
    assert!(hrr.extensions().get(ExtensionType::KEY_SHARE).is_none());
    // and it is smaller than the hello (docs/DESIGN.md §5.2)
    assert!(n < ch1.len());
}

#[test]
fn dimpl_client_hello2_with_a_foreign_cookie_is_refused() {
    // RFC 9147 §5.1: "If a server receives a ClientHello with an invalid
    // cookie, it MUST terminate the handshake with an "illegal_parameter"
    // alert."
    let ch2 = capture("dimpl-0.9.0_dtls13_02_c2s.bin");
    let mut a = acceptor(server_config());
    let mut out = vec![0u8; 2048];
    let r = a.accept(Instant::now(), &client_address(), &ch2, &mut out);
    let Accept::Reply(n) = r else { panic!("{r:?}") };
    assert_eq!(
        plain_alert(&out[..n]),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
    // the alert reuses ClientHello2's record sequence number (1)
    assert_eq!(plain_records(&out[..n])[0].2, 1);
}

#[test]
fn dimpl_dual_version_hello_is_a_dtls13_hello() {
    // dimpl's "auto" client offers DTLS 1.3 and 1.2: the server answers as
    // a DTLS 1.3 server (docs/DESIGN.md §5.9)
    let ch = capture("dimpl-0.9.0_auto_00_c2s.bin");
    let mut a = acceptor(server_config());
    let mut out = vec![0u8; 2048];
    let r = a.accept(Instant::now(), &client_address(), &ch, &mut out);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
}
