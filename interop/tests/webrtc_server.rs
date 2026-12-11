//! Our client (`dtls13::client`, M13) against webrtc-rs `dtls` 0.17's
//! DTLS 1.2 server (the stack rproxy-api uses), over UDP on the loopback:
//! our default client (both versions) and a DTLS 1.2-only one, P-256 and
//! Ed25519 server keys, a client certificate the server requires, lost
//! datagrams both ways, and the DTLS-SRTP exporter on both sides.

use dtls13::codec::DtlsVersion;
use dtls13_interop::webrtc_server::{WebrtcServerCase, run};
use dtls13_interop::{ClientKey, ServerKey};

#[test]
fn defaults() {
    let o = run(WebrtcServerCase::new());
    o.assert_ok();
    assert_eq!(o.version, DtlsVersion::Dtls12, "{o:#?}");
    eprintln!(
        "webrtc server: {:?}, hvr {}",
        o.negotiated, o.stats.hello_verify_requests
    );
    let mut case = WebrtcServerCase::new();
    case.client = |b| b.with_versions(&[DtlsVersion::Dtls12]);
    let o = run(case);
    o.assert_ok();
}

#[test]
fn ed25519_server() {
    let mut case = WebrtcServerCase::new();
    case.key = ServerKey::Ed25519;
    let o = run(case);
    o.assert_ok();
    assert_eq!(
        o.negotiated.unwrap().signature_scheme,
        dtls13::codec::SignatureScheme::ED25519
    );
}

#[test]
fn client_certificate() {
    for key in [ClientKey::P256, ClientKey::Ed25519] {
        let mut case = WebrtcServerCase::new();
        case.client_key = Some(key);
        let o = run(case);
        o.assert_ok();
    }
}

#[test]
fn lost_datagrams() {
    for (out, inn) in [
        (&[0usize][..], &[][..]),
        (&[1], &[]),
        (&[2], &[]),
        (&[], &[0]),
        (&[], &[1]),
        (&[], &[2]),
    ] {
        let mut case = WebrtcServerCase::new();
        case.drop_out = out;
        case.drop_in = inn;
        let o = run(case);
        o.assert_ok();
    }
}
