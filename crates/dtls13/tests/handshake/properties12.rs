//! Property tests of the DTLS 1.2 server: changed DTLS 1.2 ClientHellos
//! never make a connection without a valid cookie and are answered within
//! three times the datagram (RFC 6347 §4.2.1); forged unprotected records
//! of any kind, at any point of the handshake, never end the connection
//! and never keep it from completing (docs/DESIGN.md §3.12, "As implemented
//! (M11)"); memory stays bounded.

// the DTLS 1.2 server is behind the `dtls12` feature (on by default)
#![cfg(feature = "dtls12")]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use dtls13::codec::{ContentType, Encode, HandshakeFragment, HandshakeType};
use dtls13::server::{Accept, ServerConfig};
use proptest::prelude::*;

fn config() -> Arc<ServerConfig> {
    Arc::new(server_builder("server-p256").build().unwrap())
}

/// A forged unprotected record: a handshake fragment of a type the client
/// sends, at a message_seq of its flight, complete or not; a
/// ChangeCipherSpec; an alert; application data; or bytes.
fn forged() -> impl Strategy<Value = Vec<u8>> {
    let frag = (
        prop::sample::select(vec![
            HandshakeType::CERTIFICATE,
            HandshakeType::CLIENT_KEY_EXCHANGE,
            HandshakeType::CERTIFICATE_VERIFY,
            HandshakeType::FINISHED,
            HandshakeType::CLIENT_HELLO,
            HandshakeType(99),
        ]),
        0u16..6,
        proptest::collection::vec(any::<u8>(), 0..80),
        0u32..40,
        any::<u64>(),
    )
        .prop_map(|(t, seq, body, extra, rseq)| {
            let len = body.len() as u32 + extra;
            let f = HandshakeFragment {
                msg_type: t,
                length: len,
                message_seq: seq,
                fragment_offset: extra / 2,
                fragment: &body,
            }
            .encode_to_vec()
            .unwrap();
            client12::forged_plaintext(ContentType::HANDSHAKE, rseq % 1000, &f)
        });
    prop_oneof![
        4 => frag,
        1 => any::<u8>().prop_map(|b| client12::forged_plaintext(ContentType::CHANGE_CIPHER_SPEC, 7, &[b % 3])),
        1 => (any::<u8>(), any::<u8>()).prop_map(|(l, d)| client12::forged_plaintext(ContentType::ALERT, 8, &[l % 3, d])),
        1 => proptest::collection::vec(any::<u8>(), 0..64)
            .prop_map(|b| client12::forged_plaintext(ContentType::APPLICATION_DATA, 9, &b)),
        1 => proptest::collection::vec(any::<u8>(), 0..300),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn changed_dtls12_client_hellos_into_the_acceptor(
        at in any::<prop::sample::Index>(),
        mask in 1u8..,
        second in any::<bool>(),
    ) {
        let mut a = acceptor(config());
        let mut c = TestClient12::new(provider(), Client12Config::new());
        let mut out = vec![0u8; 4096];
        let mut buf = vec![0u8; 4096];
        let n = c.poll_transmit(Instant::now(), &mut buf).unwrap();
        let mut d = buf[..n].to_vec();
        if second {
            let Accept::Reply(m) = a.accept(Instant::now(), &client_address(), &d, &mut out) else {
                return Err(TestCaseError::fail("no HelloVerifyRequest"));
            };
            c.handle_datagram(Instant::now(), &mut out[..m].to_vec());
            let n = c.poll_transmit(Instant::now(), &mut buf).unwrap();
            d = buf[..n].to_vec();
        }
        let i = at.index(d.len());
        d[i] ^= mask;
        match a.accept(Instant::now(), &client_address(), &d, &mut out) {
            Accept::Reply(n) => prop_assert!(n <= 3 * d.len()),
            // only a ClientHello2 whose change missed everything the cookie
            // binds (an extension, the record header) may connect
            Accept::New { .. } => prop_assert!(second),
            _ => {}
        }
    }

    #[test]
    fn forgeries_never_end_or_stall_a_dtls12_handshake(
        forgeries in proptest::collection::vec((0usize..6, forged()), 0..12),
        auth in any::<bool>(),
    ) {
        let config = if auth {
            Arc::new(
                server_builder("server-p256")
                    .with_client_cert_verifier(Arc::new(
                        dtls13::cert::WebPkiClientVerifier::builder(vec![cert("root-ed25519")], provider())
                            .build()
                            .unwrap(),
                    ))
                    .build()
                    .unwrap(),
            )
        } else {
            config()
        };
        let mut cfg = Client12Config::new();
        if auth {
            let key = fixture("client-ed25519.key.der");
            cfg.client_cert = Some(Arc::new(
                dtls13::cert::CertifiedKey::from_der(
                    vec![cert("client-ed25519")],
                    dtls13::crypto::PrivateKeyDer::Pkcs8(&key),
                    &*provider(),
                )
                .unwrap(),
            ));
        }
        let mut p = Pair::new12(config, cfg);
        let mut forgeries = forgeries;
        // six points: before every exchange of the handshake and after it
        for step in 0..30 {
            let point = step.min(5);
            let mut i = 0;
            while i < forgeries.len() {
                if forgeries[i].0 == point {
                    let (_, d) = forgeries.remove(i);
                    if p.conn.is_some() {
                        p.deliver(d);
                    }
                } else {
                    i += 1;
                }
            }
            prop_assert!(p.failed().is_none(), "{:?}", p.events);
            for d in p.client_output() {
                p.deliver(d);
            }
            for mut d in p.server_output() {
                p.client.handle_datagram(p.now, &mut d);
            }
            if p.complete() && p.client.is_done() && forgeries.is_empty() {
                break;
            }
            p.advance(Duration::from_millis(600));
            if let Some(c) = &p.conn {
                prop_assert!(c.memory_usage() < 96 * 1024);
            }
        }
        prop_assert!(p.failed().is_none(), "{:?}", p.events);
        prop_assert!(p.complete(), "{:?} {:?}", p.events, p.client.state);
        prop_assert!(p.client.is_done());
    }
}
