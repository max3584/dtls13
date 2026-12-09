//! Complete handshakes in memory: every cipher suite with every group and
//! every server key type, with and without a HelloRetryRequest that asks
//! for a key share, SNI, ALPN, record_size_limit, exporters, application
//! data and close_notify (docs/DESIGN.md §9.1, "Happy paths").

mod common;

use std::sync::Arc;

use common::*;
use dtls13_codec::{CipherSuite, DtlsVersion, NamedGroup, SignatureScheme};
use dtls13_handshake::{Event, ServerConfig};

const SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS_AES_128_GCM_SHA256,
    CipherSuite::TLS_AES_256_GCM_SHA384,
    CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
];
const GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
];
const KEYS: [(&str, SignatureScheme); 3] = [
    ("server-p256", SignatureScheme::ECDSA_SECP256R1_SHA256),
    ("server-p384", SignatureScheme::ECDSA_SECP384R1_SHA384),
    ("server-ed25519", SignatureScheme::ED25519),
];

#[test]
fn every_suite_group_and_key() {
    for suite in SUITES {
        for group in GROUPS {
            for (key, scheme) in KEYS {
                let config = Arc::new(server_builder(key).build().unwrap());
                let mut client = ClientConfig::new();
                client.suites = vec![suite];
                client.groups = vec![group];
                client.key_shares = vec![group];
                let mut p = connected(config, client);
                let n = p.conn().negotiated();
                assert_eq!(n.version, DtlsVersion::Dtls13);
                assert_eq!(n.cipher_suite, suite);
                assert_eq!(n.group, group);
                assert_eq!(n.signature_scheme, scheme);
                assert_eq!(p.client.server_scheme, Some(scheme));
                // the cookie HelloRetryRequest only
                assert_eq!(p.client.hello_retry_requests, 1);
                echo(&mut p, b"ping");
            }
        }
    }
}

/// Sends `data` both ways and checks it arrives.
fn echo(p: &mut Pair, data: &[u8]) {
    let mut out = vec![0u8; 2048];
    let n = p.client.send(data, &mut out).unwrap();
    out.truncate(n);
    p.deliver(out);
    assert_eq!(p.server_received.last().map(Vec::as_slice), Some(data));
    let mut out = vec![0u8; 2048];
    let now = p.now;
    let n = p.conn().send(now, data, &mut out).unwrap();
    p.client.handle_datagram(now, &mut out[..n]);
    assert_eq!(p.client.received.last().map(Vec::as_slice), Some(data));
}

#[test]
fn server_preference_wins() {
    // RFC 8446 §4.1.1: the server picks; docs/DESIGN.md §7.4: by its own
    // preference, not the client's order
    let mut client = ClientConfig::new();
    client.suites = vec![
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        CipherSuite::TLS_AES_128_GCM_SHA256,
    ];
    client.groups = vec![NamedGroup::SECP384R1, NamedGroup::X25519];
    client.key_shares = vec![NamedGroup::SECP384R1, NamedGroup::X25519];
    let mut p = connected(server_config(), client);
    let n = p.conn().negotiated();
    assert_eq!(n.cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
    assert_eq!(n.group, NamedGroup::X25519);
}

#[test]
fn hello_retry_request_asks_for_the_preferred_group() {
    // docs/DESIGN.md §7.3: the cookie round trip asks for the server's
    // preferred group when the client sent no share for it
    let mut client = ClientConfig::new();
    client.groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    client.key_shares = vec![NamedGroup::SECP256R1];
    let mut p = connected(server_config(), client);
    assert_eq!(p.conn().negotiated().group, NamedGroup::X25519);
    assert_eq!(p.client.hello_retry_requests, 1);
}

#[test]
fn hello_retry_request_with_only_a_cookie_keeps_the_share() {
    let mut client = ClientConfig::new();
    client.groups = vec![NamedGroup::SECP384R1];
    client.key_shares = vec![NamedGroup::SECP384R1];
    let mut p = connected(server_config(), client);
    assert_eq!(p.conn().negotiated().group, NamedGroup::SECP384R1);
}

#[test]
fn server_name_is_acknowledged_and_reported() {
    // RFC 6066 §3: the server that used the name sends an empty
    // server_name extension (in EncryptedExtensions for TLS 1.3)
    let mut p = connected(server_config(), ClientConfig::new());
    assert_eq!(p.conn().server_name(), Some("server.test"));
    assert!(p.client.server_name_acked);

    let mut client = ClientConfig::new();
    client.server_name = None;
    let mut p = connected(server_config(), client);
    assert_eq!(p.conn().server_name(), None);
    assert!(!p.client.server_name_acked);
}

#[test]
fn alpn_takes_the_servers_first_common_protocol() {
    // RFC 7301 §3.2: the server selects one of the client's protocols
    let config = Arc::new(
        server_builder("server-p256")
            .with_alpn_protocols(vec![b"h3".to_vec(), b"coap".to_vec()])
            .build()
            .unwrap(),
    );
    let mut client = ClientConfig::new();
    client.alpn = vec![b"coap".to_vec(), b"h3".to_vec()];
    let mut p = connected(config.clone(), client);
    assert_eq!(p.conn().alpn(), Some(&b"h3"[..]));
    assert_eq!(p.client.alpn.as_deref(), Some(&b"h3"[..]));

    // a client without ALPN gets none
    let mut p = connected(config, ClientConfig::new());
    assert_eq!(p.conn().alpn(), None);

    // a server without ALPN ignores the client's
    let mut client = ClientConfig::new();
    client.alpn = vec![b"coap".to_vec()];
    let mut p = connected(server_config(), client);
    assert_eq!(p.conn().alpn(), None);
    assert_eq!(p.client.alpn, None);
}

#[test]
fn record_size_limit_is_answered_and_honoured() {
    // RFC 8449 §4: an endpoint that receives the extension sends its own,
    // and never sends records longer than the peer's limit
    let config = Arc::new(
        server_builder("server-p256")
            .with_record_size_limit(1000)
            .build()
            .unwrap(),
    );
    let mut client = ClientConfig::new();
    client.record_size_limit = Some(256);
    let mut p = connected(config, client);
    assert_eq!(p.client.peer_record_size_limit, Some(1000));
    let mut out = vec![0u8; 2048];
    let now = p.now;
    // 256 includes the content type byte: 255 bytes of data fit, 256 do not
    assert!(p.conn().send(now, &[1; 255], &mut out).is_ok());
    assert!(matches!(
        p.conn().send(now, &[1; 256], &mut out),
        Err(dtls13_handshake::Error::PayloadTooLarge { max: 255 })
    ));
    // without the extension, no limit is announced
    let p = connected(server_config(), ClientConfig::new());
    assert_eq!(p.client.peer_record_size_limit, None);
}

#[test]
fn exporters_agree() {
    // RFC 8446 §7.5, the same value on both sides
    let mut p = connected(server_config(), ClientConfig::new());
    let mut server = [0u8; 32];
    p.conn()
        .export_keying_material(&mut server, b"EXTRACTOR-dtls_srtp", None)
        .unwrap();
    let mut client = [0u8; 32];
    p.client
        .exporter
        .as_ref()
        .unwrap()
        .export(b"EXTRACTOR-dtls_srtp", &[], &mut client)
        .unwrap();
    assert_eq!(server, client);
    // no context and an empty context are the same
    let mut empty = [0u8; 32];
    p.conn()
        .export_keying_material(&mut empty, b"EXTRACTOR-dtls_srtp", Some(&[]))
        .unwrap();
    assert_eq!(server, empty);
}

#[test]
fn application_data_both_ways() {
    let mut p = connected(server_config(), ClientConfig::new());
    for i in 0..50u8 {
        echo(&mut p, &vec![i; usize::from(i) * 10]);
    }
    let s = p.conn().stats();
    assert!(s.records_received >= 50);
    assert_eq!(s.records_discarded, 0);
}

#[test]
fn several_records_in_one_datagram() {
    // RFC 9147 §4.3: "Multiple DTLS records MAY be placed in a single
    // datagram"; each comes out in order
    let mut p = connected(server_config(), ClientConfig::new());
    let mut datagram = Vec::new();
    for word in [&b"one"[..], b"two", b"three"] {
        let mut out = vec![0u8; 256];
        let n = p.client.send(word, &mut out).unwrap();
        datagram.extend_from_slice(&out[..n]);
    }
    let now = p.now;
    let got: Vec<Vec<u8>> = p
        .conn()
        .handle_datagram(now, &mut datagram)
        .map(<[u8]>::to_vec)
        .collect();
    assert_eq!(
        got,
        vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
}

#[test]
fn close_notify_from_the_client() {
    let mut p = connected(server_config(), ClientConfig::new());
    p.client.close();
    p.run();
    assert!(p.events.contains(&Event::PeerClosed));
    assert!(p.conn().is_closed());
    // the server answered with its own close_notify (RFC 8446 §6.1)
    assert_eq!(p.client.state, ClientState::Closed);
    let mut out = [0u8; 64];
    let now = p.now;
    assert!(matches!(
        p.conn().send(now, b"x", &mut out),
        Err(dtls13_handshake::Error::Closed)
    ));
}

#[test]
fn close_notify_from_the_server() {
    let mut p = connected(server_config(), ClientConfig::new());
    let now = p.now;
    p.conn().close(now);
    assert!(p.conn().is_closed());
    let out = p.server_output();
    assert_eq!(out.len(), 1);
    for mut d in out {
        p.client.handle_datagram(now, &mut d);
    }
    assert_eq!(p.client.state, ClientState::Closed);
    assert!(p.server_output().is_empty());
}

#[test]
fn the_handshake_completes_in_two_round_trips_and_two_datagrams_of_flight() {
    // ClientHello1 -> HRR, ClientHello2 -> flight (ServerHello and four
    // protected messages packed in records of up to 1200-byte datagrams),
    // client Finished -> ACK
    let mut p = Pair::new(server_config(), ClientConfig::new());
    let c1 = p.client_output();
    assert_eq!(c1.len(), 1);
    p.deliver(c1[0].clone());
    let hrr = p.server_output();
    assert_eq!(hrr.len(), 1);
    assert!(
        hrr[0].len() < c1[0].len(),
        "HRR {} >= CH {}",
        hrr[0].len(),
        c1[0].len()
    );
    for mut d in hrr {
        p.client.handle_datagram(p.now, &mut d);
    }
    for d in p.client_output() {
        p.deliver(d);
    }
    let flight = p.server_output();
    assert!(flight.len() <= 2, "{} datagrams", flight.len());
    assert!(flight.iter().all(|d| d.len() <= 1200));
    for mut d in flight {
        p.client.handle_datagram(p.now, &mut d);
    }
    let fin = p.client_output();
    assert_eq!(fin.len(), 1);
    for d in fin {
        p.deliver(d);
    }
    assert!(p.complete());
    let ack = p.server_output();
    assert_eq!(ack.len(), 1);
    for mut d in ack {
        p.client.handle_datagram(p.now, &mut d);
    }
    assert!(p.client.is_done());
    assert_eq!(p.conn().stats().acks_sent, 1);
}

#[test]
fn small_mtu_fragments_the_flight() {
    // RFC 9147 §5.5: messages larger than a datagram are fragmented
    let config = Arc::new(server_builder("server-p384").with_mtu(256).build().unwrap());
    let mut p = Pair::new(config, ClientConfig::new());
    p.run();
    assert!(p.complete());
    assert!(p.client.is_done());
    let s = p.conn().stats();
    assert!(s.datagrams_sent >= 5, "{s:?}");
}

#[test]
fn every_suite_with_a_hello_retry_for_the_group() {
    for suite in SUITES {
        let mut client = ClientConfig::new();
        client.suites = vec![suite];
        client.groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
        client.key_shares = vec![NamedGroup::SECP256R1];
        let mut p = connected(server_config(), client);
        assert_eq!(p.conn().negotiated().cipher_suite, suite);
        assert_eq!(p.conn().negotiated().group, NamedGroup::X25519);
    }
}

#[test]
fn a_configuration_needs_a_certificate_and_known_parameters() {
    use dtls13_handshake::Error;
    let p = provider();
    assert!(matches!(
        ServerConfig::builder_with_provider(p.clone()).build(),
        Err(Error::Config(_))
    ));
    let b = || {
        ServerConfig::builder_with_provider(p.clone()).with_single_cert(server_key("server-p256"))
    };
    assert!(b().build().is_ok());
    assert!(matches!(
        b().with_cipher_suites(&[]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_cipher_suites(&[CipherSuite(0x1305)]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_groups(&[NamedGroup(0x0101)]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(b().with_mtu(100).build(), Err(Error::Config(_))));
    assert!(matches!(
        b().with_record_size_limit(63).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_alpn_protocols(vec![vec![]]).build(),
        Err(Error::Config(_))
    ));
    assert!(matches!(
        b().with_handshake_timeout(std::time::Duration::ZERO)
            .build(),
        Err(Error::Config(_))
    ));
    let c = b().build().unwrap();
    assert_eq!(
        c.cipher_suites().collect::<Vec<_>>(),
        dtls13_handshake::DEFAULT_CIPHER_SUITES.to_vec()
    );
    assert_eq!(
        c.groups().collect::<Vec<_>>(),
        dtls13_handshake::DEFAULT_GROUPS.to_vec()
    );
}
