//! The stateless acceptor (RFC 9147 §5.1; docs/DESIGN.md §4.1, §5.1,
//! §5.2): the HelloRetryRequest it sends, the cookie it checks, the alerts
//! it may and may not send before the address is validated, and the
//! checks on ClientHello2. Each test quotes the rule it checks.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use dtls13::codec::{
    AlertDescription, CipherSuite, ContentType, Decode, DtlsVersion, Extension, ExtensionType,
    HELLO_RETRY_REQUEST_RANDOM, HandshakeType, NamedGroup, ProtocolVersion, ServerHello,
};
use dtls13::server::{Accept, Acceptor, ChooseConfig, CookiePolicy, DropReason, ServerConfig};

fn accept(a: &mut Acceptor, peer: &dtls13::cookie::ClientAddress, d: &[u8]) -> (Accept, Vec<u8>) {
    let mut out = vec![0u8; 4096];
    let r = a.accept(std::time::Instant::now(), peer, d, &mut out);
    if let Accept::Reply(n) = r {
        out.truncate(n);
    }
    (r, out)
}

/// The HelloRetryRequest of a reply: record sequence number, message_seq,
/// and the decoded body bytes.
fn hrr(reply: &[u8]) -> (u64, u16, Vec<u8>) {
    let (seq, mseq, t, body) = plain_handshake(reply).expect("a handshake record");
    assert_eq!(t, HandshakeType::SERVER_HELLO);
    (seq, mseq, body)
}

/// ClientHello1, the HelloRetryRequest for it, and ClientHello2.
fn retry(a: &mut Acceptor, config: ClientConfig) -> (TestClient, Vec<u8>, Vec<u8>) {
    let (mut c, ch1) = client_hello1(config);
    let (r, reply) = accept(a, &client_address(), &ch1);
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    let now = std::time::Instant::now();
    c.handle_datagram(now, &mut reply.clone());
    let mut out = vec![0u8; 4096];
    let n = c.poll_transmit(now, &mut out).expect("ClientHello2");
    out.truncate(n);
    (c, reply, out)
}

#[test]
fn a_client_hello_without_cookie_gets_a_hello_retry_request() {
    // RFC 9147 §5.1: "the server MAY respond with a HelloRetryRequest
    // message ... The HelloRetryRequest message contains a stateless
    // cookie"
    let mut a = acceptor(server_config());
    let (_, ch1) = client_hello1(ClientConfig::new());
    let (r, reply) = accept(&mut a, &client_address(), &ch1);
    assert!(matches!(r, Accept::Reply(_)));
    let (record_seq, message_seq, body) = hrr(&reply);
    // RFC 9147 §5.2: "The first message each side transmits in each
    // association always has message_seq = 0"
    assert_eq!(message_seq, 0);
    // the record number mirrors the ClientHello's (RFC 6347 §4.2.1 style)
    assert_eq!(record_seq, plain_handshake(&ch1).unwrap().0);
    let sh = ServerHello::decode_exact(&body).unwrap();
    // RFC 8446 §4.1.3, §4.1.4: the special random
    assert_eq!(sh.random, HELLO_RETRY_REQUEST_RANDOM);
    // RFC 9147 §5.4: "the legacy_version field is set to 0xfefd"
    assert_eq!(sh.legacy_version, ProtocolVersion::DTLS1_2);
    // RFC 9147 §5: "DTLS servers MUST NOT echo the "legacy_session_id"
    // value from the client"
    assert!(sh.legacy_session_id_echo.is_empty());
    assert_eq!(sh.cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
    let ext: Vec<ExtensionType> = sh.extensions().iter().map(|e| e.ext_type()).collect();
    // the client sent an X25519 share, the server's first choice: the
    // HelloRetryRequest carries no key_share (RFC 8446 §4.1.4: it must not
    // ask for a group the client already sent a share for)
    assert_eq!(
        ext,
        vec![ExtensionType::SUPPORTED_VERSIONS, ExtensionType::COOKIE]
    );
    assert_eq!(
        sh.extensions().get(ExtensionType::SUPPORTED_VERSIONS),
        Some(Extension::SelectedVersion(ProtocolVersion::DTLS1_3))
    );
}

#[test]
fn the_hello_retry_request_asks_for_a_missing_preferred_share() {
    // docs/DESIGN.md §7.3, RFC 8446 §4.2.8
    let mut a = acceptor(server_config());
    let mut cfg = ClientConfig::new();
    cfg.key_shares = vec![NamedGroup::SECP256R1];
    let (_, ch1) = client_hello1(cfg);
    let (_, reply) = accept(&mut a, &client_address(), &ch1);
    let sh_body = hrr(&reply).2;
    let sh = ServerHello::decode_exact(&sh_body).unwrap();
    assert_eq!(
        sh.extensions().get(ExtensionType::KEY_SHARE),
        Some(Extension::KeyShareHelloRetryRequest(NamedGroup::X25519))
    );
}

#[test]
fn replies_before_validation_are_smaller_than_the_hello() {
    // RFC 9147 §5.1: at most three times what the client sent before its
    // address is verified; docs/DESIGN.md §5.2: the HelloRetryRequest and
    // the illegal_parameter alert are smaller than a realistic ClientHello
    let mut a = acceptor(server_config());
    for shares in [vec![NamedGroup::X25519], vec![NamedGroup::SECP256R1]] {
        let mut cfg = ClientConfig::new();
        cfg.key_shares = shares;
        let (_, ch1) = client_hello1(cfg);
        let (r, reply) = accept(&mut a, &client_address(), &ch1);
        assert!(matches!(r, Accept::Reply(_)));
        assert!(reply.len() < ch1.len(), "{} >= {}", reply.len(), ch1.len());
    }
    // a hello without a share gets a HelloRetryRequest that asks for one,
    // which may be a little larger; a minimal hello (one suite, one group,
    // no share, one scheme, no server name) still stays within three times
    let mut cfg = ClientConfig::new();
    cfg.key_shares = vec![];
    let (_, ch1) = client_hello1(cfg);
    let (r, reply) = accept(&mut a, &client_address(), &ch1);
    assert!(matches!(r, Accept::Reply(_)));
    assert!(reply.len() <= 3 * ch1.len());
    let mut cfg = ClientConfig::new();
    cfg.suites = vec![CipherSuite::TLS_AES_128_GCM_SHA256];
    cfg.groups = vec![NamedGroup::X25519];
    cfg.key_shares = vec![];
    cfg.schemes = vec![dtls13::codec::SignatureScheme::ECDSA_SECP256R1_SHA256];
    cfg.server_name = None;
    let (_, ch1) = client_hello1(cfg);
    let (r, reply) = accept(&mut a, &client_address(), &ch1);
    assert!(matches!(r, Accept::Reply(_)));
    assert!(reply.len() <= 3 * ch1.len());
    // the alert for a bad cookie
    let mut cfg = ClientConfig::new();
    cfg.misbehave.replace_cookie = Some(vec![0; 60]);
    let (_, _, ch2) = retry(&mut a, cfg);
    let (_, reply) = accept(&mut a, &client_address(), &ch2);
    assert!(reply.len() < ch2.len());
}

#[test]
fn a_valid_client_hello2_makes_exactly_one_connection() {
    let mut a = acceptor(server_config());
    let (c, _, ch2) = retry(&mut a, ClientConfig::new());
    let (r, _) = accept(&mut a, &client_address(), &ch2);
    let Accept::New { conn, hello } = r else {
        panic!("{r:?}")
    };
    assert!(hello.address_validated);
    assert_eq!(hello.server_name.as_deref(), Some("server.test"));
    assert!(conn.is_handshaking());
    assert_eq!(conn.client_random(), c.random());
}

#[test]
fn a_cookie_from_another_address_is_refused_with_illegal_parameter() {
    // RFC 9147 §5.1: "If a server receives a ClientHello with an invalid
    // cookie, it MUST terminate the handshake with an "illegal_parameter"
    // alert"; docs/DESIGN.md §11 Q10: the cookie is bound to IP and port
    let mut a = acceptor(server_config());
    let (_, _, ch2) = retry(&mut a, ClientConfig::new());
    for other in [
        addr(2),
        "192.0.2.11:40002"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
    ] {
        let (r, reply) = accept(&mut a, &other, &ch2);
        assert!(matches!(r, Accept::Reply(_)), "{r:?}");
        assert_eq!(
            plain_alert(&reply),
            Some(AlertDescription::ILLEGAL_PARAMETER)
        );
    }
    // the alert reuses the ClientHello2 record number and is unprotected
    let (_, reply) = accept(&mut a, &addr(2), &ch2);
    let recs = plain_records(&reply);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].1, 0);
    assert_eq!(recs[0].2, plain_handshake(&ch2).unwrap().0);
}

#[test]
fn a_changed_or_forged_cookie_is_refused() {
    let mut a = acceptor(server_config());
    let (_, _, ch2) = retry(&mut a, ClientConfig::new());
    // flip each byte of the cookie inside ClientHello2
    let (_, _, _, body) = plain_handshake(&ch2).unwrap();
    let ch = dtls13::codec::ClientHello::decode_exact(&body).unwrap();
    let Some(Extension::Cookie(cookie)) = ch.extensions().get(ExtensionType::COOKIE) else {
        panic!("no cookie")
    };
    let at = ch2.windows(cookie.len()).position(|w| w == cookie).unwrap();
    for i in 0..cookie.len() {
        let mut d = ch2.clone();
        d[at + i] ^= 0x01;
        let (r, reply) = accept(&mut a, &client_address(), &d);
        assert!(matches!(r, Accept::Reply(_)), "byte {i}: {r:?}");
        assert_eq!(
            plain_alert(&reply),
            Some(AlertDescription::ILLEGAL_PARAMETER),
            "byte {i}"
        );
    }
    // a cookie of another server (other keys)
    let mut other = Acceptor::with_config(
        server_config(),
        CookiePolicy::Always(
            dtls13::cookie::CookieKeys::new(provider(), Default::default()).unwrap(),
        ),
    )
    .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let (r, reply) = accept(&mut other, &client_address(), &ch2);
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(
        plain_alert(&reply),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
}

#[test]
fn an_expired_cookie_is_refused() {
    // `dtls13::cookie`: 30 s lifetime by default
    let mut a = acceptor(server_config());
    let (_, _, ch2) = retry(&mut a, ClientConfig::new());
    let mut later = acceptor(server_config())
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX + Duration::from_secs(31))));
    let (r, reply) = accept(&mut later, &client_address(), &ch2);
    assert!(matches!(r, Accept::Reply(_)));
    assert_eq!(
        plain_alert(&reply),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
    let mut soon = acceptor(server_config())
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX + Duration::from_secs(29))));
    let (r, _) = accept(&mut soon, &client_address(), &ch2);
    assert!(matches!(r, Accept::New { .. }));
}

#[test]
fn rotated_cookie_keys_still_accept_the_previous_key() {
    let mut a = acceptor(server_config());
    let (_, _, ch2) = retry(&mut a, ClientConfig::new());
    a.cookie_keys_mut().rotate().unwrap();
    let (r, _) = accept(&mut a, &client_address(), &ch2);
    assert!(matches!(r, Accept::New { .. }));
    a.cookie_keys_mut().rotate().unwrap();
    let (_, reply) = accept(&mut a, &client_address(), &ch2);
    assert_eq!(
        plain_alert(&reply),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
}

#[test]
fn what_is_not_a_client_hello_is_dropped_silently() {
    // docs/DESIGN.md §5.7: no alert for anything received before address
    // validation (but a bad cookie)
    let mut a = acceptor(server_config());
    let (_, ch1) = client_hello1(ClientConfig::new());
    let cases: Vec<(Vec<u8>, DropReason)> = vec![
        (vec![], DropReason::NotClientHello),
        (vec![0x16], DropReason::NotClientHello),
        (b"GET / HTTP/1.1\r\n".to_vec(), DropReason::NotClientHello),
        // a unified header (a protected record)
        (
            vec![0x2e, 0x00, 0x01, 0x00, 0x20, 0, 0, 0],
            DropReason::NotClientHello,
        ),
        // an alert record
        (
            client::plaintext_handshake(HandshakeType::FINISHED, 0, 0, &[0; 32]),
            DropReason::NotClientHello,
        ),
        // a ClientHello in epoch 1
        (
            {
                let mut d = ch1.clone();
                d[4] = 1;
                d
            },
            DropReason::NotClientHello,
        ),
        // a fragment of a ClientHello longer than the pool takes (a
        // fragment of a shorter one waits in the pool: tests/pool.rs)
        (
            {
                let (seq, mseq, t, body) = plain_handshake(&ch1).unwrap();
                let frag = dtls13::codec::HandshakeFragment {
                    msg_type: t,
                    length: 9000,
                    message_seq: mseq,
                    fragment_offset: 0,
                    fragment: &body[..100],
                };
                let f = dtls13::codec::Encode::encode_to_vec(&frag).unwrap();
                let mut out = vec![0u8; f.len() + 13];
                let n = client::plaintext(ContentType::HANDSHAKE, seq, &f, &mut out);
                out.truncate(n);
                out
            },
            DropReason::Fragmented,
        ),
        // a ClientHello body that does not decode
        (
            client::plaintext_handshake(HandshakeType::CLIENT_HELLO, 0, 0, &[0xfe, 0xfd, 1, 2, 3]),
            DropReason::Malformed,
        ),
    ];
    for (d, reason) in cases {
        let (r, _) = accept(&mut a, &client_address(), &d);
        assert!(
            matches!(r, Accept::Drop(x) if x == reason),
            "{d:02x?}: {r:?}"
        );
    }
}

#[test]
fn a_dtls12_only_hello_without_dtls12_configured_is_dropped() {
    // a DTLS 1.3-only server has nothing for a DTLS 1.2-only hello, and
    // before validation it sends no alert (docs/DESIGN.md §5.7)
    let config = Arc::new(
        server_builder("server-p256")
            .with_versions(&[DtlsVersion::Dtls13])
            .build()
            .unwrap(),
    );
    let mut a = acceptor(config);
    let mut cfg = ClientConfig::new();
    cfg.misbehave.no_supported_versions = true;
    let (_, ch1) = client_hello1(cfg);
    let (r, _) = accept(&mut a, &client_address(), &ch1);
    assert!(matches!(r, Accept::Drop(DropReason::UnsupportedVersion)));
    // the recorded OpenSSL 3.5.7 DTLS 1.2 hello
    let d = std::fs::read(format!(
        "{}/tests/codec/vectors/openssl-3.5.7_dtls12_clienthello1.bin",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let (r, _) = accept(&mut a, &client_address(), &d);
    assert!(
        matches!(r, Accept::Drop(DropReason::UnsupportedVersion)),
        "{r:?}"
    );
    // with DTLS 1.2 (the default) it gets a HelloVerifyRequest; without
    // the `dtls12` feature it is dropped
    let mut a = acceptor(server_config());
    let (r, out) = accept(&mut a, &client_address(), &d);
    if cfg!(feature = "dtls12") {
        assert!(matches!(r, Accept::Reply(_)), "{r:?}");
        let (_, _, t, _) = plain_handshake(&out).expect("a handshake record");
        assert_eq!(t, HandshakeType::HELLO_VERIFY_REQUEST);
    } else {
        assert!(
            matches!(r, Accept::Drop(DropReason::UnsupportedVersion)),
            "{r:?}"
        );
    }
}

#[test]
fn no_common_suite_is_dropped_before_validation() {
    // docs/DESIGN.md §5.7: no alert before address validation; without a
    // common suite there is no HelloRetryRequest to send
    let config = Arc::new(
        server_builder("server-p256")
            .with_cipher_suites(&[CipherSuite::TLS_AES_256_GCM_SHA384])
            .build()
            .unwrap(),
    );
    let mut a = acceptor(config);
    let mut cfg = ClientConfig::new();
    cfg.suites = vec![CipherSuite::TLS_AES_128_GCM_SHA256];
    let (_, ch1) = client_hello1(cfg);
    let (r, _) = accept(&mut a, &client_address(), &ch1);
    assert!(matches!(r, Accept::Drop(DropReason::NoCommonParameters)));
}

#[derive(Debug)]
struct ByName(Arc<ServerConfig>);
impl ChooseConfig for ByName {
    fn choose(&self, hello: &dtls13::cert::ClientHelloInfo<'_>) -> Option<Arc<ServerConfig>> {
        (hello.server_name == Some("server.test")).then(|| self.0.clone())
    }
}

#[test]
fn the_chooser_routes_and_refuses_by_server_name() {
    let mut a = Acceptor::new(
        Arc::new(ByName(server_config())),
        CookiePolicy::Always(cookie_keys()),
    )
    .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let (_, ch1) = client_hello1(ClientConfig::new());
    assert!(matches!(
        accept(&mut a, &client_address(), &ch1).0,
        Accept::Reply(_)
    ));
    let mut cfg = ClientConfig::new();
    cfg.server_name = Some("other.test".into());
    let (_, ch1) = client_hello1(cfg);
    assert!(matches!(
        accept(&mut a, &client_address(), &ch1).0,
        Accept::Drop(DropReason::NoConfig)
    ));
}

/// ClientHello2 with `misbehave`, and the alert the acceptor answers with.
fn ch2_alert(misbehave: Misbehave) -> Option<AlertDescription> {
    ch2_alert_with(server_config(), |c| c.misbehave = misbehave)
}

fn ch2_alert_with(
    config: Arc<ServerConfig>,
    f: impl FnOnce(&mut ClientConfig),
) -> Option<AlertDescription> {
    let mut a = acceptor(config);
    let mut cfg = ClientConfig::new();
    f(&mut cfg);
    let (_, _, ch2) = retry(&mut a, cfg);
    let (r, reply) = accept(&mut a, &client_address(), &ch2);
    match r {
        Accept::Reply(_) => plain_alert(&reply),
        other => panic!("{other:?}"),
    }
}

#[test]
fn client_hello2_must_repeat_client_hello1() {
    // RFC 8446 §4.1.2: "the client MUST send the same ClientHello without
    // modification, except as follows"; the cookie binds a digest of the
    // rest (docs/DESIGN.md §3.12, "As implemented (M8)")
    assert_eq!(
        ch2_alert(Misbehave {
            change_random_in_ch2: true,
            ..Misbehave::default()
        }),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
    // dropping a suite changes cipher_suites
    assert_eq!(
        ch2_alert(Misbehave {
            drop_suite_in_ch2: Some(CipherSuite::TLS_CHACHA20_POLY1305_SHA256),
            ..Misbehave::default()
        }),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
}

#[test]
fn client_hello2_must_send_the_requested_share() {
    // RFC 8446 §4.1.2: "If a "key_share" extension was supplied in the
    // HelloRetryRequest, replacing the list of shares with a list
    // containing a single KeyShareEntry from the indicated group"
    let alert = ch2_alert_with(server_config(), |c| {
        c.groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
        c.key_shares = vec![NamedGroup::SECP256R1];
        c.misbehave.ignore_hrr_group = true;
    });
    assert_eq!(alert, Some(AlertDescription::ILLEGAL_PARAMETER));
}

#[test]
fn rules_on_client_hello2_get_their_alerts() {
    let illegal = Some(AlertDescription::ILLEGAL_PARAMETER);
    let missing = Some(AlertDescription::MISSING_EXTENSION);
    // RFC 9147 §5.3: "If a DTLS 1.3 ClientHello is received with any other
    // value in this field, the server MUST abort the handshake with an
    // "illegal_parameter" alert."
    assert_eq!(
        ch2_alert(Misbehave {
            legacy_cookie: Some(vec![1, 2, 3]),
            ..Default::default()
        }),
        illegal
    );
    // RFC 8446 §4.1.2: compression other than null
    assert_eq!(
        ch2_alert(Misbehave {
            compression: Some(vec![1, 0]),
            ..Default::default()
        }),
        illegal
    );
    // RFC 8446 §4.2.3: no signature_algorithms -> missing_extension
    assert_eq!(
        ch2_alert(Misbehave {
            no_signature_algorithms: true,
            ..Default::default()
        }),
        missing
    );
    // RFC 8446 §9.2: "If containing a "supported_groups" extension, it MUST
    // also contain a "key_share" extension, and vice versa."
    assert_eq!(
        ch2_alert(Misbehave {
            no_key_share: true,
            ..Default::default()
        }),
        missing
    );
    // RFC 8446 §4.2.11: pre_shared_key must be the last extension
    let psk_then_other = ch2_alert_with(server_config(), |c| {
        c.extra_extensions = vec![(41, vec![0, 0]), (0xfafa, vec![])];
    });
    assert_eq!(psk_then_other, illegal);
    // RFC 8446 §4.2.8: "Clients MUST NOT offer any KeyShareEntry values for
    // groups not listed in the client's "supported_groups" extension ...
    // Servers MAY check for violations of these rules and abort the
    // handshake with an "illegal_parameter" alert". (Two shares for one
    // group do not decode: `dtls13::codec` refuses them, so such a hello is
    // dropped as malformed.)
    assert_eq!(
        ch2_alert_with(server_config(), |c| {
            c.groups = vec![NamedGroup::X25519];
            c.key_shares = vec![NamedGroup::X25519, NamedGroup::SECP384R1];
        }),
        illegal
    );
    // RFC 6066 §3: a host name
    assert_eq!(
        ch2_alert_with(server_config(), |c| c.server_name = Some("bad name".into())),
        illegal
    );
    assert_eq!(
        ch2_alert_with(server_config(), |c| c.server_name =
            Some("trailing.".into())),
        illegal
    );
    // (RFC 8449 §4, a record_size_limit below 64, is refused by
    // `dtls13::codec`: such a hello does not decode and is dropped.)
    // RFC 8446 §7.4.2, §4.2.8.2: a point that is not on the curve
    assert_eq!(
        ch2_alert_with(server_config(), |c| {
            c.groups = vec![NamedGroup::SECP256R1];
            c.key_shares = vec![NamedGroup::SECP256R1];
            c.misbehave.bad_key_share = true;
        }),
        illegal
    );
}

#[test]
fn nothing_in_common_gets_its_alert_after_validation() {
    // no common signature scheme for the key: handshake_failure (RFC 8446
    // §4.4.2.2)
    let alert = ch2_alert_with(server_config(), |c| {
        c.schemes = vec![dtls13::codec::SignatureScheme::ED25519];
    });
    assert_eq!(alert, Some(AlertDescription::HANDSHAKE_FAILURE));
    // no common group: the HelloRetryRequest carried the cookie only
    let config = Arc::new(
        server_builder("server-p256")
            .with_groups(&[NamedGroup::X25519])
            .build()
            .unwrap(),
    );
    let alert = ch2_alert_with(config, |c| {
        c.groups = vec![NamedGroup::SECP256R1];
        c.key_shares = vec![NamedGroup::SECP256R1];
    });
    assert_eq!(alert, Some(AlertDescription::HANDSHAKE_FAILURE));
    // RFC 7301 §3.2: "no_application_protocol"
    let config = Arc::new(
        server_builder("server-p256")
            .with_alpn_protocols(vec![b"h3".to_vec()])
            .build()
            .unwrap(),
    );
    let alert = ch2_alert_with(config, |c| c.alpn = vec![b"coap".to_vec()]);
    assert_eq!(alert, Some(AlertDescription::NO_APPLICATION_PROTOCOL));
}

#[test]
fn without_a_cookie_exchange_an_acceptable_share_gets_a_connection() {
    // RFC 9147 §5.1: "the server MAY be configured not to perform a cookie
    // exchange"
    let mut a = Acceptor::with_config(server_config(), CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let (_, ch1) = client_hello1(padded());
    let (r, _) = accept(&mut a, &client_address(), &ch1);
    let Accept::New { hello, .. } = r else {
        panic!("{r:?}")
    };
    assert!(!hello.address_validated);
    // without an acceptable share, a HelloRetryRequest (with a cookie)
    let mut cfg = ClientConfig::new();
    cfg.groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    cfg.key_shares = vec![];
    let (_, ch1) = client_hello1(cfg);
    let (r, reply) = accept(&mut a, &client_address(), &ch1);
    assert!(matches!(r, Accept::Reply(_)));
    let body = hrr(&reply).2;
    let sh = ServerHello::decode_exact(&body).unwrap();
    assert!(sh.extensions().get(ExtensionType::COOKIE).is_some());
}

/// A client whose ClientHello is padded (RFC 7685) to about 1600 bytes,
/// so that three times it holds the server's first flight twice.
fn padded() -> ClientConfig {
    padded_by(1400)
}

fn padded_by(n: usize) -> ClientConfig {
    let mut c = ClientConfig::new();
    c.extra_extensions = vec![(21, vec![0; n])];
    // one datagram: the acceptor drops fragmented ClientHellos (until M10)
    c.mtu = 9000;
    c
}

/// Under `CookiePolicy::WhenNeeded`: the ClientHello's length, and the
/// bytes of the server's first flight if it took the hello without a
/// cookie (None for a HelloRetryRequest).
fn when_needed(key: &str, client: ClientConfig) -> (usize, Option<usize>) {
    let config = Arc::new(server_builder(key).build().unwrap());
    let a = Acceptor::with_config(config, CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let mut p = Pair::with_acceptor(a, client);
    let ch1 = p.client_output();
    let ch_len: usize = ch1.iter().map(Vec::len).sum();
    for d in ch1 {
        p.deliver(d);
    }
    assert!(p.drops.is_empty(), "{:?}", p.drops);
    if !p.replies.is_empty() {
        assert!(p.conn.is_none());
        return (ch_len, None);
    }
    assert!(p.conn.is_some());
    let sent: usize = p.server_output().iter().map(Vec::len).sum();
    (ch_len, Some(sent))
}

#[test]
fn without_a_cookie_the_first_flight_respects_three_times() {
    // RFC 9147 §5.1: "A server SHOULD limit the amount of data it sends
    // toward a client address to three times the amount of data sent by
    // the client before it verifies that the client is able to receive
    // data at that address."
    let config = Arc::new(server_builder("server-p384").build().unwrap());
    let a = Acceptor::with_config(config, CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let mut p = Pair::with_acceptor(a, padded());
    let ch1 = p.client_output();
    let ch_len: usize = ch1.iter().map(Vec::len).sum();
    for d in ch1 {
        p.deliver(d);
    }
    assert!(p.replies.is_empty(), "no HelloRetryRequest");
    let flight = p.server_output();
    let sent: usize = flight.iter().map(Vec::len).sum();
    assert!(sent <= 3 * ch_len, "{sent} > 3 x {ch_len}");
    for mut d in flight {
        p.client.handle_datagram(p.now, &mut d);
    }
    // the whole flight went at once: the client finishes without sending
    // anything but its final flight
    assert_eq!(p.client.state, ClientState::WaitAck, "{:?}", p.events);
    p.run();
    assert!(p.complete(), "{:?} {:?}", p.events, p.client.state);
}

#[test]
fn without_a_cookie_a_flight_over_three_times_gets_the_cookie_exchange() {
    // Found with OpenSSL 4.1 (docs/DESIGN.md §3.12, "As implemented
    // (M9)"): a small ClientHello whose three times cannot hold the
    // server's flight used to get a connection that sent what the budget
    // allowed and then waited for the client, whose ACK of a partial
    // flight is optional (RFC 9147 §7.3) and which OpenSSL never sends.
    // Now such a hello gets a HelloRetryRequest with a cookie, as under
    // CookiePolicy::Always, and the handshake goes on validated.
    let config = Arc::new(server_builder("server-p384").build().unwrap());
    let a = Acceptor::with_config(config, CookiePolicy::WhenNeeded(cookie_keys()))
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let mut p = Pair::with_acceptor(a, ClientConfig::new());
    let ch1 = p.client_output();
    let ch_len: usize = ch1.iter().map(Vec::len).sum();
    assert!(ch_len < 400, "{ch_len}");
    for d in ch1 {
        p.deliver(d);
    }
    assert_eq!(p.replies.len(), 1);
    assert!(p.conn.is_none());
    let reply = p.replies[0].clone();
    let body = hrr(&reply).2;
    let sh = ServerHello::decode_exact(&body).unwrap();
    assert!(sh.is_hello_retry_request());
    assert!(sh.extensions().get(ExtensionType::COOKIE).is_some());
    // a client that never acknowledges a partial flight still completes:
    // the flight is sent whole, without a budget
    p.run();
    assert!(p.complete(), "{:?} {:?}", p.events, p.client.state);
    assert!(p.drops.is_empty());
}

#[test]
fn client_hello_helpers() {
    let (c, ch1) = client_hello1(ClientConfig::new());
    assert!(Acceptor::is_client_hello(&ch1));
    assert_eq!(Acceptor::client_hello_random(&ch1), Some(c.random()));
    assert!(!Acceptor::is_client_hello(&ch1[..12]));
    assert!(!Acceptor::is_client_hello(&[0x2e, 0, 0]));
}

#[test]
fn probe_when_needed_spoofed_hello_yields_unvalidated_new_for_existing_address() {
    // The reviewer's probe: under WhenNeeded an off-path attacker who
    // spoofs a live client's address and port with a fresh ClientHello (with
    // a key share) gets a connection whose address is not validated. RFC
    // 9147 §5.11: the server "MUST NOT destroy the existing association
    // until the client has demonstrated reachability". So `accept` marks it
    // (`may_replace_existing` is false), `accept_requiring_cookie` answers
    // with a HelloRetryRequest instead, and the router keeps the old one.
    let policy = || CookiePolicy::WhenNeeded(cookie_keys());
    let mut a = Acceptor::with_config(server_config(), policy())
        .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
    let mut p = Pair::with_acceptor(
        Acceptor::with_config(server_config(), policy())
            .with_time_provider(Arc::new(FixedTime(NOW_UNIX))),
        padded(),
    );
    p.run();
    assert!(p.complete());
    let live = p.conn().client_random();

    // (padded: a small hello would get a HelloRetryRequest anyway, its
    // three times being too small for the flight)
    let (_, spoofed) = client_hello1(padded());
    let (r, _) = accept(&mut a, &client_address(), &spoofed);
    let Accept::New { hello, .. } = r else {
        panic!("{r:?}")
    };
    assert!(!hello.address_validated);
    assert!(!hello.may_replace_existing());
    let (r, reply) = {
        let mut out = vec![0u8; 4096];
        let r = a.accept_requiring_cookie(
            std::time::Instant::now(),
            &client_address(),
            &spoofed,
            &mut out,
        );
        if let Accept::Reply(n) = r {
            out.truncate(n);
        }
        (r, out)
    };
    assert!(matches!(r, Accept::Reply(_)), "{r:?}");
    assert_eq!(
        plain_handshake(&reply).unwrap().2,
        HandshakeType::SERVER_HELLO
    );

    // the reference router keeps the live association
    p.deliver(spoofed);
    assert_eq!(p.conn().client_random(), live);
    assert!(!p.conn().is_closed());
    assert_eq!(
        p.replies.len(),
        1,
        "a HelloRetryRequest to the address, nothing replaced"
    );
}

#[test]
fn without_a_cookie_the_flight_fits_twice_in_three_times() {
    // Review of the M9 pull request: one transmission within three times
    // the hello is not enough. OpenSSL 4.1.1's client sends nothing after
    // a ServerHello (no partial ACK, no retransmitted ClientHello), so if
    // a datagram of the flight is lost, the resend must fit in the budget
    // too. Across hello sizes and key types: a hello taken without a
    // cookie leaves room for the flight twice, and a hello whose three
    // times holds the flight once but not twice gets a HelloRetryRequest.
    for key in ["server-p256", "server-p384", "server-ed25519"] {
        let (_, flight) = when_needed(key, padded_by(4000));
        let flight = flight.expect("a large hello is taken without a cookie");
        let mut accepted = 0;
        for pad in (0..3000).step_by(50) {
            let (ch, sent) = when_needed(key, padded_by(pad));
            match sent {
                Some(sent) => {
                    accepted += 1;
                    // the same flight, but for the ECDSA signature's length
                    assert!(sent.abs_diff(flight) <= 4, "{key} {pad}: {sent} {flight}");
                    assert!(2 * sent <= 3 * ch, "{key}: {sent} twice > 3 x {ch}");
                }
                // the bound is an upper bound computed before signing;
                // it may refuse a hello whose flight would just fit, but
                // not one with plenty of room (a quarter)
                None => assert!(
                    8 * flight > 9 * ch,
                    "{key}: {flight} would fit twice in 3 x {ch} with room to spare"
                ),
            }
        }
        assert!(accepted > 0, "{key}");
        // once but not twice: the reviewer's probe (a 482-byte hello)
        let pad = (0..3000)
            .step_by(10)
            .find(|p| {
                let ch = client_hello1(padded_by(*p)).1.len();
                flight <= 3 * ch && 2 * flight > 3 * ch
            })
            .unwrap();
        assert_eq!(when_needed(key, padded_by(pad)).1, None, "{key} {pad}");
    }
}

#[test]
fn without_a_cookie_the_bound_follows_the_record_size_limit() {
    // Review of the M9 pull request: a client's record_size_limit (RFC
    // 8449) cuts the flight into many small records, which the bound must
    // count, or the flight exceeds three times the hello and stalls even
    // without loss.
    for key in ["server-p256", "server-p384", "server-ed25519"] {
        for limit in [64u16, 128, 512] {
            let mut accepted = 0;
            for pad in (0..6000).step_by(200) {
                let mut c = padded_by(pad);
                c.record_size_limit = Some(limit);
                let (ch, sent) = when_needed(key, c);
                if let Some(sent) = sent {
                    accepted += 1;
                    assert!(2 * sent <= 3 * ch, "{key} {limit}: {sent} twice > 3 x {ch}");
                }
            }
            assert!(accepted > 0, "{key} {limit}");
        }
    }
}

#[test]
fn route_follows_the_rules_of_rfc9147_section_5_11() {
    use dtls13::server::Route;
    // no connection: everything to the acceptor
    let (_, ch1) = client_hello1(ClientConfig::new());
    assert_eq!(Acceptor::route(&ch1, None), Route::Accept);
    assert_eq!(Acceptor::route(&[0x2e, 0, 0], None), Route::Accept);

    let mut p = connected(server_config(), ClientConfig::new());
    let random = p.client.random();
    let conn = p.conn.as_deref().unwrap();
    // a protected record and anything that is not a ClientHello: to the
    // connection
    let mut out = vec![0u8; 2048];
    let n = p.client.send(b"data", &mut out).unwrap();
    assert_eq!(Acceptor::route(&out[..n], Some(conn)), Route::Connection);
    assert_eq!(Acceptor::route(&[], Some(conn)), Route::Connection);
    // the connection's own ClientHello, retransmitted: to the connection
    let mut cfg = ClientConfig::new();
    cfg.server_name = None;
    let (other, other_ch1) = client_hello1(cfg);
    assert_ne!(other.random(), random);
    let own = {
        // the same hello bytes with the connection's random
        let mut d = other_ch1.clone();
        let at = d.windows(32).position(|w| w == other.random()).unwrap();
        d[at..at + 32].copy_from_slice(&random);
        d
    };
    assert_eq!(Acceptor::client_hello_random(&own), Some(random));
    assert_eq!(Acceptor::route(&own, Some(conn)), Route::Connection);
    // another ClientHello: a new association, which must prove the address
    assert_eq!(
        Acceptor::route(&other_ch1, Some(conn)),
        Route::AcceptRequiringCookie
    );
}
