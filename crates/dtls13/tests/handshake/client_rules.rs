//! The client's rules, one test each, against a scripted server
//! (`common::server13`): what an unprotected message may do (nothing fatal:
//! refused, replaced, or ignored; docs/DESIGN.md §3.12, "As implemented
//! (M13)"), and what a protected one must not do (each with its alert, RFC
//! 8446 §4 and §6).

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::client::plaintext;
use common::real_client::*;
use common::server13::*;
use common::*;
use dtls13::client::ClientConfig;
use dtls13::codec::{
    AlertDescription, CertificateRequest, CipherSuite, ContentType, Decode, Encode, Extension,
    Extensions, HandshakeFragment, HandshakeType, KeyShareEntry, List, NamedGroup, ProtocolVersion,
    RecordNumber, ServerHello, SignatureScheme,
};
use dtls13::keys::{EPOCH_APPLICATION, EPOCH_HANDSHAKE};
use dtls13::server::Error;

fn config() -> Arc<ClientConfig> {
    Arc::new(
        real_builder()
            .with_mtu(4000)
            .with_groups(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .with_key_shares(&[NamedGroup::X25519])
            .with_handshake_timeout(Duration::from_secs(20))
            .build()
            .unwrap(),
    )
}

struct Run {
    client: RealClient,
    server: ScriptServer,
    now: Instant,
}

impl Run {
    fn new(script: Script) -> Self {
        Self::with_config(script, config())
    }

    fn with_config(script: Script, config: Arc<ClientConfig>) -> Self {
        let now = Instant::now();
        Self {
            client: RealClient::new(config, "localhost", now),
            server: ScriptServer::new(provider(), script),
            now,
        }
    }

    /// What the client sends now.
    fn client_out(&mut self) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        let mut out = vec![0u8; 8192];
        while let Some(n) = self.client.poll_transmit(self.now, &mut out) {
            v.push(out[..n].to_vec());
        }
        v
    }

    /// The client's latest ClientHello body.
    fn hello(&mut self) -> Vec<u8> {
        let out = self.client_out();
        client_hello_of(out.last().expect("no ClientHello"))
    }

    fn deliver(&mut self, datagrams: Vec<Vec<u8>>) {
        for mut d in datagrams {
            self.client.handle_datagram(self.now, &mut d);
        }
    }

    /// Answers the client's ClientHello with the script, edited.
    fn answer(&mut self, edit: Edit<'_>) {
        let ch = self.hello();
        let d = self.server.answer(&ch, edit);
        self.deliver(d);
    }

    /// The handshake as scripted, unedited, through a HelloRetryRequest if
    /// the script has one.
    fn handshake(&mut self) {
        let mut keep = |_: &mut Out| {};
        self.answer(&mut keep);
        if self.server.sent_hrr && !self.client.complete() {
            self.answer(&mut keep);
        }
        assert!(self.client.complete(), "{}", self.client.describe());
    }

    /// Runs the client's timers to its end.
    fn run_out(&mut self) -> Error {
        while !self.client.is_failed() {
            self.client_out();
            self.now = self.client.poll_timeout().expect("a timer");
            self.client.handle_timeout(self.now);
        }
        self.client.failure().unwrap().clone()
    }

    /// The alerts in what the client sends now, opened with the scripted
    /// server's keys (protected and unprotected).
    fn alerts_sent(&mut self) -> Vec<AlertDescription> {
        let out = self.client_out();
        let mut v = Vec::new();
        for d in out {
            for (ct, _, body) in self.server.open(&d) {
                if ct == ContentType::ALERT {
                    v.push(
                        dtls13::codec::Alert::decode_exact(&body)
                            .unwrap()
                            .description,
                    );
                }
            }
        }
        v
    }
}

fn script() -> Script {
    Script::new(full_key("server-p256"))
}

/// A ServerHello body with the given parts.
fn server_hello(
    version: ProtocolVersion,
    suite: CipherSuite,
    random: [u8; 32],
    ext: &[Extension<'_>],
) -> Vec<u8> {
    ServerHello {
        legacy_version: version,
        random,
        legacy_session_id_echo: &[],
        cipher_suite: suite,
        legacy_compression_method: 0,
        extensions: if ext.is_empty() {
            None
        } else {
            Some(Extensions::new(ext))
        },
    }
    .encode_to_vec()
    .unwrap()
}

/// A forged ServerHello for X25519 with a key share of its own.
fn forged_server_hello() -> Vec<u8> {
    let kx = provider()
        .kx_group(NamedGroup::X25519)
        .unwrap()
        .start()
        .unwrap();
    server_hello(
        ProtocolVersion::DTLS1_2,
        CipherSuite::TLS_AES_128_GCM_SHA256,
        [0x42; 32],
        &[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::KeyShareServer(KeyShareEntry {
                group: NamedGroup::X25519,
                key_exchange: kx.share(),
            }),
        ],
    )
}

fn plain_message(t: HandshakeType, seq: u16, record_seq: u64, body: &[u8]) -> Vec<u8> {
    let frag = HandshakeFragment::unfragmented(t, seq, body)
        .encode_to_vec()
        .unwrap();
    let mut out = vec![0u8; frag.len() + 32];
    let n = plaintext(ContentType::HANDSHAKE, record_seq, &frag, &mut out);
    out.truncate(n);
    out
}

// ------------------------------------------------------ unprotected input

/// A provisional message that breaks a rule is refused: no alert, the
/// client keeps waiting, and the refusal is the error at the deadline.
fn refused_then_deadline(script: Script, edit: Edit<'_>) -> Error {
    let mut r = Run::new(script);
    r.answer(edit);
    assert!(!r.client.is_failed(), "{}", r.client.describe());
    assert!(r.alerts_sent().is_empty());
    r.run_out()
}

fn illegal(e: &Error) -> bool {
    e.alert() == Some(AlertDescription::ILLEGAL_PARAMETER)
}

#[test]
fn hello_retry_request_that_changes_nothing() {
    let mut s = script();
    s.hrr = Some((None, None));
    let e = refused_then_deadline(s, &mut |_| {});
    assert!(illegal(&e), "{e:?}");
}

#[test]
fn hello_retry_request_for_a_group_with_a_share() {
    let mut s = script();
    s.hrr = Some((None, Some(NamedGroup::X25519)));
    let e = refused_then_deadline(s, &mut |_| {});
    assert!(illegal(&e), "{e:?}");
}

#[test]
fn hello_retry_request_for_a_group_not_offered() {
    let mut s = script();
    s.hrr = Some((Some(vec![1, 2, 3]), Some(NamedGroup::SECP384R1)));
    let e = refused_then_deadline(s, &mut |_| {});
    assert!(illegal(&e), "{e:?}");
}

#[test]
fn hello_retry_request_with_an_extension_not_offered() {
    let mut s = script();
    s.hrr = Some((Some(vec![1]), None));
    let e = refused_then_deadline(s, &mut |o| {
        o.body = server_hello(
            ProtocolVersion::DTLS1_2,
            CipherSuite::TLS_AES_128_GCM_SHA256,
            dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
            &[
                Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
                Extension::Cookie(&[1]),
                Extension::Unknown {
                    ext_type: dtls13::codec::ExtensionType(0x1234),
                    data: &[],
                },
            ],
        );
    });
    assert_eq!(e.alert(), Some(AlertDescription::UNSUPPORTED_EXTENSION));
}

#[test]
fn server_hello_rules() {
    // each edit makes the ServerHello one the client must refuse
    type Make = fn(&ServerHello<'_>) -> Vec<u8>;
    let cases: [(&str, Make, AlertDescription); 6] = [
        (
            // a DTLS 1.2 ServerHello: without the extended master secret
            // when the client offers DTLS 1.2 too (tests/client12.rs),
            // else a version it did not offer
            "DTLS 1.2 (no supported_versions)",
            |sh| {
                server_hello(
                    ProtocolVersion::DTLS1_2,
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    sh.random,
                    &[],
                )
            },
            if cfg!(feature = "dtls12") {
                AlertDescription::HANDSHAKE_FAILURE
            } else {
                AlertDescription::PROTOCOL_VERSION
            },
        ),
        (
            "a suite not offered",
            |sh| {
                let ext: Vec<Extension<'_>> = sh.extensions().iter().collect();
                server_hello(
                    ProtocolVersion::DTLS1_2,
                    CipherSuite(0x1304),
                    sh.random,
                    &ext,
                )
            },
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "selects DTLS 1.2 in supported_versions",
            |sh| {
                let mut ext: Vec<Extension<'_>> = sh.extensions().iter().collect();
                ext[0] = Extension::SelectedVersion(ProtocolVersion::DTLS1_2);
                server_hello(ProtocolVersion::DTLS1_2, sh.cipher_suite, sh.random, &ext)
            },
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "an extension of another message (server_name)",
            |sh| {
                let mut ext: Vec<Extension<'_>> = sh.extensions().iter().collect();
                ext.push(Extension::ServerNameAck);
                server_hello(ProtocolVersion::DTLS1_2, sh.cipher_suite, sh.random, &ext)
            },
            AlertDescription::ILLEGAL_PARAMETER,
        ),
        (
            "no key_share",
            |sh| {
                let ext: Vec<Extension<'_>> = sh.extensions().iter().take(1).collect();
                server_hello(ProtocolVersion::DTLS1_2, sh.cipher_suite, sh.random, &ext)
            },
            AlertDescription::MISSING_EXTENSION,
        ),
        (
            "a key share of a group without a share (P-256)",
            |sh| {
                let kx = provider()
                    .kx_group(NamedGroup::SECP256R1)
                    .unwrap()
                    .start()
                    .unwrap();
                server_hello(
                    ProtocolVersion::DTLS1_2,
                    sh.cipher_suite,
                    sh.random,
                    &[
                        Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
                        Extension::KeyShareServer(KeyShareEntry {
                            group: NamedGroup::SECP256R1,
                            key_exchange: kx.share(),
                        }),
                    ],
                )
            },
            AlertDescription::ILLEGAL_PARAMETER,
        ),
    ];
    for (what, make, alert) in cases {
        let e = refused_then_deadline(script(), &mut |o| {
            if o.msg_type == HandshakeType::SERVER_HELLO {
                let sh = ServerHello::decode_exact(&o.body).unwrap();
                o.body = make(&sh);
            }
        });
        assert_eq!(e.alert(), Some(alert), "{what}: {e:?}");
    }
}

#[test]
fn an_invalid_server_share_is_refused() {
    let e = refused_then_deadline(script(), &mut |o| {
        if o.msg_type == HandshakeType::SERVER_HELLO {
            let sh = ServerHello::decode_exact(&o.body).unwrap();
            o.body = server_hello(
                ProtocolVersion::DTLS1_2,
                sh.cipher_suite,
                sh.random,
                &[
                    Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
                    Extension::KeyShareServer(KeyShareEntry {
                        group: NamedGroup::X25519,
                        // a small-order point: an all-zero shared secret
                        key_exchange: &[0; 32],
                    }),
                ],
            );
        }
    });
    assert!(illegal(&e), "{e:?}");
}

#[test]
fn the_suite_must_not_change_after_the_hello_retry_request() {
    let mut s = script();
    s.hrr = Some((Some(vec![9; 8]), None));
    let mut r = Run::new(s);
    r.answer(&mut |_| {});
    assert_eq!(r.client.conn.stats().hello_retry_requests, 1);
    r.server.script.suite = CipherSuite::TLS_AES_256_GCM_SHA384;
    r.answer(&mut |_| {});
    assert!(!r.client.is_failed());
    let e = r.run_out();
    assert!(illegal(&e), "{e:?}");
}

#[test]
fn the_cookie_and_group_go_into_client_hello2() {
    let mut s = script();
    s.hrr = Some((Some(vec![7; 20]), Some(NamedGroup::SECP256R1)));
    let mut r = Run::new(s);
    let ch1 = r.hello();
    let d = r.server.answer(&ch1, &mut |_| {});
    r.deliver(d);
    let ch2 = r.hello();
    let a = dtls13::codec::ClientHello::decode_exact(&ch1).unwrap();
    let b = dtls13::codec::ClientHello::decode_exact(&ch2).unwrap();
    // RFC 8446 §4.1.2: the same hello, but for the cookie and key_share
    assert_eq!(a.random, b.random);
    assert_eq!(
        b.extensions().get(dtls13::codec::ExtensionType::COOKIE),
        Some(Extension::Cookie(&[7; 20]))
    );
    let Some(Extension::KeyShareClient(shares)) =
        b.extensions().get(dtls13::codec::ExtensionType::KEY_SHARE)
    else {
        panic!()
    };
    let groups: Vec<NamedGroup> = shares.iter().map(|s| s.group).collect();
    assert_eq!(groups, vec![NamedGroup::SECP256R1]);
    let d = r.server.answer(&ch2, &mut |_| {});
    r.deliver(d);
    assert!(r.client.complete(), "{}", r.client.describe());
    assert_eq!(
        r.client.conn.negotiated().unwrap().group,
        NamedGroup::SECP256R1
    );
}

#[test]
fn a_forged_server_hello_is_replaced_by_the_genuine_one() {
    let mut r = Run::new(script());
    let ch = r.hello();
    // the forgery arrives first and is taken
    r.deliver(vec![plain_message(
        HandshakeType::SERVER_HELLO,
        0,
        0,
        &forged_server_hello(),
    )]);
    assert!(!r.client.is_failed());
    // the genuine flight: its ServerHello differs and replaces it
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d);
    assert!(r.client.complete(), "{}", r.client.describe());
    assert_eq!(r.client.conn.stats().flight_restarts, 1);
}

#[test]
fn a_forged_server_hello_between_the_genuine_one_and_its_flight() {
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    let (sh, rest) = d.split_first().unwrap();
    r.deliver(vec![sh.clone()]);
    r.deliver(vec![plain_message(
        HandshakeType::SERVER_HELLO,
        0,
        5,
        &forged_server_hello(),
    )]);
    // the genuine flight deprotects under the genuine ServerHello's keys,
    // which picks it
    r.deliver(rest.to_vec());
    assert!(r.client.complete(), "{}", r.client.describe());
    assert_eq!(r.client.conn.stats().flight_restarts, 1);
}

#[test]
fn once_confirmed_a_forged_server_hello_is_not_even_looked_at() {
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    // ServerHello and EncryptedExtensions: the keys are confirmed
    r.deliver(d[..2].to_vec());
    r.deliver(vec![plain_message(
        HandshakeType::SERVER_HELLO,
        0,
        5,
        &forged_server_hello(),
    )]);
    r.deliver(d[2..].to_vec());
    assert!(r.client.complete(), "{}", r.client.describe());
    assert_eq!(r.client.conn.stats().flight_restarts, 0);
}

#[test]
fn a_forged_hello_retry_request_is_replaced_by_the_genuine_server_hello() {
    let mut r = Run::new(script());
    let ch = r.hello();
    // a forged HelloRetryRequest with a cookie of its own
    let hrr = server_hello(
        ProtocolVersion::DTLS1_2,
        CipherSuite::TLS_AES_128_GCM_SHA256,
        dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
        &[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::Cookie(&[0xee; 16]),
        ],
    );
    r.deliver(vec![plain_message(HandshakeType::SERVER_HELLO, 0, 0, &hrr)]);
    assert_eq!(r.client.conn.stats().hello_retry_requests, 1);
    // the client answers it with a ClientHello2 (message_seq 1)...
    let ch2 = r.client_out();
    assert_eq!(plain_handshake(&ch2[0]).unwrap().1, 1);
    // ...and the genuine ServerHello to ClientHello1 replaces it
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d);
    assert!(r.client.complete(), "{}", r.client.describe());
    assert_eq!(r.client.conn.stats().flight_restarts, 1);
}

#[test]
fn a_forged_hello_retry_request_does_not_displace_the_genuine_one() {
    let mut s = script();
    s.hrr = Some((Some(vec![0x11; 12]), None));
    let mut r = Run::new(s);
    let ch1 = r.hello();
    let forged = server_hello(
        ProtocolVersion::DTLS1_2,
        CipherSuite::TLS_AES_128_GCM_SHA256,
        dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
        &[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::Cookie(&[0xee; 16]),
        ],
    );
    r.deliver(vec![plain_message(
        HandshakeType::SERVER_HELLO,
        0,
        0,
        &forged,
    )]);
    r.client_out();
    let d = r.server.answer(&ch1, &mut |_| {});
    r.deliver(d);
    r.client_out();
    // the first HelloRetryRequest is answered; the genuine one that came
    // later stays a candidate
    let hellos = |r: &mut Run| -> Vec<Vec<u8>> {
        r.client_out()
            .iter()
            .flat_map(|d| plain_records(d))
            .filter(|(ct, ..)| *ct == ContentType::HANDSHAKE)
            .flat_map(|(.., frag)| {
                dtls13::codec::handshake_fragments(&frag)
                    .map(|f| f.unwrap().fragment.to_vec())
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let cookie = |b: &[u8]| {
        let ch = dtls13::codec::ClientHello::decode_exact(b).unwrap();
        match ch.extensions().get(dtls13::codec::ExtensionType::COOKIE) {
            Some(Extension::Cookie(c)) => c.to_vec(),
            _ => Vec::new(),
        }
    };
    r.now += Duration::from_secs(1);
    r.client.handle_timeout(r.now);
    let sent = hellos(&mut r);
    assert_eq!(
        sent.iter().map(|h| cookie(h)).collect::<Vec<_>>(),
        vec![vec![0xee; 16]]
    );
    assert_eq!(r.client.conn.stats().flight_restarts, 1);
    assert_eq!(r.client.conn.stats().hello_retry_requests, 2);
    // the server refuses that cookie (RFC 9147 §5.1: illegal_parameter,
    // unprotected): ClientHello1 goes out again...
    let mut alert = vec![0u8; 32];
    let n = plaintext(ContentType::ALERT, 3, &[2, 47], &mut alert);
    r.deliver(vec![alert[..n].to_vec()]);
    assert!(!r.client.is_failed());
    let sent = hellos(&mut r);
    assert_eq!(sent, vec![ch1.clone()]);
    // ...and the server's HelloRetryRequest to it (the same bytes as the
    // one taken before) is answered now
    r.server.sent_hrr = false;
    r.server.message_seq = 0;
    let d = r.server.answer(&ch1, &mut |_| {});
    r.deliver(d);
    let sent = hellos(&mut r);
    assert_eq!(
        sent.iter().map(|h| cookie(h)).collect::<Vec<_>>(),
        vec![vec![0x11; 12]]
    );
    let d = r.server.answer(&sent[0], &mut |_| {});
    r.deliver(d);
    assert!(r.client.complete(), "{}", r.client.describe());
}

#[test]
fn a_refused_message_does_not_stall_the_genuine_one() {
    let mut r = Run::new(script());
    let ch = r.hello();
    // garbage and messages of the wrong type at message_seq 0
    r.deliver(vec![plain_message(
        HandshakeType::SERVER_HELLO,
        0,
        0,
        &[1, 2, 3],
    )]);
    r.deliver(vec![plain_message(HandshakeType::FINISHED, 0, 1, &[0; 32])]);
    assert!(!r.client.is_failed());
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d);
    assert!(r.client.complete(), "{}", r.client.describe());
}

#[test]
fn unprotected_alerts_and_acks_are_ignored() {
    let mut r = Run::new(script());
    let ch = r.hello();
    let mut out = vec![0u8; 64];
    for (i, body) in [[2u8, 40], [2, 0], [1, 0]].iter().enumerate() {
        let n = plaintext(ContentType::ALERT, i as u64, body, &mut out);
        r.client.handle_datagram(r.now, &mut out[..n]);
    }
    // an epoch-0 ACK naming everything
    let mut ack = vec![0, 16];
    ack.extend(0u64.to_be_bytes());
    ack.extend(0u64.to_be_bytes());
    let n = plaintext(ContentType::ACK, 9, &ack, &mut out);
    r.client.handle_datagram(r.now, &mut out[..n]);
    assert!(!r.client.is_failed());
    assert_eq!(r.client.conn.stats().unprotected_ignored, 4);
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d);
    assert!(r.client.complete(), "{}", r.client.describe());
    // and after the handshake too
    let n = plaintext(ContentType::ALERT, 20, &[2, 40], &mut out);
    r.client.handle_datagram(r.now, &mut out[..n]);
    assert!(!r.client.is_failed());
}

// ------------------------------------------------------ protected input

/// The flight edited so that the client must end the handshake: the
/// error, and the alert it sent (protected).
fn fatal(script: Script, edit: Edit<'_>) -> (Error, Vec<AlertDescription>) {
    let mut r = Run::new(script);
    r.answer(edit);
    let e = r
        .client
        .failure()
        .cloned()
        .unwrap_or_else(|| panic!("did not fail: {}", r.client.describe()));
    (e, r.alerts_sent())
}

fn expect_fatal(script: Script, edit: Edit<'_>, alert: AlertDescription) {
    let (e, sent) = fatal(script, edit);
    assert_eq!(e.alert(), Some(alert), "{e:?}");
    assert_eq!(sent, vec![alert], "{e:?}");
}

#[test]
fn encrypted_extensions_rules() {
    // an extension the client did not offer
    let mut s = script();
    s.ee = vec![(0x1234, Vec::new())];
    expect_fatal(s, &mut |_| {}, AlertDescription::UNSUPPORTED_EXTENSION);
    // ALPN the client did not offer
    let mut s = script();
    s.ee = vec![(16, vec![0, 3, 2, b'h', b'2'])];
    expect_fatal(s, &mut |_| {}, AlertDescription::UNSUPPORTED_EXTENSION);
    // an extension of another message (key_share, offered in the hello)
    let mut s = script();
    s.ee = vec![(51, vec![0, 0])];
    expect_fatal(s, &mut |_| {}, AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn alpn_answers() {
    let config = Arc::new(
        real_builder()
            .with_mtu(4000)
            .with_groups(&[NamedGroup::X25519])
            .with_alpn_protocols(vec![b"a".to_vec(), b"b".to_vec()])
            .build()
            .unwrap(),
    );
    // two names, a name not offered: illegal_parameter (RFC 7301 §3.1)
    for ee in [vec![0, 4, 1, b'a', 1, b'b'], vec![0, 2, 1, b'c']] {
        let mut s = script();
        s.ee = vec![(16, ee)];
        let mut r = Run::with_config(s, config.clone());
        r.answer(&mut |_| {});
        assert_eq!(
            r.client.failure().unwrap().alert(),
            Some(AlertDescription::ILLEGAL_PARAMETER)
        );
    }
    // one name offered: taken
    let mut s = script();
    s.ee = vec![(16, vec![0, 2, 1, b'b'])];
    let mut r = Run::with_config(s, config);
    r.answer(&mut |_| {});
    assert!(r.client.complete());
    assert_eq!(r.client.conn.alpn(), Some(&b"b"[..]));
}

#[test]
fn certificate_rules() {
    // an empty Certificate (RFC 8446 §4.4.2.4: decode_error)
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE {
                o.body = vec![0, 0, 0, 0];
            }
        },
        AlertDescription::DECODE_ERROR,
    );
    // a certificate_request_context
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE {
                let mut b = vec![1, 9];
                b.extend(&o.body[1..]);
                o.body = b;
            }
        },
        AlertDescription::ILLEGAL_PARAMETER,
    );
    // a chain the verifier refuses: the client's own certificate
    let mut s = script();
    s.key = full_key("names-client-only");
    expect_fatal(s, &mut |_| {}, AlertDescription::UNSUPPORTED_CERTIFICATE);
    // garbage instead of a certificate
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE {
                o.body = vec![0, 0, 0, 8, 0, 0, 3, 1, 2, 3, 0, 0];
            }
        },
        AlertDescription::BAD_CERTIFICATE,
    );
}

#[test]
fn certificate_verify_rules() {
    // a bad signature: decrypt_error (RFC 8446 §4.4.3)
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE_VERIFY {
                let n = o.body.len() - 5;
                o.body[n] ^= 1;
            }
        },
        AlertDescription::DECRYPT_ERROR,
    );
    // a scheme the client did not offer: illegal_parameter
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE_VERIFY {
                o.body[0] = 0x08;
                o.body[1] = 0x04; // rsa_pss_rsae_sha256
            }
        },
        AlertDescription::ILLEGAL_PARAMETER,
    );
    // a scheme that does not fit the key
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE_VERIFY {
                o.body[0] = 0x08;
                o.body[1] = 0x07; // ed25519
            }
        },
        AlertDescription::ILLEGAL_PARAMETER,
    );
}

#[test]
fn a_bad_finished() {
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::FINISHED {
                o.body[0] ^= 0x80;
            }
        },
        AlertDescription::DECRYPT_ERROR,
    );
}

#[test]
fn messages_out_of_order() {
    // no Certificate: CertificateVerify comes where it is expected
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE {
                o.skip = true;
            }
        },
        AlertDescription::UNEXPECTED_MESSAGE,
    );
    // no EncryptedExtensions
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::ENCRYPTED_EXTENSIONS {
                o.skip = true;
            }
        },
        AlertDescription::UNEXPECTED_MESSAGE,
    );
}

#[test]
fn certificate_request_rules() {
    let cr = |ctx: &[u8], ext: &[Extension<'_>]| {
        CertificateRequest {
            certificate_request_context: ctx,
            extensions: Extensions::new(ext),
        }
        .encode_to_vec()
        .unwrap()
    };
    let schemes = [SignatureScheme::ECDSA_SECP256R1_SHA256];
    // no signature_algorithms: missing_extension (RFC 8446 §4.3.2)
    let mut s = script();
    s.certificate_request = Some(cr(&[], &[]));
    expect_fatal(s, &mut |_| {}, AlertDescription::MISSING_EXTENSION);
    // a context in the main handshake
    let mut s = script();
    s.certificate_request = Some(cr(
        &[1],
        &[Extension::SignatureAlgorithms(List::from_items(&schemes))],
    ));
    expect_fatal(s, &mut |_| {}, AlertDescription::ILLEGAL_PARAMETER);
}

/// The messages of the client's final flight, by type.
fn final_flight(r: &mut Run) -> Vec<HandshakeType> {
    let out = r.client_out();
    let mut v = Vec::new();
    for d in out {
        for (ct, rn, body) in r.server.open(&d) {
            if ct == ContentType::HANDSHAKE && rn.epoch == EPOCH_HANDSHAKE {
                for f in dtls13::codec::handshake_fragments(&body) {
                    let f = f.unwrap();
                    if f.fragment_offset == 0 {
                        v.push(f.msg_type);
                    }
                }
            }
        }
    }
    v
}

#[test]
fn the_client_certificate_is_sent_when_its_scheme_is_asked_for() {
    let cr = |schemes: &[SignatureScheme]| {
        CertificateRequest {
            certificate_request_context: &[],
            extensions: Extensions::new(&[Extension::SignatureAlgorithms(List::from_items(
                schemes,
            ))]),
        }
        .encode_to_vec()
        .unwrap()
    };
    let with_cert = |key: &str| {
        let chain = vec![cert(key), cert("root-p256")];
        let k = fixture(&format!("{key}.key.der"));
        Arc::new(
            real_builder()
                .with_mtu(4000)
                .with_groups(&[NamedGroup::X25519])
                .with_client_cert(Arc::new(
                    dtls13::cert::CertifiedKey::from_der(
                        chain,
                        dtls13::crypto::PrivateKeyDer::Pkcs8(&k),
                        &*provider(),
                    )
                    .unwrap(),
                ))
                .build()
                .unwrap(),
        )
    };
    // P-256 asked for, P-256 held: Certificate, CertificateVerify, Finished
    let mut s = script();
    s.certificate_request = Some(cr(&[SignatureScheme::ECDSA_SECP256R1_SHA256]));
    let mut r = Run::with_config(s, with_cert("client-p256"));
    r.answer(&mut |_| {});
    assert!(r.client.complete());
    assert_eq!(
        final_flight(&mut r),
        vec![
            HandshakeType::CERTIFICATE,
            HandshakeType::CERTIFICATE_VERIFY,
            HandshakeType::FINISHED
        ]
    );
    // Ed25519 asked for, P-256 held: an empty Certificate and Finished
    let mut s = script();
    s.certificate_request = Some(cr(&[SignatureScheme::ED25519]));
    let mut r = Run::with_config(s, with_cert("client-p256"));
    r.answer(&mut |_| {});
    assert!(r.client.complete());
    assert_eq!(
        final_flight(&mut r),
        vec![HandshakeType::CERTIFICATE, HandshakeType::FINISHED]
    );
    // no request: Finished alone
    let mut r = Run::with_config(script(), with_cert("client-p256"));
    r.answer(&mut |_| {});
    assert_eq!(final_flight(&mut r), vec![HandshakeType::FINISHED]);
}

#[test]
fn protected_records_that_are_not_allowed() {
    // application data with handshake keys (RFC 8446 §2)
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d[..2].to_vec());
    let rec = r
        .server
        .seal(EPOCH_HANDSHAKE, ContentType::APPLICATION_DATA, b"early");
    r.deliver(vec![rec]);
    assert_eq!(
        r.client.failure().unwrap().alert(),
        Some(AlertDescription::UNEXPECTED_MESSAGE)
    );
    // a ChangeCipherSpec, protected
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d[..2].to_vec());
    let rec = r
        .server
        .seal(EPOCH_HANDSHAKE, ContentType::CHANGE_CIPHER_SPEC, &[1]);
    r.deliver(vec![rec]);
    assert_eq!(
        r.client.failure().unwrap().alert(),
        Some(AlertDescription::UNEXPECTED_MESSAGE)
    );
    // a KeyUpdate during the handshake
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d[..2].to_vec());
    // the next message the client expects (after EncryptedExtensions)
    r.server.message_seq = 2;
    let rec = r
        .server
        .seal_message(EPOCH_HANDSHAKE, HandshakeType::KEY_UPDATE, &[0]);
    r.deliver(vec![rec]);
    assert_eq!(
        r.client.failure().unwrap().alert(),
        Some(AlertDescription::UNEXPECTED_MESSAGE)
    );
    // a protected fatal alert
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d[..2].to_vec());
    let rec = r.server.seal(EPOCH_HANDSHAKE, ContentType::ALERT, &[2, 40]);
    r.deliver(vec![rec]);
    assert_eq!(
        r.client.failure(),
        Some(&Error::AlertReceived(AlertDescription::HANDSHAKE_FAILURE))
    );
    assert!(r.alerts_sent().is_empty());
}

#[test]
fn an_unexpected_message_is_refused_before_its_body_is_parsed() {
    // RFC 8446 §4: a message out of order ends with unexpected_message
    // whatever its body holds (found on the server by state-machine
    // learning, docs/DESIGN.md §9.6; the client checks the type first
    // too). A ClientHello with a body that does not decode, where the
    // client expects EncryptedExtensions:
    for body in [&[0xffu8; 3][..], &[][..]] {
        let mut r = Run::new(script());
        let ch = r.hello();
        let d = r.server.answer(&ch, &mut |_| {});
        r.deliver(d[..1].to_vec());
        r.server.message_seq = 1;
        let rec = r
            .server
            .seal_message(EPOCH_HANDSHAKE, HandshakeType::CLIENT_HELLO, body);
        r.deliver(vec![rec]);
        assert_eq!(
            r.client.failure().unwrap().alert(),
            Some(AlertDescription::UNEXPECTED_MESSAGE)
        );
    }
}

#[test]
fn a_message_after_finished_in_its_record() {
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |o| {
        if o.msg_type == HandshakeType::FINISHED {
            o.skip = true;
        }
    });
    r.deliver(d);
    // Finished and another message in one record (RFC 8446 §5.1)
    let fin = HandshakeFragment::unfragmented(HandshakeType::FINISHED, 5, &[0; 32])
        .encode_to_vec()
        .unwrap();
    let more = HandshakeFragment::unfragmented(HandshakeType::KEY_UPDATE, 6, &[0])
        .encode_to_vec()
        .unwrap();
    let rec = r.server.seal(
        EPOCH_HANDSHAKE,
        ContentType::HANDSHAKE,
        &[fin, more].concat(),
    );
    r.deliver(vec![rec]);
    assert_eq!(
        r.client.failure().unwrap().alert(),
        Some(AlertDescription::UNEXPECTED_MESSAGE)
    );
}

#[test]
fn acks_of_the_final_flight() {
    let mut r = Run::new(script());
    r.handshake();
    let out = r.client_out();
    let records: Vec<RecordNumber> = out
        .iter()
        .flat_map(|d| r.server.open(d))
        .filter(|(ct, ..)| *ct == ContentType::HANDSHAKE)
        .map(|(_, rn, _)| rn)
        .collect();
    assert!(!records.is_empty());
    // an ACK in epoch 2 that names a record of epoch 3: illegal_parameter
    // (RFC 9147 §7, erratum 8108)
    let mut bad = records.clone();
    bad.push(RecordNumber {
        epoch: EPOCH_APPLICATION,
        sequence_number: 0,
    });
    let mut r2 = Run::new(script());
    r2.handshake();
    r2.client_out();
    let ack = r2.server.ack(EPOCH_HANDSHAKE, &bad);
    r2.deliver(vec![ack]);
    assert_eq!(
        r2.client.failure().unwrap().alert(),
        Some(AlertDescription::ILLEGAL_PARAMETER)
    );
    // the genuine ACK in epoch 3: nothing is sent again
    r.server.go_application();
    let ack = r.server.ack(EPOCH_APPLICATION, &records);
    r.deliver(vec![ack]);
    let before = r.client.conn.stats().retransmissions;
    r.now += Duration::from_secs(30);
    r.client.handle_timeout(r.now);
    assert!(r.client_out().is_empty());
    assert_eq!(r.client.conn.stats().retransmissions, before);
}

#[test]
fn a_ticket_acknowledges_the_final_flight() {
    let mut r = Run::new(script());
    r.handshake();
    // the server takes the client's final flight (but sends no ACK)
    for d in r.client_out() {
        r.server.open(&d);
    }
    r.server.go_application();
    // an empty NewSessionTicket in epoch 3 (the server has our Finished)
    let nst = dtls13::codec::NewSessionTicket {
        ticket_lifetime: 0,
        ticket_age_add: 0,
        ticket_nonce: &[],
        ticket: &[1; 8],
        extensions: Extensions::new(&[]),
    }
    .encode_to_vec()
    .unwrap();
    let rec = r
        .server
        .seal_message(EPOCH_APPLICATION, HandshakeType::NEW_SESSION_TICKET, &nst);
    r.deliver(vec![rec]);
    assert!(!r.client.is_failed());
    // the ticket is acknowledged at once, the final flight never again
    let out = r.client_out();
    let acked = out
        .iter()
        .flat_map(|d| r.server.open(d))
        .any(|(ct, ..)| ct == ContentType::ACK);
    assert!(acked);
    r.now += Duration::from_secs(30);
    r.client.handle_timeout(r.now);
    assert!(r.client_out().is_empty());
    // and the client may update its keys now
    r.client.conn.key_update(r.now, false).unwrap();
}

#[test]
fn a_flood_of_forged_hellos_stays_bounded() {
    let mut r = Run::new(script());
    let ch = r.hello();
    let mut peak = 0usize;
    for i in 0..300u32 {
        // whole forged ServerHellos at message_seq 0 and 1, forged
        // HelloRetryRequests with cookies of their own, and pieces of
        // claimed messages of many lengths
        let forged = match i % 3 {
            0 => forged_server_hello(),
            1 => server_hello(
                ProtocolVersion::DTLS1_2,
                CipherSuite::TLS_AES_128_GCM_SHA256,
                dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
                &[
                    Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
                    Extension::Cookie(&i.to_be_bytes()),
                ],
            ),
            _ => vec![i as u8; 100],
        };
        let seq = (i % 2) as u16;
        let d = if i % 3 == 2 {
            let f = HandshakeFragment {
                msg_type: HandshakeType::SERVER_HELLO,
                length: 300 + i * 10,
                message_seq: seq,
                fragment_offset: i % 50,
                fragment: &forged,
            }
            .encode_to_vec()
            .unwrap();
            let mut out = vec![0u8; f.len() + 32];
            let n = plaintext(ContentType::HANDSHAKE, u64::from(i), &f, &mut out);
            out.truncate(n);
            out
        } else {
            plain_message(HandshakeType::SERVER_HELLO, seq, u64::from(i), &forged)
        };
        r.deliver(vec![d]);
        peak = peak.max(r.client.conn.memory_usage());
        assert!(!r.client.is_failed());
    }
    // 4 HelloRetryRequests, 16 candidates (a trial layer each), messages
    // in reassembly (64 KiB in all) and 16 KiB of kept records
    assert!(peak < 160 * 1024, "{peak}");
    // the genuine ServerHello still wins: a forged HelloRetryRequest was
    // answered, so the server's ServerHello to ClientHello1 is only a
    // candidate; its flight deprotects under its keys and picks it
    r.now += Duration::from_millis(300);
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d);
    assert!(r.client.complete(), "{}", r.client.describe());
}

// ---------------------------------------------- the review's probes (#20)

/// Splits the unprotected handshake message of a datagram into two
/// fragments, each in a datagram of its own.
fn split_in_two(d: &[u8], record_seq: u64) -> (Vec<u8>, Vec<u8>) {
    let (_, _, _, frag) = plain_records(d)
        .into_iter()
        .find(|(ct, ..)| *ct == ContentType::HANDSHAKE)
        .unwrap();
    let f = dtls13::codec::handshake_fragments(&frag)
        .next()
        .unwrap()
        .unwrap();
    let cut = f.fragment.len() / 2;
    let piece = |off: usize, bytes: &[u8], rseq: u64| {
        let p = HandshakeFragment {
            msg_type: f.msg_type,
            length: f.length,
            message_seq: f.message_seq,
            fragment_offset: off as u32,
            fragment: bytes,
        }
        .encode_to_vec()
        .unwrap();
        let mut out = vec![0u8; p.len() + 32];
        let n = plaintext(ContentType::HANDSHAKE, rseq, &p, &mut out);
        out.truncate(n);
        out
    };
    (
        piece(0, &f.fragment[..cut], record_seq),
        piece(cut, &f.fragment[cut..], record_seq + 1),
    )
}

fn forged_sh_datagram(seq: u16, rseq: u64) -> Vec<u8> {
    plain_message(
        HandshakeType::SERVER_HELLO,
        seq,
        rseq,
        &forged_server_hello(),
    )
}

#[test]
fn replayed_forgeries_do_not_buy_a_place() {
    // four forged ServerHellos, each sent three times (copies counted as
    // sightings once steered the eviction), then the genuine ServerHello,
    // one fresh forgery in the gap, then the rest of the flight
    let mut r = Run::new(script());
    let ch = r.hello();
    let forged: Vec<Vec<u8>> = (0..4).map(|i| forged_sh_datagram(0, 100 + i)).collect();
    for _ in 0..3 {
        r.deliver(forged.clone());
    }
    r.now += Duration::from_millis(300);
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(vec![d[0].clone()]);
    r.deliver(vec![forged_sh_datagram(0, 200)]);
    r.deliver(d[1..].to_vec());
    assert!(r.client.complete(), "{}", r.client.describe());
}

#[test]
fn a_burst_of_forgeries_in_the_gap() {
    // the genuine ServerHello, then four (and forty) forgeries before its
    // next record: four never remove it (the table holds sixteen)
    for n in [4u64, 40] {
        let mut r = Run::new(script());
        let ch = r.hello();
        let d = r.server.answer(&ch, &mut |_| {});
        r.deliver(vec![d[0].clone()]);
        for i in 0..n {
            r.deliver(vec![forged_sh_datagram(0, 300 + i)]);
        }
        r.deliver(d[1..].to_vec());
        if n >= 16 {
            // a burst longer than the table may have removed the genuine
            // ServerHello (each forgery removes one candidate at random);
            // its records are kept, so the server's retransmitted
            // ServerHello completes the handshake at once
            if !r.client.complete() {
                r.deliver(vec![d[0].clone()]);
            }
        }
        assert!(r.client.complete(), "{n}: {}", r.client.describe());
    }
}

#[test]
fn the_genuine_server_hello_after_an_answered_forged_hello_retry_request() {
    // a forged HelloRetryRequest is answered (the flight is its
    // ClientHello2), so the genuine ServerHello to ClientHello1 does not
    // answer the flight; forgeries in the gap must not push it out
    let mut r = Run::new(script());
    let ch = r.hello();
    let hrr = server_hello(
        ProtocolVersion::DTLS1_2,
        CipherSuite::TLS_AES_128_GCM_SHA256,
        dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
        &[
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::Cookie(&[0xee; 16]),
        ],
    );
    r.deliver(vec![plain_message(HandshakeType::SERVER_HELLO, 0, 0, &hrr)]);
    r.client_out();
    for i in 0..3 {
        r.deliver(vec![forged_sh_datagram(1, 10 + i)]);
    }
    r.now += Duration::from_millis(300);
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(vec![d[0].clone()]);
    for i in 0..8 {
        r.deliver(vec![forged_sh_datagram(i % 2, 20 + u64::from(i))]);
    }
    r.deliver(d[1..].to_vec());
    assert!(r.client.complete(), "{}", r.client.describe());
}

#[test]
fn large_forged_pieces_do_not_push_out_a_genuine_reassembly() {
    // the genuine ServerHello in two pieces; between them eight forged
    // pieces of other (larger) lengths, which once evicted the genuine
    // reassembly (the fewest bytes gave way)
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    let (first, second) = split_in_two(&d[0], 40);
    r.deliver(vec![first]);
    for i in 0..8u32 {
        let body = vec![0x5a; 200];
        let f = HandshakeFragment {
            msg_type: HandshakeType::SERVER_HELLO,
            length: 3000 + i,
            message_seq: 0,
            fragment_offset: 0,
            fragment: &body,
        }
        .encode_to_vec()
        .unwrap();
        let mut out = vec![0u8; f.len() + 32];
        let n = plaintext(ContentType::HANDSHAKE, 50 + u64::from(i), &f, &mut out);
        out.truncate(n);
        r.deliver(vec![out]);
    }
    r.deliver(vec![second]);
    r.deliver(d[1..].to_vec());
    assert!(r.client.complete(), "{}", r.client.describe());
}

#[test]
fn records_before_their_server_hello_are_kept() {
    // the server's flight reordered: its protected records arrive before
    // the ServerHello; they are kept and taken once it comes (before, they
    // were dropped and only the server's retransmission completed it)
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    r.deliver(d[1..].to_vec());
    assert!(!r.client.complete());
    r.deliver(vec![d[0].clone()]);
    assert!(r.client.complete(), "{}", r.client.describe());
    // the same with the ServerHello in two pieces around them
    let mut r = Run::new(script());
    let ch = r.hello();
    let d = r.server.answer(&ch, &mut |_| {});
    let (first, second) = split_in_two(&d[0], 40);
    r.deliver(vec![first]);
    r.deliver(d[1..].to_vec());
    r.deliver(vec![second]);
    assert!(r.client.complete(), "{}", r.client.describe());
}

#[test]
fn certificate_entry_extensions_not_offered() {
    // RFC 8446 §4.4.2: a CertificateEntry extension must answer one of the
    // client's (it offers none)
    expect_fatal(
        script(),
        &mut |o| {
            if o.msg_type == HandshakeType::CERTIFICATE {
                // the first entry's extensions: an unknown one
                let mut c = dtls13::codec::Certificate::decode_exact(&o.body)
                    .unwrap()
                    .certificate_list
                    .iter()
                    .map(|e| e.cert_data.to_vec())
                    .collect::<Vec<_>>();
                let first = c.remove(0);
                let mut list = Vec::new();
                list.extend(&(first.len() as u32).to_be_bytes()[1..]);
                list.extend(&first);
                list.extend([0, 4, 0x12, 0x34, 0, 0]);
                for rest in c {
                    list.extend(&(rest.len() as u32).to_be_bytes()[1..]);
                    list.extend(&rest);
                    list.extend([0, 0]);
                }
                let mut body = vec![0];
                body.extend(&(list.len() as u32).to_be_bytes()[1..]);
                body.extend(list);
                o.body = body;
            }
        },
        AlertDescription::UNSUPPORTED_EXTENSION,
    );
}

#[test]
fn a_failed_handshake_agreed_on_nothing() {
    let mut s = script();
    s.ee = vec![(16, vec![0, 2, 1, b'a'])];
    let config = Arc::new(
        real_builder()
            .with_mtu(4000)
            .with_groups(&[NamedGroup::X25519])
            .with_alpn_protocols(vec![b"a".to_vec()])
            .build()
            .unwrap(),
    );
    let mut r = Run::with_config(s, config);
    r.answer(&mut |o| {
        if o.msg_type == HandshakeType::FINISHED {
            o.body[0] ^= 1;
        }
    });
    assert!(r.client.is_failed());
    assert_eq!(r.client.conn.negotiated(), None);
    assert_eq!(r.client.conn.alpn(), None);
}

// ---------------------------------------------- the re-review's probes (#20)

/// An unprotected record with one piece of a forged ServerHello claiming
/// `length` bytes.
fn forged_piece(length: u32, rseq: u64) -> Vec<u8> {
    let body = vec![0x5a; 100];
    let f = HandshakeFragment {
        msg_type: HandshakeType::SERVER_HELLO,
        length,
        message_seq: 0,
        fragment_offset: 0,
        fragment: &body,
    }
    .encode_to_vec()
    .unwrap();
    let mut out = vec![0u8; f.len() + 32];
    let n = plaintext(ContentType::HANDSHAKE, rseq, &f, &mut out);
    out.truncate(n);
    out
}

#[test]
fn a_trickle_of_forged_pieces() {
    // a blind forger sends one ServerHello piece of a new length every
    // 10 ms (and at 1 ms), before, between and after the two pieces of the
    // genuine ServerHello (5 ms apart): a refusing table kept the genuine
    // message out (re-review: 0 of 200 taken at 100 pieces a second); the
    // copy least recently added to gives way now
    for step in [10u64, 1] {
        for trial in 0..100u32 {
            let mut r = Run::new(script());
            let ch = r.hello();
            let d = r.server.answer(&ch, &mut |_| {});
            let (first, second) = split_in_two(&d[0], 40);
            let mut n = 0u32;
            let mut trickle = |r: &mut Run, ms: u64| {
                let mut t = 0;
                while t < ms {
                    n += 1;
                    r.deliver(vec![forged_piece(400 + trial * 1000 + n, u64::from(n))]);
                    r.now += Duration::from_millis(step);
                    t += step;
                }
            };
            trickle(&mut r, 200);
            r.deliver(vec![first]);
            trickle(&mut r, 5);
            r.deliver(vec![second]);
            trickle(&mut r, 5);
            r.deliver(d[1..].to_vec());
            assert!(
                r.client.complete(),
                "step {step} trial {trial}: {}",
                r.client.describe()
            );
        }
    }
}

#[test]
fn planted_hello_retry_requests_do_not_multiply_a_forged_server_hello() {
    // sixteen forged HelloRetryRequests with cookies of their own (the
    // first is answered), the genuine ServerHello to ClientHello1, then
    // one, two or four forged ServerHellos at message_seq 1 before the
    // rest of its flight: each forged ServerHello was derived once per
    // stored HelloRetryRequest, each with an eviction (re-review: 284,
    // 86 and 14 of 300 complete); now only the sent ClientHello2's
    // answer is made, and one ServerHello evicts at most one candidate
    for k in [1u64, 2, 4] {
        for trial in 0..50u64 {
            let mut r = Run::new(script());
            let ch = r.hello();
            for i in 0..16u32 {
                let hrr = server_hello(
                    ProtocolVersion::DTLS1_2,
                    CipherSuite::TLS_AES_128_GCM_SHA256,
                    dtls13::codec::HELLO_RETRY_REQUEST_RANDOM,
                    &[
                        Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
                        Extension::Cookie(&(i + 1000 * trial as u32).to_be_bytes()),
                    ],
                );
                r.deliver(vec![plain_message(
                    HandshakeType::SERVER_HELLO,
                    0,
                    u64::from(i),
                    &hrr,
                )]);
            }
            r.client_out();
            let d = r.server.answer(&ch, &mut |_| {});
            r.deliver(vec![d[0].clone()]);
            for i in 0..k {
                r.deliver(vec![forged_sh_datagram(1, 100 + i)]);
            }
            r.deliver(d[1..].to_vec());
            assert!(
                r.client.complete(),
                "k {k} trial {trial}: {}",
                r.client.describe()
            );
        }
    }
}

#[test]
fn many_tiny_pieces_in_one_datagram() {
    // the final re-review: one plaintext record of 32 one-byte ServerHello
    // pieces, each claiming a new length, between the two pieces of the
    // genuine ServerHello pushed out its copy in progress (20 of 20
    // stalled until the server's retransmission); one datagram starts two
    // copies at most now
    for trial in 0..20u32 {
        let mut r = Run::new(script());
        let ch = r.hello();
        let d = r.server.answer(&ch, &mut |_| {});
        let (first, second) = split_in_two(&d[0], 40);
        r.deliver(vec![first]);
        let mut hs = Vec::new();
        for i in 0..32u32 {
            hs.extend(
                HandshakeFragment {
                    msg_type: HandshakeType::SERVER_HELLO,
                    length: 500 + trial * 100 + i,
                    message_seq: 0,
                    fragment_offset: 0,
                    fragment: &[i as u8],
                }
                .encode_to_vec()
                .unwrap(),
            );
        }
        let mut out = vec![0u8; hs.len() + 32];
        let n = plaintext(ContentType::HANDSHAKE, 77, &hs, &mut out);
        out.truncate(n);
        r.deliver(vec![out]);
        r.deliver(vec![second]);
        r.deliver(d[1..].to_vec());
        assert!(
            r.client.complete(),
            "trial {trial}: {}",
            r.client.describe()
        );
    }
}
