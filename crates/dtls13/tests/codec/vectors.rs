//! Known-answer tests: datagrams captured from independent implementations
//! (dimpl 0.9.0, OpenSSL 3.5.7) and the message bytes of RFC 8448. Where the
//! files come from and how they were made is in tests/vectors/README.md.
//!
//! TODO(M9): add DTLS 1.3 captures from OpenSSL 4.1 once the interop
//! workflow builds it in CI; none could be made locally.

mod common;

use common::{tls_body, vector};
use dtls13::codec::*;

/// Every record, fragment and complete epoch-0 handshake message of a
/// datagram re-encodes to the same bytes. Returns the records.
fn reencode_datagram(d: &[u8], version: DtlsVersion) -> Vec<RawRecord<'_>> {
    let recs: Vec<_> = records(d).collect::<Result<_, _>>().expect("records");
    let mut out = Vec::new();
    for rec in &recs {
        out.extend(rec.encode_to_vec().unwrap());
        if let RawRecord::Plaintext(p) = rec
            && p.content_type == ContentType::HANDSHAKE
            && p.epoch == 0
        {
            let mut body = Vec::new();
            for f in handshake_fragments(p.fragment) {
                let f = f.unwrap();
                body.extend(f.encode_to_vec().unwrap());
                assert!(f.is_complete());
                let m =
                    HandshakeMessage::decode(version, f.msg_type, f.fragment, Limits::default())
                        .unwrap();
                assert_eq!(m.msg_type(), f.msg_type);
                assert_eq!(m.encode_to_vec().unwrap(), f.fragment);
            }
            assert_eq!(body, p.fragment);
        }
    }
    assert_eq!(out, d);
    assert_eq!(recs.iter().map(RawRecord::wire_len).sum::<usize>(), d.len());
    recs
}

fn plaintext<'a>(r: &RawRecord<'a>) -> PlaintextRecord<'a> {
    match r {
        RawRecord::Plaintext(p) => *p,
        other => panic!("not plaintext: {other:?}"),
    }
}

fn only_message<'a>(
    rec: &PlaintextRecord<'a>,
    version: DtlsVersion,
) -> (HandshakeFragment<'a>, HandshakeMessage<'a>) {
    let frags: Vec<_> = handshake_fragments(rec.fragment)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(frags.len(), 1);
    let f = frags[0];
    (
        f,
        HandshakeMessage::decode(version, f.msg_type, f.fragment, Limits::default()).unwrap(),
    )
}

fn client_hello<'a>(m: HandshakeMessage<'a>) -> ClientHello<'a> {
    match m {
        HandshakeMessage::ClientHello(ch) => ch,
        other => panic!("{other:?}"),
    }
}

fn server_hello<'a>(m: HandshakeMessage<'a>) -> ServerHello<'a> {
    match m {
        HandshakeMessage::ServerHello(sh) => sh,
        other => panic!("{other:?}"),
    }
}

const TLS13_SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS_AES_128_GCM_SHA256,
    CipherSuite::TLS_AES_256_GCM_SHA384,
    CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
];

#[test]
fn dimpl_dtls13_client_hello() {
    let d = vector("dimpl-0.9.0_dtls13_00_c2s.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls13);
    assert_eq!(recs.len(), 1);
    let p = plaintext(&recs[0]);
    assert_eq!(
        (p.content_type, p.version, p.epoch, p.sequence_number),
        (ContentType::HANDSHAKE, ProtocolVersion::DTLS1_2, 0, 0)
    );
    let (f, m) = only_message(&p, DtlsVersion::Dtls13);
    assert_eq!(
        (f.msg_type, f.message_seq),
        (HandshakeType::CLIENT_HELLO, 0)
    );
    let ch = client_hello(m);
    assert_eq!(ch.legacy_version, ProtocolVersion::DTLS1_2);
    assert!(ch.cookie.is_empty() && ch.legacy_session_id.is_empty());
    assert_eq!(ch.compression_methods, &[0]);
    assert!(ch.cipher_suites.iter().eq(TLS13_SUITES));
    assert!(ch.offers_dtls13());
    assert!(
        ch.supported_versions()
            .unwrap()
            .iter()
            .eq([ProtocolVersion::DTLS1_3])
    );
    let shares: Vec<_> = ch.key_shares().unwrap().iter().collect();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].group, NamedGroup::X25519);
    assert_eq!(shares[0].key_exchange.len(), 32);
    assert!(shares[0].client_len_ok());
    let ext = ch.extensions();
    assert!(matches!(
        ext.get(ExtensionType::USE_SRTP),
        Some(Extension::Unknown { .. })
    ));
    assert!(matches!(
        ext.get(ExtensionType::PADDING),
        Some(Extension::Unknown { .. })
    ));
    match ext.get(ExtensionType::SIGNATURE_ALGORITHMS) {
        Some(Extension::SignatureAlgorithms(l)) => {
            assert!(l.iter().eq([
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384
            ]))
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn dimpl_dtls13_hello_retry_request_and_second_client_hello() {
    let hrr_d = vector("dimpl-0.9.0_dtls13_01_s2c.bin");
    let recs = reencode_datagram(&hrr_d, DtlsVersion::Dtls13);
    let (_, m) = only_message(&plaintext(&recs[0]), DtlsVersion::Dtls13);
    let hrr = server_hello(m);
    assert!(hrr.is_hello_retry_request());
    assert_eq!(hrr.random, HELLO_RETRY_REQUEST_RANDOM);
    assert_eq!(hrr.cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
    assert_eq!(hrr.selected_version(), Some(ProtocolVersion::DTLS1_3));
    let Some(Extension::Cookie(cookie)) = hrr.extensions().get(ExtensionType::COOKIE) else {
        panic!("no cookie")
    };

    let ch2_d = vector("dimpl-0.9.0_dtls13_02_c2s.bin");
    let recs = reencode_datagram(&ch2_d, DtlsVersion::Dtls13);
    let p = plaintext(&recs[0]);
    assert_eq!(p.sequence_number, 1);
    let (f, m) = only_message(&p, DtlsVersion::Dtls13);
    assert_eq!(f.message_seq, 1);
    let ch2 = client_hello(m);
    assert!(
        ch2.cookie.is_empty(),
        "legacy_cookie stays empty in DTLS 1.3"
    );
    assert_eq!(
        ch2.extensions().get(ExtensionType::COOKIE),
        Some(Extension::Cookie(cookie))
    );
}

#[test]
fn dimpl_dtls13_server_flight_mixes_plaintext_and_unified_records() {
    let d = vector("dimpl-0.9.0_dtls13_03_s2c.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls13);
    assert_eq!(recs.len(), 6);
    let (_, m) = only_message(&plaintext(&recs[0]), DtlsVersion::Dtls13);
    let sh = server_hello(m);
    assert!(!sh.is_hello_retry_request());
    assert_eq!(sh.selected_version(), Some(ProtocolVersion::DTLS1_3));
    match sh.extensions().get(ExtensionType::KEY_SHARE) {
        Some(Extension::KeyShareServer(e)) => {
            assert!(e.group == NamedGroup::X25519 && e.server_len_ok())
        }
        other => panic!("{other:?}"),
    }
    for r in &recs[1..] {
        let RawRecord::Unified(u) = r else {
            panic!("{r:?}")
        };
        assert_eq!(u.header.cid, None);
        assert!(u.header.sequence_16bit && u.header.length_present);
        assert_eq!(u.header.epoch_low, 2, "handshake epoch");
        assert_eq!(u.header.len(), 5);
        assert!(u.body.len() >= 16);
    }
}

#[test]
fn dimpl_dtls13_encrypted_flights() {
    for (name, n, epoch) in [
        ("dimpl-0.9.0_dtls13_04_c2s.bin", 3, 2),
        ("dimpl-0.9.0_dtls13_05_s2c.bin", 1, 3),
    ] {
        let d = vector(name);
        let recs = reencode_datagram(&d, DtlsVersion::Dtls13);
        assert_eq!(recs.len(), n, "{name}");
        for r in recs {
            let RawRecord::Unified(u) = r else {
                panic!("{r:?}")
            };
            assert_eq!(u.header.epoch_low, epoch, "{name}");
        }
    }
}

#[test]
fn dimpl_dtls12_flights() {
    // ClientHello, HelloVerifyRequest, ClientHello with cookie.
    let d = vector("dimpl-0.9.0_dtls12_00_c2s.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    let ch1 = client_hello(only_message(&plaintext(&recs[0]), DtlsVersion::Dtls12).1);
    assert!(ch1.cookie.is_empty());
    assert!(!ch1.offers_dtls13());
    assert!(
        ch1.extensions()
            .contains(ExtensionType::EXTENDED_MASTER_SECRET)
    );
    assert_eq!(
        ch1.extensions().get(ExtensionType::EC_POINT_FORMATS),
        Some(Extension::EcPointFormats(&[0]))
    );

    let d = vector("dimpl-0.9.0_dtls12_01_s2c.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    let HandshakeMessage::HelloVerifyRequest(hvr) =
        only_message(&plaintext(&recs[0]), DtlsVersion::Dtls12).1
    else {
        panic!()
    };
    assert_eq!(hvr.server_version, ProtocolVersion::DTLS1_0);
    assert_eq!(hvr.cookie.len(), 32);

    let d = vector("dimpl-0.9.0_dtls12_02_c2s.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    let ch2 = client_hello(only_message(&plaintext(&recs[0]), DtlsVersion::Dtls12).1);
    assert_eq!(ch2.cookie, hvr.cookie);
    assert_eq!(ch2.random, ch1.random);

    // ServerHello, Certificate, ServerKeyExchange, CertificateRequest, ServerHelloDone.
    let d = vector("dimpl-0.9.0_dtls12_03_s2c.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    let msgs: Vec<_> = recs
        .iter()
        .map(|r| only_message(&plaintext(r), DtlsVersion::Dtls12).1)
        .collect();
    assert_eq!(msgs.len(), 5);
    let sh = server_hello(msgs[0]);
    assert_eq!(
        sh.cipher_suite,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    );
    assert!(
        sh.extensions()
            .contains(ExtensionType::EXTENDED_MASTER_SECRET)
    );
    assert_eq!(
        sh.extensions().get(ExtensionType::RENEGOTIATION_INFO),
        Some(Extension::RenegotiationInfo(&[]))
    );
    let HandshakeMessage::Certificate12(cert) = msgs[1] else {
        panic!()
    };
    assert_eq!(cert.certificate_list.len(), 1);
    assert_eq!(
        cert.certificate_list.iter().next().unwrap().0[0],
        0x30,
        "DER SEQUENCE"
    );
    let HandshakeMessage::ServerKeyExchange(ske) = msgs[2] else {
        panic!()
    };
    assert_eq!(ske.params.named_curve, NamedGroup::X25519);
    assert_eq!(ske.params.public.len(), 32);
    assert_eq!(
        ske.signed_params.algorithm,
        SignatureScheme::ECDSA_SECP256R1_SHA256
    );
    let HandshakeMessage::CertificateRequest12(cr) = msgs[3] else {
        panic!()
    };
    assert_eq!(cr.certificate_types, &[64]);
    assert!(cr.certificate_authorities.is_empty());
    assert_eq!(msgs[4], HandshakeMessage::ServerHelloDone);

    // Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec, Finished (epoch 1).
    let d = vector("dimpl-0.9.0_dtls12_04_c2s.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    assert_eq!(recs.len(), 5);
    let HandshakeMessage::ClientKeyExchange(cke) =
        only_message(&plaintext(&recs[1]), DtlsVersion::Dtls12).1
    else {
        panic!()
    };
    assert_eq!(cke.public.len(), 32);
    let ccs = plaintext(&recs[3]);
    assert_eq!(
        (ccs.content_type, ccs.fragment),
        (ContentType::CHANGE_CIPHER_SPEC, &[1u8][..])
    );
    let fin = plaintext(&recs[4]);
    assert_eq!(
        (fin.content_type, fin.epoch, fin.sequence_number),
        (ContentType::HANDSHAKE, 1, 0)
    );

    let d = vector("dimpl-0.9.0_dtls12_05_s2c.bin");
    assert_eq!(reencode_datagram(&d, DtlsVersion::Dtls12).len(), 2);
}

#[test]
fn dimpl_dual_version_client_hello() {
    let d = vector("dimpl-0.9.0_auto_00_c2s.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls13);
    let ch = client_hello(only_message(&plaintext(&recs[0]), DtlsVersion::Dtls13).1);
    assert!(
        ch.supported_versions()
            .unwrap()
            .iter()
            .eq([ProtocolVersion::DTLS1_3, ProtocolVersion::DTLS1_2])
    );
    assert_eq!(ch.cipher_suites.len(), 6);
    for name in [
        "dimpl-0.9.0_auto_01_s2c.bin",
        "dimpl-0.9.0_auto_02_c2s.bin",
        "dimpl-0.9.0_auto_03_s2c.bin",
    ] {
        reencode_datagram(&vector(name), DtlsVersion::Dtls12);
    }
    for name in ["dimpl-0.9.0_auto_04_c2s.bin", "dimpl-0.9.0_auto_05_s2c.bin"] {
        reencode_datagram(&vector(name), DtlsVersion::Dtls12);
    }
}

fn alpn_names<'a>(ch: &ClientHello<'a>) -> Vec<&'a [u8]> {
    match ch.extensions().get(ExtensionType::ALPN) {
        Some(Extension::Alpn(l)) => l.iter().map(|p| p.0).collect(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn openssl_dtls12_client_hellos() {
    let d = vector("openssl-3.5.7_dtls12_clienthello1.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    let p = plaintext(&recs[0]);
    assert_eq!(
        p.version,
        ProtocolVersion::DTLS1_0,
        "OpenSSL uses DTLS 1.0 in the first record"
    );
    let ch1 = client_hello(only_message(&p, DtlsVersion::Dtls12).1);
    assert_eq!(ch1.legacy_version, ProtocolVersion::DTLS1_2);
    assert!(ch1.cookie.is_empty());
    assert_eq!(ch1.server_name(), Some(&b"dtls.example"[..]));
    assert_eq!(alpn_names(&ch1), [&b"webrtc"[..], b"c-webrtc"]);
    let ext = ch1.extensions();
    assert_eq!(
        ext.get(ExtensionType::RENEGOTIATION_INFO),
        Some(Extension::RenegotiationInfo(&[]))
    );
    assert_eq!(
        ext.get(ExtensionType::EC_POINT_FORMATS),
        Some(Extension::EcPointFormats(&[0, 1, 2]))
    );
    assert!(ext.contains(ExtensionType::EXTENDED_MASTER_SECRET));
    assert!(matches!(
        ext.get(ExtensionType::SESSION_TICKET),
        Some(Extension::Unknown { data: &[], .. })
    ));
    assert!(matches!(
        ext.get(ExtensionType::ENCRYPT_THEN_MAC),
        Some(Extension::Unknown { data: &[], .. })
    ));
    assert!(
        ch1.cipher_suites
            .contains(&CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
    );
    assert!(!ch1.offers_dtls13());

    // After the HelloVerifyRequest made by tools/hvr.py.
    let hvr_d = vector("script_dtls12_helloverifyrequest.bin");
    let recs = reencode_datagram(&hvr_d, DtlsVersion::Dtls12);
    let HandshakeMessage::HelloVerifyRequest(hvr) =
        only_message(&plaintext(&recs[0]), DtlsVersion::Dtls12).1
    else {
        panic!()
    };
    let d = vector("openssl-3.5.7_dtls12_clienthello2_cookie.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    let p = plaintext(&recs[0]);
    assert_eq!(p.sequence_number, 1);
    let (f, m) = only_message(&p, DtlsVersion::Dtls12);
    assert_eq!(f.message_seq, 1);
    let ch2 = client_hello(m);
    assert_eq!(ch2.cookie, hvr.cookie);
    assert_eq!(ch2.random, ch1.random, "RFC 6347 §4.2.1: same parameters");
    assert_eq!(ch2.cipher_suites, ch1.cipher_suites);

    let d = vector("openssl-3.5.7_dtls12_clienthello_alpn.bin");
    let recs = reencode_datagram(&d, DtlsVersion::Dtls12);
    let ch = client_hello(only_message(&plaintext(&recs[0]), DtlsVersion::Dtls12).1);
    assert_eq!(ch.server_name(), Some(&b"example.com"[..]));
    assert_eq!(alpn_names(&ch), [&b"h2"[..], b"http/1.1"]);
}

/// The extension block of a TLS 1.3 (not DTLS) ClientHello body: the same
/// format, after the fields without `legacy_cookie`.
fn tls_client_hello_extensions(body: &[u8]) -> Extensions<'_> {
    let mut r = Reader::new(body);
    r.u16().unwrap();
    r.take(32).unwrap();
    r.opaque(LenPrefix::U8, 0, 32).unwrap();
    r.opaque(LenPrefix::U16, 2, 0xfffe).unwrap();
    r.opaque(LenPrefix::U8, 1, 0xff).unwrap();
    let ext = Extensions::decode(&mut r, ExtensionContext::ClientHello, 8, 0xffff).unwrap();
    r.finish().unwrap();
    ext
}

#[test]
fn openssl_tls13_client_hello_carries_an_x25519mlkem768_share() {
    let d = vector("openssl-3.5.7_tls13_clienthello_x25519mlkem768.bin");
    // TLS record header (5 bytes), then the 4-byte TLS handshake header.
    assert_eq!(&d[..3], &[0x16, 0x03, 0x01]);
    let body = tls_body(&d[5..], 1);
    let ext = tls_client_hello_extensions(body);
    let Some(Extension::KeyShareClient(shares)) = ext.get(ExtensionType::KEY_SHARE) else {
        panic!()
    };
    let shares: Vec<_> = shares.iter().collect();
    assert_eq!(shares[0].group, NamedGroup::X25519_MLKEM768);
    assert_eq!(shares[0].key_exchange.len(), 1216, "RFC 10024 §4.1");
    assert!(shares[0].client_len_ok() && !shares[0].server_len_ok());
    assert_eq!(shares[1].group, NamedGroup::X25519);
    assert!(shares[1].client_len_ok());
    let Some(Extension::SupportedGroups(groups)) = ext.get(ExtensionType::SUPPORTED_GROUPS) else {
        panic!()
    };
    assert!(groups.contains(&NamedGroup::X25519_MLKEM768));
    let Some(Extension::SupportedVersions(v)) = ext.get(ExtensionType::SUPPORTED_VERSIONS) else {
        panic!()
    };
    assert!(
        v.contains(&ProtocolVersion(0x0304)),
        "TLS 1.3, an unknown version to this crate, kept"
    );
    let block_start = body.len() - (ext.encode_to_vec_block().len());
    assert_eq!(&body[block_start..], ext.encode_to_vec_block());
}

trait BlockBytes {
    fn encode_to_vec_block(&self) -> Vec<u8>;
}

impl BlockBytes for Extensions<'_> {
    fn encode_to_vec_block(&self) -> Vec<u8> {
        let mut w = Writer::counting();
        self.encode(&mut w, ExtensionContext::ClientHello, 0, 0xffff)
            .unwrap();
        let mut out = vec![0; w.written()];
        let mut w = Writer::new(&mut out);
        self.encode(&mut w, ExtensionContext::ClientHello, 0, 0xffff)
            .unwrap();
        out
    }
}

#[test]
fn rfc8448_simple_1rtt_server_messages() {
    // RFC 8448 §3. TLS 1.3 bodies are the DTLS 1.3 bodies (RFC 9147 §5.2);
    // only legacy_version differs, which the codec does not interpret.
    let msg = vector("rfc8448_s3_server_hello.hex");
    let sh: ServerHello = common::roundtrip(tls_body(&msg, 2));
    assert!(!sh.is_hello_retry_request());
    assert_eq!(sh.legacy_version, ProtocolVersion(0x0303));
    assert_eq!(sh.cipher_suite, CipherSuite::TLS_AES_128_GCM_SHA256);
    assert_eq!(sh.selected_version(), Some(ProtocolVersion(0x0304)));
    let Some(Extension::KeyShareServer(ks)) = sh.extensions().get(ExtensionType::KEY_SHARE) else {
        panic!()
    };
    assert_eq!(ks.group, NamedGroup::X25519);
    assert_eq!(ks.key_exchange[..4], [0xc9, 0x82, 0x88, 0x76]);

    let msg = vector("rfc8448_s3_encrypted_extensions.hex");
    let ee: EncryptedExtensions = common::roundtrip(tls_body(&msg, 8));
    let types: Vec<_> = ee.extensions.iter().map(|e| e.ext_type()).collect();
    assert_eq!(
        types,
        [
            ExtensionType::SUPPORTED_GROUPS,
            ExtensionType::RECORD_SIZE_LIMIT,
            ExtensionType::SERVER_NAME
        ]
    );
    assert_eq!(
        ee.extensions.get(ExtensionType::RECORD_SIZE_LIMIT),
        Some(Extension::RecordSizeLimit(0x4001))
    );
    assert_eq!(
        ee.extensions.get(ExtensionType::SERVER_NAME),
        Some(Extension::ServerNameAck)
    );

    let msg = vector("rfc8448_s3_certificate.hex");
    let cert: Certificate = common::roundtrip(tls_body(&msg, 11));
    assert!(cert.certificate_request_context.is_empty());
    let entries: Vec<_> = cert.certificate_list.iter().collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].cert_data.len(), 0x1b0);
    assert!(entries[0].extensions.is_empty());

    let msg = vector("rfc8448_s3_certificate_verify.hex");
    let cv: CertificateVerify = common::roundtrip(tls_body(&msg, 15));
    assert_eq!(cv.algorithm, SignatureScheme::RSA_PSS_RSAE_SHA256);
    assert_eq!(cv.signature.len(), 128);

    let msg = vector("rfc8448_s3_server_finished.hex");
    let fin: Finished = common::roundtrip(tls_body(&msg, 20));
    assert_eq!(fin.verify_data[..4], [0x9b, 0x9b, 0x14, 0x1d]);

    let msg = vector("rfc8448_s3_new_session_ticket.hex");
    let nst: NewSessionTicket = common::roundtrip(tls_body(&msg, 4));
    assert_eq!(nst.ticket_lifetime, 0x1e);
    assert_eq!(nst.ticket_nonce, &[0, 0]);
    assert_eq!(nst.ticket.len(), 0xb2);
    let e: Vec<_> = nst.extensions.iter().collect();
    assert_eq!(
        e,
        [Extension::Unknown {
            ext_type: ExtensionType::EARLY_DATA,
            data: &[0, 0, 4, 0]
        }]
    );
}

#[test]
fn rfc8448_client_hellos_extension_blocks() {
    for (name, n) in [
        ("rfc8448_s3_client_hello.hex", 9),
        ("rfc8448_s5_client_hello1.hex", 8),
        ("rfc8448_s5_client_hello2.hex", 10),
    ] {
        let msg = vector(name);
        let ext = tls_client_hello_extensions(tls_body(&msg, 1));
        assert_eq!(ext.len(), n, "{name}");
        let Some(Extension::ServerName(names)) = ext.get(ExtensionType::SERVER_NAME) else {
            panic!("{name}")
        };
        assert_eq!(names.iter().next().unwrap().name, b"server");
        assert!(matches!(
            ext.get(ExtensionType::KEY_SHARE),
            Some(Extension::KeyShareClient(_))
        ));
    }
    // §5: the second ClientHello echoes the HRR cookie and sends one share
    // for the group the HRR selected.
    let hrr_msg = vector("rfc8448_s5_hello_retry_request.hex");
    let hrr: ServerHello = common::roundtrip(tls_body(&hrr_msg, 2));
    let ch2_msg = vector("rfc8448_s5_client_hello2.hex");
    let ext = tls_client_hello_extensions(tls_body(&ch2_msg, 1));
    let Some(Extension::Cookie(c2)) = ext.get(ExtensionType::COOKIE) else {
        panic!()
    };
    assert_eq!(
        hrr.extensions().get(ExtensionType::COOKIE),
        Some(Extension::Cookie(c2))
    );
    let Some(Extension::KeyShareClient(shares)) = ext.get(ExtensionType::KEY_SHARE) else {
        panic!()
    };
    let shares: Vec<_> = shares.iter().collect();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].group, NamedGroup::SECP256R1);
    assert!(shares[0].client_len_ok());
}

#[test]
fn rfc8448_hello_retry_request() {
    let msg = vector("rfc8448_s5_hello_retry_request.hex");
    let hrr: ServerHello = common::roundtrip(tls_body(&msg, 2));
    assert!(hrr.is_hello_retry_request());
    let e: Vec<_> = hrr.extensions().iter().map(|e| e.ext_type()).collect();
    assert_eq!(
        e,
        [
            ExtensionType::KEY_SHARE,
            ExtensionType::COOKIE,
            ExtensionType::SUPPORTED_VERSIONS
        ]
    );
    assert_eq!(
        hrr.extensions().get(ExtensionType::KEY_SHARE),
        Some(Extension::KeyShareHelloRetryRequest(NamedGroup::SECP256R1))
    );
    assert_eq!(hrr.selected_version(), Some(ProtocolVersion(0x0304)));
    let Some(Extension::Cookie(c)) = hrr.extensions().get(ExtensionType::COOKIE) else {
        panic!()
    };
    assert_eq!(c.len(), 0x72);
}

#[test]
fn rfc8448_client_authentication() {
    // RFC 8448 §6.
    let msg = vector("rfc8448_s6_certificate_request.hex");
    let cr: CertificateRequest = common::roundtrip(tls_body(&msg, 13));
    assert!(cr.certificate_request_context.is_empty());
    let Some(Extension::SignatureAlgorithms(algs)) =
        cr.extensions.get(ExtensionType::SIGNATURE_ALGORITHMS)
    else {
        panic!()
    };
    assert!(algs.contains(&SignatureScheme::ECDSA_SECP256R1_SHA256));
    assert!(algs.contains(&SignatureScheme::RSA_PSS_RSAE_SHA256));

    let msg = vector("rfc8448_s6_certificate.hex");
    let cert: Certificate = common::roundtrip(tls_body(&msg, 11));
    assert_eq!(cert.certificate_list.len(), 1);

    let msg = vector("rfc8448_s6_certificate_verify.hex");
    let cv: CertificateVerify = common::roundtrip(tls_body(&msg, 15));
    assert_eq!(cv.algorithm, SignatureScheme::ECDSA_SECP256R1_SHA256);
}
