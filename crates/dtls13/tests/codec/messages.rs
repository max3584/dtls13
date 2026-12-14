//! Handshake framing and message bodies, built from the RFC structures:
//! RFC 9147 §5.2, §5.3, §7; RFC 8446 §4.1 to §4.6, §6; RFC 6347 §4.2.1;
//! RFC 5246 §7.4; RFC 8422 §5.4, §5.7.

mod common;

use common::{fails, plus_one, roundtrip, truncations};
use dtls13::codec::*;

fn v8(b: &[u8]) -> Vec<u8> {
    let mut v = vec![u8::try_from(b.len()).unwrap()];
    v.extend(b);
    v
}

fn v16(b: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
    v.extend(b);
    v
}

fn v24(b: &[u8]) -> Vec<u8> {
    let mut v = u32::try_from(b.len()).unwrap().to_be_bytes()[1..].to_vec();
    v.extend(b);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn ext(t: u16, data: &[u8]) -> Vec<u8> {
    cat(&[&t.to_be_bytes(), &v16(data)])
}

// ---------------------------------------------------------------------------
// DTLSHandshake header (RFC 9147 §5.2).

fn fragment(msg_type: u8, length: u32, seq: u16, offset: u32, frag: &[u8]) -> Vec<u8> {
    cat(&[
        &[msg_type],
        &length.to_be_bytes()[1..],
        &seq.to_be_bytes(),
        &offset.to_be_bytes()[1..],
        &u32::try_from(frag.len()).unwrap().to_be_bytes()[1..],
        frag,
    ])
}

#[test]
fn handshake_fragment_unfragmented() {
    let b = fragment(1, 3, 7, 0, &[9, 8, 7]);
    assert_eq!(&b[..12], &[1, 0, 0, 3, 0, 7, 0, 0, 0, 0, 0, 3]);
    let f: HandshakeFragment = roundtrip(&b);
    assert_eq!(
        f,
        HandshakeFragment::unfragmented(HandshakeType::CLIENT_HELLO, 7, &[9, 8, 7])
    );
    assert!(f.is_complete());
    assert_eq!(f.fragment_end(), 3);
    truncations::<HandshakeFragment>(&b, &[]);
    fails(
        HandshakeFragment::decode_exact(&plus_one(&b)),
        DecodeErrorKind::TrailingBytes,
    );
}

#[test]
fn handshake_fragment_partial_and_empty() {
    let b = fragment(11, 1000, 2, 600, &[1; 400]);
    let f: HandshakeFragment = roundtrip(&b);
    assert!(!f.is_complete());
    assert_eq!(
        (f.length, f.fragment_offset, f.fragment.len()),
        (1000, 600, 400)
    );
    // A zero-length message (ServerHelloDone) and an empty fragment.
    let b = fragment(14, 0, 3, 0, &[]);
    let f: HandshakeFragment = roundtrip(&b);
    assert!(f.is_complete());
    let b = fragment(11, 10, 0, 10, &[]);
    let f: HandshakeFragment = roundtrip(&b);
    assert!(!f.is_complete());
}

#[test]
fn handshake_fragment_past_message_length() {
    let e = HandshakeFragment::decode_exact(&fragment(11, 1000, 2, 601, &[1; 400])).unwrap_err();
    assert_eq!(
        e.kind,
        DecodeErrorKind::LengthOutOfRange {
            len: 1001,
            lo: 0,
            hi: 1000
        }
    );
    assert_eq!(e.offset, 9, "points at fragment_length");
    assert_eq!(e.alert(), Some(AlertDescription::DECODE_ERROR));
    fails(
        HandshakeFragment::decode_exact(&fragment(1, 2, 0, 0, &[1, 2, 3])),
        DecodeErrorKind::LengthOutOfRange {
            len: 3,
            lo: 0,
            hi: 2,
        },
    );
    let mut b = fragment(1, 3, 0, 0, &[1, 2, 3]);
    b[11] = 4; // fragment_length overruns the record (and the message)
    b[3] = 9;
    fails(
        HandshakeFragment::decode_exact(&b),
        DecodeErrorKind::Truncated,
    );
}

#[test]
fn handshake_fragment_length_cap() {
    let max = Limits::DEFAULT.max_handshake_len as u32;
    assert!(HandshakeFragment::decode_exact(&fragment(11, max, 0, 0, &[])).is_ok());
    let e = HandshakeFragment::decode_exact(&fragment(11, max + 1, 0, 0, &[])).unwrap_err();
    assert_eq!(
        e.kind,
        DecodeErrorKind::LimitExceeded {
            limit: "max_handshake_len",
            max: max as usize
        }
    );
    assert_eq!(e.offset, 1);
    let mut small = Limits::default();
    small.max_handshake_len = 100;
    let b = fragment(1, 101, 0, 0, &[]);
    fails(
        HandshakeFragment::decode_exact_with(&b, small),
        DecodeErrorKind::LimitExceeded {
            limit: "max_handshake_len",
            max: 100,
        },
    );
    let mut it = HandshakeFragments::with_limits(&b, small);
    assert!(it.next().unwrap().is_err());
    assert!(it.next().is_none());
}

#[test]
fn handshake_fragment_encode_errors() {
    let big = vec![0u8; 1 << 24];
    let f = HandshakeFragment::unfragmented(HandshakeType::CERTIFICATE, 0, &big);
    assert_eq!(f.encode_to_vec(), Err(EncodeError::IllegalValue("uint24")));
    let f = HandshakeFragment {
        msg_type: HandshakeType::FINISHED,
        length: 2,
        message_seq: 0,
        fragment_offset: 1,
        fragment: &[1, 2],
    };
    assert_eq!(
        f.encode_to_vec(),
        Err(EncodeError::IllegalValue("fragment_offset"))
    );
    let mut small = [0u8; 5];
    let f = HandshakeFragment::unfragmented(HandshakeType::FINISHED, 0, &[1, 2]);
    assert_eq!(
        f.encode_into(&mut small),
        Err(EncodeError::BufferTooSmall { needed: 6 })
    );
}

#[test]
fn several_fragments_in_one_record() {
    let mut body = fragment(2, 2, 1, 0, &[1, 2]);
    body.extend(fragment(11, 5, 2, 0, &[3, 4]));
    body.extend(fragment(11, 5, 2, 2, &[5, 6, 7]));
    let frags: Vec<_> = handshake_fragments(&body)
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(frags.len(), 3);
    assert_eq!(
        frags.iter().map(|f| f.message_seq).collect::<Vec<_>>(),
        [1, 2, 2]
    );
    // A truncated last fragment ends the iteration with an error.
    let mut it = handshake_fragments(&body[..body.len() - 1]);
    assert!(it.next().unwrap().is_ok());
    assert!(it.next().unwrap().is_ok());
    fails(it.next().unwrap(), DecodeErrorKind::Truncated);
    assert!(it.next().is_none());
}

// ---------------------------------------------------------------------------
// ClientHello (RFC 9147 §5.3, RFC 6347 §4.2.1).

const RANDOM: [u8; 32] = [0x5a; 32];

fn client_hello(
    session_id: &[u8],
    cookie: &[u8],
    suites: &[u8],
    comp: &[u8],
    exts: Option<&[u8]>,
) -> Vec<u8> {
    let mut b = cat(&[
        &[0xfe, 0xfd],
        &RANDOM,
        &v8(session_id),
        &v8(cookie),
        &v16(suites),
        &v8(comp),
    ]);
    if let Some(e) = exts {
        b.extend(v16(e));
    }
    b
}

fn sample_extensions() -> Vec<u8> {
    cat(&[
        &ext(43, &v8(&[0xfe, 0xfc, 0xfe, 0xfd])),
        &ext(10, &v16(&[0x11, 0xec, 0x00, 0x1d])),
        &ext(51, &v16(&cat(&[&[0x00, 0x1d], &v16(&[7; 32])]))),
        &ext(0, &v16(&cat(&[&[0], &v16(b"example.net")]))),
        &ext(0x3a3a, &[1, 2, 3]),
    ])
}

#[test]
fn client_hello_dtls12_without_extensions() {
    let b = client_hello(&[1; 32], &[2; 255], &[0xc0, 0x2b, 0xcc, 0xa9], &[0], None);
    let ch: ClientHello = roundtrip(&b);
    assert_eq!(ch.extensions, None);
    assert!(ch.extensions().is_empty());
    assert_eq!(ch.server_name(), None);
    assert!(!ch.offers_dtls13());
    assert_eq!(ch.legacy_session_id.len(), 32);
    assert_eq!(ch.cookie.len(), 255);
    truncations::<ClientHello>(&b, &[]);
}

#[test]
fn client_hello_dtls13() {
    let e = sample_extensions();
    let b = client_hello(&[], &[], &[0x13, 0x01, 0x13, 0x02], &[0], Some(&e));
    let ch: ClientHello = roundtrip(&b);
    assert!(ch.offers_dtls13());
    assert_eq!(ch.server_name(), Some(&b"example.net"[..]));
    assert_eq!(ch.key_shares().unwrap().len(), 1);
    assert_eq!(ch.extensions().len(), 5);
    assert_eq!(
        ch.extensions().get(ExtensionType(0x3a3a)),
        Some(Extension::Unknown {
            ext_type: ExtensionType(0x3a3a),
            data: &[1, 2, 3]
        })
    );
    // The prefix that ends right after compression_methods is a valid
    // ClientHello without extensions; every other prefix is truncated.
    let no_ext = b.len() - e.len() - 2;
    truncations::<ClientHello>(&b, &[no_ext]);
    fails(
        ClientHello::decode_exact(&plus_one(&b)),
        DecodeErrorKind::TrailingBytes,
    );
    // An empty extension block is not the same as an absent one.
    let empty = client_hello(&[], &[], &[0x13, 0x01], &[0], Some(&[]));
    let ch: ClientHello = roundtrip(&empty);
    assert_eq!(ch.extensions.map(|e| e.len()), Some(0));
}

#[test]
fn client_hello_field_bounds() {
    let lor = |len, lo, hi| DecodeErrorKind::LengthOutOfRange { len, lo, hi };
    fails(
        ClientHello::decode_exact(&client_hello(&[0; 33], &[], &[0, 1], &[0], None)),
        lor(33, 0, 32),
    );
    fails(
        ClientHello::decode_exact(&client_hello(&[], &[], &[], &[0], None)),
        lor(0, 2, 0xfffe),
    );
    fails(
        ClientHello::decode_exact(&client_hello(&[], &[], &[0; 3], &[0], None)),
        DecodeErrorKind::Truncated,
    );
    fails(
        ClientHello::decode_exact(&client_hello(&[], &[], &[0, 1], &[], None)),
        lor(0, 1, 255),
    );
    let mut suites = vec![0u8; 0xfffe];
    suites[1] = 1;
    assert!(ClientHello::decode_exact(&client_hello(&[], &[], &suites, &[0], None)).is_ok());
    suites.push(0);
    suites.push(0);
    let b = client_hello(&[], &[], &suites[..0xffff], &[0], None);
    fails(ClientHello::decode_exact(&b), lor(0xffff, 2, 0xfffe));
}

#[test]
fn client_hello_length_overruns() {
    let b = client_hello(&[1, 2], &[3], &[0, 1], &[0], Some(&ext(23, &[])));
    // (offset, width, upper bound) of each length field: session_id, cookie,
    // cipher_suites, compression_methods, the extension block, extension_data.
    for (at, width, hi) in [
        (34, 1, 32),
        (37, 1, 255),
        (39, 2, 0xfffe),
        (43, 1, 255),
        (45, 2, 0xffff),
        (49, 2, 0xffff),
    ] {
        let mut m = b.clone();
        let claim = b.len() - at - width + 1;
        m[at..at + width].copy_from_slice(&(claim as u16).to_be_bytes()[2 - width..]);
        let expected = if claim > hi {
            DecodeErrorKind::LengthOutOfRange {
                len: claim,
                lo: 0,
                hi,
            }
        } else {
            DecodeErrorKind::Truncated
        };
        let e = ClientHello::decode_exact(&m).unwrap_err();
        match (e.kind, expected) {
            (
                DecodeErrorKind::LengthOutOfRange { len, hi: h, .. },
                DecodeErrorKind::LengthOutOfRange {
                    len: l2, hi: h2, ..
                },
            ) => {
                assert_eq!((len, h), (l2, h2), "length at {at}")
            }
            (k, x) => assert_eq!(k, x, "length at {at}"),
        }
        assert_eq!(e.alert(), Some(AlertDescription::DECODE_ERROR));
    }
}

#[test]
fn client_hello_encode_checks_bounds() {
    let ch = ClientHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: RANDOM,
        legacy_session_id: &[0; 33],
        cookie: &[],
        cipher_suites: List::from_items(&[CipherSuite::TLS_AES_128_GCM_SHA256]),
        compression_methods: &[0],
        extensions: None,
    };
    assert!(matches!(
        ch.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            field: "legacy_session_id",
            ..
        })
    ));
    let ch = ClientHello {
        legacy_session_id: &[],
        cipher_suites: List::from_items(&[]),
        ..ch
    };
    assert!(matches!(
        ch.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            field: "cipher_suites",
            ..
        })
    ));
}

// ---------------------------------------------------------------------------
// ServerHello and HelloRetryRequest (RFC 8446 §4.1.3, §4.1.4).

fn server_hello(random: &[u8; 32], exts: Option<&[u8]>) -> Vec<u8> {
    let mut b = cat(&[&[0xfe, 0xfd], random, &v8(&[]), &[0x13, 0x01], &[0]]);
    if let Some(e) = exts {
        b.extend(v16(e));
    }
    b
}

#[test]
fn server_hello_dtls13() {
    let e = cat(&[
        &ext(43, &[0xfe, 0xfc]),
        &ext(51, &cat(&[&[0x11, 0xec], &v16(&[1; 1120])])),
    ]);
    let b = server_hello(&RANDOM, Some(&e));
    let sh: ServerHello = roundtrip(&b);
    assert!(!sh.is_hello_retry_request());
    assert_eq!(sh.selected_version(), Some(ProtocolVersion::DTLS1_3));
    let Some(Extension::KeyShareServer(ks)) = sh.extensions().get(ExtensionType::KEY_SHARE) else {
        panic!()
    };
    assert!(ks.server_len_ok() && !ks.client_len_ok());
    let no_ext = b.len() - e.len() - 2;
    truncations::<ServerHello>(&b, &[no_ext]);
}

#[test]
fn server_hello_dtls12_without_extensions() {
    let b = server_hello(&RANDOM, None);
    let sh: ServerHello = roundtrip(&b);
    assert_eq!(sh.extensions, None);
    assert_eq!(sh.selected_version(), None);
    truncations::<ServerHello>(&b, &[]);
    let mut long_echo = b.clone();
    long_echo[34] = 33;
    fails(
        ServerHello::decode_exact(&long_echo),
        DecodeErrorKind::LengthOutOfRange {
            len: 33,
            lo: 0,
            hi: 32,
        },
    );
}

#[test]
fn hello_retry_request_switches_extension_context() {
    let e = cat(&[
        &ext(43, &[0xfe, 0xfc]),
        &ext(51, &[0x11, 0xec]),
        &ext(44, &[0, 3, 1, 2, 3]),
    ]);
    let b = server_hello(&HELLO_RETRY_REQUEST_RANDOM, Some(&e));
    let hrr: ServerHello = roundtrip(&b);
    assert!(hrr.is_hello_retry_request());
    let got: Vec<_> = hrr.extensions().iter().collect();
    assert_eq!(
        got,
        [
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::KeyShareHelloRetryRequest(NamedGroup::X25519_MLKEM768),
            Extension::Cookie(&[1, 2, 3]),
        ]
    );
    // The same extensions in a normal ServerHello: the 2-byte key_share is
    // not a KeyShareEntry, and the cookie is not a ServerHello extension.
    fails(
        ServerHello::decode_exact(&server_hello(&RANDOM, Some(&e))),
        DecodeErrorKind::Truncated,
    );
    let e = cat(&[&ext(43, &[0xfe, 0xfc]), &ext(44, &[0, 3, 1, 2, 3])]);
    let b = server_hello(&RANDOM, Some(&e));
    let sh = ServerHello::decode_exact(&b).unwrap();
    assert!(matches!(
        sh.extensions().get(ExtensionType::COOKIE),
        Some(Extension::Unknown { .. })
    ));
}

#[test]
fn downgrade_sentinel_value() {
    // RFC 8446 §4.1.3.
    assert_eq!(&DOWNGRADE_SENTINEL_DTLS12, b"DOWNGRD\x01");
}

// ---------------------------------------------------------------------------
// HelloVerifyRequest (RFC 6347 §4.2.1).

#[test]
fn hello_verify_request() {
    for cookie_len in [0usize, 1, 32, 255] {
        let b = cat(&[&[0xfe, 0xff], &v8(&vec![0xc0; cookie_len])]);
        let hvr: HelloVerifyRequest = roundtrip(&b);
        assert_eq!(
            (hvr.server_version, hvr.cookie.len()),
            (ProtocolVersion::DTLS1_0, cookie_len)
        );
        truncations::<HelloVerifyRequest>(&b, &[]);
        fails(
            HelloVerifyRequest::decode_exact(&plus_one(&b)),
            DecodeErrorKind::TrailingBytes,
        );
    }
    let long = HelloVerifyRequest {
        server_version: ProtocolVersion::DTLS1_2,
        cookie: &[0; 256],
    };
    assert!(matches!(
        long.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            field: "cookie",
            ..
        })
    ));
}

// ---------------------------------------------------------------------------
// EncryptedExtensions, Certificate, CertificateRequest, CertificateVerify,
// Finished, KeyUpdate, NewSessionTicket (RFC 8446 §4.3 to §4.6).

#[test]
fn encrypted_extensions() {
    let ee: EncryptedExtensions = roundtrip(&[0, 0]);
    assert!(ee.extensions.is_empty());
    let b = v16(&cat(&[
        &ext(16, &v16(&v8(b"h3"))),
        &ext(28, &[0x40, 0x01]),
        &ext(0, &[]),
    ]));
    let ee: EncryptedExtensions = roundtrip(&b);
    assert_eq!(ee.extensions.len(), 3);
    truncations::<EncryptedExtensions>(&b, &[]);
    fails(
        EncryptedExtensions::decode_exact(&plus_one(&b)),
        DecodeErrorKind::TrailingBytes,
    );
}

#[test]
fn certificate_dtls13() {
    let entry1 = cat(&[&v24(&[0x30, 0x82, 1, 2]), &v16(&ext(18, &[9, 9]))]);
    let entry2 = cat(&[&v24(&[0x30; 300]), &v16(&[])]);
    let b = cat(&[&v8(&[0xaa]), &v24(&cat(&[&entry1, &entry2]))]);
    let c: Certificate = roundtrip(&b);
    assert_eq!(c.certificate_request_context, &[0xaa]);
    let entries: Vec<_> = c.certificate_list.iter().collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].extensions.len(), 1);
    assert_eq!(entries[1].cert_data.len(), 300);
    truncations::<Certificate>(&b, &[]);
    // An empty Certificate (no client certificate, RFC 8446 §4.4.2).
    let empty: Certificate = roundtrip(&[0, 0, 0, 0]);
    assert!(empty.certificate_list.is_empty());
    // cert_data<1..2^24-1>.
    let bad = cat(&[&v8(&[]), &v24(&cat(&[&v24(&[]), &v16(&[])]))]);
    fails(
        Certificate::decode_exact(&bad),
        DecodeErrorKind::LengthOutOfRange {
            len: 0,
            lo: 1,
            hi: 0xff_ffff,
        },
    );
    // Duplicate extensions inside an entry.
    let dup = cat(&[
        &v8(&[]),
        &v24(&cat(&[
            &v24(&[1]),
            &v16(&cat(&[&ext(5, &[]), &ext(5, &[])])),
        ])),
    ]);
    fails(
        Certificate::decode_exact(&dup),
        DecodeErrorKind::DuplicateExtension(5),
    );
}

#[test]
fn certificate_dtls12() {
    let b = v24(&cat(&[&v24(&[0x30; 10]), &v24(&[0x30; 20])]));
    let c: Certificate12 = roundtrip(&b);
    assert_eq!(
        c.certificate_list
            .iter()
            .map(|c| c.0.len())
            .collect::<Vec<_>>(),
        [10, 20]
    );
    truncations::<Certificate12>(&b, &[]);
    let _: Certificate12 = roundtrip(&[0, 0, 0]);
    fails(
        Certificate12::decode_exact(&v24(&v24(&[]))),
        DecodeErrorKind::LengthOutOfRange {
            len: 0,
            lo: 1,
            hi: 0xff_ffff,
        },
    );
}

#[test]
fn certificate_request_dtls13() {
    let b = cat(&[
        &v8(&[]),
        &v16(&cat(&[
            &ext(13, &v16(&[4, 3, 8, 7])),
            &ext(47, &v16(&v16(&[0x30, 0]))),
        ])),
    ]);
    let cr: CertificateRequest = roundtrip(&b);
    assert_eq!(cr.extensions.len(), 2);
    let Some(Extension::CertificateAuthorities(cas)) =
        cr.extensions.get(ExtensionType::CERTIFICATE_AUTHORITIES)
    else {
        panic!()
    };
    assert_eq!(cas.iter().next().unwrap().0, &[0x30, 0]);
    truncations::<CertificateRequest>(&b, &[]);
    // extensions<0..2^16-1>: RFC 9846 §4.4.2 relaxed RFC 8446's lower
    // bound of 2; the crate follows RFC 9846.
    let empty: CertificateRequest = roundtrip(&[0, 0, 0]);
    assert!(empty.extensions.is_empty());
}

#[test]
fn certificate_request_dtls12() {
    let b = cat(&[
        &v8(&[64]),
        &v16(&[4, 3, 5, 3]),
        &v16(&cat(&[&v16(&[0x30, 1]), &v16(&[0x30, 2])])),
    ]);
    let cr: CertificateRequest12 = roundtrip(&b);
    assert_eq!(cr.certificate_types, &[64]);
    assert_eq!(cr.supported_signature_algorithms.len(), 2);
    assert_eq!(cr.certificate_authorities.len(), 2);
    truncations::<CertificateRequest12>(&b, &[]);
    let lor = |len, lo, hi| DecodeErrorKind::LengthOutOfRange { len, lo, hi };
    fails(
        CertificateRequest12::decode_exact(&cat(&[&v8(&[]), &v16(&[4, 3]), &v16(&[])])),
        lor(0, 1, 255),
    );
    fails(
        CertificateRequest12::decode_exact(&cat(&[&v8(&[64]), &v16(&[]), &v16(&[])])),
        lor(0, 2, 0xfffe),
    );
    fails(
        CertificateRequest12::decode_exact(&cat(&[&v8(&[64]), &v16(&[4, 3]), &v16(&v16(&[]))])),
        lor(0, 1, 0xffff),
    );
}

#[test]
fn certificate_verify() {
    let b = cat(&[&[0x08, 0x07], &v16(&[0x11; 64])]);
    let cv: CertificateVerify = roundtrip(&b);
    assert_eq!(cv.algorithm, SignatureScheme::ED25519);
    truncations::<CertificateVerify>(&b, &[]);
    let _: CertificateVerify = roundtrip(&[0x04, 0x03, 0, 0]);
    fails(
        CertificateVerify::decode_exact(&plus_one(&b)),
        DecodeErrorKind::TrailingBytes,
    );
}

#[test]
fn finished() {
    for n in [0usize, 12, 32, 48] {
        let b = vec![0xf1; n];
        let f: Finished = roundtrip(&b);
        assert_eq!(f.verify_data.len(), n);
    }
}

#[test]
fn key_update() {
    let k: KeyUpdate = roundtrip(&[0]);
    assert_eq!(k.request_update, KeyUpdateRequest::NotRequested);
    let k: KeyUpdate = roundtrip(&[1]);
    assert_eq!(k.request_update, KeyUpdateRequest::Requested);
    for v in 2..=255u8 {
        let e = KeyUpdate::decode_exact(&[v]).unwrap_err();
        assert_eq!(e.kind, DecodeErrorKind::IllegalValue("request_update"));
        assert_eq!(
            e.alert(),
            Some(AlertDescription::ILLEGAL_PARAMETER),
            "RFC 8446 §4.6.3"
        );
    }
    fails(KeyUpdate::decode_exact(&[]), DecodeErrorKind::Truncated);
    fails(
        KeyUpdate::decode_exact(&[0, 0]),
        DecodeErrorKind::TrailingBytes,
    );
}

#[test]
fn new_session_ticket() {
    let b = cat(&[
        &[0, 0, 0x1c, 0x20],
        &[1, 2, 3, 4],
        &v8(&[0, 1]),
        &v16(&[0x7e; 40]),
        &v16(&ext(42, &[0, 0, 4, 0])),
    ]);
    let t: NewSessionTicket = roundtrip(&b);
    assert_eq!(
        (t.ticket_lifetime, t.ticket_age_add, t.ticket.len()),
        (7200, 0x01020304, 40)
    );
    truncations::<NewSessionTicket>(&b, &[]);
    // ticket<1..2^16-1>.
    let empty_ticket = cat(&[&[0; 8], &v8(&[]), &v16(&[]), &v16(&[])]);
    fails(
        NewSessionTicket::decode_exact(&empty_ticket),
        DecodeErrorKind::LengthOutOfRange {
            len: 0,
            lo: 1,
            hi: 0xffff,
        },
    );
    // extensions<0..2^16-1> (RFC 9846 §4.7.1; RFC 8446 had 2^16-2): a
    // full block of 0xffff bytes is accepted.
    let big = ext(0x1234, &vec![0; 0xffff - 4]);
    assert_eq!(big.len(), 0xffff);
    let b = cat(&[&[0; 8], &v8(&[]), &v16(&[1]), &v16(&big)]);
    let _: NewSessionTicket = roundtrip(&b);
}

// ---------------------------------------------------------------------------
// DTLS 1.2 key exchange (RFC 8422 §5.4, §5.7).

#[test]
fn server_key_exchange() {
    let b = cat(&[
        &[3, 0x00, 0x17],
        &v8(&[4; 65]),
        &[0x04, 0x03],
        &v16(&[0x30; 70]),
    ]);
    let ske: ServerKeyExchange = roundtrip(&b);
    assert_eq!(ske.params.named_curve, NamedGroup::SECP256R1);
    assert_eq!(ske.params.public.len(), 65);
    assert_eq!(
        ske.params.encode_to_vec().unwrap(),
        &b[..69],
        "the signed parameters"
    );
    truncations::<ServerKeyExchange>(&b, &[]);
    for curve_type in [0u8, 1, 2, 4, 255] {
        let mut m = b.clone();
        m[0] = curve_type;
        fails(
            ServerKeyExchange::decode_exact(&m),
            DecodeErrorKind::IllegalValue("curve_type"),
        );
    }
    let empty_point = cat(&[&[3, 0, 0x1d], &v8(&[]), &[4, 3], &v16(&[])]);
    fails(
        ServerKeyExchange::decode_exact(&empty_point),
        DecodeErrorKind::LengthOutOfRange {
            len: 0,
            lo: 1,
            hi: 255,
        },
    );
}

#[test]
fn client_key_exchange() {
    let b = v8(&[9; 32]);
    let cke: ClientKeyExchange = roundtrip(&b);
    assert_eq!(cke.public.len(), 32);
    truncations::<ClientKeyExchange>(&b, &[]);
    fails(
        ClientKeyExchange::decode_exact(&[0]),
        DecodeErrorKind::LengthOutOfRange {
            len: 0,
            lo: 1,
            hi: 255,
        },
    );
}

// ---------------------------------------------------------------------------
// ACK (RFC 9147 §7).

#[test]
fn ack() {
    let a: Ack = roundtrip(&[0, 0]);
    assert!(a.record_numbers.is_empty());
    let mut b = vec![0, 32];
    b.extend(2u64.to_be_bytes());
    b.extend(5u64.to_be_bytes());
    b.extend(3u64.to_be_bytes());
    b.extend(0u64.to_be_bytes());
    let a: Ack = roundtrip(&b);
    let nums: Vec<_> = a.record_numbers.iter().collect();
    assert_eq!(
        nums,
        [
            RecordNumber {
                epoch: 2,
                sequence_number: 5
            },
            RecordNumber {
                epoch: 3,
                sequence_number: 0
            }
        ]
    );
    truncations::<Ack>(&b, &[]);
    let mut odd = b.clone();
    odd[1] = 31;
    fails(
        Ack::decode_exact(&odd[..33]),
        DecodeErrorKind::LengthOutOfRange {
            len: 31,
            lo: 0,
            hi: 0xfff0,
        },
    );
    let built = Ack {
        record_numbers: List::from_items(&nums),
    };
    assert_eq!(built.encode_to_vec().unwrap(), b);
}

// ---------------------------------------------------------------------------
// Dispatch by type and version.

#[test]
fn handshake_message_dispatch() {
    use HandshakeType as T;
    let ch = client_hello(&[], &[], &[0x13, 0x01], &[0], None);
    let sh = server_hello(&RANDOM, None);
    let hvr = cat(&[&[0xfe, 0xff], &v8(&[1])]);
    let nst = cat(&[&[0; 8], &v8(&[]), &v16(&[1]), &v16(&[])]);
    let cert13 = [0u8, 0, 0, 0];
    let cert12 = [0u8, 0, 0];
    let ske = cat(&[&[3, 0, 0x1d], &v8(&[1]), &[4, 3], &v16(&[])]);
    let cr13 = cat(&[&v8(&[]), &v16(&ext(13, &v16(&[4, 3])))]);
    let cr12 = cat(&[&v8(&[64]), &v16(&[4, 3]), &v16(&[])]);
    let cv = [4u8, 3, 0, 0];
    let cke = v8(&[1]);
    let cases: Vec<(T, DtlsVersion, &[u8], &str)> = vec![
        (T::HELLO_REQUEST, DtlsVersion::Dtls12, &[], "HelloRequest"),
        (T::CLIENT_HELLO, DtlsVersion::Dtls12, &ch, "ClientHello"),
        (T::CLIENT_HELLO, DtlsVersion::Dtls13, &ch, "ClientHello"),
        (T::SERVER_HELLO, DtlsVersion::Dtls12, &sh, "ServerHello"),
        (T::SERVER_HELLO, DtlsVersion::Dtls13, &sh, "ServerHello"),
        (
            T::HELLO_VERIFY_REQUEST,
            DtlsVersion::Dtls12,
            &hvr,
            "HelloVerifyRequest",
        ),
        (
            T::HELLO_VERIFY_REQUEST,
            DtlsVersion::Dtls13,
            &hvr,
            "Unknown",
        ),
        (
            T::NEW_SESSION_TICKET,
            DtlsVersion::Dtls13,
            &nst,
            "NewSessionTicket",
        ),
        (T::NEW_SESSION_TICKET, DtlsVersion::Dtls12, &nst, "Unknown"),
        (T::END_OF_EARLY_DATA, DtlsVersion::Dtls13, &[], "Unknown"),
        (
            T::ENCRYPTED_EXTENSIONS,
            DtlsVersion::Dtls13,
            &[0, 0],
            "EncryptedExtensions",
        ),
        (
            T::REQUEST_CONNECTION_ID,
            DtlsVersion::Dtls13,
            &[1],
            "Unknown",
        ),
        (
            T::NEW_CONNECTION_ID,
            DtlsVersion::Dtls13,
            &[0, 0, 0],
            "Unknown",
        ),
        (T::CERTIFICATE, DtlsVersion::Dtls13, &cert13, "Certificate"),
        (
            T::CERTIFICATE,
            DtlsVersion::Dtls12,
            &cert12,
            "Certificate12",
        ),
        (
            T::SERVER_KEY_EXCHANGE,
            DtlsVersion::Dtls12,
            &ske,
            "ServerKeyExchange",
        ),
        (
            T::CERTIFICATE_REQUEST,
            DtlsVersion::Dtls13,
            &cr13,
            "CertificateRequest",
        ),
        (
            T::CERTIFICATE_REQUEST,
            DtlsVersion::Dtls12,
            &cr12,
            "CertificateRequest12",
        ),
        (
            T::SERVER_HELLO_DONE,
            DtlsVersion::Dtls12,
            &[],
            "ServerHelloDone",
        ),
        (
            T::CERTIFICATE_VERIFY,
            DtlsVersion::Dtls13,
            &cv,
            "CertificateVerify",
        ),
        (
            T::CERTIFICATE_VERIFY,
            DtlsVersion::Dtls12,
            &cv,
            "CertificateVerify",
        ),
        (
            T::CLIENT_KEY_EXCHANGE,
            DtlsVersion::Dtls12,
            &cke,
            "ClientKeyExchange",
        ),
        (T::FINISHED, DtlsVersion::Dtls13, &[1; 32], "Finished"),
        (T::FINISHED, DtlsVersion::Dtls12, &[1; 12], "Finished"),
        (T::KEY_UPDATE, DtlsVersion::Dtls13, &[1], "KeyUpdate"),
        (T::KEY_UPDATE, DtlsVersion::Dtls12, &[1], "Unknown"),
        (T::MESSAGE_HASH, DtlsVersion::Dtls13, &[0; 32], "Unknown"),
        (HandshakeType(200), DtlsVersion::Dtls13, &[1, 2], "Unknown"),
    ];
    for (t, v, body, name) in cases {
        let m = HandshakeMessage::decode(v, t, body, Limits::default())
            .unwrap_or_else(|e| panic!("{t:?} {v:?}: {e}"));
        assert!(format!("{m:?}").starts_with(name), "{t:?} {v:?}: {m:?}");
        assert_eq!(m.msg_type(), t);
        assert_eq!(m.encode_to_vec().unwrap(), body, "{t:?} {v:?}");
    }
    // Empty messages with a body, and trailing bytes after any body.
    fails(
        HandshakeMessage::decode(
            DtlsVersion::Dtls12,
            T::SERVER_HELLO_DONE,
            &[0],
            Limits::default(),
        ),
        DecodeErrorKind::TrailingBytes,
    );
    fails(
        HandshakeMessage::decode(
            DtlsVersion::Dtls12,
            T::HELLO_REQUEST,
            &[0],
            Limits::default(),
        ),
        DecodeErrorKind::TrailingBytes,
    );
    fails(
        HandshakeMessage::decode(
            DtlsVersion::Dtls13,
            T::KEY_UPDATE,
            &[0, 0],
            Limits::default(),
        ),
        DecodeErrorKind::TrailingBytes,
    );
    fails(
        HandshakeMessage::decode(
            DtlsVersion::Dtls13,
            T::CERTIFICATE_VERIFY,
            &[4, 3, 0, 0, 9],
            Limits::default(),
        ),
        DecodeErrorKind::TrailingBytes,
    );
}

#[test]
fn error_display_and_traits() {
    fn is_error<E: std::error::Error + Send + Sync + Clone + PartialEq + 'static>(_: &E) {}
    let e = ClientHello::decode_exact(&[0xfe]).unwrap_err();
    is_error(&e);
    assert_eq!(e.to_string(), "input truncated at offset 0");
    let e = KeyUpdate::decode_exact(&[9]).unwrap_err();
    assert_eq!(e.to_string(), "illegal value in request_update at offset 0");
    let enc = EncodeError::BufferTooSmall { needed: 3 };
    is_error(&enc);
    assert_eq!(enc.to_string(), "buffer too small: 3 bytes needed");
}
