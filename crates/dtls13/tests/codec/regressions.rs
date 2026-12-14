//! Regression tests from the review of the first codec pull request: record
//! errors never map to alerts, encoding refuses what decoding refuses,
//! decoding stays linear, the unified header gives the AEAD additional
//! data, and the inner plaintext is capped.

mod common;

use std::time::{Duration, Instant};

use common::{fails, vector};
use dtls13::codec::*;

fn ch<'a>(exts: Option<Extensions<'a>>) -> ClientHello<'a> {
    ClientHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random: [7; 32],
        legacy_session_id: &[],
        cookie: &[],
        cipher_suites: List::from_items(&[CipherSuite::TLS_AES_128_GCM_SHA256]),
        compression_methods: &[0],
        extensions: exts,
    }
}

fn sh<'a>(random: [u8; 32], exts: &'a [Extension<'a>]) -> ServerHello<'a> {
    ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random,
        legacy_session_id_echo: &[],
        cipher_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(exts)),
    }
}

// ---------------------------------------------------------------------------
// 1. Record errors are dropped silently (RFC 9147 §4.5.2, RFC 6347 §4.1.2.7).

#[test]
fn record_errors_never_map_to_an_alert() {
    let cases: [(&[u8], DecodeErrorKind); 5] = [
        (&[0x16, 0xfe, 0xfd, 0, 0], DecodeErrorKind::Truncated),
        (
            &[0x16, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 1],
            DecodeErrorKind::Truncated,
        ),
        (&[0x2c, 0, 0, 0, 5, 1], DecodeErrorKind::Truncated),
        (&[0x30, 1, 2], DecodeErrorKind::UnexpectedConnectionId),
        (&[0x05, 1, 2], DecodeErrorKind::UnknownRecordType(5)),
    ];
    for (d, kind) in cases {
        let e = records(d).next().unwrap().unwrap_err();
        assert_eq!(e.kind, kind);
        assert_eq!(e.alert(), None, "{d:?}");
        assert!(e.to_string().starts_with("invalid record: "));
    }
    // A malformed message inside a well-framed record is a DecodeError
    // and does map to an alert.
    let d = [0x16, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    let Some(Ok(RawRecord::Plaintext(p))) = records(&d).next() else {
        panic!()
    };
    let e = handshake_fragments(p.fragment).next().unwrap().unwrap_err();
    assert_eq!(e.alert(), Some(AlertDescription::DECODE_ERROR));
}

// ---------------------------------------------------------------------------
// 2. Encoding refuses what decoding refuses.

#[test]
fn encode_refuses_duplicate_key_share_groups() {
    let ks = [
        KeyShareEntry {
            group: NamedGroup::X25519,
            key_exchange: &[1],
        },
        KeyShareEntry {
            group: NamedGroup::X25519,
            key_exchange: &[2],
        },
    ];
    let e = [Extension::KeyShareClient(List::from_items(&ks))];
    assert_eq!(
        ch(Some(Extensions::new(&e))).encode_to_vec(),
        Err(EncodeError::DuplicateEntry(0x1d))
    );
    assert_eq!(e[0].encode_to_vec(), Err(EncodeError::DuplicateEntry(0x1d)));
}

#[test]
fn encode_refuses_duplicate_server_name_types() {
    let n = [
        ServerName {
            name_type: 0,
            name: b"a",
        },
        ServerName {
            name_type: 0,
            name: b"b",
        },
    ];
    let e = [Extension::ServerName(List::from_items(&n))];
    assert_eq!(
        ch(Some(Extensions::new(&e))).encode_to_vec(),
        Err(EncodeError::DuplicateEntry(0))
    );
}

#[test]
fn encode_refuses_extensions_in_the_wrong_message() {
    let share = KeyShareEntry {
        group: NamedGroup::X25519,
        key_exchange: &[1; 32],
    };
    // A ServerHello key_share in a HelloRetryRequest.
    let e = [Extension::KeyShareServer(share)];
    assert_eq!(
        sh(HELLO_RETRY_REQUEST_RANDOM, &e).encode_to_vec(),
        Err(EncodeError::WrongContext(51))
    );
    assert!(sh([1; 32], &e).encode_to_vec().is_ok());
    // A HelloRetryRequest key_share in a ServerHello.
    let e = [Extension::KeyShareHelloRetryRequest(NamedGroup::X25519)];
    assert_eq!(
        sh([1; 32], &e).encode_to_vec(),
        Err(EncodeError::WrongContext(51))
    );
    assert!(sh(HELLO_RETRY_REQUEST_RANDOM, &e).encode_to_vec().is_ok());
    // ServerHello forms and raw known types in a ClientHello.
    let wrong: [Extension<'_>; 4] = [
        Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
        Extension::Unknown {
            ext_type: ExtensionType::SUPPORTED_VERSIONS,
            data: &[2, 0xfe, 0xfc],
        },
        Extension::ServerNameAck,
        Extension::KeyShareServer(share),
    ];
    for x in wrong {
        let e = [x];
        assert_eq!(
            ch(Some(Extensions::new(&e))).encode_to_vec(),
            Err(EncodeError::WrongContext(x.ext_type().0)),
            "{x:?}"
        );
        assert!(!x.belongs_in(ExtensionContext::ClientHello));
    }
    // A cookie belongs in a ClientHello and a HelloRetryRequest only.
    let e = [Extension::Cookie(&[1])];
    assert_eq!(
        sh([1; 32], &e).encode_to_vec(),
        Err(EncodeError::WrongContext(44))
    );
    assert!(sh(HELLO_RETRY_REQUEST_RANDOM, &e).encode_to_vec().is_ok());
    // Unknown types that have no typed form are fine anywhere.
    let e = [Extension::Unknown {
        ext_type: ExtensionType::PADDING,
        data: &[0; 3],
    }];
    assert!(ch(Some(Extensions::new(&e))).encode_to_vec().is_ok());
    assert!(sh([1; 32], &e).encode_to_vec().is_ok());
    // A duplicate type.
    let e = [
        Extension::ExtendedMasterSecret,
        Extension::ExtendedMasterSecret,
    ];
    assert_eq!(
        ch(Some(Extensions::new(&e))).encode_to_vec(),
        Err(EncodeError::DuplicateExtension(23))
    );
}

#[test]
fn decoded_blocks_are_checked_when_moved_to_another_message() {
    let d = vector("dimpl-0.9.0_dtls13_00_c2s.bin");
    let Some(Ok(RawRecord::Plaintext(p))) = records(&d).next() else {
        panic!()
    };
    let f = handshake_fragments(p.fragment).next().unwrap().unwrap();
    let hello = ClientHello::decode_exact(f.fragment).unwrap();
    let ext = hello.extensions.unwrap();
    let mut moved = sh([1; 32], &[]);
    moved.extensions = Some(ext);
    assert_eq!(moved.encode_to_vec(), Err(EncodeError::WrongContext(43)));
    // In its own context the decoded bytes are written back unchanged.
    assert_eq!(hello.encode_to_vec().unwrap(), f.fragment);
}

#[test]
fn caps_are_receiver_policy_not_encoder_rules() {
    // Encoding follows the specifications only; decoding applies Limits.
    let ks: Vec<_> = (0..17u16)
        .map(|g| KeyShareEntry {
            group: NamedGroup(g),
            key_exchange: &[1],
        })
        .collect();
    let e = [Extension::KeyShareClient(List::from_items(&ks))];
    let b = ch(Some(Extensions::new(&e))).encode_to_vec().unwrap();
    fails(
        ClientHello::decode_exact(&b),
        DecodeErrorKind::LimitExceeded {
            limit: "max_key_shares",
            max: 16,
        },
    );
    assert!(ClientHello::decode_exact_with(&b, Limits::NONE).is_ok());

    let types: Vec<_> = (0x1000u16..0x1000 + 65)
        .map(|t| Extension::Unknown {
            ext_type: ExtensionType(t),
            data: &[],
        })
        .collect();
    let b = ch(Some(Extensions::new(&types))).encode_to_vec().unwrap();
    fails(
        ClientHello::decode_exact(&b),
        DecodeErrorKind::LimitExceeded {
            limit: "max_extensions",
            max: 64,
        },
    );
    assert!(ClientHello::decode_exact_with(&b, Limits::NONE).is_ok());
}

#[test]
fn duplicates_are_reported_at_the_start_of_their_vector() {
    // extension_data of key_share starts at 4; of server_name too.
    let ks = [0u8, 51, 0, 12, 0, 10, 0, 0x1d, 0, 1, 9, 0, 0x1d, 0, 1, 9];
    let mut r = Reader::new(&ks);
    let e = Extension::decode(&mut r, ExtensionContext::ClientHello).unwrap_err();
    assert_eq!(
        (e.kind, e.offset),
        (DecodeErrorKind::DuplicateEntry(0x1d), 4)
    );
    let sni = [0u8, 0, 0, 10, 0, 8, 0, 0, 1, b'a', 0, 0, 1, b'b'];
    let mut r = Reader::new(&sni);
    let e = Extension::decode(&mut r, ExtensionContext::ClientHello).unwrap_err();
    assert_eq!((e.kind, e.offset), (DecodeErrorKind::DuplicateEntry(0), 4));
}

// ---------------------------------------------------------------------------
// 3. Lists cannot carry unchecked bytes.

#[test]
fn lists_come_from_items_or_from_decoding() {
    let l = List::from_items(&[CipherSuite::TLS_AES_128_GCM_SHA256, CipherSuite(0x0a0a)]);
    assert_eq!((l.len(), l.wire_bytes()), (2, None));
    let mut c = ch(None);
    c.cipher_suites = l;
    let b = c.encode_to_vec().unwrap();
    let d = ClientHello::decode_exact(&b).unwrap();
    assert_eq!(d.cipher_suites, l);
    assert_eq!(d.cipher_suites.len(), 2);
    assert_eq!(
        d.cipher_suites.wire_bytes(),
        Some(&[0x13, 0x01, 0x0a, 0x0a][..])
    );
}

// ---------------------------------------------------------------------------
// 4. Decoding is linear whatever the caps.

/// Generous: the quadratic version took far longer than this in a debug
/// build; the linear one takes milliseconds.
const LINEAR: Duration = Duration::from_secs(3);

#[test]
fn many_key_shares_without_caps_decode_in_linear_time() {
    let ks: Vec<_> = (0..13000u16)
        .map(|g| KeyShareEntry {
            group: NamedGroup(g),
            key_exchange: &[1],
        })
        .collect();
    let e = [Extension::KeyShareClient(List::from_items(&ks))];
    let b = ch(Some(Extensions::new(&e))).encode_to_vec().unwrap();
    let t = Instant::now();
    let c = ClientHello::decode_exact_with(&b, Limits::NONE).unwrap();
    for _ in 0..100 {
        assert_eq!(c.key_shares().unwrap().len(), 13000);
    }
    assert!(t.elapsed() < LINEAR, "{:?}", t.elapsed());
}

#[test]
fn many_extensions_without_caps_decode_in_linear_time() {
    let types: Vec<_> = (0..16000u16)
        .map(|t| Extension::Unknown {
            ext_type: ExtensionType(t.wrapping_add(0x2000)),
            data: &[],
        })
        .collect();
    let b = ch(Some(Extensions::new(&types))).encode_to_vec().unwrap();
    let t = Instant::now();
    let c = ClientHello::decode_exact_with(&b, Limits::NONE).unwrap();
    assert_eq!(c.extensions().len(), 16000);
    assert!(c.extensions().get(ExtensionType(0x2000 + 15999)).is_some());
    assert!(t.elapsed() < LINEAR, "{:?}", t.elapsed());
    // A duplicate at the very end is still found.
    let mut dup = types.clone();
    dup.push(types[0]);
    let b = ch(Some(Extensions::new(&dup))).encode_to_vec();
    assert_eq!(b, Err(EncodeError::DuplicateExtension(0x2000)));
}

// ---------------------------------------------------------------------------
// 6. The unified header as AEAD additional data (RFC 9147 §4).

#[test]
fn unified_header_aad() {
    let d = vector("dimpl-0.9.0_dtls13_03_s2c.bin");
    let mut it = records(&d);
    let first = it.next().unwrap().unwrap();
    let mut at = first.wire_len();
    for r in it {
        let RawRecord::Unified(u) = r.unwrap() else {
            panic!()
        };
        let mut buf = [0u8; 32];
        // With the sequence number as on the wire: the header bytes as sent.
        let aad = u.header.aad(u.body.len(), &mut buf).unwrap();
        assert_eq!(aad, &d[at..at + u.header.len()]);
        // With the decrypted sequence number substituted: only it changes.
        let mut h = u.header;
        h.sequence = 0x0001;
        let aad = h.aad(u.body.len(), &mut buf).unwrap().to_vec();
        assert_eq!(aad[0], d[at]);
        assert_eq!(&aad[1..3], &[0, 1]);
        assert_eq!(
            &aad[3..5],
            &d[at + 3..at + 5],
            "the length field is in the AAD"
        );
        at += u.header.len() + u.body.len();
    }
    // The minimal form and a connection ID.
    let h = UnifiedHeader {
        cid: None,
        sequence: 7,
        sequence_16bit: false,
        length_present: false,
        epoch_low: 3,
    };
    assert_eq!(h.aad(100, &mut [0; 8]).unwrap(), &[0x23, 7]);
    let h = UnifiedHeader {
        cid: Some(&[9, 9]),
        sequence: 0x102,
        sequence_16bit: true,
        length_present: true,
        epoch_low: 0,
    };
    assert_eq!(h.aad(5, &mut [0; 8]).unwrap(), &[0x3c, 9, 9, 1, 2, 0, 5]);
    assert_eq!(
        h.aad(5, &mut [0; 3]),
        Err(EncodeError::BufferTooSmall { needed: 4 })
    );
    assert!(matches!(
        h.aad(0x10000, &mut [0; 8]),
        Err(EncodeError::LengthOutOfRange { .. })
    ));
}

// ---------------------------------------------------------------------------
// 7. The inner plaintext is at most 2^14 + 1 bytes (RFC 8446 §5.4).

#[test]
fn inner_plaintext_is_capped() {
    let content = vec![1u8; 1 << 14];
    let max = InnerPlaintext {
        content: &content,
        content_type: ContentType::APPLICATION_DATA,
        padding: 0,
    };
    assert_eq!(max.encoded_len(), Ok(InnerPlaintext::MAX_LEN));
    let over = InnerPlaintext { padding: 1, ..max };
    assert!(matches!(
        over.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            len: 16386,
            hi: 16385,
            ..
        })
    ));
    let pad = InnerPlaintext {
        content: &[],
        content_type: ContentType::ALERT,
        padding: 1 << 14,
    };
    assert_eq!(pad.encoded_len(), Ok(InnerPlaintext::MAX_LEN));
    let huge = InnerPlaintext {
        padding: usize::MAX,
        ..pad
    };
    assert!(
        huge.encoded_len().is_err(),
        "rejected without walking the padding"
    );
}

// ---------------------------------------------------------------------------
// 8. Boundaries of the vectors (min, max, max + 1).

#[test]
fn certificate_data_u24_boundaries() {
    fn cert(len: usize) -> Vec<u8> {
        let data = vec![0x30; len];
        let entry = [CertificateEntry {
            cert_data: &data,
            extensions: Extensions::EMPTY,
        }];
        let c = Certificate {
            certificate_request_context: &[],
            certificate_list: List::from_items(&entry),
        };
        c.encode_to_vec().unwrap()
    }
    // cert_data<1..2^24-1> inside certificate_list<0..2^24-1>: the largest
    // entry that fits is 2^24-1 minus 5 bytes of entry framing.
    for len in [1, 0xff, 0x100, 0xffff, 0x10000, 0xff_ffff - 5] {
        let b = cert(len);
        let c = Certificate::decode_exact(&b).unwrap();
        assert_eq!(
            c.certificate_list.iter().next().unwrap().cert_data.len(),
            len
        );
    }
    let data = vec![0x30; 0xff_ffff - 4];
    let entry = [CertificateEntry {
        cert_data: &data,
        extensions: Extensions::EMPTY,
    }];
    let c = Certificate {
        certificate_request_context: &[],
        certificate_list: List::from_items(&entry),
    };
    assert!(matches!(
        c.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            field: "certificate_list",
            ..
        })
    ));
}

#[test]
fn extension_data_and_vector_maxima() {
    // extension_data<0..2^16-1> at its maximum, standalone.
    let data = vec![0u8; 0xffff];
    let e = Extension::Unknown {
        ext_type: ExtensionType(0x1234),
        data: &data,
    };
    let b = e.encode_to_vec().unwrap();
    let mut r = Reader::new(&b);
    assert_eq!(
        Extension::decode(&mut r, ExtensionContext::ClientHello).unwrap(),
        e
    );
    let data = vec![0u8; 0x10000];
    let e = Extension::Unknown {
        ext_type: ExtensionType(0x1234),
        data: &data,
    };
    assert!(matches!(
        e.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            field: "extension_data",
            ..
        })
    ));
    // versions<2..254>: 127 versions, then 128.
    let v: Vec<_> = (0..127u16).map(ProtocolVersion).collect();
    let e = [Extension::SupportedVersions(List::from_items(&v))];
    let b = ch(Some(Extensions::new(&e))).encode_to_vec().unwrap();
    assert_eq!(
        ClientHello::decode_exact(&b)
            .unwrap()
            .supported_versions()
            .unwrap()
            .len(),
        127
    );
    let v: Vec<_> = (0..128u16).map(ProtocolVersion).collect();
    let e = [Extension::SupportedVersions(List::from_items(&v))];
    assert!(matches!(
        ch(Some(Extensions::new(&e))).encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            field: "versions",
            ..
        })
    ));
    // Empty vectors where the minimum is 0 and where it is not.
    let e = [Extension::KeyShareClient(List::from_items(&[]))];
    assert!(ch(Some(Extensions::new(&e))).encode_to_vec().is_ok());
    let e = [Extension::SupportedGroups(List::from_items(&[]))];
    assert!(matches!(
        ch(Some(Extensions::new(&e))).encode_to_vec(),
        Err(EncodeError::LengthOutOfRange { lo: 2, .. })
    ));
    // legacy_cookie<0..2^8-1> at 255 and 256.
    let mut c = ch(None);
    let cookie = [5u8; 256];
    c.cookie = &cookie[..255];
    let b = c.encode_to_vec().unwrap();
    assert_eq!(ClientHello::decode_exact(&b).unwrap().cookie.len(), 255);
    c.cookie = &cookie;
    assert!(matches!(
        c.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange {
            field: "cookie",
            ..
        })
    ));
}
