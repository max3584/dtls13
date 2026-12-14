//! Extensions: RFC 8446 §4.2 (and §4.2.1 to §4.2.8), RFC 6066 §3, RFC 7301
//! §3.1, RFC 7627 §5.1, RFC 8449 §4, RFC 5746 §3.2, RFC 8422 §5.1, RFC 8701,
//! RFC 10024 §4.

mod common;

use ExtensionContext as C;
use common::fails;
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

fn ext(t: u16, data: &[u8]) -> Vec<u8> {
    let mut v = t.to_be_bytes().to_vec();
    v.extend(v16(data));
    v
}

/// Decodes one extension that must fill `b`.
fn dec(ctx: ExtensionContext, b: &[u8]) -> Result<Extension<'_>, DecodeError> {
    dec_with(ctx, b, Limits::default())
}

fn dec_with(ctx: ExtensionContext, b: &[u8], limits: Limits) -> Result<Extension<'_>, DecodeError> {
    let mut r = Reader::with_limits(b, limits);
    let e = Extension::decode(&mut r, ctx)?;
    r.finish()?;
    Ok(e)
}

/// Decodes, checks the variant, re-encodes to the same bytes, and checks
/// that every truncation of the extension fails with `Truncated`.
fn good<'a>(ctx: ExtensionContext, b: &'a [u8]) -> Extension<'a> {
    let e = dec(ctx, b).unwrap_or_else(|e| panic!("{ctx:?}: {e}"));
    assert_eq!(e.encode_to_vec().unwrap(), b, "{ctx:?} {e:?}");
    assert_eq!(e.ext_type().0, u16::from_be_bytes([b[0], b[1]]));
    for n in 0..b.len() {
        fails(dec(ctx, &b[..n]), DecodeErrorKind::Truncated);
    }
    e
}

fn lor(len: usize, lo: usize, hi: usize) -> DecodeErrorKind {
    DecodeErrorKind::LengthOutOfRange { len, lo, hi }
}

#[test]
fn server_name() {
    let b = ext(0, &v16(&[&[0u8][..], &v16(b"example.com")].concat()));
    let Extension::ServerName(names) = good(C::ClientHello, &b) else {
        panic!()
    };
    let n: Vec<_> = names.iter().collect();
    assert_eq!(
        n,
        [ServerName {
            name_type: 0,
            name: b"example.com"
        }]
    );
    // A different name type is kept (every type starts with a 16-bit length).
    let two = ext(
        0,
        &v16(&[&[0u8][..], &v16(b"a"), &[7], &v16(b"opaque")].concat()),
    );
    let Extension::ServerName(names) = good(C::ClientHello, &two) else {
        panic!()
    };
    assert_eq!(names.len(), 2);
    // At most one name per type (RFC 6066 §3).
    let dup = ext(
        0,
        &v16(&[&[0u8][..], &v16(b"a"), &[0], &v16(b"b")].concat()),
    );
    let e = dec(C::ClientHello, &dup).unwrap_err();
    assert_eq!(e.kind, DecodeErrorKind::DuplicateEntry(0));
    assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
    fails(dec(C::ClientHello, &ext(0, &v16(&[]))), lor(0, 1, 0xffff));
    fails(
        dec(C::ClientHello, &ext(0, &v16(&[0, 0, 0]))),
        lor(0, 1, 0xffff),
    );
    // The server's acknowledgement is empty.
    for ctx in [C::ServerHello, C::EncryptedExtensions] {
        assert_eq!(good(ctx, &ext(0, &[])), Extension::ServerNameAck);
        fails(dec(ctx, &ext(0, &[0])), DecodeErrorKind::TrailingBytes);
    }
}

#[test]
fn supported_groups() {
    let b = ext(
        10,
        &v16(&[0x0a, 0x0a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]),
    );
    for ctx in [C::ClientHello, C::EncryptedExtensions] {
        let Extension::SupportedGroups(g) = good(ctx, &b) else {
            panic!()
        };
        assert_eq!(
            g.iter().collect::<Vec<_>>(),
            [
                NamedGroup(0x0a0a),
                NamedGroup::X25519_MLKEM768,
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1
            ]
        );
    }
    fails(dec(C::ClientHello, &ext(10, &v16(&[]))), lor(0, 2, 0xffff));
    fails(
        dec(C::ClientHello, &ext(10, &v16(&[0, 0x1d, 0]))),
        DecodeErrorKind::Truncated,
    );
    assert!(matches!(
        dec(C::ServerHello, &b),
        Ok(Extension::Unknown { .. })
    ));
}

#[test]
fn ec_point_formats() {
    let b = ext(11, &v8(&[0]));
    for ctx in [C::ClientHello, C::ServerHello] {
        assert_eq!(good(ctx, &b), Extension::EcPointFormats(&[0]));
    }
    fails(dec(C::ClientHello, &ext(11, &v8(&[]))), lor(0, 1, 255));
}

#[test]
fn signature_algorithms_and_cert() {
    for t in [13u16, 50] {
        let b = ext(t, &v16(&[0x04, 0x03, 0x08, 0x07, 0x05, 0x03, 0x1a, 0x1a]));
        for ctx in [C::ClientHello, C::CertificateRequest] {
            let e = good(ctx, &b);
            let list = match e {
                Extension::SignatureAlgorithms(l) if t == 13 => l,
                Extension::SignatureAlgorithmsCert(l) if t == 50 => l,
                other => panic!("{other:?}"),
            };
            assert!(list.contains(&SignatureScheme::ED25519));
            assert!(list.contains(&SignatureScheme(0x1a1a)), "GREASE kept");
        }
        fails(dec(C::ClientHello, &ext(t, &v16(&[]))), lor(0, 2, 0xfffe));
        assert!(matches!(
            dec(C::EncryptedExtensions, &b),
            Ok(Extension::Unknown { .. })
        ));
    }
}

#[test]
fn alpn() {
    let b = ext(16, &v16(&[v8(b"h2"), v8(b"http/1.1")].concat()));
    for ctx in [C::ClientHello, C::ServerHello, C::EncryptedExtensions] {
        let Extension::Alpn(names) = good(ctx, &b) else {
            panic!()
        };
        assert_eq!(
            names.iter().map(|p| p.0).collect::<Vec<_>>(),
            [&b"h2"[..], b"http/1.1"]
        );
    }
    let one = ext(16, &v16(&v8(b"webrtc")));
    assert!(matches!(good(C::EncryptedExtensions, &one), Extension::Alpn(l) if l.len() == 1));
    fails(dec(C::ClientHello, &ext(16, &v16(&[]))), lor(0, 2, 0xffff));
    fails(
        dec(C::ClientHello, &ext(16, &v16(&[0, 2, 1, 0x41]))),
        lor(0, 1, 255),
    );
}

#[test]
fn extended_master_secret() {
    // RFC 7627 §5.1: "the entire encoding of the extension is 00 17 00 00".
    for ctx in [C::ClientHello, C::ServerHello] {
        assert_eq!(
            good(ctx, &[0x00, 0x17, 0x00, 0x00]),
            Extension::ExtendedMasterSecret
        );
        fails(dec(ctx, &ext(23, &[0])), DecodeErrorKind::TrailingBytes);
    }
}

#[test]
fn record_size_limit() {
    for ctx in [C::ClientHello, C::ServerHello, C::EncryptedExtensions] {
        assert_eq!(
            good(ctx, &ext(28, &[0x40, 0x01])),
            Extension::RecordSizeLimit(16385)
        );
        assert_eq!(
            good(ctx, &ext(28, &[0x00, 0x40])),
            Extension::RecordSizeLimit(64)
        );
        // RFC 8449 §4: a value below 64 is illegal_parameter.
        let e = dec(ctx, &ext(28, &[0x00, 0x3f])).unwrap_err();
        assert_eq!(e.kind, DecodeErrorKind::IllegalValue("record_size_limit"));
        assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
        fails(
            dec(ctx, &ext(28, &[0x01, 0x00, 0x00])),
            DecodeErrorKind::TrailingBytes,
        );
    }
    assert_eq!(
        Extension::RecordSizeLimit(63).encode_to_vec(),
        Err(EncodeError::IllegalValue("record_size_limit"))
    );
}

#[test]
fn renegotiation_info() {
    // RFC 5746 §3.2: initial handshake encoding "ff 01 00 01 00".
    for ctx in [C::ClientHello, C::ServerHello] {
        assert_eq!(
            good(ctx, &[0xff, 0x01, 0x00, 0x01, 0x00]),
            Extension::RenegotiationInfo(&[])
        );
        assert_eq!(
            good(ctx, &ext(0xff01, &v8(&[9; 24]))),
            Extension::RenegotiationInfo(&[9; 24])
        );
    }
    fails(
        dec(C::ClientHello, &ext(0xff01, &[])),
        DecodeErrorKind::Truncated,
    );
}

#[test]
fn supported_versions() {
    let b = ext(43, &v8(&[0xfe, 0xfc, 0xfe, 0xfd, 0x7a, 0x7a]));
    let Extension::SupportedVersions(v) = good(C::ClientHello, &b) else {
        panic!()
    };
    assert_eq!(
        v.iter().collect::<Vec<_>>(),
        [
            ProtocolVersion::DTLS1_3,
            ProtocolVersion::DTLS1_2,
            ProtocolVersion(0x7a7a)
        ]
    );
    fails(dec(C::ClientHello, &ext(43, &v8(&[]))), lor(0, 2, 254));
    fails(dec(C::ClientHello, &ext(43, &v8(&[0xfe]))), lor(1, 2, 254));
    let max: Vec<u8> = [0xfe, 0xfd].repeat(127);
    assert!(dec(C::ClientHello, &ext(43, &v8(&max))).is_ok());
    let mut over = max.clone();
    over.push(0xfe);
    fails(dec(C::ClientHello, &ext(43, &v8(&over))), lor(255, 2, 254));
    for ctx in [C::ServerHello, C::HelloRetryRequest] {
        assert_eq!(
            good(ctx, &ext(43, &[0xfe, 0xfc])),
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3)
        );
        fails(
            dec(ctx, &ext(43, &[0xfe, 0xfc, 0])),
            DecodeErrorKind::TrailingBytes,
        );
    }
}

#[test]
fn cookie() {
    for ctx in [C::ClientHello, C::HelloRetryRequest] {
        assert_eq!(
            good(ctx, &ext(44, &v16(&[1, 2, 3]))),
            Extension::Cookie(&[1, 2, 3])
        );
        fails(dec(ctx, &ext(44, &v16(&[]))), lor(0, 1, 0xffff));
    }
    assert!(matches!(
        dec(C::ServerHello, &ext(44, &v16(&[1]))),
        Ok(Extension::Unknown { .. })
    ));
}

#[test]
fn certificate_authorities() {
    let b = ext(
        47,
        &v16(&[v16(&[0x30, 0x00]), v16(&[0x30, 0x03, 1, 2, 3])].concat()),
    );
    for ctx in [C::ClientHello, C::CertificateRequest] {
        let Extension::CertificateAuthorities(cas) = good(ctx, &b) else {
            panic!()
        };
        assert_eq!(cas.len(), 2);
    }
    fails(
        dec(C::ClientHello, &ext(47, &v16(&v16(&[])))),
        lor(2, 3, 0xffff),
    );
    fails(
        dec(C::ClientHello, &ext(47, &v16(&[0, 0, 0]))),
        lor(0, 1, 0xffff),
    );
}

fn share(group: u16, len: usize) -> Vec<u8> {
    let mut v = group.to_be_bytes().to_vec();
    v.extend(v16(&vec![0x42; len]));
    v
}

#[test]
fn key_share_client_hello() {
    // X25519MLKEM768 (RFC 10024 §4.1: 1216 bytes), X25519 and a GREASE group.
    let b = ext(
        51,
        &v16(&[share(0x2a2a, 1), share(0x11ec, 1216), share(0x001d, 32)].concat()),
    );
    let Extension::KeyShareClient(list) = good(C::ClientHello, &b) else {
        panic!()
    };
    let shares: Vec<_> = list.iter().collect();
    assert_eq!(shares.len(), 3);
    assert!(shares.iter().all(KeyShareEntry::client_len_ok));
    assert_eq!(shares[1].group, NamedGroup::X25519_MLKEM768);
    assert_eq!(shares[1].key_exchange.len(), 1216);
    // An empty list is allowed (the client asks for a HelloRetryRequest).
    assert!(
        matches!(good(C::ClientHello, &ext(51, &v16(&[]))), Extension::KeyShareClient(l) if l.is_empty())
    );
    // key_exchange<1..2^16-1>.
    fails(
        dec(C::ClientHello, &ext(51, &v16(&share(0x001d, 0)))),
        lor(0, 1, 0xffff),
    );
    // One share per group (RFC 8446 §4.2.8).
    let dup = ext(
        51,
        &v16(&[share(0x001d, 32), share(0x0017, 65), share(0x001d, 32)].concat()),
    );
    let e = dec(C::ClientHello, &dup).unwrap_err();
    assert_eq!(e.kind, DecodeErrorKind::DuplicateEntry(0x001d));
    assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
}

#[test]
fn key_share_count_cap() {
    let max = Limits::DEFAULT.max_key_shares;
    let shares = |n: usize| {
        ext(
            51,
            &v16(&(0..n)
                .flat_map(|i| share(0x0100 + i as u16, 1))
                .collect::<Vec<_>>()),
        )
    };
    assert!(dec(C::ClientHello, &shares(max)).is_ok());
    let e = dec(C::ClientHello, &shares(max + 1)).unwrap_err();
    assert_eq!(
        e.kind,
        DecodeErrorKind::LimitExceeded {
            limit: "max_key_shares",
            max
        }
    );
    assert_eq!(e.alert(), Some(AlertDescription::DECODE_ERROR));
    let mut l = Limits::default();
    l.max_key_shares = 2;
    assert!(dec_with(C::ClientHello, &shares(2), l).is_ok());
    fails(
        dec_with(C::ClientHello, &shares(3), l),
        DecodeErrorKind::LimitExceeded {
            limit: "max_key_shares",
            max: 2,
        },
    );
}

#[test]
fn key_share_lengths_per_group() {
    // RFC 8446 §4.2.8.2 and RFC 10024 §4.1, §4.2.
    let table = [
        (NamedGroup::X25519, 32, 32),
        (NamedGroup::SECP256R1, 65, 65),
        (NamedGroup::SECP384R1, 97, 97),
        (NamedGroup::X25519_MLKEM768, 1216, 1120),
        (NamedGroup::SECP256R1_MLKEM768, 1249, 1153),
        (NamedGroup::SECP384R1_MLKEM1024, 1665, 1665),
    ];
    for (g, c, s) in table {
        assert_eq!(
            (g.client_share_len(), g.server_share_len()),
            (Some(c), Some(s)),
            "{g:?}"
        );
        let data = vec![0u8; c];
        let e = KeyShareEntry {
            group: g,
            key_exchange: &data,
        };
        assert!(e.client_len_ok());
        assert_eq!(e.server_len_ok(), c == s);
        let short = KeyShareEntry {
            group: g,
            key_exchange: &data[1..],
        };
        assert!(!short.client_len_ok());
    }
    assert_eq!(NamedGroup(0x0a0a).client_share_len(), None);
    assert!(
        KeyShareEntry {
            group: NamedGroup(0x0a0a),
            key_exchange: &[1]
        }
        .client_len_ok()
    );
    assert_eq!(NamedGroup::X25519_MLKEM768.0, 4588, "RFC 10024 §7.1");
}

#[test]
fn key_share_server_hello_and_retry_request() {
    let b = ext(51, &share(0x11ec, 1120));
    let Extension::KeyShareServer(s) = good(C::ServerHello, &b) else {
        panic!()
    };
    assert!(s.server_len_ok());
    let b = ext(51, &[0x11, 0xec]);
    assert_eq!(
        good(C::HelloRetryRequest, &b),
        Extension::KeyShareHelloRetryRequest(NamedGroup::X25519_MLKEM768)
    );
    fails(
        dec(C::HelloRetryRequest, &ext(51, &[0x11, 0xec, 0])),
        DecodeErrorKind::TrailingBytes,
    );
    // In a message without key_share, it is kept raw.
    assert!(matches!(
        dec(C::EncryptedExtensions, &b),
        Ok(Extension::Unknown { .. })
    ));
}

#[test]
fn unknown_extensions_are_kept() {
    for ctx in [
        C::ClientHello,
        C::ServerHello,
        C::HelloRetryRequest,
        C::EncryptedExtensions,
        C::Certificate,
        C::CertificateRequest,
        C::NewSessionTicket,
    ] {
        for t in [0x0a0a, 0xfafa, 21, 41, 45, 0xfe00, 0xffff] {
            let b = ext(t, &[1, 2, 3]);
            assert_eq!(
                good(ctx, &b),
                Extension::Unknown {
                    ext_type: ExtensionType(t),
                    data: &[1, 2, 3]
                }
            );
            let b = ext(t, &[]);
            assert_eq!(
                good(ctx, &b),
                Extension::Unknown {
                    ext_type: ExtensionType(t),
                    data: &[]
                }
            );
        }
    }
}

#[test]
fn extension_data_overruns() {
    let mut b = ext(43, &v8(&[0xfe, 0xfc]));
    b[3] += 1;
    fails(dec(C::ClientHello, &b), DecodeErrorKind::Truncated);
    let mut b = ext(43, &v8(&[0xfe, 0xfc]));
    b[4] += 1; // the inner list claims more than extension_data holds
    fails(dec(C::ClientHello, &b), DecodeErrorKind::Truncated);
    let mut b = ext(43, &v8(&[0xfe, 0xfc]));
    b[4] -= 1; // and less: the rest is trailing inside extension_data
    fails(
        dec(C::ClientHello, &b),
        DecodeErrorKind::LengthOutOfRange {
            len: 1,
            lo: 2,
            hi: 254,
        },
    );
}

// ---------------------------------------------------------------------------
// Extension blocks.

fn block(ctx: ExtensionContext, b: &[u8]) -> Result<Extensions<'_>, DecodeError> {
    block_with(ctx, b, Limits::default())
}

fn block_with(ctx: ExtensionContext, b: &[u8], l: Limits) -> Result<Extensions<'_>, DecodeError> {
    let mut r = Reader::with_limits(b, l);
    let e = Extensions::decode(&mut r, ctx, 0, 0xffff)?;
    r.finish()?;
    Ok(e)
}

#[test]
fn duplicate_extensions_are_refused() {
    // RFC 8446 §4.2: "There MUST NOT be more than one extension of the same
    // type in a given extension block."
    let samples: Vec<Vec<u8>> = vec![
        ext(0, &v16(&[&[0u8][..], &v16(b"a")].concat())),
        ext(10, &v16(&[0, 0x1d])),
        ext(13, &v16(&[4, 3])),
        ext(16, &v16(&v8(b"x"))),
        ext(23, &[]),
        ext(28, &[0, 64]),
        ext(43, &v8(&[0xfe, 0xfc])),
        ext(44, &v16(&[1])),
        ext(51, &v16(&[])),
        ext(0xff01, &v8(&[])),
        ext(0x0a0a, &[]),
    ];
    for s in &samples {
        let t = u16::from_be_bytes([s[0], s[1]]);
        for other in [ext(0x1234, &[]), Vec::new()] {
            let b = v16(&[s.clone(), other.clone(), s.clone()].concat());
            let e = block(C::ClientHello, &b).unwrap_err();
            assert_eq!(e.kind, DecodeErrorKind::DuplicateExtension(t));
            assert_eq!(e.alert(), Some(AlertDescription::ILLEGAL_PARAMETER));
        }
    }
    // Every sample once: fine, in any order.
    let all = v16(&samples.concat());
    let e = block(C::ClientHello, &all).unwrap();
    assert_eq!(e.len(), samples.len());
    let rev = v16(&samples.iter().rev().flatten().copied().collect::<Vec<u8>>());
    let r = block(C::ClientHello, &rev).unwrap();
    for x in e.iter() {
        assert_eq!(r.get(x.ext_type()), Some(x));
    }
    // Encoding refuses duplicates too.
    let items = [
        Extension::ExtendedMasterSecret,
        Extension::ExtendedMasterSecret,
    ];
    let mut w = Writer::counting();
    assert_eq!(
        Extensions::new(&items).encode(&mut w, ExtensionContext::ClientHello, 0, 0xffff),
        Err(EncodeError::DuplicateExtension(23))
    );
}

#[test]
fn extension_count_cap() {
    let max = Limits::DEFAULT.max_extensions;
    let many = |n: usize| {
        v16(&(0..n)
            .flat_map(|i| ext(0x1000 + i as u16, &[]))
            .collect::<Vec<_>>())
    };
    let (at, over) = (many(max), many(max + 1));
    assert_eq!(block(C::ClientHello, &at).unwrap().len(), max);
    let e = block(C::ClientHello, &over).unwrap_err();
    assert_eq!(
        e.kind,
        DecodeErrorKind::LimitExceeded {
            limit: "max_extensions",
            max
        }
    );
    let mut l = Limits::default();
    l.max_extensions = 3;
    let (three, four) = (many(3), many(4));
    assert!(block_with(C::ClientHello, &three, l).is_ok());
    fails(
        block_with(C::ClientHello, &four, l),
        DecodeErrorKind::LimitExceeded {
            limit: "max_extensions",
            max: 3,
        },
    );
    // Iterating a block decoded under loose limits works.
    l.max_extensions = 1000;
    let b = many(200);
    assert_eq!(
        block_with(C::ClientHello, &b, l).unwrap().iter().count(),
        200
    );
}

#[test]
fn extension_block_truncations_and_overruns() {
    let b = v16(&[ext(43, &v8(&[0xfe, 0xfc])), ext(23, &[]), ext(0x0a0a, &[0])].concat());
    for n in 0..b.len() {
        fails(block(C::ClientHello, &b[..n]), DecodeErrorKind::Truncated);
    }
    let mut over = b.clone();
    over[1] += 1;
    fails(block(C::ClientHello, &over), DecodeErrorKind::Truncated);
    let mut short = b.clone();
    short[1] -= 1; // the last extension's data now overruns the block
    fails(block(C::ClientHello, &short), DecodeErrorKind::Truncated);
    let mut r = Reader::new(&[0, 0]);
    fails(
        Extensions::decode(&mut r, C::CertificateRequest, 2, 0xffff),
        DecodeErrorKind::LengthOutOfRange {
            len: 0,
            lo: 2,
            hi: 0xffff,
        },
    );
}

#[test]
fn built_and_decoded_blocks_compare_equal() {
    let names = [ProtocolName(b"h2")];
    let groups = [NamedGroup::X25519_MLKEM768, NamedGroup::X25519];
    let ks_data = [7u8; 32];
    let shares = [KeyShareEntry {
        group: NamedGroup::X25519,
        key_exchange: &ks_data,
    }];
    let items = [
        Extension::Alpn(List::from_items(&names)),
        Extension::SupportedGroups(List::from_items(&groups)),
        Extension::KeyShareClient(List::from_items(&shares)),
        Extension::Unknown {
            ext_type: ExtensionType(0x5a5a),
            data: &[],
        },
    ];
    let built = Extensions::new(&items);
    let mut w = Writer::counting();
    built
        .encode(&mut w, ExtensionContext::ClientHello, 0, 0xffff)
        .unwrap();
    let mut out = vec![0; w.written()];
    built
        .encode(
            &mut Writer::new(&mut out),
            ExtensionContext::ClientHello,
            0,
            0xffff,
        )
        .unwrap();
    let decoded = block(C::ClientHello, &out).unwrap();
    assert_eq!(decoded, built);
    assert!(decoded.contains(ExtensionType::KEY_SHARE));
    assert!(!decoded.contains(ExtensionType::COOKIE));
    assert_eq!(format!("{decoded:?}"), format!("{built:?}"));
}

#[test]
fn grease_values() {
    // RFC 8701 §2.
    let grease: Vec<u16> = (0..16)
        .map(|i| (i << 12) | 0x0a00 | (i << 4) | 0x0a)
        .collect();
    assert_eq!(grease[0], 0x0a0a);
    assert_eq!(grease[15], 0xfafa);
    for g in 0..=u16::MAX {
        assert_eq!(is_grease(g), grease.contains(&g), "{g:#x}");
    }
}

#[test]
fn debug_names() {
    assert_eq!(
        format!("{:?}", NamedGroup::X25519_MLKEM768),
        "NamedGroup(X25519MLKEM768)"
    );
    assert_eq!(format!("{:?}", NamedGroup(0x0a0a)), "NamedGroup(0xa0a)");
    assert_eq!(ExtensionType::KEY_SHARE.name(), Some("key_share"));
    assert_eq!(ProtocolVersion::DTLS1_3.0, 0xfefc);
    assert_eq!(ContentType::ACK.0, 26);
}

#[test]
fn names_are_the_iana_names() {
    // the TLS registries at https://www.iana.org/assignments/tls-parameters
    // and tls-extensiontype-values (checked 2026-12), with the `_RESERVED`
    // suffix of the values TLS 1.3 no longer uses left out
    let groups = [
        (NamedGroup::SECP256R1, "secp256r1"),
        (NamedGroup::SECP384R1, "secp384r1"),
        (NamedGroup::SECP521R1, "secp521r1"),
        (NamedGroup::X25519, "x25519"),
        (NamedGroup::X448, "x448"),
        (NamedGroup::SECP256R1_MLKEM768, "SecP256r1MLKEM768"),
        (NamedGroup::X25519_MLKEM768, "X25519MLKEM768"),
        (NamedGroup::SECP384R1_MLKEM1024, "SecP384r1MLKEM1024"),
    ];
    for (g, name) in groups {
        assert_eq!(g.name(), Some(name));
    }
    assert_eq!(ContentType::ACK.name(), Some("ACK"));
    assert_eq!(ContentType::TLS12_CID.name(), Some("tls12_cid"));
    assert_eq!(
        HandshakeType::HELLO_VERIFY_REQUEST.name(),
        Some("hello_verify_request")
    );
    assert_eq!(HandshakeType::MESSAGE_HASH.name(), Some("message_hash"));
    assert_eq!(
        AlertDescription::NO_APPLICATION_PROTOCOL.name(),
        Some("no_application_protocol")
    );
    assert_eq!(
        CipherSuite::TLS_AES_128_GCM_SHA256.name(),
        Some("TLS_AES_128_GCM_SHA256")
    );
    assert_eq!(
        SignatureScheme::ECDSA_SECP256R1_SHA256.name(),
        Some("ecdsa_secp256r1_sha256")
    );
    assert_eq!(
        ExtensionType::ALPN.name(),
        Some("application_layer_protocol_negotiation")
    );
    assert_eq!(
        ExtensionType::EXTENDED_MASTER_SECRET.name(),
        Some("extended_main_secret")
    );
    assert_eq!(ProtocolVersion::DTLS1_2.name(), Some("DTLS 1.2"));
    assert_eq!(AlertLevel::FATAL.name(), Some("fatal"));
}
