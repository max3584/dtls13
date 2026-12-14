//! Record headers and demultiplexing: RFC 9147 §4 and §4.1, RFC 6347 §4.1,
//! RFC 9146 §4, RFC 8446 §5.2.

mod common;

use common::fails;
use dtls13::codec::*;

fn one(d: &[u8]) -> Result<RawRecord<'_>, RecordError> {
    let mut it = records(d);
    let r = it.next().expect("one record");
    if r.is_ok() {
        assert!(it.next().is_none(), "more than one record");
    }
    r
}

/// RFC 9147 Figure 4, left: a DTLSPlaintext record.
const PLAINTEXT: [u8; 16] = [
    22, 0xfe, 0xfd, // type, legacy_record_version
    0x00, 0x00, // epoch
    0x00, 0x00, 0x00, 0x00, 0x01, 0x02, // sequence_number
    0x00, 0x03, // length
    0xaa, 0xbb, 0xcc,
];

#[test]
fn plaintext_record() {
    let RawRecord::Plaintext(p) = one(&PLAINTEXT).unwrap() else {
        panic!()
    };
    assert_eq!(p.content_type, ContentType::HANDSHAKE);
    assert_eq!(p.version, ProtocolVersion::DTLS1_2);
    assert_eq!((p.epoch, p.sequence_number), (0, 0x0102));
    assert_eq!(p.fragment, &[0xaa, 0xbb, 0xcc]);
    assert_eq!(RawRecord::Plaintext(p).encode_to_vec().unwrap(), PLAINTEXT);
    assert_eq!(RawRecord::Plaintext(p).wire_len(), 16);
}

#[test]
fn plaintext_record_largest_fields() {
    let frag = vec![7u8; 0xffff];
    let p = PlaintextRecord {
        content_type: ContentType::ACK,
        version: ProtocolVersion(0xffff),
        epoch: 0xffff,
        sequence_number: (1 << 48) - 1,
        fragment: &frag,
    };
    let bytes = p.encode_to_vec().unwrap();
    assert_eq!(bytes.len(), 13 + 0xffff);
    assert_eq!(one(&bytes).unwrap(), RawRecord::Plaintext(p));
    let too_big = PlaintextRecord {
        sequence_number: 1 << 48,
        ..p
    };
    assert_eq!(
        too_big.encode_to_vec(),
        Err(EncodeError::IllegalValue("uint48"))
    );
    let long = vec![0u8; 0x10000];
    let too_long = PlaintextRecord {
        fragment: &long,
        ..p
    };
    assert!(matches!(
        too_long.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange { len: 0x10000, .. })
    ));
    let wrong_type = PlaintextRecord {
        content_type: ContentType(0x2f),
        ..p
    };
    assert_eq!(
        wrong_type.encode_to_vec(),
        Err(EncodeError::IllegalValue("DTLSPlaintext.type"))
    );
}

#[test]
fn plaintext_record_truncated_at_every_point() {
    for n in 1..PLAINTEXT.len() {
        fails(one(&PLAINTEXT[..n]), DecodeErrorKind::Truncated);
    }
}

#[test]
fn plaintext_record_length_overruns_datagram() {
    let mut d = PLAINTEXT;
    d[12] = 4;
    fails(one(&d), DecodeErrorKind::Truncated);
    d[11] = 0xff;
    fails(one(&d), DecodeErrorKind::Truncated);
}

#[test]
fn several_records_in_one_datagram() {
    let mut d = PLAINTEXT.to_vec();
    d.extend([21, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 9, 0, 2, 2, 40]);
    d.extend([0x24, 0x05, 0x00, 0x01, 0xee]); // unified, 8-bit seq, length 1
    d.extend([0x20, 0x06, 0x01, 0x02, 0x03]); // unified, no length: the rest
    let recs: Vec<_> = records(&d).collect::<Result<_, _>>().unwrap();
    assert_eq!(recs.len(), 4);
    let RawRecord::Plaintext(alert) = recs[1] else {
        panic!()
    };
    assert_eq!(
        (alert.content_type, alert.epoch, alert.sequence_number),
        (ContentType::ALERT, 1, 9)
    );
    assert_eq!(
        Alert::decode_exact(alert.fragment).unwrap().description,
        AlertDescription::HANDSHAKE_FAILURE
    );
    let RawRecord::Unified(u) = recs[3] else {
        panic!()
    };
    assert_eq!(u.body, &[1, 2, 3]);
    let mut offsets = records(&d);
    let mut at = 0;
    while let Some(r) = offsets.next() {
        at += r.unwrap().wire_len();
        assert_eq!(offsets.offset(), at);
    }
    assert_eq!(at, d.len());
}

#[test]
fn iteration_stops_after_an_error() {
    let mut d = PLAINTEXT.to_vec();
    d.push(0x55); // not a record type
    d.extend(PLAINTEXT);
    let mut it = records(&d);
    assert!(it.next().unwrap().is_ok());
    fails(it.next().unwrap(), DecodeErrorKind::UnknownRecordType(0x55));
    assert!(it.next().is_none());
    assert!(records(&[]).next().is_none());
}

#[test]
fn demultiplexing_table_for_every_first_byte() {
    // RFC 9147 §4.1, Figure 5.
    for b in 0..=255u8 {
        let expected = match b {
            20..=24 | 26 => RecordFormat::Plaintext,
            25 => RecordFormat::Tls12Cid,
            32..=63 => RecordFormat::Unified,
            _ => RecordFormat::Invalid,
        };
        assert_eq!(RecordFormat::of(b), expected, "byte {b}");
        let mut d = vec![b];
        d.resize(40, 0);
        let r = records(&d).next().unwrap();
        match expected {
            RecordFormat::Invalid => {
                let e = r.unwrap_err();
                assert_eq!(e.kind, DecodeErrorKind::UnknownRecordType(b));
                assert_eq!(e.alert(), None, "dropped silently, RFC 9147 §4.5.2");
            }
            RecordFormat::Tls12Cid => fails(r, DecodeErrorKind::UnexpectedConnectionId),
            RecordFormat::Unified if b & 0x10 != 0 => {
                fails(r, DecodeErrorKind::UnexpectedConnectionId)
            }
            _ => assert!(r.is_ok(), "byte {b}: {r:?}"),
        }
    }
}

#[test]
fn unified_header_all_flag_combinations_and_epochs() {
    // RFC 9147 §4, Figure 3: every combination of C, S and L, with each
    // value of the two epoch bits.
    let cid = [0xc1, 0xc2, 0xc3];
    let body = [0x10u8; 20];
    for c in [false, true] {
        for s in [false, true] {
            for l in [false, true] {
                for epoch_low in 0..4u8 {
                    let h = UnifiedHeader {
                        cid: c.then_some(&cid[..]),
                        sequence: if s { 0xbeef } else { 0xef },
                        sequence_16bit: s,
                        length_present: l,
                        epoch_low,
                    };
                    let rec = UnifiedRecord {
                        header: h,
                        body: &body,
                    };
                    let bytes = rec.encode_to_vec().unwrap();
                    let first = 0x20
                        | (u8::from(c) << 4)
                        | (u8::from(s) << 3)
                        | (u8::from(l) << 2)
                        | epoch_low;
                    assert_eq!(bytes[0], first);
                    assert_eq!(h.first_byte(), first);
                    let hdr_len =
                        1 + if c { 3 } else { 0 } + if s { 2 } else { 1 } + if l { 2 } else { 0 };
                    assert_eq!(h.len(), hdr_len);
                    assert_eq!(bytes.len(), hdr_len + body.len());
                    let parsed = Records::with_cid_len(&bytes, 3).next().unwrap().unwrap();
                    assert_eq!(parsed, RawRecord::Unified(rec));
                    assert_eq!(parsed.wire_len(), bytes.len());
                    // Truncated headers fail; with L set, so does a truncated body.
                    for n in 1..bytes.len() {
                        let r = Records::with_cid_len(&bytes[..n], 3).next().unwrap();
                        if n >= hdr_len && !l {
                            assert!(r.is_ok());
                        } else {
                            fails(r, DecodeErrorKind::Truncated);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn unified_minimal_header_figure_4() {
    // RFC 9147 Figure 4, right: 001 0 0 0 EE, 8-bit sequence number.
    let d = [0x21, 0x7f, 1, 2, 3, 4];
    let RawRecord::Unified(u) = one(&d).unwrap() else {
        panic!()
    };
    assert_eq!(
        u.header,
        UnifiedHeader {
            cid: None,
            sequence: 0x7f,
            sequence_16bit: false,
            length_present: false,
            epoch_low: 1
        }
    );
    assert_eq!(u.body, &[1, 2, 3, 4]);
    assert_eq!(
        u.header.len(),
        2,
        "the AAD is 2 octets for the minimal variant"
    );
}

#[test]
fn unified_record_length_overrun() {
    let d = [0x2c, 0x00, 0x00, 0x05, 1, 2, 3, 4];
    fails(one(&d), DecodeErrorKind::Truncated);
}

#[test]
fn unified_record_encode_rejects_bad_fields() {
    let h = UnifiedHeader {
        cid: None,
        sequence: 0x100,
        sequence_16bit: false,
        length_present: true,
        epoch_low: 0,
    };
    let r = UnifiedRecord {
        header: h,
        body: &[],
    };
    assert_eq!(
        r.encode_to_vec(),
        Err(EncodeError::IllegalValue("unified_hdr.sequence_number"))
    );
    let r = UnifiedRecord {
        header: UnifiedHeader {
            sequence: 0,
            epoch_low: 4,
            ..h
        },
        body: &[],
    };
    assert_eq!(
        r.encode_to_vec(),
        Err(EncodeError::IllegalValue("unified_hdr.epoch"))
    );
    let r = UnifiedRecord {
        header: UnifiedHeader {
            sequence: 0,
            cid: Some(&[]),
            ..h
        },
        body: &[],
    };
    assert_eq!(
        r.encode_to_vec(),
        Err(EncodeError::IllegalValue("unified_hdr.connection_id"))
    );
    let big = vec![0; 0x10000];
    let r = UnifiedRecord {
        header: UnifiedHeader { sequence: 0, ..h },
        body: &big,
    };
    assert!(matches!(
        r.encode_to_vec(),
        Err(EncodeError::LengthOutOfRange { .. })
    ));
}

#[test]
fn tls12_cid_record() {
    // RFC 9146 §4, Figure 3.
    let d = [
        25, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 7, 0xa1, 0xa2, 0, 2, 9, 9,
    ];
    let RawRecord::Tls12Cid(c) = Records::with_cid_len(&d, 2).next().unwrap().unwrap() else {
        panic!()
    };
    assert_eq!(
        (c.version, c.epoch, c.sequence_number),
        (ProtocolVersion::DTLS1_2, 1, 7)
    );
    assert_eq!((c.cid, c.body), (&[0xa1, 0xa2][..], &[9, 9][..]));
    assert_eq!(RawRecord::Tls12Cid(c).encode_to_vec().unwrap(), d);
    assert_eq!(RawRecord::Tls12Cid(c).wire_len(), d.len());
    for n in 1..d.len() {
        fails(
            Records::with_cid_len(&d[..n], 2).next().unwrap(),
            DecodeErrorKind::Truncated,
        );
    }
    let e = one(&d).unwrap_err();
    assert_eq!(e.kind, DecodeErrorKind::UnexpectedConnectionId);
    assert_eq!(e.alert(), None);
    let no_cid = Tls12CidRecord { cid: &[], ..c };
    assert_eq!(
        no_cid.encode_to_vec(),
        Err(EncodeError::IllegalValue("DTLSCiphertext.cid"))
    );
}

#[test]
fn inner_plaintext() {
    // RFC 8446 §5.2 / RFC 9147 §4: content, type, zero padding.
    let ip = InnerPlaintext::decode(&[1, 2, 3, 22, 0, 0, 0]).unwrap();
    assert_eq!(
        (ip.content, ip.content_type, ip.padding),
        (&[1, 2, 3][..], ContentType::HANDSHAKE, 3)
    );
    assert_eq!(ip.encode_to_vec().unwrap(), [1, 2, 3, 22, 0, 0, 0]);
    let ip = InnerPlaintext::decode(&[23]).unwrap();
    assert_eq!(
        (ip.content, ip.content_type, ip.padding),
        (&[][..], ContentType::APPLICATION_DATA, 0)
    );
    // Zero bytes in the content stay content.
    let ip = InnerPlaintext::decode(&[0, 0, 26, 0]).unwrap();
    assert_eq!(
        (ip.content, ip.content_type, ip.padding),
        (&[0, 0][..], ContentType::ACK, 1)
    );
    for z in [&[][..], &[0], &[0; 100]] {
        let e = InnerPlaintext::decode(z).unwrap_err();
        assert_eq!(e.kind, DecodeErrorKind::MissingContentType);
        assert_eq!(e.alert(), Some(AlertDescription::UNEXPECTED_MESSAGE));
    }
    let bad = InnerPlaintext {
        content: &[],
        content_type: ContentType(0),
        padding: 0,
    };
    assert_eq!(
        bad.encode_to_vec(),
        Err(EncodeError::IllegalValue("DTLSInnerPlaintext.type"))
    );
    let padded = InnerPlaintext {
        content: &[5],
        content_type: ContentType::ALERT,
        padding: 1000,
    };
    assert_eq!(padded.encoded_len(), Ok(1002));
}

#[test]
fn alert_and_ack_records() {
    let alert = Alert {
        level: AlertLevel::FATAL,
        description: AlertDescription::DECODE_ERROR,
    };
    let bytes = common::roundtrip::<Alert>(&[2, 50]);
    assert_eq!(bytes, alert);
    common::truncations::<Alert>(&[2, 50], &[]);
    // Unknown levels and descriptions are kept.
    let odd: Alert = common::roundtrip(&[7, 255]);
    assert_eq!(
        (odd.level, odd.description),
        (AlertLevel(7), AlertDescription(255))
    );
    assert_eq!(
        format!("{:?}", alert.description),
        "AlertDescription(decode_error)"
    );
    assert_eq!(format!("{:?}", odd.description), "AlertDescription(0xff)");
    fails(
        Alert::decode_exact(&common::plus_one(&[2, 50])),
        DecodeErrorKind::TrailingBytes,
    );
}
