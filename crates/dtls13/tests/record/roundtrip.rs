//! Sealing and opening, per suite and per version, with the wire format
//! checked independently of the layer: the header bits, the record number
//! mask and the additional data are recomputed here from the RFC text and
//! the keys, and every single-bit change is refused.

mod common;

use common::*;
use dtls13::codec::{ContentType, ProtocolVersion, RawRecord, records};
use dtls13::crypto::{SN_SAMPLE_LEN, TAG_LEN};
use dtls13::keys::{MasterSecret12, Side};
use dtls13::record::*;

fn all_options() -> Vec<SealOptions> {
    let mut v = Vec::new();
    for short in [false, true] {
        for no_len in [false, true] {
            for padding in [0, 1, 100] {
                let mut o = SealOptions::default().with_padding(padding);
                if short {
                    o = o.with_short_sequence();
                }
                if no_len {
                    o = o.without_length();
                }
                v.push(o);
            }
        }
    }
    v
}

/// RFC 9147 §4: the header bits; §4.2.3: the mask over the sequence
/// number; §4: the AEAD with the header (sequence number unmasked) as
/// additional data and the 64-bit sequence number in the nonce. All
/// recomputed from the receiver's keys, not through the layer.
#[test]
fn dtls13_wire_format_by_hand() {
    for code in SUITES13 {
        let mut link = Link13::new(code);
        let reader = link.secret.as_ref().unwrap().read_keys().unwrap();
        for (i, opts) in all_options().into_iter().enumerate() {
            let payload = vec![i as u8; 1 + i * 7];
            let rec = link.seal(ContentType::APPLICATION_DATA, &payload, &opts);
            let seq = i as u64;
            // first byte: 001 C S L E E
            let first = rec[0];
            assert_eq!(first >> 5, 0b001);
            assert_eq!(first & 0x10, 0, "no CID");
            assert_eq!(first & 0x08 != 0, (opts.seq_len == SeqLen::Sixteen));
            assert_eq!(first & 0x04 != 0, opts.length_present);
            assert_eq!(u64::from(first & 3), link.epoch() & 3);
            let hlen = opts.header_len();
            let body = &rec[hlen..];
            assert_eq!(body.len(), payload.len() + 1 + opts.padding + TAG_LEN);
            if opts.length_present {
                let l = u16::from_be_bytes([rec[hlen - 2], rec[hlen - 1]]);
                assert_eq!(usize::from(l), body.len());
            }
            // unmask the sequence number with the receiver's sn_key
            let sample: &[u8; SN_SAMPLE_LEN] = body[..16].try_into().unwrap();
            let mask = reader.sn_mask.mask(sample).unwrap();
            let mut header = rec[..hlen].to_vec();
            header[1] ^= mask[0];
            if opts.seq_len == SeqLen::Sixteen {
                header[2] ^= mask[1];
                assert_eq!(u16::from_be_bytes([header[1], header[2]]), seq as u16);
            } else {
                assert_eq!(header[1], seq as u8);
            }
            // open with the unmasked header as AAD and the full seq
            let mut buf = body.to_vec();
            let pt = reader.aead.open_in_place(seq, &header, &mut buf).unwrap();
            let mut inner = payload.clone();
            inner.push(ContentType::APPLICATION_DATA.0);
            inner.extend(std::iter::repeat_n(0, opts.padding));
            assert_eq!(pt, &inner[..]);
            // the masked header as AAD does not open, unless the mask
            // happened to be zero on these bits
            let mut buf = body.to_vec();
            let masked_differs =
                rec[1] != header[1] || ((opts.seq_len == SeqLen::Sixteen) && rec[2] != header[2]);
            if masked_differs {
                assert!(
                    reader
                        .aead
                        .open_in_place(seq, &rec[..hlen], &mut buf)
                        .is_err()
                );
            }
            // and the layer agrees
            let (o, got) = open13_one(&mut link.rx, &rec).unwrap();
            assert_eq!(got, payload);
            assert_eq!(
                (o.epoch, o.seq, o.content_type, o.padding),
                (3, seq, ContentType::APPLICATION_DATA, opts.padding)
            );
            assert_eq!(o.record, 0..rec.len());
        }
    }
}

#[test]
fn dtls13_roundtrip_sizes_and_types() {
    for code in SUITES13 {
        let mut link = Link13::new(code);
        let max = link.tx.max_payload(&SealOptions::default());
        assert_eq!(max, MAX_PLAINTEXT_LEN);
        for (len, ct) in [
            (0, ContentType::ACK),
            (1, ContentType::ALERT),
            (15, ContentType::HANDSHAKE),
            (16, ContentType::APPLICATION_DATA),
            (1000, ContentType(99)),
            (max, ContentType::APPLICATION_DATA),
        ] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let rec = link.seal(ct, &payload, &SealOptions::default());
            assert!(rec.len() - 5 <= MAX_CIPHERTEXT_LEN_13);
            let (o, got) = open13_one(&mut link.rx, &rec).unwrap();
            assert_eq!((o.content_type, got), (ct, payload));
        }
    }
}

/// RFC 9147 §4.3: several records in one datagram; the last may omit its
/// length.
#[test]
fn several_records_per_datagram() {
    let mut link = Link13::new(0x1301);
    let mut datagram = Vec::new();
    let mut sent = Vec::new();
    for i in 0..5u8 {
        let mut opts = SealOptions::default();
        if i % 2 == 1 {
            opts = opts.with_short_sequence();
        }
        if i == 4 {
            opts = opts.without_length();
        }
        let payload = vec![i; 10 + usize::from(i)];
        datagram.extend(link.seal(ContentType::APPLICATION_DATA, &payload, &opts));
        sent.push(payload);
    }
    // an unprotected record first, like a ServerHello before the server's
    // encrypted flight
    let mut plain = vec![0u8; 64];
    let p = link
        .tx
        .seal_plaintext(ContentType::HANDSHAKE, b"hello", &mut plain)
        .unwrap();
    let mut d = plain[..p.len].to_vec();
    d.extend(&datagram);
    let opened = open13(&mut link.rx, &d);
    assert_eq!(opened.len(), 6);
    let (o, pt) = opened[0].as_ref().unwrap();
    assert_eq!(
        (o.epoch, o.seq, o.content_type, pt.as_slice()),
        (0, 0, ContentType::HANDSHAKE, &b"hello"[..])
    );
    for (i, r) in opened[1..].iter().enumerate() {
        let (o, pt) = r.as_ref().unwrap();
        assert_eq!((o.epoch, o.seq), (3, i as u64));
        assert_eq!(pt, &sent[i]);
    }
    // the iterator form gives the same, in place
    let mut link2 = Link13::new(0x1301);
    let mut buf = datagram.clone();
    let mut n = 0;
    let mut it = link2.rx.open_datagram(&mut buf);
    let mut ranges = Vec::new();
    for r in it.by_ref() {
        ranges.push(r.unwrap().plaintext);
        n += 1;
    }
    let dg = it.datagram().to_vec();
    assert_eq!(n, 5);
    for (r, p) in ranges.into_iter().zip(&sent) {
        assert_eq!(&dg[r], p.as_slice());
    }
}

/// Every single-bit change of a sealed DTLS 1.3 record is refused, and the
/// refusals do not move the replay window: the genuine record opens after.
#[test]
fn dtls13_every_bit_flip_is_refused() {
    for code in SUITES13 {
        for opts in [
            SealOptions::default(),
            SealOptions::default()
                .with_short_sequence()
                .without_length(),
        ] {
            let mut link = Link13::new(code);
            let rec = link.seal(ContentType::APPLICATION_DATA, b"bit flips", &opts);
            for bit in 0..rec.len() * 8 {
                let mut bad = rec.clone();
                bad[bit / 8] ^= 1 << (bit % 8);
                for r in open13(&mut link.rx, &bad) {
                    assert!(
                        r.as_ref().is_err_and(RecordError::is_discard),
                        "bit {bit}: {r:?}"
                    );
                }
            }
            let (o, pt) = open13_one(&mut link.rx, &rec).unwrap();
            assert_eq!((o.seq, pt.as_slice()), (0, &b"bit flips"[..]));
            assert!(link.rx.read_usage(3).unwrap().failed > 0);
        }
    }
}

#[test]
fn wrong_keys_do_not_open() {
    let suite = suite13(0x1301);
    let mut a = Link13::with_secret(
        suite,
        client_secret(suite, 1, true),
        RecordConfig::default(),
        RecordConfig::default(),
    );
    let mut b = Link13::with_secret(
        suite,
        client_secret(suite, 2, true),
        RecordConfig::default(),
        RecordConfig::default(),
    );
    let rec = a.seal(
        ContentType::APPLICATION_DATA,
        b"for a",
        &SealOptions::default(),
    );
    assert_eq!(
        discard(&open13_one(&mut b.rx, &rec)),
        Some(Discard::AuthFailed)
    );
    // the handshake keys (epoch 2) of the same schedule do not open epoch 3
    // either, even with the epoch bits changed to 2
    let mut hs = Link13::with_secret(
        suite,
        client_secret(suite, 1, false),
        RecordConfig::default(),
        RecordConfig::default(),
    );
    let mut bad = rec.clone();
    bad[0] = (bad[0] & !3) | 2;
    assert_eq!(
        discard(&open13_one(&mut hs.rx, &bad)),
        Some(Discard::AuthFailed)
    );
    assert!(open13_one(&mut a.rx, &rec).is_ok());
}

#[test]
fn plaintext_records() {
    let suite = suite13(0x1301);
    let mut tx = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    let mut rx = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    let mut out = vec![0u8; 100];
    for (i, ct) in [ContentType::HANDSHAKE, ContentType::ALERT, ContentType::ACK]
        .into_iter()
        .enumerate()
    {
        let s = tx.seal_plaintext(ct, b"xyz", &mut out).unwrap();
        assert_eq!((s.epoch, s.seq, s.len), (0, i as u64, 16));
        // RFC 9147 §4: legacy_record_version {254, 253}
        let Some(Ok(RawRecord::Plaintext(p))) = records(&out[..s.len]).next() else {
            panic!()
        };
        assert_eq!(
            (p.version, p.epoch, p.sequence_number),
            (ProtocolVersion::DTLS1_2, 0, i as u64)
        );
        let (o, pt) = open13_one(&mut rx, &out[..s.len]).unwrap();
        assert_eq!(
            (o.epoch, o.seq, o.content_type, pt.as_slice()),
            (0, i as u64, ct, &b"xyz"[..])
        );
        // unprotected records have no replay window: the handshake layer
        // deduplicates by message_seq
        assert!(open13_one(&mut rx, &out[..s.len]).is_ok());
    }
    for ct in [
        ContentType::APPLICATION_DATA,
        ContentType::CHANGE_CIPHER_SPEC,
        ContentType(0),
    ] {
        assert_eq!(
            tx.seal_plaintext(ct, b"", &mut out),
            Err(RecordError::IllegalContentType(ct))
        );
    }
    assert_eq!(
        tx.seal_plaintext(
            ContentType::HANDSHAKE,
            &vec![0; MAX_PLAINTEXT_LEN + 1],
            &mut vec![0; 20000]
        ),
        Err(RecordError::PayloadTooLong {
            len: MAX_PLAINTEXT_LEN + 1,
            max: MAX_PLAINTEXT_LEN
        })
    );
}

/// RFC 5246 §6.2.3.3 and RFC 6347 §4.1.2.1: the additional data, and RFC
/// 5288 §3: the explicit nonce, recomputed here and checked with a key
/// derived separately.
#[test]
fn dtls12_wire_format_by_hand() {
    for code in SUITES12 {
        let (mut client, mut server) =
            pair12(code, RecordConfig::default(), RecordConfig::default());
        let suite = suite12(code);
        let hash_len = suite.hash().algorithm().output_len();
        let mut m = MasterSecret12::extended(
            suite,
            &dtls13::crypto::SharedSecret::new(&[9; 32]).unwrap(),
            &dtls13::crypto::HashOutput::new(&vec![3; hash_len]).unwrap(),
        )
        .unwrap();
        let reader = m.key_block(Side::Server, &[1; 32], &[2; 32]).unwrap().read;
        let explicit = suite.explicit_nonce_len();
        for (seq, len) in [(0u64, 0usize), (1, 1), (2, 100), (3, MAX_PLAINTEXT_LEN)] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8 ^ 0x5c).collect();
            let rec = seal12(&mut client, ContentType::APPLICATION_DATA, &payload);
            assert_eq!(rec.len(), 13 + explicit + len + TAG_LEN);
            assert_eq!(rec[0], 23);
            assert_eq!(&rec[1..3], &[0xfe, 0xfd]);
            assert_eq!(&rec[3..5], &[0, 1], "epoch 1");
            assert_eq!(
                &rec[5..11],
                &seq.to_be_bytes()[2..],
                "48-bit sequence number"
            );
            assert_eq!(
                usize::from(u16::from_be_bytes([rec[11], rec[12]])),
                explicit + len + TAG_LEN
            );
            let epoch_seq = (1u64 << 48) | seq;
            if explicit == 8 {
                assert_eq!(
                    &rec[13..21],
                    &epoch_seq.to_be_bytes(),
                    "explicit nonce = epoch || seq"
                );
            }
            let mut aad = Vec::new();
            aad.extend_from_slice(&epoch_seq.to_be_bytes());
            aad.push(23);
            aad.extend_from_slice(&[0xfe, 0xfd]);
            aad.extend_from_slice(&(len as u16).to_be_bytes());
            let mut buf = rec[13 + explicit..].to_vec();
            assert_eq!(
                reader.open_in_place(epoch_seq, &aad, &mut buf).unwrap(),
                &payload[..]
            );
            let (o, pt) = open12_one(&mut server, &rec).unwrap();
            assert_eq!(
                (o.epoch, o.seq, o.content_type, pt),
                (1, seq, ContentType::APPLICATION_DATA, payload)
            );
        }
    }
}

#[test]
fn dtls12_every_bit_flip_is_refused() {
    for code in SUITES12 {
        let (mut client, mut server) =
            pair12(code, RecordConfig::default(), RecordConfig::default());
        let rec = seal12(&mut client, ContentType::HANDSHAKE, b"Finished");
        for bit in 0..rec.len() * 8 {
            let mut bad = rec.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            for r in open12(&mut server, &bad) {
                match r {
                    // the epoch changed to 0: an unprotected record, which
                    // anyone can send; it is never taken as protected
                    Ok((o, _)) => assert_eq!((bit, o.epoch), (32, 0)),
                    Err(e) => assert!(e.is_discard(), "bit {bit}: {e:?}"),
                }
            }
        }
        assert!(open12_one(&mut server, &rec).is_ok());
    }
}

#[test]
fn dtls12_plaintext_and_cursor() {
    let (mut client, mut server) = pair12(0xc02b, RecordConfig::default(), RecordConfig::default());
    // ClientKeyExchange, ChangeCipherSpec and an encrypted Finished in one
    // datagram, opened with a cursor
    let mut d = vec![0u8; 200];
    let a = client
        .seal_plaintext(ContentType::HANDSHAKE, b"CKE", &mut d)
        .unwrap()
        .len;
    let b = client
        .seal_plaintext(ContentType::CHANGE_CIPHER_SPEC, &[1], &mut d[a..])
        .unwrap()
        .len;
    d.truncate(a + b);
    d.extend(seal12(&mut client, ContentType::HANDSHAKE, b"Finished"));
    let mut cursor = DatagramCursor::new();
    let mut got = Vec::new();
    while let Some(r) = server.open_next(&mut d, &mut cursor) {
        let o = r.unwrap();
        got.push((o.epoch, o.content_type, d[o.plaintext].to_vec()));
    }
    assert_eq!(
        got,
        [
            (0, ContentType::HANDSHAKE, b"CKE".to_vec()),
            (0, ContentType::CHANGE_CIPHER_SPEC, vec![1]),
            (1, ContentType::HANDSHAKE, b"Finished".to_vec()),
        ]
    );
    assert_eq!(cursor.offset(), d.len());
    assert!(!cursor.is_stopped());
    let mut out = vec![0u8; 64];
    for ct in [ContentType::APPLICATION_DATA, ContentType::ACK] {
        assert_eq!(
            client.seal_plaintext(ct, b"", &mut out),
            Err(RecordError::IllegalContentType(ct))
        );
    }
}

/// The overhead and payload helpers match what is sealed (RFC 9147 §4.4).
#[test]
fn sizes_fit_the_mtu() {
    let mut link = Link13::new(0x1302);
    for opts in all_options() {
        let n = link.tx.max_payload_within(1200, &opts);
        let rec = link.seal(ContentType::APPLICATION_DATA, &vec![1; n], &opts);
        assert_eq!(rec.len(), 1200);
        assert_eq!(link.tx.overhead(&opts), 1200 - n);
    }
    let (mut c, _) = pair12(0xc02c, RecordConfig::default(), RecordConfig::default());
    let n = c.max_payload_within(1200);
    assert_eq!(
        seal12(&mut c, ContentType::APPLICATION_DATA, &vec![0; n]).len(),
        1200
    );
    // a buffer one byte short is refused and consumes nothing
    let mut out = vec![0u8; 1199];
    assert_eq!(
        c.seal(ContentType::APPLICATION_DATA, &vec![0; n], &mut out),
        Err(RecordError::BufferTooSmall { needed: 1200 })
    );
    assert_eq!(c.write_usage().unwrap().sealed, 1);
    let mut out = vec![0u8; 1199];
    let e = link.tx.current_write_epoch().unwrap();
    let before = link.tx.write_usage(e).unwrap().sealed;
    let n = link.tx.max_payload_within(1200, &SealOptions::default());
    assert_eq!(
        link.tx.seal(
            e,
            ContentType::APPLICATION_DATA,
            &vec![0; n],
            &SealOptions::default(),
            &mut out
        ),
        Err(RecordError::BufferTooSmall { needed: 1200 })
    );
    assert_eq!(link.tx.write_usage(e).unwrap().sealed, before);
}

/// Neither the layers nor their errors print key material
/// (docs/DESIGN.md §5.6), checked with the detector of `dtls13::crypto`'s
/// conformance suite against the secret the keys come from.
#[test]
fn debug_shows_no_secrets() {
    for code in SUITES13 {
        let suite = suite13(code);
        let secret = secret_at(suite, 3);
        let bytes = secret.dangerous_secret().secret_bytes().to_vec();
        let mut link = Link13::with_secret(
            suite,
            secret,
            RecordConfig::default(),
            RecordConfig::default(),
        );
        let rec = link.seal(ContentType::APPLICATION_DATA, b"x", &SealOptions::default());
        open13_one(&mut link.rx, &rec).unwrap();
        for text in [
            format!("{:?}", link.tx),
            format!("{:#?}", link.rx),
            format!("{:?}", link.rx.open_datagram(&mut rec.clone())),
            format!("{:?}", RecordConfig::default()),
        ] {
            assert!(!shows_bytes(&text), "{text}");
            assert!(!shows_secret(&text, &bytes), "{text}");
            assert!(text.len() < 400, "{text}");
        }
    }
    let (c, s) = pair12(0xcca9, RecordConfig::default(), RecordConfig::default());
    for text in [format!("{c:?}"), format!("{s:#?}")] {
        assert!(!shows_bytes(&text), "{text}");
    }
    let w = ReplayWindow::new(1024).unwrap();
    assert!(!shows_bytes(&format!("{w:?}")));
}

/// RFC 9147 §4.2.2 through the layer: sequence numbers past the width of
/// the header field are reconstructed from the highest one received, across
/// the wrap of the 8-bit and the 16-bit field, with some reordering.
#[test]
fn sequence_numbers_past_the_field_width() {
    for (opts, start, count) in [
        (SealOptions::default().with_short_sequence(), 0u64, 700u64),
        (SealOptions::default(), 65_400, 400),
    ] {
        // ChaCha20-Poly1305: skipped numbers count against the AES-GCM limit
        let mut link = Link13::new(0x1303);
        link.tx.advance_write_seq(3, start).unwrap();
        let recs: Vec<Vec<u8>> = (0..count)
            .map(|i| link.seal(ContentType::APPLICATION_DATA, &i.to_be_bytes(), &opts))
            .collect();
        // in order, but with every pair of neighbours swapped
        for pair in (0..count as usize).collect::<Vec<_>>().chunks(2) {
            for &i in pair.iter().rev() {
                let (o, pt) = open13_one(&mut link.rx, &recs[i]).unwrap();
                assert_eq!(o.seq, start + i as u64);
                assert_eq!(pt, (i as u64).to_be_bytes());
            }
        }
    }
}

/// Far from 0: the sender walks the sequence numbers up to past 2^24 in
/// jumps the 16-bit field can bridge (less than half its range), then the
/// receiver follows records with 8-bit fields across several wraps of the
/// 8-bit field and of the 16-bit field (at 2^24 + 2^16 * k).
#[test]
fn sequence_numbers_far_from_zero() {
    let mut link = Link13::new(0x1303);
    let opts16 = SealOptions::default();
    let target = (1u64 << 24) + 3 * (1 << 16) - 700;
    let mut next = 0u64;
    loop {
        let r = link.seal(ContentType::APPLICATION_DATA, b"walk", &opts16);
        assert_eq!(open13_one(&mut link.rx, &r).unwrap().0.seq, next);
        if next == target {
            break;
        }
        next = (next + 30_000).min(target);
        link.tx.advance_write_seq(3, next).unwrap();
    }
    let opts8 = SealOptions::default().with_short_sequence();
    let recs: Vec<(u64, Vec<u8>)> = (1..1400u64)
        .map(|i| {
            (
                target + i,
                link.seal(ContentType::APPLICATION_DATA, &i.to_be_bytes(), &opts8),
            )
        })
        .collect();
    // crosses 2^24 + 3 * 2^16, a wrap of both fields
    assert!(recs.first().unwrap().0 < (1 << 24) + 3 * (1 << 16));
    assert!(recs.last().unwrap().0 > (1 << 24) + 3 * (1 << 16));
    // in order, with every group of five reversed (reordering within 8 bits)
    for group in recs.chunks(5) {
        for (seq, r) in group.iter().rev() {
            let (o, _) = open13_one(&mut link.rx, r).unwrap();
            assert_eq!(o.seq, *seq);
        }
    }
}
