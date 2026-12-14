//! Records that must be refused, and how: silently discarded (RFC 9147
//! §4.5.2), fatal with an alert, or a refused call. Each test names its
//! rule.

mod common;

use common::*;
use dtls13::codec::{AlertDescription, ContentType, DecodeErrorKind, UnifiedHeader};
use dtls13::crypto::{SN_SAMPLE_LEN, TAG_LEN};
use dtls13::keys::WriteKeys;
use dtls13::record::*;

/// Builds a DTLS 1.3 record by hand with raw sealing keys: any inner
/// plaintext, the 16-bit header with a length, the record number mask.
fn raw_record13(keys: &WriteKeys, seq: u64, inner: &[u8]) -> Vec<u8> {
    let body_len = inner.len() + TAG_LEN;
    let header = UnifiedHeader {
        cid: None,
        sequence: seq as u16,
        sequence_16bit: true,
        length_present: true,
        epoch_low: (keys.epoch() & 3) as u8,
    };
    let mut head = [0u8; 5];
    header.aad(body_len, &mut head).unwrap();
    let mut body = inner.to_vec();
    body.resize(body_len, 0);
    keys.aead
        .seal_in_place(seq, &head, &mut body, inner.len())
        .unwrap();
    let mask = keys
        .sn_mask
        .mask(body[..SN_SAMPLE_LEN].try_into().unwrap())
        .unwrap();
    head[1] ^= mask[0];
    head[2] ^= mask[1];
    let mut rec = head.to_vec();
    rec.extend(body);
    rec
}

/// A link whose sender keys are handed out raw, for hand-made records.
fn raw_link(code: u16, rx: RecordConfig) -> (WriteKeys, RecordLayer13) {
    let suite = suite13(code);
    let mut secret = client_secret(suite, 3, true);
    let mut layer = RecordLayer13::new(suite, rx).unwrap();
    layer.install_read(secret.read_keys().unwrap()).unwrap();
    (secret.write_keys().unwrap(), layer)
}

/// RFC 9147 §4.2.3: "Receivers MUST reject shorter records as if they had
/// failed deprotection": less than 16 bytes of ciphertext, silently, and
/// not counted against the key (no forgery attempt reached the AEAD).
#[test]
fn ciphertext_under_16_bytes() {
    let mut link = Link13::new(0x1301);
    for len in 0..SN_SAMPLE_LEN {
        // 16-bit sequence number and a length
        let mut rec = vec![0x2c | 3, 0x12, 0x34];
        rec.extend((len as u16).to_be_bytes());
        rec.extend(vec![0xaa; len]);
        assert_eq!(
            discard(&open13_one(&mut link.rx, &rec)),
            Some(Discard::TooShort),
            "{len}"
        );
        // the minimal header without a length runs to the datagram's end
        let mut rec = vec![0x20 | 3, 0x12];
        rec.extend(vec![0xaa; len]);
        assert_eq!(
            discard(&open13_one(&mut link.rx, &rec)),
            Some(Discard::TooShort),
            "{len}"
        );
    }
    assert_eq!(link.rx.read_usage(3).unwrap().failed, 0);
    // 16 bytes is long enough to be tried, and fails authentication
    let mut rec = vec![0x20 | 3, 0x12];
    rec.extend([0xaa; 16]);
    assert_eq!(
        discard(&open13_one(&mut link.rx, &rec)),
        Some(Discard::AuthFailed)
    );
    assert_eq!(link.rx.read_usage(3).unwrap().failed, 1);
}

/// RFC 9147 §4.5.2: a bad tag is dropped silently; §4.5.3: "MUST count the
/// number of received packets that fail authentication with each key";
/// §4.5.1: the window does not move.
#[test]
fn bad_tag_is_dropped_and_counted() {
    for code in SUITES13 {
        let mut link = Link13::new(code);
        let recs: Vec<_> = (0..3)
            .map(|i| link.seal(ContentType::APPLICATION_DATA, &[i], &SealOptions::default()))
            .collect();
        let mut bad = recs[2].clone();
        *bad.last_mut().unwrap() ^= 0x80;
        let r = open13_one(&mut link.rx, &bad);
        let e = r.unwrap_err();
        assert_eq!(e, RecordError::Discarded(Discard::AuthFailed));
        assert_eq!((e.disposition(), e.alert()), (Disposition::Discard, None));
        assert_eq!(link.rx.read_usage(3).unwrap().failed, 1);
        // the forged seq 2 did not move the window: 0, 1, 2 all open
        for (i, rec) in recs.iter().enumerate() {
            assert_eq!(open13_one(&mut link.rx, rec).unwrap().0.seq, i as u64);
        }
    }
}

/// RFC 9147 §4.5.3: past the integrity limit "an implementation SHOULD
/// immediately close the connection"; "Once a key update has been
/// initiated, the previous keys can be dropped when the limit is reached
/// rather than closing the connection".
#[test]
fn integrity_limit() {
    let config = RecordConfig::default()
        .with_max_failed(4)
        .with_key_update_after_failed(2);
    let suite = suite13(0x1303);
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 5, true),
        RecordConfig::default(),
        config.clone(),
    );
    let good = link.seal(
        ContentType::APPLICATION_DATA,
        b"ok",
        &SealOptions::default(),
    );
    let mut forged = good.clone();
    forged[10] ^= 1;
    assert!(!link.rx.should_request_key_update());
    for i in 1..=4u64 {
        assert_eq!(
            discard(&open13_one(&mut link.rx, &forged)),
            Some(Discard::AuthFailed)
        );
        assert_eq!(link.rx.read_usage(3).unwrap().failed, i);
        // advised from 2 failures on
        assert_eq!(link.rx.should_request_key_update(), i >= 2);
    }
    // the fifth exceeds the limit: fatal, no alert
    let e = open13_one(&mut link.rx, &forged).unwrap_err();
    assert_eq!(e, RecordError::AuthFailureLimit { epoch: 3 });
    assert!(e.is_fatal());
    assert_eq!(e.alert(), None);
    assert_spent13(&mut link, e, &good);

    // epoch 3 in use and epoch 4 waiting (the peer's KeyUpdate arrived,
    // our ACK may be lost): the keys in use are still needed, so the limit
    // is fatal
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 5, true),
        RecordConfig::default(),
        config.clone(),
    );
    let old = link.seal(
        ContentType::APPLICATION_DATA,
        b"old",
        &SealOptions::default(),
    );
    let old2 = link.seal(
        ContentType::APPLICATION_DATA,
        b"old 2",
        &SealOptions::default(),
    );
    assert!(open13_one(&mut link.rx, &old).is_ok());
    let mut forged = old.clone();
    forged[10] ^= 1;
    link.next_write();
    link.install_rx().unwrap();
    for _ in 0..4 {
        assert_eq!(
            discard(&open13_one(&mut link.rx, &forged)),
            Some(Discard::AuthFailed)
        );
    }
    assert!(link.rx.should_request_key_update());
    let e = open13_one(&mut link.rx, &forged).unwrap_err();
    assert_eq!(e, RecordError::AuthFailureLimit { epoch: 3 });
    assert_spent13(&mut link, e, &old2);

    // epoch 4 in use (the peer has moved on): the old keys of epoch 3 are
    // dropped instead and the connection goes on (RFC 9147 §4.5.3: "the
    // previous keys can be dropped when the limit is reached rather than
    // closing the connection")
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 5, true),
        RecordConfig::default(),
        config.clone(),
    );
    let old = link.seal(
        ContentType::APPLICATION_DATA,
        b"old",
        &SealOptions::default(),
    );
    let old2 = link.seal(
        ContentType::APPLICATION_DATA,
        b"old 2",
        &SealOptions::default(),
    );
    assert!(open13_one(&mut link.rx, &old).is_ok());
    let mut forged = old.clone();
    forged[10] ^= 1;
    link.next_write();
    link.install_rx().unwrap();
    let new = link.seal(
        ContentType::APPLICATION_DATA,
        b"new",
        &SealOptions::default(),
    );
    assert_eq!(open13_one(&mut link.rx, &new).unwrap().1, b"new");
    assert_eq!(link.rx.read_epoch_in_use(), Some(4));
    for _ in 0..5 {
        assert_eq!(
            discard(&open13_one(&mut link.rx, &forged)),
            Some(Discard::AuthFailed)
        );
    }
    assert_eq!(link.rx.read_epochs().collect::<Vec<_>>(), [4]);
    assert_eq!(link.rx.fatal_error(), None);
    // the failures of the old keys do not ask for another update
    assert!(!link.rx.should_request_key_update());
    assert_eq!(
        discard(&open13_one(&mut link.rx, &old2)),
        Some(Discard::UnknownEpoch)
    );
    let new2 = link.seal(
        ContentType::APPLICATION_DATA,
        b"new 2",
        &SealOptions::default(),
    );
    assert_eq!(open13_one(&mut link.rx, &new2).unwrap().1, b"new 2");

    // forgeries against the waiting epoch count against its keys
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 5, true),
        RecordConfig::default(),
        config,
    );
    let first = link.seal(ContentType::APPLICATION_DATA, b"3", &SealOptions::default());
    assert!(open13_one(&mut link.rx, &first).is_ok());
    link.next_write();
    link.install_rx().unwrap();
    let mut forged4 = link.seal(ContentType::APPLICATION_DATA, b"4", &SealOptions::default());
    forged4[10] ^= 1;
    for _ in 0..4 {
        assert_eq!(
            discard(&open13_one(&mut link.rx, &forged4)),
            Some(Discard::AuthFailed)
        );
    }
    assert_eq!(link.rx.read_usage(4).unwrap().failed, 4);
    assert_eq!(
        open13_one(&mut link.rx, &forged4).unwrap_err(),
        RecordError::AuthFailureLimit { epoch: 4 }
    );
}

/// After a fatal error the layer is spent: every call returns the same
/// error, records are not opened (not even genuine ones, and no epoch can
/// be installed again with a fresh window), and only an alert can still
/// be sealed.
fn assert_spent13(link: &mut Link13, e: RecordError, genuine: &[u8]) {
    assert_eq!(link.rx.fatal_error(), Some(e));
    let v = open13(&mut link.rx, genuine);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].as_ref().unwrap_err(), &e);
    let mut two = genuine.to_vec();
    two.extend_from_slice(genuine);
    assert_eq!(open13(&mut link.rx, &two).len(), 1, "once per datagram");
    let keys = link.secret.as_ref().unwrap().read_keys().unwrap();
    assert_eq!(link.rx.install_read(keys), Err(e));
    assert_eq!(link.rx.retire_read(3), Err(e));
    assert_eq!(link.rx.set_local_record_size_limit(100), Err(e));
    let mut out = [0u8; 64];
    let mut rx_out = RecordLayer13::new(link.suite, RecordConfig::default()).unwrap();
    assert_eq!(
        link.rx
            .seal_plaintext(ContentType::HANDSHAKE, b"x", &mut out),
        Err(e)
    );
    // the alert to close with can still go out (no write keys here, so
    // unprotected)
    assert!(
        link.rx
            .seal_plaintext(ContentType::ALERT, &[2, 10], &mut out)
            .is_ok()
    );
    let _ = &mut rx_out;
}

#[test]
fn integrity_limit_dtls12() {
    let (mut c, mut s) = pair12(
        0xc02b,
        RecordConfig::default(),
        RecordConfig::default().with_max_failed(2),
    );
    let good = seal12(&mut c, ContentType::APPLICATION_DATA, b"x");
    let mut forged = good.clone();
    *forged.last_mut().unwrap() ^= 1;
    for i in 1..=2 {
        assert_eq!(
            discard(&open12_one(&mut s, &forged)),
            Some(Discard::AuthFailed)
        );
        assert_eq!(s.read_usage().unwrap().failed, i);
    }
    let e = open12_one(&mut s, &forged).unwrap_err();
    assert_eq!(e, RecordError::AuthFailureLimit { epoch: 1 });
    assert!(e.is_fatal());
    // spent: the genuine record is not opened, the error comes once per
    // datagram, only an alert can be sealed
    assert_eq!(s.fatal_error(), Some(e));
    let mut two = good.clone();
    two.extend_from_slice(&good);
    let v = open12(&mut s, &two);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].as_ref().unwrap_err(), &e);
    let mut out = [0u8; 64];
    assert_eq!(
        s.seal(ContentType::APPLICATION_DATA, b"x", &mut out),
        Err(e)
    );
    assert!(s.seal(ContentType::ALERT, &[2, 10], &mut out).is_ok());
    assert_eq!(s.advance_write_seq(1, 9), Err(e));
}

/// RFC 8446 §5.5 and RFC 9147 §4.5.3: "Implementations SHOULD NOT protect
/// more records than allowed by the limit ... SHOULD initiate a key update
/// before reaching this limit".
#[test]
fn confidentiality_limit_near_and_at() {
    let config = RecordConfig::default()
        .with_max_sealed(5)
        .with_key_update_after_sealed(3);
    let suite = suite13(0x1301);
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 6, true),
        config,
        RecordConfig::default(),
    );
    let mut out = vec![0u8; 100];
    for i in 0..5u64 {
        assert_eq!(link.tx.needs_key_update(), i >= 3, "{i}");
        let s = link
            .tx
            .seal(
                3,
                ContentType::APPLICATION_DATA,
                b"x",
                &SealOptions::default(),
                &mut out,
            )
            .unwrap();
        assert_eq!(s.seq, i);
    }
    assert!(link.tx.needs_key_update());
    let e = link
        .tx
        .seal(
            3,
            ContentType::APPLICATION_DATA,
            b"x",
            &SealOptions::default(),
            &mut out,
        )
        .unwrap_err();
    assert_eq!(e, RecordError::KeyExhausted { epoch: 3 });
    assert_eq!(e.disposition(), Disposition::Refused);
    let u = link.tx.write_usage(3).unwrap();
    assert_eq!((u.sealed, u.max_sealed), (5, 5));
    // a KeyUpdate: the new epoch starts again from 0
    link.next_write();
    assert!(!link.tx.needs_key_update());
    assert_eq!(
        link.tx
            .seal(
                4,
                ContentType::APPLICATION_DATA,
                b"x",
                &SealOptions::default(),
                &mut out
            )
            .unwrap()
            .seq,
        0
    );
    // the old epoch stays used up
    assert!(
        link.tx
            .seal(
                3,
                ContentType::APPLICATION_DATA,
                b"x",
                &SealOptions::default(),
                &mut out
            )
            .is_err()
    );

    // DTLS 1.2: no key update; the layer refuses and the connection closes
    let (mut c, _) = pair12(
        0xc02c,
        RecordConfig::default()
            .with_max_sealed(2)
            .with_key_update_after_sealed(1),
        RecordConfig::default(),
    );
    assert!(!c.nearing_key_limit());
    seal12(&mut c, ContentType::APPLICATION_DATA, b"1");
    assert!(c.nearing_key_limit());
    seal12(&mut c, ContentType::APPLICATION_DATA, b"2");
    assert_eq!(
        c.seal(ContentType::APPLICATION_DATA, b"3", &mut out),
        Err(RecordError::KeyExhausted { epoch: 1 })
    );
}

/// The AEAD limits of the suites (RFC 8446 §5.5, RFC 9147 §4.5.3) are
/// used when nothing lower is configured, and a configured limit cannot
/// raise them.
#[test]
fn default_limits_follow_the_suite() {
    let link = Link13::new(0x1301);
    let u = link.tx.write_usage(3).unwrap();
    assert_eq!(u.max_sealed, 23_726_566);
    assert_eq!(link.rx.read_usage(3).unwrap().max_failed, 1 << 36);
    let link = Link13::new(0x1303);
    let u = link.tx.write_usage(3).unwrap();
    assert_eq!(u.max_sealed, u64::MAX);
    assert_eq!(link.rx.read_usage(3).unwrap().max_failed, 1 << 36);
    let suite = suite13(0x1302);
    let link = Link13::with_secret(
        suite,
        client_secret(suite, 1, true),
        RecordConfig::default().with_max_sealed(u64::MAX),
        RecordConfig::default().with_max_failed(u64::MAX),
    );
    assert_eq!(link.tx.write_usage(3).unwrap().max_sealed, 23_726_566);
    assert_eq!(link.rx.read_usage(3).unwrap().max_failed, 1 << 36);
    let (c, s) = pair12(0xcca9, RecordConfig::default(), RecordConfig::default());
    assert_eq!(c.write_usage().unwrap().max_sealed, 1 << 48);
    assert_eq!(s.read_usage().unwrap().max_failed, 1 << 36);
}

/// RFC 9147 §4.2.1: "MUST either abandon an association or rekey prior to
/// allowing the sequence number to wrap"; §4: plaintext records stop at
/// `2^48 - 1`; RFC 6347 §4.1: the DTLS 1.2 sequence number is 48 bits.
#[test]
fn sequence_exhaustion() {
    let mut link = Link13::new(0x1303);
    let mut out = vec![0u8; 100];
    link.tx.advance_write_seq(3, u64::MAX - 1).unwrap();
    let s = link
        .tx
        .seal(
            3,
            ContentType::APPLICATION_DATA,
            b"x",
            &SealOptions::default(),
            &mut out,
        )
        .unwrap();
    assert_eq!(s.seq, u64::MAX - 1);
    assert_eq!(
        link.tx.seal(
            3,
            ContentType::APPLICATION_DATA,
            b"x",
            &SealOptions::default(),
            &mut out
        ),
        Err(RecordError::KeyExhausted { epoch: 3 })
    );
    assert_eq!(
        link.tx.advance_write_seq(3, 5),
        Err(RecordError::Misuse(Misuse::SequenceBackwards))
    );
    // the receiver reconstructs a sequence number near 2^64 from 16 bits
    let mut rx = RecordLayer13::new(link.suite, RecordConfig::default()).unwrap();
    rx.install_read(client_secret(link.suite, 7, true).read_keys().unwrap())
        .unwrap();
    // its window starts at 0, so 0xfffe is the closest: the record does
    // not open there (a reconstruction far from the expected value is the
    // sender's problem, RFC 9147 §4.2.2)
    assert_eq!(
        discard(&open13_one(&mut rx, &out[..s.len])),
        Some(Discard::AuthFailed)
    );

    link.tx.advance_write_seq(0, MAX_SEQ_48).unwrap();
    assert_eq!(
        link.tx
            .seal_plaintext(ContentType::ALERT, b"x", &mut out)
            .unwrap()
            .seq,
        MAX_SEQ_48
    );
    assert_eq!(
        link.tx.seal_plaintext(ContentType::ALERT, b"x", &mut out),
        Err(RecordError::SequenceExhausted)
    );

    let (mut c, mut s12) = pair12(0xcca9, RecordConfig::default(), RecordConfig::default());
    c.advance_write_seq(1, MAX_SEQ_48).unwrap();
    let rec = seal12(&mut c, ContentType::APPLICATION_DATA, b"last");
    assert_eq!(open12_one(&mut s12, &rec).unwrap().0.seq, MAX_SEQ_48);
    assert_eq!(
        c.seal(ContentType::APPLICATION_DATA, b"x", &mut out),
        Err(RecordError::KeyExhausted { epoch: 1 })
    );
    assert_eq!(
        c.advance_write_seq(2, 0),
        Err(RecordError::UnknownWriteEpoch { epoch: 2 })
    );
}

/// RFC 8446 §5.1 and §5.4: content of at most 2^14 bytes and a
/// DTLSInnerPlaintext of at most 2^14 + 1; §5.2: ciphertext of at most
/// 2^14 + 256. Over-long received records are discarded from their length,
/// before deprotection.
#[test]
fn oversize_plaintext_and_ciphertext() {
    let mut link = Link13::new(0x1301);
    let mut out = vec![0u8; 20000];
    let opts = SealOptions::default();
    assert!(
        link.tx
            .seal(
                3,
                ContentType::APPLICATION_DATA,
                &[0; MAX_PLAINTEXT_LEN],
                &opts,
                &mut out
            )
            .is_ok()
    );
    assert_eq!(
        link.tx.seal(
            3,
            ContentType::APPLICATION_DATA,
            &[0; MAX_PLAINTEXT_LEN + 1],
            &opts,
            &mut out
        ),
        Err(RecordError::PayloadTooLong {
            len: MAX_INNER_PLAINTEXT_LEN + 1,
            max: MAX_INNER_PLAINTEXT_LEN
        })
    );
    assert_eq!(
        link.tx.seal(
            3,
            ContentType::APPLICATION_DATA,
            &[0; MAX_PLAINTEXT_LEN],
            &opts.with_padding(1),
            &mut out
        ),
        Err(RecordError::PayloadTooLong {
            len: MAX_INNER_PLAINTEXT_LEN + 1,
            max: MAX_INNER_PLAINTEXT_LEN
        })
    );
    // an authentic record one byte too long is discarded, not counted
    let (keys, mut rx) = raw_link(0x1301, RecordConfig::default());
    let rec = raw_record13(&keys, 0, &vec![1; MAX_INNER_PLAINTEXT_LEN + 1]);
    assert_eq!(discard(&open13_one(&mut rx, &rec)), Some(Discard::TooLong));
    let rec = raw_record13(&keys, 1, &vec![1; MAX_INNER_PLAINTEXT_LEN]);
    assert_eq!(
        open13_one(&mut rx, &rec).unwrap().1.len(),
        MAX_PLAINTEXT_LEN
    );
    // past 2^14 + 256 bytes of ciphertext, whatever the content
    let mut rec = vec![0x23, 0, 0];
    rec.extend(vec![0; MAX_CIPHERTEXT_LEN_13 + 1]);
    assert_eq!(discard(&open13_one(&mut rx, &rec)), Some(Discard::TooLong));
    assert_eq!(rx.read_usage(3).unwrap().failed, 0);
    // an unprotected record past 2^14
    let mut rec = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0];
    rec.extend(((MAX_PLAINTEXT_LEN + 1) as u16).to_be_bytes());
    rec.extend(vec![0; MAX_PLAINTEXT_LEN + 1]);
    assert_eq!(discard(&open13_one(&mut rx, &rec)), Some(Discard::TooLong));

    // DTLS 1.2: 2^14 of plaintext, 2^14 + 2048 of fragment
    let (mut c, mut s) = pair12(0xc02b, RecordConfig::default(), RecordConfig::default());
    assert!(
        c.seal(
            ContentType::APPLICATION_DATA,
            &[0; MAX_PLAINTEXT_LEN],
            &mut out
        )
        .is_ok()
    );
    assert_eq!(
        c.seal(
            ContentType::APPLICATION_DATA,
            &[0; MAX_PLAINTEXT_LEN + 1],
            &mut out
        ),
        Err(RecordError::PayloadTooLong {
            len: MAX_PLAINTEXT_LEN + 1,
            max: MAX_PLAINTEXT_LEN
        })
    );
    let mut rec = vec![23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 9];
    rec.extend(((MAX_PLAINTEXT_LEN + 1 + 24) as u16).to_be_bytes());
    rec.extend(vec![0; MAX_PLAINTEXT_LEN + 1 + 24]);
    assert_eq!(discard(&open12_one(&mut s, &rec)), Some(Discard::TooLong));
    assert_eq!(s.read_usage().unwrap().failed, 0);
}

/// RFC 8449 §4 for DTLS 1.3: "The value includes the content type and
/// padding added in TLS 1.3"; values below 64 are an illegal_parameter;
/// values above the protocol maximum are lowered to it; a DTLS endpoint
/// "MAY ... discard the record" larger than its own limit.
#[test]
fn record_size_limit() {
    // the peer's value below 64 is fatal (illegal_parameter), ours is a
    // configuration mistake, refused
    let mut bad = Link13::new(0x1302);
    let e = bad.tx.set_peer_record_size_limit(63).unwrap_err();
    assert_eq!(e, RecordError::InvalidRecordSizeLimit(63));
    assert_eq!(
        (e.is_fatal(), e.alert()),
        (true, Some(AlertDescription::ILLEGAL_PARAMETER))
    );
    assert_eq!(bad.tx.fatal_error(), Some(e));
    let mine = bad.rx.set_local_record_size_limit(63).unwrap_err();
    assert_eq!(
        mine,
        RecordError::Misuse(Misuse::RecordSizeLimitTooSmall(63))
    );
    assert_eq!(
        (mine.disposition(), mine.alert()),
        (Disposition::Refused, None)
    );
    assert_eq!(bad.rx.fatal_error(), None);

    let mut link = Link13::new(0x1302);
    let opts = SealOptions::default();
    let mut out = vec![0u8; 20000];
    link.tx.set_peer_record_size_limit(64).unwrap();
    assert_eq!(link.tx.max_payload(&opts), 63);
    assert_eq!(link.tx.max_payload(&opts.with_padding(10)), 53);
    assert!(
        link.tx
            .seal(3, ContentType::APPLICATION_DATA, &[0; 63], &opts, &mut out)
            .is_ok()
    );
    assert_eq!(
        link.tx
            .seal(3, ContentType::APPLICATION_DATA, &[0; 64], &opts, &mut out),
        Err(RecordError::PayloadTooLong { len: 65, max: 64 })
    );
    assert_eq!(
        link.tx.seal(
            3,
            ContentType::APPLICATION_DATA,
            &[0; 60],
            &opts.with_padding(4),
            &mut out
        ),
        Err(RecordError::PayloadTooLong { len: 65, max: 64 })
    );
    // unprotected records are not subject to it
    assert!(
        link.tx
            .seal_plaintext(ContentType::HANDSHAKE, &[0; 1000], &mut out)
            .is_ok()
    );
    link.tx.set_peer_record_size_limit(u16::MAX).unwrap();
    assert_eq!(link.tx.max_payload(&opts), MAX_PLAINTEXT_LEN);

    // our own limit: an inner plaintext of 101 bytes is discarded at 100
    link.rx.set_local_record_size_limit(100).unwrap();
    let ok = link.seal(ContentType::APPLICATION_DATA, &[7; 99], &opts);
    let big = link.seal(ContentType::APPLICATION_DATA, &[7; 100], &opts);
    let padded = link.seal(
        ContentType::APPLICATION_DATA,
        &[7; 90],
        &opts.with_padding(10),
    );
    assert!(open13_one(&mut link.rx, &ok).is_ok());
    assert_eq!(
        discard(&open13_one(&mut link.rx, &big)),
        Some(Discard::TooLong)
    );
    assert_eq!(
        discard(&open13_one(&mut link.rx, &padded)),
        Some(Discard::TooLong)
    );
    assert_eq!(
        link.rx.set_local_record_size_limit(0),
        Err(RecordError::Misuse(Misuse::RecordSizeLimitTooSmall(0)))
    );

    // DTLS 1.2: the limit counts the plaintext only (RFC 8449 §4)
    let (mut c, mut s) = pair12(0xcca9, RecordConfig::default(), RecordConfig::default());
    c.set_peer_record_size_limit(64).unwrap();
    assert_eq!(c.max_payload(), 64);
    assert!(
        c.seal(ContentType::APPLICATION_DATA, &[0; 64], &mut out)
            .is_ok()
    );
    assert_eq!(
        c.seal(ContentType::APPLICATION_DATA, &[0; 65], &mut out),
        Err(RecordError::PayloadTooLong { len: 65, max: 64 })
    );
    c.set_peer_record_size_limit(u16::MAX).unwrap();
    assert_eq!(c.max_payload(), MAX_PLAINTEXT_LEN);
    let (mut c_bad, mut s_bad) = pair12(0xcca9, RecordConfig::default(), RecordConfig::default());
    assert_eq!(
        c_bad.set_peer_record_size_limit(1),
        Err(RecordError::InvalidRecordSizeLimit(1))
    );
    assert_eq!(
        s_bad.set_local_record_size_limit(1),
        Err(RecordError::Misuse(Misuse::RecordSizeLimitTooSmall(1)))
    );
    s.set_local_record_size_limit(64).unwrap();
    let a = seal12(&mut c, ContentType::APPLICATION_DATA, &[0; 64]);
    let b = seal12(&mut c, ContentType::APPLICATION_DATA, &[0; 65]);
    assert!(open12_one(&mut s, &a).is_ok());
    assert_eq!(discard(&open12_one(&mut s, &b)), Some(Discard::TooLong));
}

/// RFC 8446 §5.4: "If a receiving implementation does not find a non-zero
/// octet in the cleartext, it MUST terminate the connection with an
/// "unexpected_message" alert." The record is authentic.
#[test]
fn all_zero_plaintext_is_fatal() {
    for code in SUITES13 {
        for len in [0usize, 1, 17, 100] {
            let (keys, mut rx) = raw_link(code, RecordConfig::default());
            let rec = raw_record13(&keys, 0, &vec![0; len]);
            let e = open13_one(&mut rx, &rec).unwrap_err();
            assert_eq!(e, RecordError::MissingContentType { epoch: 3, seq: 0 });
            assert_eq!(e.disposition(), Disposition::Fatal);
            assert_eq!(e.alert(), Some(AlertDescription::UNEXPECTED_MESSAGE));
        }
    }
}

/// RFC 9147 §6.1: "Implementations that receive a record with an epoch
/// value for which no corresponding cipher state can be determined SHOULD
/// handle it as a record which fails deprotection."
#[test]
fn unknown_epoch() {
    let mut link = Link13::new(0x1301);
    // epoch 4's records before its keys exist: bits 00, nothing held
    // matches
    link.next_write();
    let rec = link.seal(
        ContentType::APPLICATION_DATA,
        b"early",
        &SealOptions::default(),
    );
    assert_eq!(
        discard(&open13_one(&mut link.rx, &rec)),
        Some(Discard::UnknownEpoch)
    );
    assert_eq!(link.rx.read_usage(3).unwrap().failed, 0);
    // a layer with no keys at all
    let mut empty = RecordLayer13::new(link.suite, RecordConfig::default()).unwrap();
    assert_eq!(
        discard(&open13_one(&mut empty, &rec)),
        Some(Discard::UnknownEpoch)
    );
    // DTLS 1.2: epoch 2 does not exist, epoch 1 before the keys neither
    let (mut c, mut s) = pair12(0xc02b, RecordConfig::default(), RecordConfig::default());
    let mut rec = seal12(&mut c, ContentType::APPLICATION_DATA, b"x");
    let mut fresh = RecordLayer12::new(suite12(0xc02b), RecordConfig::default()).unwrap();
    assert_eq!(
        discard(&open12_one(&mut fresh, &rec)),
        Some(Discard::UnknownEpoch)
    );
    rec[4] = 2;
    assert_eq!(
        discard(&open12_one(&mut s, &rec)),
        Some(Discard::UnknownEpoch)
    );
}

/// RFC 9147 §8: the old epoch's keys are kept until a record deprotects
/// with the new ones; §4.2.1: then for a grace period the caller ends with
/// `retire_read`; and never more than the epoch before the one in use.
#[test]
fn old_epoch_after_the_grace_period() {
    let mut link = Link13::new(0x1301);
    let first3 = link.seal(ContentType::APPLICATION_DATA, b"3", &SealOptions::default());
    assert!(open13_one(&mut link.rx, &first3).is_ok());
    let late3 = link.seal(
        ContentType::APPLICATION_DATA,
        b"late 3",
        &SealOptions::default(),
    );
    let late3b = link.seal(
        ContentType::APPLICATION_DATA,
        b"late 3b",
        &SealOptions::default(),
    );
    link.next_write();
    link.install_rx().unwrap();
    let first4 = link.seal(ContentType::APPLICATION_DATA, b"4", &SealOptions::default());
    assert_eq!(link.rx.read_epoch_in_use(), Some(3));
    assert!(open13_one(&mut link.rx, &first4).is_ok());
    assert_eq!(link.rx.read_epoch_in_use(), Some(4));
    // a reordered record of epoch 3 still opens in the grace period
    assert_eq!(open13_one(&mut link.rx, &late3).unwrap().1, b"late 3");
    assert_eq!(
        link.rx.retire_read(4),
        Err(RecordError::Misuse(Misuse::RetireInUse))
    );
    link.rx.retire_read(3).unwrap();
    assert_eq!(
        link.rx.retire_read(3),
        Err(RecordError::Misuse(Misuse::RetireInUse))
    );
    assert_eq!(
        discard(&open13_one(&mut link.rx, &late3b)),
        Some(Discard::UnknownEpoch)
    );

    // without retire_read, epoch 3 goes when epoch 5 comes into use
    let mut link = Link13::new(0x1301);
    let first3 = link.seal(ContentType::APPLICATION_DATA, b"3", &SealOptions::default());
    assert!(open13_one(&mut link.rx, &first3).is_ok());
    let late3 = link.seal(
        ContentType::APPLICATION_DATA,
        b"late 3",
        &SealOptions::default(),
    );
    for _ in 0..2 {
        link.next_write();
        link.install_rx().unwrap();
        let r = link.seal(ContentType::APPLICATION_DATA, b"x", &SealOptions::default());
        assert!(open13_one(&mut link.rx, &r).is_ok());
    }
    assert_eq!(link.rx.read_epochs().collect::<Vec<_>>(), [4, 5]);
    assert_eq!(
        discard(&open13_one(&mut link.rx, &late3)),
        Some(Discard::UnknownEpoch)
    );
}

/// The epoch bits are two (RFC 9147 §4): epochs 2 and 6 look the same. The
/// layer never holds both, so a record of the handshake epoch is taken as
/// epoch 6 and fails, rather than opening under the wrong keys.
#[test]
fn epoch_bits_ambiguity() {
    let suite = suite13(0x1301);
    let mut hs = client_secret(suite, 9, false);
    let mut app = client_secret(suite, 9, true);
    let mut tx = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    let mut rx = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    tx.install_write(hs.write_keys().unwrap()).unwrap();
    rx.install_read(hs.read_keys().unwrap()).unwrap();
    let r2 = seal13(
        &mut tx,
        2,
        ContentType::HANDSHAKE,
        b"Finished",
        &SealOptions::default(),
    );
    let r2b = seal13(
        &mut tx,
        2,
        ContentType::HANDSHAKE,
        b"Finished again",
        &SealOptions::default(),
    );
    assert!(open13_one(&mut rx, &r2).is_ok());
    for epoch in 3..=6 {
        if epoch > 3 {
            app = app.into_next().unwrap();
        }
        tx.install_write(app.write_keys().unwrap()).unwrap();
        rx.install_read(app.read_keys().unwrap()).unwrap();
        let r = seal13(
            &mut tx,
            epoch,
            ContentType::APPLICATION_DATA,
            b"x",
            &SealOptions::default(),
        );
        assert_eq!(open13_one(&mut rx, &r).unwrap().0.epoch, epoch);
    }
    assert_eq!(rx.read_epochs().collect::<Vec<_>>(), [5, 6]);
    assert_eq!(
        discard(&open13_one(&mut rx, &r2b)),
        Some(Discard::AuthFailed)
    );
    assert_eq!(rx.read_usage(6).unwrap().failed, 1);
}

/// The C bit when no connection ID was negotiated: the codec cannot frame
/// the record (docs/DESIGN.md §3.5, as implemented), so it and the rest of
/// the datagram are dropped silently (RFC 9147 §4: "the rest of the
/// datagram MUST be discarded" for a CID that does not match).
#[test]
fn connection_id_bit_without_a_connection_id() {
    let mut link = Link13::new(0x1301);
    let good = link.seal(
        ContentType::APPLICATION_DATA,
        b"after",
        &SealOptions::default(),
    );
    let mut d = good.clone();
    d[0] |= 0x10;
    d.extend(&good);
    let v = open13(&mut link.rx, &d);
    assert_eq!(v.len(), 1);
    assert_eq!(
        discard(&v[0]),
        Some(Discard::Framing(DecodeErrorKind::UnexpectedConnectionId))
    );
    // the good record was not opened, so it opens now
    assert!(open13_one(&mut link.rx, &good).is_ok());
    // a DTLS 1.2 tls12_cid record (content type 25) neither
    let (_, mut s) = pair12(0xc02b, RecordConfig::default(), RecordConfig::default());
    let mut rec = vec![25, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4];
    rec.extend([0; 20]);
    let v = open12(&mut s, &rec);
    assert!(matches!(discard(&v[0]), Some(Discard::Framing(_))));
}

/// RFC 5288 §3 (8-byte explicit nonce for AES-GCM) and RFC 7905 §2 (none
/// for ChaCha20-Poly1305): a fragment shorter than nonce and tag is
/// discarded, a record laid out for the other construction fails
/// deprotection, and so does a changed explicit nonce.
#[test]
fn dtls12_wrong_explicit_nonce_length() {
    let (mut gc, mut gs) = pair12(0xc02b, RecordConfig::default(), RecordConfig::default());
    for len in 0..24 {
        let mut rec = vec![23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 0];
        rec.extend((len as u16).to_be_bytes());
        rec.extend(vec![0; len]);
        assert_eq!(
            discard(&open12_one(&mut gs, &rec)),
            Some(Discard::TooShort),
            "{len}"
        );
    }
    assert_eq!(gs.read_usage().unwrap().failed, 0);
    // a ChaCha20-Poly1305 record (no explicit nonce) to an AES-GCM reader
    let (mut cc, mut cs) = pair12(0xcca9, RecordConfig::default(), RecordConfig::default());
    let chacha = seal12(&mut cc, ContentType::APPLICATION_DATA, &[5; 40]);
    assert_eq!(
        discard(&open12_one(&mut gs, &chacha)),
        Some(Discard::AuthFailed)
    );
    // an AES-GCM record with its explicit nonce removed
    let gcm = seal12(&mut gc, ContentType::APPLICATION_DATA, &[5; 40]);
    let mut stripped = gcm[..13].to_vec();
    stripped.extend(&gcm[21..]);
    let l = (stripped.len() - 13) as u16;
    stripped[11..13].copy_from_slice(&l.to_be_bytes());
    assert_eq!(
        discard(&open12_one(&mut gs, &stripped)),
        Some(Discard::AuthFailed)
    );
    // and to the ChaCha20-Poly1305 reader, the AES-GCM record fails too
    assert_eq!(
        discard(&open12_one(&mut cs, &gcm)),
        Some(Discard::AuthFailed)
    );
    // a changed explicit nonce
    let mut bad = gcm.clone();
    bad[20] ^= 1;
    assert_eq!(
        discard(&open12_one(&mut gs, &bad)),
        Some(Discard::AuthFailed)
    );
    assert!(open12_one(&mut gs, &gcm).is_ok());
}

/// RFC 9147 §4.5.1 and RFC 6347 §4.1.2.6: no record number twice; nothing
/// left of the window.
#[test]
fn replays() {
    let suite = suite13(0x1301);
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 2, true),
        RecordConfig::default(),
        RecordConfig::default().with_replay_window(32),
    );
    let recs: Vec<_> = (0..40)
        .map(|i| link.seal(ContentType::APPLICATION_DATA, &[i], &SealOptions::default()))
        .collect();
    assert!(open13_one(&mut link.rx, &recs[39]).is_ok());
    assert_eq!(
        discard(&open13_one(&mut link.rx, &recs[39])),
        Some(Discard::Replay)
    );
    // 39 - 31 = 8 is the left edge
    assert!(open13_one(&mut link.rx, &recs[8]).is_ok());
    assert_eq!(
        discard(&open13_one(&mut link.rx, &recs[7])),
        Some(Discard::Replay)
    );
    // a replay is authentic: not counted as a failure
    assert_eq!(link.rx.read_usage(3).unwrap().failed, 0);

    let (mut c, mut s) = pair12(0xc02c, RecordConfig::default(), RecordConfig::default());
    let r = seal12(&mut c, ContentType::APPLICATION_DATA, b"x");
    assert!(open12_one(&mut s, &r).is_ok());
    assert_eq!(discard(&open12_one(&mut s, &r)), Some(Discard::Replay));
    let mut d = r.clone();
    d.extend(&r);
    let v = open12(&mut s, &d);
    assert_eq!(
        v.iter().filter_map(discard).collect::<Vec<_>>(),
        [Discard::Replay, Discard::Replay]
    );
}

/// Records in the wrong layout for the connection.
#[test]
fn unexpected_formats() {
    let mut link = Link13::new(0x1301);
    // DTLS 1.3: application data or a non-zero epoch in DTLSPlaintext
    for (ct, epoch) in [(23u8, 0u8), (20, 0), (22, 1), (21, 3)] {
        let rec = [ct, 0xfe, 0xfd, 0, epoch, 0, 0, 0, 0, 0, 0, 0, 1, 0x42];
        assert_eq!(
            discard(&open13_one(&mut link.rx, &rec)),
            Some(Discard::UnexpectedFormat),
            "{ct} {epoch}"
        );
    }
    // DTLS 1.2: a unified header is skipped, and the next record opens
    let (mut c, mut s) = pair12(0xc02b, RecordConfig::default(), RecordConfig::default());
    let mut d = link.seal(
        ContentType::APPLICATION_DATA,
        b"1.3",
        &SealOptions::default(),
    );
    d.extend(seal12(&mut c, ContentType::APPLICATION_DATA, b"1.2"));
    let v = open12(&mut s, &d);
    assert_eq!(discard(&v[0]), Some(Discard::UnexpectedFormat));
    assert_eq!(v[1].as_ref().unwrap().1, b"1.2");
    // DTLS 1.2: application data in epoch 0
    let rec = [23, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x42];
    assert_eq!(
        discard(&open12_one(&mut s, &rec)),
        Some(Discard::UnexpectedFormat)
    );
    // a truncated record stops the datagram
    let good = link.seal(ContentType::APPLICATION_DATA, b"x", &SealOptions::default());
    let v = open13(&mut link.rx, &good[..good.len() - 1]);
    assert!(matches!(
        discard(&v[0]),
        Some(Discard::AuthFailed | Discard::Framing(_))
    ));
    let mut cut = good.clone();
    cut.truncate(4);
    let v = open13(&mut link.rx, &cut);
    assert_eq!(
        discard(&v[0]),
        Some(Discard::Framing(DecodeErrorKind::Truncated))
    );
    // an unknown first byte
    let v = open13(&mut link.rx, &[0x80, 1, 2, 3]);
    assert_eq!(
        discard(&v[0]),
        Some(Discard::Framing(DecodeErrorKind::UnknownRecordType(0x80)))
    );
}

/// Keys go in epoch after epoch; a sender stops at 2^48 - 1 (RFC 9147 §8),
/// and a receiver does not ("receiving implementations MUST NOT enforce
/// this rule").
#[test]
fn installing_keys() {
    let suite = suite13(0x1301);
    let mut layer = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    let mut s3 = secret_at(suite, 3);
    let mut s5 = secret_at(suite, 5);
    layer.install_write(s3.write_keys().unwrap()).unwrap();
    assert_eq!(
        layer.install_write(s5.write_keys().unwrap()),
        Err(RecordError::Misuse(Misuse::EpochOutOfOrder {
            expected: 4,
            got: 5
        }))
    );
    layer.install_read(s3.read_keys().unwrap()).unwrap();
    assert_eq!(
        layer.install_read(s3.read_keys().unwrap()),
        Err(RecordError::Misuse(Misuse::EpochOutOfOrder {
            expected: 4,
            got: 3
        }))
    );
    // RFC 9147 §8: one waiting epoch at most. Nothing used yet: epoch 3
    // waits, so epoch 4 cannot come in
    assert_eq!(
        layer.install_read(secret_at(suite, 4).read_keys().unwrap()),
        Err(RecordError::Misuse(Misuse::TooManyEpochs))
    );
    // a record of epoch 3 (sealed by this same layer) puts it in use
    let r3 = seal13(
        &mut layer,
        3,
        ContentType::APPLICATION_DATA,
        b"3",
        &SealOptions::default(),
    );
    assert!(open13_one(&mut layer, &r3).is_ok());
    layer
        .install_read(secret_at(suite, 4).read_keys().unwrap())
        .unwrap();
    assert!(layer.has_waiting_read_epoch());
    assert_eq!(
        layer.install_read(s5.read_keys().unwrap()),
        Err(RecordError::Misuse(Misuse::TooManyEpochs))
    );
    // the write side keeps two epochs
    // the refused keys of epoch 5 were dropped, and the secret gives its
    // sealing keys once (`dtls13::keys`)
    assert!(s5.write_keys().is_err());
    layer
        .install_write(secret_at(suite, 4).write_keys().unwrap())
        .unwrap();
    layer
        .install_write(secret_at(suite, 5).write_keys().unwrap())
        .unwrap();
    assert_eq!(layer.write_epochs().collect::<Vec<_>>(), [4, 5]);
    assert_eq!(layer.current_write_epoch(), Some(5));
    let mut out = [0u8; 64];
    assert_eq!(
        layer.seal(
            3,
            ContentType::APPLICATION_DATA,
            b"",
            &SealOptions::default(),
            &mut out
        ),
        Err(RecordError::UnknownWriteEpoch { epoch: 3 })
    );

    let mut layer = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    let mut last = secret_at(suite, MAX_SEND_EPOCH);
    layer.install_write(last.write_keys().unwrap()).unwrap();
    let e = layer
        .install_write(secret_at(suite, MAX_SEND_EPOCH + 1).write_keys().unwrap())
        .unwrap_err();
    assert_eq!(e, RecordError::EpochExhausted);
    assert!(e.is_fatal());
    // a receiver takes any epoch, and opens its records
    let mut far = secret_at(suite, (1 << 50) + 2);
    let mut rx = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    rx.install_read(far.read_keys().unwrap()).unwrap();
    let rec = raw_record13(&far.write_keys().unwrap(), 0, b"far\x17");
    let (o, pt) = open13_one(&mut rx, &rec).unwrap();
    assert_eq!(
        (o.epoch, o.content_type, pt.as_slice()),
        ((1 << 50) + 2, ContentType::APPLICATION_DATA, &b"far"[..])
    );
    let mut top = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
    top.install_read(secret_at(suite, u64::MAX).read_keys().unwrap())
        .unwrap();
    assert_eq!(
        top.install_read(secret_at(suite, u64::MAX).read_keys().unwrap()),
        Err(RecordError::EpochExhausted)
    );
    // bad replay windows
    assert_eq!(
        RecordLayer13::new(suite, RecordConfig::default().with_replay_window(16)).unwrap_err(),
        RecordError::Misuse(Misuse::ReplayWindowSize(16))
    );
    assert!(
        RecordLayer12::new(
            suite12(0xcca9),
            RecordConfig::default().with_replay_window(2048)
        )
        .is_err()
    );
}

#[test]
fn dtls12_keys_installed_once() {
    use dtls13::crypto::{HashOutput, SharedSecret};
    use dtls13::keys::{MasterSecret12, Side};
    let suite = suite12(0xc02b);
    let mut layer = RecordLayer12::new(suite, RecordConfig::default()).unwrap();
    let mk = || {
        MasterSecret12::extended(
            suite,
            &SharedSecret::new(&[1; 32]).unwrap(),
            &HashOutput::new(&[2; 32]).unwrap(),
        )
        .unwrap()
    };
    layer
        .install_keys(mk().key_block(Side::Server, &[0; 32], &[1; 32]).unwrap())
        .unwrap();
    assert_eq!(
        layer.install_keys(mk().key_block(Side::Server, &[0; 32], &[1; 32]).unwrap()),
        Err(RecordError::Misuse(Misuse::KeysAlreadyInstalled))
    );
    let mut out = [0u8; 64];
    let mut fresh = RecordLayer12::new(suite, RecordConfig::default()).unwrap();
    assert_eq!(
        fresh.seal(ContentType::APPLICATION_DATA, b"", &mut out),
        Err(RecordError::UnknownWriteEpoch { epoch: 1 })
    );
    assert_eq!(
        layer.seal(ContentType(0), b"", &mut out),
        Err(RecordError::IllegalContentType(ContentType(0)))
    );
}
