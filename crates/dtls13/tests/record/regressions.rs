//! Regression tests from the independent review of the M5 pull request
//! (the reviewer's probes, with their findings turned into assertions).

mod common;

use common::*;
use dtls13::codec::ContentType;
use dtls13::crypto::CryptoError;
use dtls13::record::*;

/// Independent oracle: candidates k*R + low for k in a range, |c - e| minimal, tie -> larger.
fn oracle(e: u64, wire: u16, sixteen: bool) -> u64 {
    let r: i128 = if sixteen { 1 << 16 } else { 1 << 8 };
    let low = i128::from(wire) & (r - 1);
    let e = i128::from(e);
    let k0 = e.div_euclid(r);
    let mut best: Option<i128> = None;
    for k in (k0 - 3)..=(k0 + 3) {
        let c = k * r + low;
        if c < 0 || c > i128::from(u64::MAX) {
            continue;
        }
        best = Some(match best {
            None => c,
            Some(b) => {
                let (dc, db) = ((c - e).abs(), (b - e).abs());
                if dc < db || (dc == db && c > b) { c } else { b }
            }
        });
    }
    best.unwrap() as u64
}

#[test]
fn probe_seq_oracle() {
    let mut es: Vec<u64> = (0..=700).collect();
    for k in 0..6u64 {
        for d in 0..=600u64 {
            es.push((k << 8) + d);
        }
    }
    for k in 1..4u64 {
        for d in 0..=300u64 {
            es.push((k << 16) - 150 + d);
        }
    }
    for d in 0..=70_000u64 {
        es.push(u64::MAX - d);
    }
    for d in 0..=600u64 {
        es.push((1u64 << 63) - 300 + d);
        es.push((1u64 << 48) - 300 + d);
    }
    let mut n = 0u64;
    for &e in &es {
        for w in 0..=0xffu16 {
            assert_eq!(
                reconstruct_seq(e, w, SeqLen::Eight),
                oracle(e, w, false),
                "8-bit e={e:#x} w={w:#x}"
            );
            n += 1;
        }
    }
    // 16-bit: all wires for a subset of expected values
    let sub: Vec<u64> = es
        .iter()
        .copied()
        .step_by(97)
        .chain([
            0,
            1,
            0x7fff,
            0x8000,
            0x8001,
            0xffff,
            0x10000,
            0x18000,
            u64::MAX,
            u64::MAX - 0x7fff,
            u64::MAX - 0x8000,
            u64::MAX - 0xffff,
        ])
        .collect();
    for &e in &sub {
        for w in 0..=0xffffu16 {
            assert_eq!(
                reconstruct_seq(e, w, SeqLen::Sixteen),
                oracle(e, w, true),
                "16-bit e={e:#x} w={w:#x}"
            );
            n += 1;
        }
    }
    eprintln!("checked {n}");
}

/// Forged records for the pending epoch do not consume it, move in_use, or touch the window.
#[test]
fn probe_pending_epoch_forgeries() {
    let mut link = Link13::new(0x1301); // epoch 3 both sides
    let r3 = link.seal(
        ContentType::APPLICATION_DATA,
        b"e3",
        &SealOptions::default(),
    );
    assert!(open13_one(&mut link.rx, &r3).is_ok());
    assert_eq!(link.rx.read_epoch_in_use(), Some(3));
    link.next_write(); // tx epoch 4
    link.install_rx().unwrap(); // rx holds 3,4
    let g4: Vec<_> = (0..3)
        .map(|i| link.seal(ContentType::APPLICATION_DATA, &[i], &SealOptions::default()))
        .collect();
    // forge: flip each byte of a genuine epoch-4 record
    for at in 0..g4[2].len() {
        for bit in 0..8 {
            let mut f = g4[2].clone();
            f[at] ^= 1 << bit;
            for r in open13(&mut link.rx, &f) {
                assert!(r.as_ref().is_err_and(|e| e.is_discard()), "{r:?}");
            }
        }
    }
    // random epoch-4-bit records
    for i in 0..200u32 {
        let mut f = vec![0x2c, (i >> 8) as u8, i as u8, 0, 24];
        f.extend((0..24).map(|j| (i as u8).wrapping_mul(31).wrapping_add(j)));
        for r in open13(&mut link.rx, &f) {
            assert!(r.unwrap_err().is_discard());
        }
    }
    assert_eq!(link.rx.read_epoch_in_use(), Some(3));
    assert_eq!(link.rx.read_epochs().collect::<Vec<_>>(), [3, 4]);
    // the epoch-3 record replayed: discard; in_use unchanged
    assert_eq!(
        discard(&open13_one(&mut link.rx, &r3)),
        Some(Discard::Replay)
    );
    // genuine 4 opens, all three, in reverse
    for (i, g) in g4.iter().enumerate().rev() {
        assert_eq!(open13_one(&mut link.rx, g).unwrap().0.seq, i as u64);
    }
    assert_eq!(link.rx.read_epoch_in_use(), Some(4));
    eprintln!(
        "failed counters: 3={:?} 4={:?}",
        link.rx.read_usage(3),
        link.rx.read_usage(4)
    );
}

/// Review item 2: at most one waiting epoch (RFC 9147 §8), also after
/// `retire_read` made room.
#[test]
fn probe_two_unused_epochs() {
    let mut link = Link13::new(0x1301); // 3
    let r = link.seal(ContentType::APPLICATION_DATA, b"a", &SealOptions::default());
    open13_one(&mut link.rx, &r).unwrap();
    link.next_write();
    link.install_rx().unwrap(); // 4
    let r = link.seal(ContentType::APPLICATION_DATA, b"b", &SealOptions::default());
    open13_one(&mut link.rx, &r).unwrap(); // in use 4, held 3, 4
    link.next_write();
    link.install_rx().unwrap(); // 5 waiting
    link.rx.retire_read(3).unwrap();
    link.next_write();
    assert_eq!(
        link.install_rx(),
        Err(RecordError::Misuse(Misuse::TooManyEpochs))
    );
    assert_eq!(link.rx.read_epochs().collect::<Vec<_>>(), [4, 5]);
    assert_eq!(link.rx.read_epoch_in_use(), Some(4));
}

/// Review item 2, without `retire_read`.
#[test]
fn probe_second_keyupdate_without_retire() {
    let mut link = Link13::new(0x1301); // 3
    let r = link.seal(ContentType::APPLICATION_DATA, b"a", &SealOptions::default());
    open13_one(&mut link.rx, &r).unwrap();
    link.next_write();
    link.install_rx().unwrap(); // 3, 4 (waiting)
    link.next_write();
    assert_eq!(
        link.install_rx(),
        Err(RecordError::Misuse(Misuse::TooManyEpochs))
    );
    assert_eq!(link.rx.read_epochs().collect::<Vec<_>>(), [3, 4]);
}

/// Review item 1: after the fatal integrity limit, the same epoch cannot
/// be installed again (read keys can be derived again) and an accepted
/// record is never accepted again.
#[test]
fn probe_reinstall_after_fatal() {
    let suite = suite13(0x1301);
    let cfg = RecordConfig::default().with_max_failed(1);
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 9, true),
        RecordConfig::default(),
        cfg,
    );
    let g = link.seal(
        ContentType::APPLICATION_DATA,
        b"once",
        &SealOptions::default(),
    );
    open13_one(&mut link.rx, &g).unwrap();
    let mut f = g.clone();
    f[8] ^= 1;
    assert_eq!(
        discard(&open13_one(&mut link.rx, &f)),
        Some(Discard::AuthFailed)
    );
    let e = open13_one(&mut link.rx, &f).unwrap_err();
    assert_eq!(e, RecordError::AuthFailureLimit { epoch: 3 });
    assert_eq!(link.install_rx(), Err(e));
    assert_eq!(open13_one(&mut link.rx, &g).unwrap_err(), e);
    // a layer without the fatal error never takes an epoch twice either,
    // even after its keys were dropped
    let mut link = Link13::new(0x1301);
    let r = link.seal(ContentType::APPLICATION_DATA, b"3", &SealOptions::default());
    open13_one(&mut link.rx, &r).unwrap();
    link.next_write();
    link.install_rx().unwrap();
    let r = link.seal(ContentType::APPLICATION_DATA, b"4", &SealOptions::default());
    open13_one(&mut link.rx, &r).unwrap();
    link.rx.retire_read(3).unwrap();
    let again = client_secret(link.suite, 7, true).read_keys().unwrap();
    assert_eq!(
        link.rx.install_read(again),
        Err(RecordError::Misuse(Misuse::EpochOutOfOrder {
            expected: 5,
            got: 3
        }))
    );
}

/// Review nit: the integrity limit on the epoch in use while a newer one
/// waits is fatal, the state stays consistent, and the advice to request
/// a key update was given before.
#[test]
fn probe_integrity_in_use_with_pending() {
    let suite = suite13(0x1301);
    let cfg = RecordConfig::default()
        .with_max_failed(1)
        .with_key_update_after_failed(1);
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 9, true),
        RecordConfig::default(),
        cfg,
    );
    let g = link.seal(ContentType::APPLICATION_DATA, b"x", &SealOptions::default());
    let g2 = link.seal(ContentType::APPLICATION_DATA, b"y", &SealOptions::default());
    open13_one(&mut link.rx, &g).unwrap();
    link.next_write();
    link.install_rx().unwrap();
    let mut f = g.clone();
    f[8] ^= 1;
    assert_eq!(
        discard(&open13_one(&mut link.rx, &f)),
        Some(Discard::AuthFailed)
    );
    assert!(link.rx.should_request_key_update());
    let e = open13_one(&mut link.rx, &f).unwrap_err();
    assert_eq!(e, RecordError::AuthFailureLimit { epoch: 3 });
    assert_eq!(link.rx.read_epoch_in_use(), Some(3));
    assert_eq!(open13_one(&mut link.rx, &g2).unwrap_err(), e);
}

/// Review item 3: an epoch-0 record is not authenticated; it passes
/// through (marked unprotected) until `refuse_unprotected`, then it is
/// discarded. DTLS 1.3 and DTLS 1.2.
#[test]
fn probe_epoch0_after_keys() {
    let mut link = Link13::new(0x1301);
    let r = link.seal(ContentType::APPLICATION_DATA, b"a", &SealOptions::default());
    let (o, _) = open13_one(&mut link.rx, &r).unwrap();
    assert!(o.is_protected());
    let rec = [21u8, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40];
    let (o, pt) = open13_one(&mut link.rx, &rec).unwrap();
    assert_eq!(
        (o.epoch, o.content_type, pt.as_slice()),
        (0, ContentType::ALERT, &[2, 40][..])
    );
    assert!(!o.is_protected());
    assert!(link.rx.accepts_unprotected());
    link.rx.refuse_unprotected();
    assert!(!link.rx.accepts_unprotected());
    assert_eq!(
        discard(&open13_one(&mut link.rx, &rec)),
        Some(Discard::Unprotected)
    );
    // protected records still open, and the datagram goes on after the
    // discarded one
    let r = link.seal(ContentType::APPLICATION_DATA, b"b", &SealOptions::default());
    let mut d = rec.to_vec();
    d.extend(&r);
    let v = open13(&mut link.rx, &d);
    assert_eq!(discard(&v[0]), Some(Discard::Unprotected));
    assert_eq!(v[1].as_ref().unwrap().1, b"b");

    let (mut c, mut s) = pair12(0xc02b, RecordConfig::default(), RecordConfig::default());
    let mut out = [0u8; 64];
    let n = c
        .seal_plaintext(ContentType::CHANGE_CIPHER_SPEC, &[1], &mut out)
        .unwrap()
        .len;
    let (o, _) = open12_one(&mut s, &out[..n]).unwrap();
    assert!(!o.is_protected());
    let r = seal12(&mut c, ContentType::APPLICATION_DATA, b"x");
    assert!(open12_one(&mut s, &r).unwrap().0.is_protected());
    s.refuse_unprotected();
    assert_eq!(
        discard(&open12_one(&mut s, &out[..n])),
        Some(Discard::Unprotected)
    );
}

/// Review probe: the seal limits at the boundary, and a refused seal
/// consumes nothing.
#[test]
fn probe_seal_limits() {
    let mut link = Link13::new(0x1301);
    let mut out = vec![0u8; 20000];
    let opts = SealOptions::default();
    let s = link
        .tx
        .seal(
            3,
            ContentType::APPLICATION_DATA,
            &[0; 16384],
            &opts,
            &mut out,
        )
        .unwrap();
    assert_eq!(s.len, 5 + 16384 + 1 + 16);
    assert_eq!(
        link.tx.seal(
            3,
            ContentType::APPLICATION_DATA,
            &[0; 16384],
            &opts.with_padding(1),
            &mut out
        ),
        Err(RecordError::PayloadTooLong {
            len: 16386,
            max: 16385
        })
    );
    assert_eq!(
        link.tx.seal(
            3,
            ContentType::APPLICATION_DATA,
            &[0; 16384],
            &opts,
            &mut out[..100]
        ),
        Err(RecordError::BufferTooSmall { needed: 16406 })
    );
    assert_eq!(link.tx.write_usage(3).unwrap().sealed, 1);
}

/// Review nit: a reused sealing sequence number means the layer broke its
/// own invariant: fatal.
#[test]
fn sequence_reused_is_fatal() {
    let e = RecordError::Crypto(CryptoError::SequenceReused);
    assert_eq!(e.disposition(), Disposition::Fatal);
    assert_eq!(
        RecordError::Crypto(CryptoError::Unspecified).disposition(),
        Disposition::Refused
    );
}

/// Review nit: the work per datagram is capped: records, and records that
/// fail deprotection; the rest of the datagram is dropped unread.
#[test]
fn per_datagram_caps() {
    let suite = suite13(0x1303);
    let cfg = RecordConfig::default()
        .with_max_records_per_datagram(3)
        .with_max_failures_per_datagram(2);
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 2, true),
        RecordConfig::default(),
        cfg.clone(),
    );
    let mut d = Vec::new();
    for i in 0..5u8 {
        d.extend(link.seal(ContentType::APPLICATION_DATA, &[i], &SealOptions::default()));
    }
    let v = open13(&mut link.rx, &d);
    assert_eq!(v.len(), 4);
    assert!(v[..3].iter().all(Result::is_ok));
    assert_eq!(discard(&v[3]), Some(Discard::DatagramLimit));
    // records 3 and 4 were not read, so they open in the next datagram
    let rest: Vec<u8> = d[3 * (5 + 2 + 16)..].to_vec();
    assert_eq!(
        open13(&mut link.rx, &rest)
            .iter()
            .filter(|r| r.is_ok())
            .count(),
        2
    );

    // failures: after 2, no more AEAD work in this datagram
    let mut link = Link13::with_secret(
        suite,
        client_secret(suite, 2, true),
        RecordConfig::default(),
        cfg,
    );
    let good = link.seal(ContentType::APPLICATION_DATA, b"g", &SealOptions::default());
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    let mut d = bad.clone();
    d.extend(&bad);
    d.extend(&good);
    let v = open13(&mut link.rx, &d);
    assert_eq!(
        v.iter().map(discard).collect::<Vec<_>>(),
        [
            Some(Discard::AuthFailed),
            Some(Discard::AuthFailed),
            Some(Discard::DatagramLimit)
        ]
    );
    assert_eq!(link.rx.read_usage(3).unwrap().failed, 2);
    assert!(open13_one(&mut link.rx, &good).is_ok());

    // DTLS 1.2 too
    let (mut c, mut s) = pair12(
        0xc02b,
        RecordConfig::default(),
        RecordConfig::default().with_max_records_per_datagram(1),
    );
    let mut d = seal12(&mut c, ContentType::APPLICATION_DATA, b"1");
    d.extend(seal12(&mut c, ContentType::APPLICATION_DATA, b"2"));
    let v = open12(&mut s, &d);
    assert_eq!(v.len(), 2);
    assert_eq!(discard(&v[1]), Some(Discard::DatagramLimit));
    // the default caps
    assert_eq!(
        RecordConfig::default().max_records_per_datagram,
        DEFAULT_MAX_RECORDS_PER_DATAGRAM
    );
    assert_eq!(
        RecordLayer13::new(
            suite,
            RecordConfig::default().with_max_records_per_datagram(0)
        )
        .unwrap_err(),
        RecordError::Misuse(Misuse::DatagramLimitZero)
    );
}
