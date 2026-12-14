//! Real handshake messages: the unprotected handshake records of the
//! dimpl 0.9.0 captures in `dtls13::codec`'s test vectors (see
//! `crates/dtls13/tests/codec/vectors/README.md`) reassembled, then split
//! again into small fragments, shuffled, duplicated and overlapped, and
//! reassembled to the same bytes.

mod common;

use common::{Rng, codec_vector};
use dtls13::codec::{ContentType, HandshakeType, RawRecord, handshake_fragments, records};
use dtls13::fragment::{Fragmenter, Message, Protection, Push, Reassembler, ReassemblyLimits};

/// The unprotected handshake records of a datagram.
fn handshake_records(datagram: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for rec in records(datagram) {
        if let RawRecord::Plaintext(p) = rec.unwrap()
            && p.content_type == ContentType::HANDSHAKE
            && p.epoch == 0
        {
            out.push(p.fragment.to_vec());
        }
    }
    out
}

/// Reassembles the messages of some datagrams, all from one sender.
fn reassemble(files: &[&str]) -> Vec<Message> {
    let mut r = Reassembler::new(ReassemblyLimits::default()).unwrap();
    let mut msgs = Vec::new();
    for f in files {
        for rec in handshake_records(&codec_vector(f)) {
            for frag in handshake_fragments(&rec) {
                let p = r.push(&frag.unwrap(), Protection::Unprotected).unwrap();
                assert!(p.is_buffered(), "{f}: {p:?}");
            }
            while let Some(m) = r.pop() {
                msgs.push(m);
            }
        }
    }
    assert!(r.is_empty());
    msgs
}

/// Splits each message into fragments of random sizes, adds duplicates
/// and overlapping copies at a second size, shuffles all, and checks that
/// the same messages come out.
fn refragment(msgs: &[Message], seed: u64) {
    let mut rng = Rng::new(seed);
    let mut all = Vec::new();
    for m in msgs {
        for size in [13 + rng.below(200) as usize, 13 + rng.below(1000) as usize] {
            let f = Fragmenter::new(size).unwrap();
            all.extend(f.fragments(m.msg_type, m.message_seq, &m.body).unwrap());
        }
    }
    let dups: Vec<_> = (0..all.len() / 3)
        .map(|_| all[rng.below(all.len() as u64) as usize])
        .collect();
    all.extend(dups);
    rng.shuffle(&mut all);
    let first = msgs[0].message_seq;
    let mut r = Reassembler::starting_at(ReassemblyLimits::default(), first).unwrap();
    let mut out = Vec::new();
    // fragments dropped for too many holes (tiny fragments in random
    // order) come again in order, as a retransmission would bring them
    let mut pending = all;
    for pass in 0..4 {
        let mut dropped = Vec::new();
        for f in pending {
            match r.push(&f, Protection::Unprotected) {
                Ok(Push::Buffered { .. } | Push::Old { .. }) => {}
                Err(e) if e.is_drop() && pass < 3 => dropped.push(f),
                other => panic!("{other:?}"),
            }
            while let Some(m) = r.pop() {
                out.push(m);
            }
        }
        dropped.sort_by_key(|f| (f.message_seq, f.fragment_offset));
        pending = dropped;
    }
    assert_eq!(out, msgs);
}

#[test]
fn dimpl_dtls12_handshake_messages() {
    // client: ClientHello (0), ClientHello with the cookie (1)
    let client = reassemble(&[
        "dimpl-0.9.0_dtls12_00_c2s.bin",
        "dimpl-0.9.0_dtls12_02_c2s.bin",
    ]);
    let types: Vec<_> = client.iter().map(|m| (m.message_seq, m.msg_type)).collect();
    assert_eq!(
        types,
        [
            (0, HandshakeType::CLIENT_HELLO),
            (1, HandshakeType::CLIENT_HELLO)
        ]
    );
    // server: HelloVerifyRequest (0), then ServerHello to ServerHelloDone (1 to 5)
    let server = reassemble(&[
        "dimpl-0.9.0_dtls12_01_s2c.bin",
        "dimpl-0.9.0_dtls12_03_s2c.bin",
    ]);
    let types: Vec<_> = server.iter().map(|m| m.msg_type).collect();
    assert_eq!(
        types,
        [
            HandshakeType::HELLO_VERIFY_REQUEST,
            HandshakeType::SERVER_HELLO,
            HandshakeType::CERTIFICATE,
            HandshakeType::SERVER_KEY_EXCHANGE,
            HandshakeType::CERTIFICATE_REQUEST,
            HandshakeType::SERVER_HELLO_DONE,
        ]
    );
    // dimpl sends each message unfragmented in its own record: the DTLS
    // 1.2 transcript form (RFC 6347 §4.2.6) is the record body itself
    let recs = handshake_records(&codec_vector("dimpl-0.9.0_dtls12_03_s2c.bin"));
    for (m, rec) in server[1..].iter().zip(&recs) {
        let mut whole = m.dtls12_header().to_vec();
        whole.extend(&m.body);
        assert_eq!(&whole, rec);
    }
    for seed in 0..50 {
        refragment(&client, seed);
        refragment(&server, seed);
    }
}

#[test]
fn dimpl_dtls13_unprotected_messages() {
    // ClientHello (0) and the second ClientHello (1); the server's
    // HelloRetryRequest (0) and ServerHello (1), the only unprotected
    // handshake messages of DTLS 1.3 (RFC 9147 §6.1)
    let client = reassemble(&[
        "dimpl-0.9.0_dtls13_00_c2s.bin",
        "dimpl-0.9.0_dtls13_02_c2s.bin",
    ]);
    assert_eq!(client.len(), 2);
    assert!(
        client
            .iter()
            .all(|m| m.msg_type == HandshakeType::CLIENT_HELLO)
    );
    let server = reassemble(&[
        "dimpl-0.9.0_dtls13_01_s2c.bin",
        "dimpl-0.9.0_dtls13_03_s2c.bin",
    ]);
    let types: Vec<_> = server.iter().map(|m| m.msg_type).collect();
    // the HelloRetryRequest is a ServerHello with the special random
    assert_eq!(
        types,
        [HandshakeType::SERVER_HELLO, HandshakeType::SERVER_HELLO]
    );
    // the TLS 1.3 transcript form (RFC 9147 §5.2): msg_type, uint24 length
    for m in &server {
        let h = m.tls_header();
        assert_eq!(h[0], 2);
        assert_eq!(
            u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize,
            m.body.len()
        );
    }
    for seed in 0..50 {
        refragment(&client, seed);
        refragment(&server, seed);
    }
}
