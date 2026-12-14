//! The acceptor's pending ClientHello pool (docs/DESIGN.md §7.2, §5.4):
//! a sequence of ClientHello fragments from a few addresses, arbitrary or
//! cut from a genuine hybrid ClientHello1 or ClientHello2 of the test
//! client, with time passing, into an acceptor with a small pool.
//! Checked after every step: no panic; the pool stays within its byte
//! bound and its per-address hello count; a reply is one unprotected
//! record, and the replies to an address stay within three times what it
//! sent; a connection only from the genuine ClientHello2's address (a
//! valid cookie); and once the lifetime has passed, the pool is empty.
//! A datagram counts towards one pending hello at most, so all the replies
//! to an address stay within three times all it sent (RFC 9147 §5.1).
//!
//! The pool's mode comes from the first byte: ClientHello1s streamed (the
//! default) or buffered, ACK requests on or off, bytes held out of order
//! or not. Streamed hellos are also fed in order from the genuine
//! ClientHello1 (op 4), and an ACK the acceptor sends must be one record
//! within what the address sent (with the replies, three times).
//!
//! Input: a mode byte, then a list of steps, each `op (1) || address (1)
//! || a (2) || b (2) || n (1) || dt (1)`, then arbitrary bytes used as
//! fragment contents.
#![no_main]

#[path = "common/handshake.rs"]
mod handshake;

use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use dtls13::codec::{ContentType, HandshakeFragment, HandshakeType, NamedGroup};
use dtls13::cookie::ClientAddress;
use dtls13::server::{Accept, ENTRY_OVERHEAD, PoolConfig};
use handshake::{acceptor, client, config};
use libfuzzer_sys::fuzz_target;

const STEP: usize = 8;

fn addr(i: u8) -> ClientAddress {
    ClientAddress::from(std::net::SocketAddr::from(([192, 0, 2, 1 + i % 4], 40000)))
}

/// ClientHello1 and ClientHello2 bodies of a hybrid client at address 0
/// (record sequence 0), and their message_seq.
fn genuine() -> &'static [(u16, Vec<u8>); 2] {
    static G: OnceLock<[(u16, Vec<u8>); 2]> = OnceLock::new();
    G.get_or_init(|| {
        let now = Instant::now();
        let mut cfg = client::ClientConfig::new();
        cfg.mtu = 16000;
        cfg.groups.insert(0, NamedGroup::X25519_MLKEM768);
        cfg.key_shares = vec![NamedGroup::X25519_MLKEM768, NamedGroup::X25519];
        let mut c = client::TestClient::new(dtls13::crypto::aws_lc_rs::provider(), cfg);
        let mut d = vec![0u8; 16384];
        let n = c.poll_transmit(now, &mut d).unwrap();
        let ch1 = body(&d[..n]);
        let mut a = acceptor(config(1200));
        let mut out = vec![0u8; 4096];
        let Accept::Reply(r) = a.accept(now, &addr(0), &d[..n], &mut out) else {
            panic!("no HelloRetryRequest")
        };
        c.handle_datagram(now, &mut out[..r].to_vec());
        let n = c.poll_transmit(now, &mut d).unwrap();
        let ch2 = body(&d[..n]);
        [ch1, ch2]
    })
}

fn body(d: &[u8]) -> (u16, Vec<u8>) {
    let Some(Ok(dtls13::codec::RawRecord::Plaintext(r))) = dtls13::codec::records(d).next() else {
        panic!()
    };
    let f = dtls13::codec::handshake_fragments(r.fragment)
        .next()
        .unwrap()
        .unwrap();
    (f.message_seq, f.fragment.to_vec())
}

fn datagram(seq: u64, message_seq: u16, length: usize, offset: usize, bytes: &[u8]) -> Vec<u8> {
    let f = HandshakeFragment {
        msg_type: HandshakeType::CLIENT_HELLO,
        length: length as u32,
        message_seq,
        fragment_offset: offset as u32,
        fragment: bytes,
    };
    let f = dtls13::codec::Encode::encode_to_vec(&f).unwrap();
    let mut out = vec![0u8; f.len() + 13];
    let n = client::plaintext(ContentType::HANDSHAKE, seq, &f, &mut out);
    out.truncate(n);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let steps = data.len().min(64 * STEP) / STEP;
    let (head, filler) = data.split_at(steps * STEP);
    let filler = if filler.is_empty() {
        &[0x5a][..]
    } else {
        filler
    };
    let mut pool = PoolConfig::default();
    pool.max_bytes = 4 * (2048 + ENTRY_OVERHEAD);
    pool.lifetime = Duration::from_millis(500);
    pool.streaming = mode & 1 == 0;
    pool.tuning.reserved_bytes = Some(if mode & 8 == 0 {
        2048 + ENTRY_OVERHEAD
    } else {
        0
    });
    pool.tuning.max_bytes_per_address = 4096;
    pool.tuning.max_hellos_per_address = 3;
    pool.tuning.max_hello_len = 2048;
    pool.tuning.ack_requests = mode & 2 != 0;
    pool.tuning.max_out_of_order_bytes = if mode & 4 != 0 { 0 } else { 64 };
    let mut a = acceptor(config(1200))
        .with_pool_config(pool.clone())
        .unwrap();
    let mut now = Instant::now();
    let mut out = vec![0u8; 8192];
    let mut sent: HashMap<u8, usize> = HashMap::new();
    let mut replied: HashMap<u8, usize> = HashMap::new();
    for (i, s) in head.chunks_exact(STEP).enumerate() {
        let (op, who) = (s[0], s[1] % 4);
        let x = usize::from(u16::from_be_bytes([s[2], s[3]]));
        let y = usize::from(u16::from_be_bytes([s[4], s[5]]));
        let n = usize::from(s[6]) * 8;
        now += Duration::from_millis(u64::from(s[7] % 64));
        let d = match op % 5 {
            // the genuine ClientHello1 in order, from where the step says
            4 => {
                let (mseq, body) = &genuine()[0];
                let off = (x % 8) * body.len() / 8;
                let end = (off + n.max(1) * 4).min(body.len());
                datagram(i as u64, *mseq, body.len(), off, &body[off..end])
            }
            // a piece of a genuine hello
            0 | 1 => {
                let (mseq, body) = &genuine()[usize::from(op % 2)];
                let off = x % body.len();
                let end = (off + n.max(1)).min(body.len());
                datagram(i as u64, *mseq, body.len(), off, &body[off..end])
            }
            // an arbitrary fragment
            2 => {
                let len = x % 2100 + 1;
                let off = y % len;
                let k = n.min(len - off).min(filler.len());
                datagram(i as u64, u16::from(s[2] % 3), len, off, &filler[..k])
            }
            // arbitrary bytes after a ClientHello record header
            _ => {
                let mut d = datagram(i as u64, 0, 10, 0, &[]);
                d.extend_from_slice(&filler[..n.min(filler.len())]);
                d
            }
        };
        *sent.entry(who).or_default() += d.len();
        match a.accept(now, &addr(who), &d, &mut out) {
            Accept::Reply(m) => {
                let r = replied.entry(who).or_default();
                *r += m;
                assert!(*r <= 3 * sent[&who], "replies {r} for {}", sent[&who]);
                let recs: Vec<_> = dtls13::codec::records(&out[..m]).collect();
                assert_eq!(recs.len(), 1);
                assert!(matches!(
                    recs[0],
                    Ok(dtls13::codec::RawRecord::Plaintext(_))
                ));
            }
            Accept::PendingAck(m) => {
                let r = replied.entry(who).or_default();
                *r += m;
                assert!(*r <= 3 * sent[&who], "replies {r} for {}", sent[&who]);
                assert!(m <= sent[&who], "an ACK of {m} for {}", sent[&who]);
                let recs: Vec<_> = dtls13::codec::records(&out[..m]).collect();
                assert_eq!(recs.len(), 1);
                assert!(pool.tuning.ack_requests);
            }
            Accept::New { .. } => assert_eq!(who, 0, "a connection for another address"),
            _ => {}
        }
        assert!(a.pending_bytes() <= pool.max_bytes);
        assert!(a.pending_hellos() <= 4 * pool.tuning.max_hellos_per_address);
    }
    a.expire_pending(now + pool.effective_max_lifetime());
    assert_eq!(a.pending_hellos(), 0);
    assert_eq!(a.pending_bytes(), 0);
});
