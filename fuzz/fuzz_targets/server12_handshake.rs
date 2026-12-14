//! A structured sequence of events into a DTLS 1.2 `ServerConnection`
//! (docs/DESIGN.md §9.3, M11): the connection starts from a genuine,
//! validated ClientHello2 of the DTLS 1.2 test client, which then runs the
//! rest of its handshake when asked, so the fuzzer can mix the client's
//! genuine flights with forged unprotected records of every kind
//! (handshake fragments of any type, message_seq, length and offset,
//! ChangeCipherSpec, alerts), changed and replayed genuine datagrams,
//! protected records of any content type once the client has keys,
//! application data and time.
//!
//! Checked: no panic; datagrams never exceed the MTU; memory stays within
//! the limits (docs/DESIGN.md §5.4); after a failure the connection sends
//! at most its one alert; and **nothing unprotected ends the connection**
//! (docs/DESIGN.md §3.12, "As implemented (M11)"): a failure comes only
//! from a protected record the fuzzer made, from time passing (the
//! handshake deadline), or from the genuine client's flight once the
//! client itself has failed. The genuine flight of a working client never
//! ends the connection, whatever forgeries were taken before it, and
//! whichever of its records were withheld (lost, or delivered later as a
//! replay): this covers a forged CertificateVerify taken before the
//! genuine one, which the keys do not cover (review of PR #17).
//!
//! Input: one byte (bit 0: with a client certificate, which the server
//! requires), then a sequence of `op (1) || len (1) || bytes (len)`.
#![no_main]

#[path = "common/handshake.rs"]
mod handshake;

use std::time::{Duration, Instant};

use dtls13::codec::{ContentType, Encode, HandshakeFragment, HandshakeType};
use dtls13::server::{Accept, Event};
use handshake::{acceptor, auth_config, client_key, client12, config, peer};
use libfuzzer_sys::fuzz_target;

const MTU: usize = 600;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, data)) = data.split_first() else {
        return;
    };
    let auth = mode & 1 == 1;
    let mut now = Instant::now();
    let mut a = acceptor(if auth { auth_config(MTU) } else { config(MTU) });
    let mut cc = client12::Client12Config::new();
    if auth {
        cc.client_cert = Some(client_key());
    }
    let mut c = client12::TestClient12::new(dtls13::crypto::aws_lc_rs::provider(), cc);
    let mut out = vec![0u8; 4096];
    let mut d = vec![0u8; 4096];
    let n = c.poll_transmit(now, &mut d).unwrap();
    let Accept::Reply(r) = a.accept(now, &peer(), &d[..n], &mut out) else {
        return;
    };
    c.handle_datagram(now, &mut out[..r].to_vec());
    let n = c.poll_transmit(now, &mut d).unwrap();
    let Accept::New { mut conn, .. } = a.accept(now, &peer(), &d[..n], &mut out) else {
        panic!("a genuine ClientHello2 makes a connection")
    };
    let mut genuine: Vec<Vec<u8>> = Vec::new();
    let mut input = data;
    let mut failed_sends = 0;
    // record numbers of the client's fragments sent in records of their own
    let mut rewrapped: u64 = 1 << 20;
    while input.len() >= 2 {
        let op = input[0];
        let len = usize::from(input[1]).min(input.len() - 2);
        let bytes = &input[2..2 + len];
        input = &input[2 + len..];
        // may this op end the connection?
        let mut may_fail = false;
        match op % 10 {
            // the server's datagrams to the client
            0 => {
                while let Some(m) = conn.poll_transmit(now, &mut out) {
                    assert!(m <= MTU);
                    if conn.is_closed() {
                        failed_sends += 1;
                    }
                    c.handle_datagram(now, &mut out[..m].to_vec());
                }
            }
            // the client's genuine datagrams (kept for replay), piece by
            // piece: each unprotected handshake fragment in a record of
            // its own (as a client may send them), the other records as
            // they are; bit i of `bytes` withholds the i-th piece (lost,
            // or later a replay). They end the connection only after the
            // client failed (its fatal alert)
            1 => {
                may_fail = c.is_failed();
                while let Some(m) = c.poll_transmit(now, &mut d) {
                    genuine.push(d[..m].to_vec());
                    let mut pieces = Vec::new();
                    let mut at = 0;
                    while at + 13 <= m {
                        let len = usize::from(u16::from_be_bytes([d[at + 11], d[at + 12]]));
                        let end = (at + 13 + len).min(m);
                        let rec = &d[at..end];
                        if rec[0] == 22 && rec[3..5] == [0, 0] {
                            for f in dtls13::codec::handshake_fragments(&rec[13..]).flatten() {
                                rewrapped += 1;
                                let f = f.encode_to_vec().unwrap();
                                pieces.push(client12::forged_plaintext(
                                    ContentType::HANDSHAKE,
                                    rewrapped,
                                    &f,
                                ));
                            }
                        } else {
                            pieces.push(rec.to_vec());
                        }
                        at = end;
                    }
                    for (i, mut piece) in pieces.into_iter().enumerate() {
                        if bytes.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1) {
                            genuine.push(piece);
                        } else {
                            let _ = conn.handle_datagram(now, &mut piece).count();
                        }
                    }
                }
                may_fail |= c.is_failed();
            }
            // a forged unprotected handshake fragment
            2 => {
                if bytes.len() >= 6 {
                    let t = HandshakeType(bytes[0] % 21);
                    let seq = u16::from(bytes[1] % 8);
                    let body = &bytes[6..];
                    let extra = u32::from(bytes[2] % 64);
                    let off = u32::from(bytes[3]) % (extra + 1);
                    let f = HandshakeFragment {
                        msg_type: t,
                        length: body.len() as u32 + extra,
                        message_seq: seq,
                        fragment_offset: off,
                        fragment: body,
                    }
                    .encode_to_vec()
                    .unwrap();
                    let mut g =
                        client12::forged_plaintext(ContentType::HANDSHAKE, u64::from(bytes[4]), &f);
                    let _ = conn.handle_datagram(now, &mut g).count();
                }
            }
            // a forged ChangeCipherSpec or alert
            3 => {
                let (ct, body) = match bytes.first() {
                    Some(b) if b & 1 == 0 => (ContentType::CHANGE_CIPHER_SPEC, &bytes[1..]),
                    _ => (ContentType::ALERT, bytes.get(1..).unwrap_or(&[])),
                };
                let mut g = client12::forged_plaintext(ct, 3, body);
                let _ = conn.handle_datagram(now, &mut g).count();
            }
            // arbitrary bytes
            4 => {
                let mut b = bytes.to_vec();
                let _ = conn.handle_datagram(now, &mut b).count();
            }
            // a genuine datagram again, or changed
            5 | 6 => {
                if !genuine.is_empty() {
                    let i = usize::from(bytes.first().copied().unwrap_or(0)) % genuine.len();
                    let mut g = genuine[i].clone();
                    if op % 10 == 6 {
                        for (x, m) in g.iter_mut().zip(bytes.iter().skip(1)) {
                            *x ^= m;
                        }
                    }
                    let _ = conn.handle_datagram(now, &mut g).count();
                }
            }
            // time passes
            7 => {
                may_fail = true;
                let ms = bytes
                    .iter()
                    .take(3)
                    .fold(0u64, |a, &b| a * 256 + u64::from(b))
                    % 120_000;
                now += Duration::from_millis(ms);
                if conn.poll_timeout().is_some_and(|t| t <= now) {
                    conn.handle_timeout(now);
                }
                if c.poll_timeout().is_some_and(|t| t <= now) {
                    c.handle_timeout(now);
                }
            }
            // a protected record of any content type
            8 => {
                if let Some(&ct) = bytes.first()
                    && c.has_keys()
                {
                    may_fail = true;
                    let m = c.seal_protected(ContentType(ct), &bytes[1..], &mut d);
                    let _ = conn.handle_datagram(now, &mut d[..m]).count();
                }
            }
            // application data both ways
            _ => {
                if let Some(m) = c.send(bytes, &mut d) {
                    may_fail = true;
                    let _ = conn.handle_datagram(now, &mut d[..m]).count();
                }
                let _ = conn.send(now, bytes, &mut out);
            }
        }
        // docs/DESIGN.md §5.4: the reassembly limit and the fixed part
        assert!(conn.memory_usage() < 96 * 1024, "{}", conn.memory_usage());
        while let Some(e) = conn.poll_event() {
            if let Event::Failed(err) = e {
                assert!(
                    may_fail,
                    "unprotected input ended the connection: {err:?} (op {op})"
                );
            }
        }
    }
    assert!(failed_sends <= 1, "an alert is sent once");
});
