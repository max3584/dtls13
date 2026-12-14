//! A structured sequence of events into a `ServerConnection` (docs/DESIGN.md
//! §9.3): the connection starts from a genuine, validated ClientHello2 of
//! the test client, which then holds the client's keys, so the fuzzer can
//! send protected records (any handshake payload, any content type) as
//! well as genuine, changed, replayed and arbitrary datagrams, start
//! KeyUpdates on either side, and move time. Checked: no panic; datagrams never exceed the MTU; memory stays
//! within the limits (docs/DESIGN.md §5.4); after a failure the connection
//! sends at most its one alert and takes nothing more.
//!
//! Input: a sequence of `op (1) || len (1) || bytes (len)`.
#![no_main]

#[path = "common/handshake.rs"]
mod handshake;

use std::time::{Duration, Instant};

use dtls13::codec::ContentType;
use dtls13::server::Accept;
use handshake::{acceptor, client, config, peer};
use libfuzzer_sys::fuzz_target;

const MTU: usize = 600;

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let mut a = acceptor(config(MTU));
    let mut c = client::TestClient::new(
        dtls13::crypto::aws_lc_rs::provider(),
        client::ClientConfig::new(),
    );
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
    while input.len() >= 2 {
        let op = input[0];
        let len = usize::from(input[1]).min(input.len() - 2);
        let bytes = &input[2..2 + len];
        input = &input[2 + len..];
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
            // the client's genuine datagrams to the server (kept for replay)
            1 => {
                while let Some(m) = c.poll_transmit(now, &mut d) {
                    genuine.push(d[..m].to_vec());
                    let _ = conn.handle_datagram(now, &mut d[..m]).count();
                }
            }
            // a protected handshake record with any payload
            2 => {
                if c.epoch_write().is_some() {
                    let m = c.seal_in(2, ContentType::HANDSHAKE, bytes, &mut d);
                    let _ = conn.handle_datagram(now, &mut d[..m]).count();
                }
            }
            // a protected record of any content type
            3 => {
                if let (Some(&ct), Some(e)) = (bytes.first(), c.epoch_write()) {
                    let m = c.seal_in(e, ContentType(ct), &bytes[1..], &mut d);
                    let _ = conn.handle_datagram(now, &mut d[..m]).count();
                }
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
            // KeyUpdates (RFC 9147 §8) from either side
            9 => {
                let request = bytes.first().is_some_and(|b| b & 1 == 1);
                if bytes.first().is_some_and(|b| b & 2 == 2) {
                    let _ = conn.key_update(now, request);
                } else {
                    c.key_update(now, request);
                }
            }
            // application data both ways
            _ => {
                if let Some(m) = c.send(bytes, &mut d) {
                    let _ = conn.handle_datagram(now, &mut d[..m]).count();
                }
                let _ = conn.send(now, bytes, &mut out);
            }
        }
        // docs/DESIGN.md §5.4: the reassembly limit and the fixed part
        assert!(conn.memory_usage() < 64 * 1024, "{}", conn.memory_usage());
        while conn.poll_event().is_some() {}
    }
    assert!(failed_sends <= 1, "an alert is sent once");
});
