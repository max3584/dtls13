//! Datagrams into `Acceptor::accept` (docs/DESIGN.md §9.3): arbitrary
//! bytes, or a genuine ClientHello1 or ClientHello2 of the test client
//! changed by a mask. Checked: no panic; a reply is at most three times
//! the datagram (RFC 9147 §5.1) and is one unprotected record (a
//! HelloRetryRequest or an alert); a connection comes only from a
//! datagram that carries a valid cookie, so never from arbitrary bytes or
//! from a ClientHello1.
//!
//! Input: `mode (1) || mask or datagram`.
#![no_main]

#[path = "common/handshake.rs"]
mod handshake;

use std::time::Instant;

use dtls13::server::Accept;
use handshake::{acceptor, client, config, peer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let now = Instant::now();
    let mut a = acceptor(config(1200));
    let mut out = vec![0u8; 4096];
    let (datagram, may_connect) = match mode % 3 {
        0 => (rest.to_vec(), false),
        m => {
            let mut c = client::TestClient::new(
                dtls13::crypto::aws_lc_rs::provider(),
                client::ClientConfig::new(),
            );
            let mut d = vec![0u8; 4096];
            let n = c.poll_transmit(now, &mut d).unwrap();
            d.truncate(n);
            if m == 2 {
                let Accept::Reply(r) = a.accept(now, &peer(), &d, &mut out) else {
                    panic!("no HelloRetryRequest for a genuine hello")
                };
                c.handle_datagram(now, &mut out[..r].to_vec());
                let mut d2 = vec![0u8; 4096];
                let n = c.poll_transmit(now, &mut d2).unwrap();
                d2.truncate(n);
                d = d2;
            }
            for (b, m) in d.iter_mut().zip(rest) {
                *b ^= m;
            }
            (d, m == 2)
        }
    };
    match a.accept(now, &peer(), &datagram, &mut out) {
        Accept::Reply(n) => {
            assert!(
                n <= 3 * datagram.len().max(1),
                "reply {n} for {}",
                datagram.len()
            );
            let recs: Vec<_> = dtls13::codec::records(&out[..n]).collect();
            assert_eq!(recs.len(), 1);
            assert!(matches!(
                recs[0],
                Ok(dtls13::codec::RawRecord::Plaintext(_))
            ));
        }
        Accept::New { conn, .. } => {
            assert!(may_connect, "a connection without a cookie");
            assert!(conn.is_handshaking());
        }
        _ => {}
    }
});
