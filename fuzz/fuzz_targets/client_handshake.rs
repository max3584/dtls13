//! A structured sequence of events into a `ClientConnection` (docs/DESIGN.md
//! §9.3, M13) talking to the library's server: the server's genuine
//! datagrams (delivered, dropped, replayed later, or changed), forged
//! unprotected records of every kind (handshake fragments with the
//! fuzzer's bytes, ServerHello and HelloRetryRequest pieces at
//! message_seq 0 and 1, alerts, ACKs), arbitrary datagrams, application
//! data, KeyUpdates, close and the passing of time. Checked: no panic;
//! datagrams never exceed the MTU; memory stays bounded; and **nothing
//! unprotected ends the connection**: the client fails only when time
//! passes (its handshake deadline or retransmission limit), or after the
//! genuine server failed or closed (its protected alert).
//!
//! With the prefix `12` the server speaks DTLS 1.2 only: the client's
//! DTLS 1.2 path (HelloVerifyRequest, flight 4 taken whole, flight 5 and
//! its other transcripts), and the forged fragments may be any message of
//! flight 4. There a genuine datagram changed on the path may also end the
//! handshake with a certificate error: a flight whose ServerKeyExchange
//! verifies under its certificate is not a blind forgery
//! (docs/DESIGN.md §3.12, "As implemented (M13)").
//!
//! Input: a sequence of `op (1) || len (1) || bytes (len)`.
#![no_main]

#[path = "common/handshake.rs"]
mod handshake;

use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls13::cert::pki_types::{CertificateDer, ServerName};
use dtls13::client::{ClientConfig, ClientConnection};
use dtls13::codec::DtlsVersion;
use dtls13::codec::{ContentType, Encode, HandshakeFragment, HandshakeType, NamedGroup};
use dtls13::server::{Accept, Acceptor, Error, Event, Route, ServerConfig, ServerConnection};
use handshake::{Fixed, acceptor, config, peer};
use libfuzzer_sys::fuzz_target;

const MTU: usize = 600;
const ROOT_P256: &[u8] = include_bytes!("../../crates/dtls13/tests/cert/fixtures/root-p256.der");

fn client_config() -> Arc<ClientConfig> {
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let verifier = dtls13::cert::WebPkiServerVerifier::builder(
        vec![CertificateDer::from(ROOT_P256.to_vec())],
        provider,
    )
    .build()
    .unwrap();
    Arc::new(
        ClientConfig::builder()
            .with_server_cert_verifier(Arc::new(verifier))
            .with_groups(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .with_time_provider(Arc::new(Fixed))
            .with_mtu(MTU)
            .build()
            .unwrap(),
    )
}

/// An unprotected record with one handshake fragment.
fn fragment_record(
    t: HandshakeType,
    seq: u16,
    length: u32,
    offset: u32,
    body: &[u8],
    rseq: u64,
) -> Vec<u8> {
    let f = HandshakeFragment {
        msg_type: t,
        length,
        message_seq: seq,
        fragment_offset: offset,
        fragment: body,
    }
    .encode_to_vec()
    .unwrap_or_default();
    plain(ContentType::HANDSHAKE, rseq, &f)
}

fn plain(ct: ContentType, rseq: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![ct.0, 0xfe, 0xfd, 0, 0];
    v.extend(&rseq.to_be_bytes()[2..]);
    v.extend((payload.len() as u16).to_be_bytes());
    v.extend(payload);
    v
}

struct Server {
    acceptor: Acceptor,
    conn: Option<Box<ServerConnection>>,
    replies: Vec<Vec<u8>>,
}

impl Server {
    fn deliver(&mut self, now: Instant, d: &mut [u8]) {
        let route = Acceptor::route(d, self.conn.as_deref());
        if route == Route::Connection {
            if let Some(c) = &mut self.conn {
                let _ = c.handle_datagram(now, d).count();
            }
            return;
        }
        let mut out = vec![0u8; 2048];
        let r = if route == Route::AcceptRequiringCookie {
            self.acceptor
                .accept_requiring_cookie(now, &peer(), d, &mut out)
        } else {
            self.acceptor.accept(now, &peer(), d, &mut out)
        };
        match r {
            Accept::Reply(n) => self.replies.push(out[..n].to_vec()),
            Accept::New { conn, hello } => {
                if route == Route::Accept || hello.may_replace_existing() {
                    self.conn = Some(conn);
                }
            }
            _ => {}
        }
    }

    fn output(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut v = core::mem::take(&mut self.replies);
        if let Some(c) = &mut self.conn {
            let mut out = vec![0u8; 2048];
            while let Some(n) = c.poll_transmit(now, &mut out) {
                v.push(out[..n].to_vec());
            }
        }
        v
    }

    fn ended(&mut self) -> bool {
        match &mut self.conn {
            Some(c) => {
                while c.poll_event().is_some() {}
                c.is_closed()
            }
            None => false,
        }
    }
}

/// The server of [`config`] with DTLS 1.2 only.
fn config12() -> Arc<ServerConfig> {
    let provider = dtls13::crypto::aws_lc_rs::provider();
    let key = dtls13::cert::CertifiedKey::from_der(
        vec![CertificateDer::from(SERVER_CERT.to_vec())],
        dtls13::crypto::PrivateKeyDer::Pkcs8(SERVER_KEY),
        &*provider,
    )
    .unwrap();
    Arc::new(
        ServerConfig::builder()
            .with_versions(&[DtlsVersion::Dtls12])
            .with_single_cert(Arc::new(key))
            .with_time_provider(Arc::new(Fixed))
            .with_mtu(MTU)
            .build()
            .unwrap(),
    )
}

const SERVER_CERT: &[u8] =
    include_bytes!("../../crates/dtls13/tests/cert/fixtures/server-p256.der");
const SERVER_KEY: &[u8] =
    include_bytes!("../../crates/dtls13/tests/cert/fixtures/server-p256.key.der");

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let (dtls12, data) = match data.strip_prefix(b"12") {
        Some(rest) => (true, rest),
        None => (false, data),
    };
    let mut server = Server {
        acceptor: acceptor(if dtls12 { config12() } else { config(MTU) }),
        conn: None,
        replies: Vec::new(),
    };
    let name = ServerName::try_from("localhost").unwrap();
    let mut c = ClientConnection::new(client_config(), name, now).unwrap();
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut out = vec![0u8; dtls13::server::MAX_RECORD_LEN];
    let mut input = data;
    let mut server_ended = false;
    let mut failed = false;
    while input.len() >= 2 {
        let op = input[0];
        let len = usize::from(input[1]).min(input.len() - 2);
        let bytes = &input[2..2 + len];
        input = &input[2..][len..];
        let mut timed = false;
        match op % 12 {
            // the client's datagrams to the server, and the server's output
            // queued for the client
            0 => {
                while let Some(n) = c.poll_transmit(now, &mut out) {
                    assert!(n <= MTU);
                    server.deliver(now, &mut out[..n].to_vec());
                }
                pending.extend(server.output(now));
            }
            // deliver the server's next datagram
            1 => {
                if !pending.is_empty() {
                    let mut d = pending.remove(0);
                    seen.push(d.clone());
                    let _ = c.handle_datagram(now, &mut d).count();
                }
            }
            // lose it
            2 => {
                if !pending.is_empty() {
                    seen.push(pending.remove(0));
                }
            }
            // replay one seen before
            3 => {
                if !seen.is_empty() {
                    let i = usize::from(bytes.first().copied().unwrap_or(0)) % seen.len();
                    let mut d = seen[i].clone();
                    let _ = c.handle_datagram(now, &mut d).count();
                }
            }
            // a genuine datagram changed
            4 => {
                if !seen.is_empty() && bytes.len() >= 2 {
                    let i = usize::from(bytes[0]) % seen.len();
                    let mut d = seen[i].clone();
                    if !d.is_empty() {
                        let at = usize::from(bytes[1]) % d.len();
                        for (k, b) in bytes[2..].iter().enumerate() {
                            if let Some(x) = d.get_mut(at + k) {
                                *x ^= b;
                            }
                        }
                        let _ = c.handle_datagram(now, &mut d).count();
                    }
                }
            }
            // a forged epoch-0 handshake fragment of a ServerHello or
            // HelloRetryRequest (message_seq 0 or 1): the fuzzer's bytes
            5 | 6 => {
                if bytes.len() >= 4 {
                    // DTLS 1.2: flight 4 runs to message_seq 5
                    let seq = u16::from(bytes[0] & if dtls12 { 7 } else { 1 });
                    let off = u32::from(bytes[1]) * 4;
                    let body = &bytes[4..];
                    let length = if bytes[2] & 1 == 0 {
                        off + body.len() as u32
                    } else {
                        off + body.len() as u32 + u32::from(bytes[3])
                    };
                    let t = if op % 12 == 5 {
                        HandshakeType::SERVER_HELLO
                    } else {
                        HandshakeType(bytes[3])
                    };
                    let mut d = fragment_record(t, seq, length, off, body, u64::from(bytes[2]));
                    let _ = c.handle_datagram(now, &mut d).count();
                }
            }
            // a forged unprotected record of any content type
            7 => {
                if let Some((&ct, rest)) = bytes.split_first() {
                    let mut d = plain(ContentType(ct), 7, rest);
                    let _ = c.handle_datagram(now, &mut d).count();
                }
            }
            // arbitrary bytes
            8 => {
                let mut d = bytes.to_vec();
                let _ = c.handle_datagram(now, &mut d).count();
            }
            // time passes
            9 => {
                now += Duration::from_millis(u64::from(bytes.first().copied().unwrap_or(1)) * 100);
                timed = true;
                if c.poll_timeout().is_some_and(|t| t <= now) {
                    c.handle_timeout(now);
                }
                if let Some(s) = &mut server.conn
                    && s.poll_timeout().is_some_and(|t| t <= now)
                {
                    s.handle_timeout(now);
                }
            }
            // application data, a KeyUpdate
            10 => {
                let _ = c.send(now, bytes, &mut out);
                if bytes.first().is_some_and(|b| b & 1 == 1) {
                    let _ = c.key_update(now, bytes.len() % 2 == 0);
                }
                if let Some(s) = &mut server.conn
                    && bytes.first().is_some_and(|b| b & 2 == 2)
                {
                    let _ = s.key_update(now, bytes.len() % 3 == 0);
                }
            }
            // close
            _ => {
                if bytes.first() == Some(&0xcc) {
                    c.close(now);
                }
            }
        }
        server_ended |= server.ended();
        while let Some(e) = c.poll_event() {
            if let Event::Failed(e) = e {
                failed = true;
                // only time, or the genuine server's own failure or close
                // (a fatal alert it sent, protected) ends the client; in
                // DTLS 1.2 also a certificate refused after its
                // ServerKeyExchange verified (a genuine flight changed)
                let changed12 = dtls12 && matches!(e, Error::Certificate(_));
                assert!(
                    timed || server_ended || changed12,
                    "the client failed on unprotected input: {e:?}"
                );
            }
        }
        assert!(c.memory_usage() < 256 * 1024, "{}", c.memory_usage());
        if failed {
            // nothing more is taken
            let _ = c.handle_datagram(now, &mut vec![0x16; 20]).count();
            assert!(c.poll_event().is_none());
        }
    }
});
