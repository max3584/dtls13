//! Interoperability with OpenSSL's DTLS 1.3 client (`openssl s_client
//! -dtls1_3`, OpenSSL 4.1 or later, Apache-2.0), over real UDP on the
//! loopback. Ignored by default: OpenSSL 4.1 is not in the distributions
//! yet, and the interop workflow that builds it comes with milestone M9
//! (docs/DESIGN.md §9.5). Run it with
//!
//! ```sh
//! OPENSSL_BIN=/path/to/openssl-4.1/apps/openssl \
//!     cargo test -p dtls13-handshake --test openssl -- --ignored
//! ```
//!
//! Without an OpenSSL that knows `-dtls1_3` the test says so and passes.

mod common;

use std::io::{Read, Write};
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use dtls13_handshake::{Accept, Acceptor, CookiePolicy, Event, ServerConfig, SystemTimeProvider};

fn openssl() -> String {
    std::env::var("OPENSSL_BIN").unwrap_or_else(|_| "openssl".to_owned())
}

fn has_dtls13(bin: &str) -> bool {
    Command::new(bin)
        .args(["s_client", "-help"])
        .output()
        .map(|o| {
            let text = [o.stdout, o.stderr].concat();
            String::from_utf8_lossy(&text).contains("-dtls1_3")
        })
        .unwrap_or(false)
}

#[test]
#[ignore = "needs OpenSSL 4.1 or later (OPENSSL_BIN)"]
fn openssl_s_client_dtls13_echo() {
    let bin = openssl();
    if !has_dtls13(&bin) {
        eprintln!("skipped: {bin} has no -dtls1_3 (OpenSSL 4.1 or later is needed)");
        return;
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let config = Arc::new(
        ServerConfig::builder()
            .with_single_cert(server_key("server-p256"))
            .with_time_provider(Arc::new(SystemTimeProvider))
            .build()
            .unwrap(),
    );
    let cookies = dtls13_cookie::CookieKeys::new(provider(), Default::default()).unwrap();
    let mut acceptor = Acceptor::with_config(config, CookiePolicy::Always(cookies));

    let mut child = Command::new(&bin)
        .args([
            "s_client",
            "-dtls1_3",
            "-connect",
            &format!("127.0.0.1:{port}"),
            "-servername",
            "server.test",
            "-quiet",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();

    let mut conn: Option<Box<dtls13_handshake::ServerConnection>> = None;
    let mut peer = None;
    let mut buf = vec![0u8; 65536];
    let mut out = vec![0u8; 2048];
    let start = Instant::now();
    let mut echoed = false;
    let mut complete = false;
    while start.elapsed() < Duration::from_secs(20) && !echoed {
        let timeout = conn
            .as_ref()
            .and_then(|c| c.poll_timeout())
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(200))
            .max(Duration::from_millis(1));
        socket.set_read_timeout(Some(timeout)).unwrap();
        let now = Instant::now();
        match socket.recv_from(&mut buf) {
            Ok((n, from)) => {
                peer = Some(from);
                let d = &mut buf[..n];
                let to_conn = conn.as_ref().is_some_and(|c| {
                    !Acceptor::is_client_hello(d)
                        || Acceptor::client_hello_random(d) == Some(c.client_random())
                });
                if to_conn {
                    let c = conn.as_mut().unwrap();
                    let got: Vec<Vec<u8>> = c.handle_datagram(now, d).map(<[u8]>::to_vec).collect();
                    for g in got {
                        let m = c.send(now, &g, &mut out).unwrap();
                        socket.send_to(&out[..m], from).unwrap();
                        echoed = true;
                    }
                } else {
                    match acceptor.accept(now, &from.into(), d, &mut out) {
                        Accept::Reply(m) => {
                            socket.send_to(&out[..m], from).unwrap();
                        }
                        Accept::New { conn: c, .. } => conn = Some(c),
                        other => eprintln!("acceptor: {other:?}"),
                    }
                }
            }
            Err(_) => {
                if let Some(c) = conn.as_mut() {
                    c.handle_timeout(Instant::now());
                }
            }
        }
        if let (Some(c), Some(to)) = (conn.as_mut(), peer) {
            while let Some(m) = c.poll_transmit(Instant::now(), &mut out) {
                socket.send_to(&out[..m], to).unwrap();
            }
            while let Some(e) = c.poll_event() {
                eprintln!("server event: {e:?}");
                if e == Event::HandshakeComplete {
                    complete = true;
                    stdin.write_all(b"ping from openssl\n").unwrap();
                    stdin.flush().unwrap();
                }
                if let Event::Failed(err) = e {
                    panic!("handshake failed: {err}");
                }
            }
        }
    }
    assert!(complete, "the handshake did not complete");
    assert!(echoed, "no application data");
    if let (Some(c), Some(to)) = (conn.as_mut(), peer) {
        c.close(Instant::now());
        while let Some(m) = c.poll_transmit(Instant::now(), &mut out) {
            socket.send_to(&out[..m], to).unwrap();
        }
    }
    drop(stdin);
    // s_client should exit on the close_notify; do not wait for it forever
    std::thread::sleep(Duration::from_millis(500));
    let _ = child.kill();
    let _ = child.wait();
    let mut text = String::new();
    let _ = stdout.read_to_string(&mut text);
    assert!(
        text.contains("ping from openssl"),
        "s_client printed {text:?}"
    );
}
