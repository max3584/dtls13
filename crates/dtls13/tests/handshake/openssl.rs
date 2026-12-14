//! Interoperability with OpenSSL's DTLS 1.3 and DTLS 1.2 client (`openssl
//! s_client -dtls1_3`, `-dtls1_2`, OpenSSL 4.1 or later, Apache-2.0), over
//! real UDP on the loopback: one test per case of `common::interop::CASES`
//! (each group, each server key type and suite, the HelloRetryRequest and
//! HelloVerifyRequest paths, client certificates, KeyUpdate both ways,
//! small MTUs, packet loss). Each run
//! echoes application data, checks what was negotiated, and replays its
//! own recording at once (the replay must give the same bytes).
//!
//! Ignored by default: OpenSSL 4.1 is not in the distributions yet. The
//! interop workflow (`.github/workflows/interop.yml`) builds it and runs
//!
//! ```sh
//! OPENSSL_BIN=/path/to/openssl-4.1/apps/openssl \
//!     cargo test -p dtls13 --features client --test handshake_openssl -- --ignored
//! ```
//!
//! With `DTLS13_RECORD_DIR=dir` each case also writes its recording to
//! `dir/<case>.txt`; the recordings in `tests/vectors/openssl/` were made
//! that way and are replayed by `recorded.rs` on every `cargo test`.
//! Without an OpenSSL that knows `-dtls1_3` the tests say so and pass.
//!
//! For experiments: `DTLS13_OPENSSL_EXTRA="-msg -state"` adds arguments
//! to s_client, `DTLS13_DROP="in:4,out:5"` drops more datagrams (towards
//! the server or the client, by index in that direction), and
//! `DTLS13_DEBUG_DUMP=1` prints the server's log and s_client's output
//! even when a case passes.

mod common;

use std::io::{Read, Write};
use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::interop::{Case, KeyUpdates, Op, Recording, ServerSide, case, fixture_dir, replay};
use dtls13::server::{Event, KeyUpdateDirection};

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

fn version(bin: &str) -> String {
    Command::new(bin)
        .arg("version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Kills s_client when a test fails.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Collects a child's output in a thread, so that it never blocks on a
/// full pipe.
fn collect(mut r: impl Read + Send + 'static) -> Arc<Mutex<Vec<u8>>> {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let b = buf.clone();
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n) = r.read(&mut chunk) {
            if n == 0 {
                break;
            }
            b.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
    });
    buf
}

/// The loss "proxy": drops about one datagram in five, from a seed, and
/// the datagrams of a drop list (by direction and index).
struct Loss {
    seed: Option<u64>,
    /// (to the server, index) of the datagrams to drop.
    drops: Vec<(bool, usize)>,
    count: [usize; 2],
}

impl Loss {
    fn new(case: &Case) -> Self {
        let mut drops: Vec<(bool, usize)> = case.drops.to_vec();
        // DTLS13_DROP="in:4,out:5" for experiments
        if let Ok(v) = std::env::var("DTLS13_DROP") {
            for item in v.split(',').filter(|s| !s.is_empty()) {
                let (dir, i) = item.split_once(':').unwrap();
                drops.push((dir == "in", i.parse().unwrap()));
            }
        }
        Self {
            seed: case.loss_seed,
            drops,
            count: [0, 0],
        }
    }

    /// Whether the next datagram towards the server (`inbound`) or the
    /// client is lost.
    fn lose(&mut self, inbound: bool) -> bool {
        let i = self.count[usize::from(inbound)];
        self.count[usize::from(inbound)] += 1;
        if self.drops.contains(&(inbound, i)) {
            return true;
        }
        let Some(x) = self.seed.as_mut() else {
            return false;
        };
        // xorshift64
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
        *x % 5 == 0
    }

    fn lossy(&self) -> bool {
        self.seed.is_some() || !self.drops.is_empty()
    }
}

/// One line per operation, datagrams shortened.
fn summary(log: &[Op]) -> String {
    let short = |d: &[u8]| {
        let head: String = d.iter().take(16).map(|b| format!("{b:02x}")).collect();
        format!("{} bytes {head}..", d.len())
    };
    log.iter()
        .map(|o| match o {
            Op::In(t, d) => format!("{t:>9} in {}", short(d)),
            Op::LostIn(t, d) => format!("{t:>9} lost-in {}", short(d)),
            Op::Timeout(t) => format!("{t:>9} timeout"),
            Op::Send(t, d) => format!("{t:>9} send {:?}", String::from_utf8_lossy(d)),
            Op::KeyUpdate(t, r) => format!("{t:>9} key-update {r}"),
            Op::Close(t) => format!("{t:>9} close"),
            Op::Out(d) => format!("          out {}", short(d)),
            Op::LostOut(d) => format!("          lost-out {}", short(d)),
            Op::Recv(d) => format!("          recv {:?}", String::from_utf8_lossy(d)),
            Op::Event(e) => format!("          event {e}"),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Handshake,
    Echo1,
    KeyUpdate,
    Echo2,
    /// Long records both ways (`Case::large_records`).
    Large,
    Done,
}

/// The longest record OpenSSL 4.1.1 accepts: in DTLS 1.3 it compares the
/// decrypted DTLSInnerPlaintext, content type byte included, with 2^14
/// before it removes that byte (`dtls_process_record` in
/// ssl/record/methods/dtls_meth.c; its TLS record layer checks after), so
/// a record with the full 2^14 bytes of data that RFC 8446 §5.4 allows
/// (2^14 + 1 with the type) ends the connection with record_overflow.
/// DTLS 1.2 takes 2^14. It is also the most the server sends OpenSSL,
/// which announces no record_size_limit: the server keeps DTLS 1.3
/// records to 2^14 - 1 bytes for such clients (checked in `run`).
fn openssl_max_data(case: &Case) -> usize {
    match case.version {
        dtls13::codec::DtlsVersion::Dtls12 => 1 << 14,
        _ => (1 << 14) - 1,
    }
}

/// The text s_client writes in `Phase::Large` (newline included; s_client
/// writes what it reads from stdin, at most 2^14 - 1 bytes a record), and
/// the record the server sends: as long as the client takes.
fn large_payloads(case: &Case) -> (Vec<u8>, Vec<u8>) {
    let text = |n: usize, seed: u8| -> Vec<u8> {
        let mut v: Vec<u8> = (0..n - 1)
            .map(|i| b'a' + ((i + usize::from(seed)) % 26) as u8)
            .collect();
        v.push(b'\n');
        v
    };
    (text(1 << 14, 0), text(openssl_max_data(case), 5))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn has_key_update(events: &[Event], dir: KeyUpdateDirection) -> bool {
    events
        .iter()
        .any(|e| matches!(e, Event::KeyUpdated { direction, .. } if *direction == dir))
}

/// `-dtls1_3`, `-dtls1_2` or `-dtls` (any version).
fn version_arg(case: &Case) -> &'static str {
    match (case.any_version, case.version) {
        (true, _) => "-dtls",
        (false, dtls13::codec::DtlsVersion::Dtls12) => "-dtls1_2",
        _ => "-dtls1_3",
    }
}

fn run(name: &str) {
    let case: &Case = case(name);
    let bin = openssl();
    if !has_dtls13(&bin) {
        eprintln!("skipped: {bin} has no -dtls1_3 (OpenSSL 4.1 or later is needed)");
        return;
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let start = Instant::now();
    let mut s = ServerSide::new(case, start, None);
    let fixtures = fixture_dir();
    let version_arg = version_arg(case);
    let mut args: Vec<String> = [
        "s_client",
        version_arg,
        "-connect",
        &format!("127.0.0.1:{port}"),
        "-servername",
        "server.test",
        "-adv",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(
        case.client_args
            .iter()
            .map(|a| a.replace("{fixtures}", &fixtures)),
    );
    // more arguments for debugging, such as "-msg -state"
    if let Ok(extra) = std::env::var("DTLS13_OPENSSL_EXTRA") {
        args.extend(extra.split_whitespace().map(str::to_owned));
    }
    let mut child = KillOnDrop(
        Command::new(&bin)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let child = &mut child.0;
    let mut stdin = child.stdin.take().unwrap();
    let stdout = collect(child.stdout.take().unwrap());
    let stderr = collect(child.stderr.take().unwrap());
    let diag = |s: &ServerSide| {
        format!(
            "{name}: events {:?}\n--- server log\n{}\n--- s_client stdout\n{}\n--- s_client stderr\n{}",
            s.events,
            summary(&s.log),
            String::from_utf8_lossy(&stdout.lock().unwrap()),
            String::from_utf8_lossy(&stderr.lock().unwrap()),
        )
    };

    let mut loss = Loss::new(case);
    let mut peer = None;
    let mut buf = vec![0u8; 65536];
    let mut echoed = 0;
    let mut phase = Phase::Handshake;
    let mut last_ping = Instant::now();
    let deadline = start + Duration::from_secs(if loss.lossy() { 60 } else { 30 });
    let send = |s: &mut ServerSide, out: Vec<Vec<u8>>, loss: &mut Loss, to| {
        for d in out {
            let lost = loss.lose(false);
            if !lost {
                socket.send_to(&d, to).unwrap();
            }
            s.sent(d, lost);
        }
    };
    // after the echoes: the long records of `Case::large_records`, or done
    let start_large = |case: &Case,
                       s: &mut ServerSide,
                       stdin: &mut std::process::ChildStdin,
                       loss: &mut Loss,
                       to,
                       mark: &mut usize| {
        if !case.large_records {
            return Phase::Done;
        }
        // the server refuses one byte more than OpenSSL takes (DTLS 1.3:
        // the cap for clients without record_size_limit), without
        // consuming anything (the recording is not changed)
        let max = openssl_max_data(case);
        let mut probe = vec![0u8; dtls13::server::MAX_RECORD_LEN];
        if max < 1 << 14 {
            let conn = s.conn.as_mut().unwrap();
            assert_eq!(
                conn.send(Instant::now(), &vec![b'x'; max + 1], &mut probe),
                Err(dtls13::server::Error::PayloadTooLarge { max })
            );
        }
        let (line, record) = large_payloads(case);
        *mark = s.received.len();
        stdin.write_all(&line).unwrap();
        stdin.flush().unwrap();
        let out = s.apply(Op::Send(s.offset(Instant::now()), record));
        assert!(
            out.iter().any(|d| d.len() > openssl_max_data(case)),
            "no full-size record"
        );
        send(s, out, loss, to);
        Phase::Large
    };
    let mut large_mark = 0;
    let rsock = socket.try_clone().unwrap();
    while phase != Phase::Done {
        assert!(
            Instant::now() < deadline,
            "timed out in {phase:?}\n{}",
            diag(&s)
        );
        if let Ok(Some(status)) = child.try_wait() {
            panic!("s_client exited ({status}) in {phase:?}\n{}", diag(&s));
        }
        if let Some(e) = s.failure() {
            panic!("the server failed: {e}\n{}", diag(&s));
        }
        let wait = s
            .poll_timeout()
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(50))
            .clamp(Duration::from_millis(1), Duration::from_millis(50));
        rsock.set_read_timeout(Some(wait)).unwrap();
        match rsock.recv_from(&mut buf) {
            Ok((n, from)) => {
                peer = Some(from);
                let t = s.offset(Instant::now());
                let d = buf[..n].to_vec();
                let op = if loss.lose(true) {
                    Op::LostIn(t, d)
                } else {
                    Op::In(t, d)
                };
                let out = s.apply(op);
                send(&mut s, out, &mut loss, from);
            }
            Err(_) => {
                let now = Instant::now();
                if s.poll_timeout().is_some_and(|t| t <= now) {
                    let out = s.apply(Op::Timeout(s.offset(now)));
                    send(&mut s, out, &mut loss, peer.unwrap());
                }
            }
        }
        let Some(to) = peer else { continue };
        // echo what arrived
        while echoed < s.received.len() {
            let data = s.received[echoed].clone();
            echoed += 1;
            // the long text is not echoed: the server's own long record
            // goes the other way (and keeps the recording small)
            if phase == Phase::Large {
                continue;
            }
            let out = s.apply(Op::Send(s.offset(Instant::now()), data));
            send(&mut s, out, &mut loss, to);
        }
        let got = |s: &ServerSide, text: &str| s.received.iter().any(|r| r == text.as_bytes());
        match phase {
            Phase::Handshake if s.complete() => {
                stdin.write_all(b"ping 1\n").unwrap();
                stdin.flush().unwrap();
                phase = Phase::Echo1;
                last_ping = Instant::now();
            }
            Phase::Echo1 if got(&s, "ping 1\n") => match case.key_updates {
                KeyUpdates::None => {
                    phase = start_large(case, &mut s, &mut stdin, &mut loss, to, &mut large_mark)
                }
                KeyUpdates::Server => {
                    let out = s.apply(Op::KeyUpdate(s.offset(Instant::now()), true));
                    send(&mut s, out, &mut loss, to);
                    phase = Phase::KeyUpdate;
                    last_ping = Instant::now();
                }
                KeyUpdates::Client => {
                    stdin.write_all(b"{keyup:req}\n").unwrap();
                    stdin.flush().unwrap();
                    phase = Phase::KeyUpdate;
                }
            },
            // a KeyUpdate waits for the ticket's ACK (RFC 9147 §8): try
            // again
            Phase::KeyUpdate
                if case.key_updates == KeyUpdates::Server
                    && s.key_update_refused
                    && last_ping.elapsed() > Duration::from_millis(200) =>
            {
                let out = s.apply(Op::KeyUpdate(s.offset(Instant::now()), true));
                send(&mut s, out, &mut loss, to);
                last_ping = Instant::now();
            }
            // OpenSSL answers update_requested with the next data it
            // writes (RFC 8446 §4.6.3: "prior to sending its next
            // Application Data record"), so ping 2 comes once the server's
            // KeyUpdate is acknowledged, or once the client's arrived
            Phase::KeyUpdate
                if has_key_update(
                    &s.events,
                    match case.key_updates {
                        KeyUpdates::Server => KeyUpdateDirection::Sending,
                        _ => KeyUpdateDirection::Receiving,
                    },
                ) =>
            {
                stdin.write_all(b"ping 2\n").unwrap();
                stdin.flush().unwrap();
                phase = Phase::Echo2;
                last_ping = Instant::now();
            }
            Phase::Echo2
                if got(&s, "ping 2\n")
                    && has_key_update(&s.events, KeyUpdateDirection::Sending)
                    && has_key_update(&s.events, KeyUpdateDirection::Receiving) =>
            {
                phase = start_large(case, &mut s, &mut stdin, &mut loss, to, &mut large_mark)
            }
            // the long line arrived (in one record or a few, as s_client
            // read it) and s_client printed the server's 2^14-byte record
            Phase::Large
                if s.received[large_mark..].concat() == large_payloads(case).0
                    && contains(&stdout.lock().unwrap(), &large_payloads(case).1) =>
            {
                eprintln!(
                    "{name}: records from s_client {:?} bytes long",
                    s.received[large_mark..]
                        .iter()
                        .map(Vec::len)
                        .collect::<Vec<_>>()
                );
                phase = Phase::Done
            }
            // application data is not retransmitted: with loss, write
            // the line again until it arrives
            Phase::Echo1 | Phase::Echo2
                if loss.lossy() && last_ping.elapsed() > Duration::from_secs(1) =>
            {
                let line: &[u8] = if phase == Phase::Echo1 {
                    b"ping 1\n"
                } else {
                    b"ping 2\n"
                };
                stdin.write_all(line).unwrap();
                stdin.flush().unwrap();
                last_ping = Instant::now();
            }
            _ => {}
        }
    }
    // let the last echo arrive (it may be lost and resent by nobody: the
    // data is not retransmitted), then close
    std::thread::sleep(Duration::from_millis(200));
    let to = peer.unwrap();
    let out = s.apply(Op::Close(s.offset(Instant::now())));
    // the close_notify is not subject to loss: s_client should see it
    for d in out {
        socket.send_to(&d, to).unwrap();
        s.sent(d, false);
    }
    drop(stdin);
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end && child.try_wait().ok().flatten().is_none() {
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    std::thread::sleep(Duration::from_millis(50));

    if std::env::var("DTLS13_DEBUG_DUMP").is_ok() {
        eprintln!("{}", diag(&s));
    }
    s.check(case);
    if !loss.lossy() {
        let text = String::from_utf8_lossy(&stdout.lock().unwrap()).into_owned();
        assert!(
            text.contains("ping 1"),
            "no echo at the client\n{}",
            diag(&s)
        );
    }

    let rec = Recording {
        case: case.name.to_owned(),
        header: vec![
            ("openssl".to_owned(), version(&bin)),
            (
                "client".to_owned(),
                format!("openssl {}", {
                    let mut a: Vec<String> = vec![
                        "s_client".into(),
                        version_arg.into(),
                        "-connect".into(),
                        "127.0.0.1:<port>".into(),
                        "-servername".into(),
                        "server.test".into(),
                        "-adv".into(),
                    ];
                    a.extend(case.client_args.iter().map(|s| s.to_string()));
                    a.join(" ")
                }),
            ),
        ],
        signatures: s.signatures.lock().unwrap().clone(),
        encapsulations: s.encapsulations.lock().unwrap().clone(),
        ops: s.log.clone(),
    };
    // the recording replays to the same bytes
    let text = rec.to_text();
    replay(&Recording::parse(&text));
    if let Ok(dir) = std::env::var("DTLS13_RECORD_DIR") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(format!("{dir}/{}.txt", case.name), text).unwrap();
    }
    eprintln!(
        "{name}: ok ({} datagrams in, {} out, {} lost)",
        s.log.iter().filter(|o| matches!(o, Op::In(..))).count(),
        s.log.iter().filter(|o| matches!(o, Op::Out(_))).count(),
        s.log
            .iter()
            .filter(|o| matches!(o, Op::LostIn(..) | Op::LostOut(_)))
            .count(),
    );
}

macro_rules! cases {
    ($($name:ident),* $(,)?) => {
        $(
            #[test]
            #[ignore = "needs OpenSSL 4.1 or later (OPENSSL_BIN)"]
            fn $name() {
                run(stringify!($name));
            }
        )*

        /// Every case of the table has a test here.
        #[test]
        fn every_case_has_a_test() {
            let tests = [$(stringify!($name)),*];
            for c in common::interop::CASES {
                assert!(tests.contains(&c.name), "{} has no test", c.name);
            }
        }
    };
}

cases!(
    defaults,
    hybrid_mtu1500,
    hybrid_mtu1500_server_1200,
    hybrid_lost_fragments,
    hybrid_lost_tail,
    hybrid_middle_fragment_lost,
    hybrid_loss,
    hybrid_only,
    hrr_to_hybrid,
    hrr_from_hybrid,
    x25519_p256,
    secp256r1_p256,
    secp384r1_p384,
    ed25519_chacha20,
    p384_aes256,
    hrr_group,
    no_cookie,
    no_cookie_hybrid,
    no_cookie_small_hello,
    no_cookie_once_not_twice,
    client_auth_p256,
    client_auth_ed25519,
    client_auth_optional_none,
    key_update_server,
    key_update_client,
    mtu_fragments,
    lost_flight,
    lost_server_hello,
    lost_finished,
    lost_final_ack,
    lost_key_update,
    loss,
    dtls12_defaults,
    dtls12_secp256r1,
    dtls12_p384,
    dtls12_ed25519,
    dtls12_aes256,
    dtls12_chacha20,
    dtls12_server_only,
    dtls12_client_auth_p256,
    dtls12_client_auth_ed25519,
    dtls12_client_auth_optional_none,
    dtls12_when_needed,
    dtls12_mtu_fragments,
    dtls12_lost_flight4,
    dtls12_lost_flight5,
    dtls12_lost_flight6,
    dtls12_loss,
    large_records,
    dtls12_large_records,
);
