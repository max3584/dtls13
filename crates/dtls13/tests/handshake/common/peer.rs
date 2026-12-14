//! The harness of the interop tests against peers that run as processes
//! (`wolfssl.rs`: wolfSSL's example client and server; `pion.rs`: the
//! pion/dtls peer of `interop/pion/`): the library's server and client
//! over real UDP on the loopback, the peer's process, and the fixtures in
//! PEM for peers that do not read DER.
//!
//! Unlike `interop.rs` nothing is recorded: these runs check that the
//! handshake completes, what was negotiated on our side, and that data
//! goes both ways; the peer's output says what it saw.
#![allow(dead_code)]

use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use dtls13::cert::pki_types::ServerName;
use dtls13::cert::{CertifiedKey, ClientCertVerifier, WebPkiClientVerifier};
use dtls13::client::{ClientConfig, ClientConnection};
use dtls13::cookie::ClientAddress;
use dtls13::crypto::PrivateKeyDer;
use dtls13::server::{
    Accept, Acceptor, CookiePolicy, Event, KeyUpdateDirection, Route, ServerConfig,
    ServerConnection,
};

use super::{FixedTime, NOW_UNIX, cert, cookie_keys, fixture, provider};

// ------------------------------------------------------------ the process

/// A peer's process; killed when dropped (a failed test leaves nothing
/// running).
pub struct Process {
    child: Child,
    /// Standard output and standard error, as they came.
    output: Arc<Mutex<Vec<u8>>>,
    pub command: String,
}

fn collect(mut r: impl Read + Send + 'static, buf: Arc<Mutex<Vec<u8>>>) {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n) = r.read(&mut chunk) {
            if n == 0 {
                break;
            }
            buf.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
    });
}

impl Process {
    /// Starts `bin` with `args`, standard input closed.
    pub fn spawn(bin: &str, args: &[String]) -> Self {
        Self::spawn_in(bin, args, None)
    }

    /// As [`Process::spawn`], in the directory `cwd`.
    pub fn spawn_in(bin: &str, args: &[String], cwd: Option<&str>) -> Self {
        let mut command = Command::new(bin);
        if let Some(dir) = cwd {
            command.current_dir(dir);
        }
        let mut child = command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{bin}: {e}"));
        let output = Arc::new(Mutex::new(Vec::new()));
        collect(child.stdout.take().unwrap(), output.clone());
        collect(child.stderr.take().unwrap(), output.clone());
        Self {
            child,
            output,
            command: format!("{bin} {}", args.join(" ")),
        }
    }

    /// What the process wrote so far.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    /// The exit status, if it exited.
    pub fn exited(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    /// Waits until the output contains `what`, for up to `limit`.
    pub fn wait_for(&mut self, what: &str, limit: Duration) -> bool {
        let end = Instant::now() + limit;
        while !self.text().contains(what) {
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    /// Waits for the exit, for up to `limit`.
    pub fn wait_exit(&mut self, limit: Duration) -> Option<ExitStatus> {
        let end = Instant::now() + limit;
        loop {
            if let Some(s) = self.exited() {
                // let the output threads finish
                std::thread::sleep(Duration::from_millis(50));
                return Some(s);
            }
            if Instant::now() > end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The command line and the output, for failure messages.
    pub fn dump(&self) -> String {
        format!("--- {}\n{}", self.command, self.text())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A free UDP port on the loopback (for peers that take a port).
pub fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The fixture directory of `dtls13::cert`.
pub fn fixtures() -> String {
    format!("{}/tests/cert/fixtures", env!("CARGO_MANIFEST_DIR"))
}

// ------------------------------------------------------------ PEM

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn pem(label: &str, der: &[u8]) -> String {
    let b = base64(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for line in b.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(line).unwrap());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

/// The directory of the fixtures in PEM, written once per test binary:
/// `<cert>.pem` for each certificate, `<cert>.chain.pem` (the certificate
/// and the rest of its chain, as `real_client::full_key` has it) and
/// `<cert>.key.pem` (PKCS #8) for each key, and `roots.pem` with the three
/// roots.
pub fn pem_dir() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = format!(
            "{}/peer-pem-{}",
            env!("CARGO_TARGET_TMPDIR"),
            std::process::id()
        );
        std::fs::create_dir_all(&dir).unwrap();
        for name in [
            "root-p256",
            "root-p384",
            "root-ed25519",
            "inter-p384",
            "server-p256",
            "server-p384",
            "server-ed25519",
            "client-p256",
            "client-ed25519",
        ] {
            let der = fixture(&format!("{name}.der"));
            std::fs::write(format!("{dir}/{name}.pem"), pem("CERTIFICATE", &der)).unwrap();
            if !name.starts_with("root") && !name.starts_with("inter") {
                let rest: &[&str] = match name {
                    "server-p384" => &["inter-p384", "root-p384"],
                    n if n.ends_with("ed25519") => &["root-ed25519"],
                    _ => &["root-p256"],
                };
                let mut chain = pem("CERTIFICATE", &der);
                for r in rest {
                    chain.push_str(&pem("CERTIFICATE", &fixture(&format!("{r}.der"))));
                }
                std::fs::write(format!("{dir}/{name}.chain.pem"), chain).unwrap();
                let key = fixture(&format!("{name}.key.der"));
                std::fs::write(format!("{dir}/{name}.key.pem"), pem("PRIVATE KEY", &key)).unwrap();
            }
        }
        let roots: String = ["root-p256", "root-p384", "root-ed25519"]
            .iter()
            .map(|r| pem("CERTIFICATE", &fixture(&format!("{r}.der"))))
            .collect();
        std::fs::write(format!("{dir}/roots.pem"), roots).unwrap();
        dir
    })
}

// ------------------------------------------------------------ certificates

/// A client certificate of the fixtures with its root.
pub fn client_key(name: &str) -> Arc<CertifiedKey> {
    let root = if name.ends_with("ed25519") {
        "root-ed25519"
    } else {
        "root-p256"
    };
    let key = fixture(&format!("{name}.key.der"));
    Arc::new(
        CertifiedKey::from_der(
            vec![cert(name), cert(root)],
            PrivateKeyDer::Pkcs8(&key),
            &*provider(),
        )
        .unwrap(),
    )
}

/// The server's verifier of client certificates (the fixture roots):
/// required, or optional.
pub fn client_verifier(required: bool) -> Arc<dyn ClientCertVerifier> {
    let roots = vec![cert("root-p256"), cert("root-p384"), cert("root-ed25519")];
    let b = WebPkiClientVerifier::builder(roots, provider());
    let b = if required {
        b
    } else {
        b.allow_unauthenticated()
    };
    Arc::new(b.build().unwrap())
}

// ------------------------------------------------------------ our server

/// The library's server on a UDP socket of the loopback, for one client:
/// the acceptor (cookies always), the connection, and what was seen.
/// Every record received is echoed while `echo` is on.
pub struct UdpServer {
    socket: UdpSocket,
    acceptor: Acceptor,
    pub conn: Option<Box<ServerConnection>>,
    peer: Option<SocketAddr>,
    pub events: Vec<Event>,
    pub received: Vec<Vec<u8>>,
    /// HelloRetryRequests (and HelloVerifyRequests) sent.
    pub hello_retries: usize,
    /// ClientHello fragments kept in the acceptor's pool.
    pub pending: usize,
    pub echo: bool,
    echoed: usize,
    /// Datagrams in and out, for failure messages.
    pub log: Vec<String>,
    mtu: Option<usize>,
    out: Vec<u8>,
    buf: Vec<u8>,
}

impl UdpServer {
    pub fn new(config: ServerConfig, mtu: Option<usize>) -> Self {
        let acceptor = Acceptor::with_config(Arc::new(config), CookiePolicy::Always(cookie_keys()))
            .with_time_provider(Arc::new(FixedTime(NOW_UNIX)));
        Self {
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            acceptor,
            conn: None,
            peer: None,
            events: Vec::new(),
            received: Vec::new(),
            hello_retries: 0,
            pending: 0,
            echo: true,
            echoed: 0,
            log: Vec::new(),
            mtu,
            out: vec![0u8; dtls13::server::MAX_RECORD_LEN],
            buf: vec![0u8; 65536],
        }
    }

    pub fn port(&self) -> u16 {
        self.socket.local_addr().unwrap().port()
    }

    fn transmit(&mut self, now: Instant) {
        let Some(to) = self.peer else { return };
        if let Some(c) = self.conn.as_mut() {
            while let Some(n) = c.poll_transmit(now, &mut self.out) {
                self.log.push(format!("out {n}"));
                let _ = self.socket.send_to(&self.out[..n], to);
            }
            while let Some(e) = c.poll_event() {
                self.log.push(format!("event {e:?}"));
                self.events.push(e);
            }
        }
    }

    /// Receives for up to `wait`, fires the timers, sends what the server
    /// has, and echoes what arrived.
    pub fn step(&mut self, wait: Duration) {
        let now = Instant::now();
        let wait = self
            .conn
            .as_ref()
            .and_then(|c| c.poll_timeout())
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or(wait)
            .clamp(Duration::from_millis(1), wait);
        self.socket.set_read_timeout(Some(wait)).unwrap();
        if let Ok((n, from)) = self.socket.recv_from(&mut self.buf) {
            self.peer = Some(from);
            self.log.push(format!("in {n}"));
            let now = Instant::now();
            let mut d = self.buf[..n].to_vec();
            match Acceptor::route(&d, self.conn.as_deref()) {
                Route::Connection => {
                    let conn = self.conn.as_mut().unwrap();
                    let got: Vec<Vec<u8>> = conn
                        .handle_datagram(now, &mut d)
                        .map(<[u8]>::to_vec)
                        .collect();
                    for g in got {
                        self.log
                            .push(format!("recv {:?}", String::from_utf8_lossy(&g)));
                        self.received.push(g);
                    }
                }
                route => {
                    let addr = ClientAddress::from(from);
                    let r = if route == Route::Accept {
                        self.acceptor.accept(now, &addr, &d, &mut self.out)
                    } else {
                        self.acceptor
                            .accept_requiring_cookie(now, &addr, &d, &mut self.out)
                    };
                    match r {
                        Accept::Reply(n) => {
                            self.hello_retries += 1;
                            self.log.push(format!("reply {n}"));
                            let _ = self.socket.send_to(&self.out[..n], from);
                        }
                        Accept::New { mut conn, hello } => {
                            self.log.push(format!("new {hello:?}"));
                            if let Some(m) = self.mtu {
                                conn.set_mtu(m);
                            }
                            if route == Route::Accept || hello.may_replace_existing() {
                                self.conn = Some(conn);
                            }
                        }
                        Accept::Pending => self.pending += 1,
                        Accept::PendingAck(n) => {
                            self.pending += 1;
                            let _ = self.socket.send_to(&self.out[..n], from);
                        }
                        Accept::Drop(r) => self.log.push(format!("drop {r:?}")),
                        other => panic!("{other:?}"),
                    }
                }
            }
        }
        let now = Instant::now();
        if let Some(c) = self.conn.as_mut()
            && c.poll_timeout().is_some_and(|t| t <= now)
        {
            c.handle_timeout(now);
        }
        self.transmit(now);
        if self.echo {
            while let Some(data) = self.unechoed() {
                self.send(&data);
            }
        }
    }

    fn unechoed(&mut self) -> Option<Vec<u8>> {
        let d = self.received.get(self.echoed)?.clone();
        self.echoed += 1;
        Some(d)
    }

    /// Application data to the client.
    pub fn send(&mut self, data: &[u8]) {
        let now = Instant::now();
        let to = self.peer.unwrap();
        let c = self.conn.as_mut().unwrap();
        match c.send(now, data, &mut self.out) {
            Ok(n) => {
                let _ = self.socket.send_to(&self.out[..n], to);
            }
            Err(e) => self.log.push(format!("send failed {e:?}")),
        }
    }

    /// A KeyUpdate of the server's keys (and the client's, `request`).
    pub fn key_update(&mut self, request: bool) -> Result<(), dtls13::server::Error> {
        let now = Instant::now();
        let r = self.conn.as_mut().unwrap().key_update(now, request);
        self.transmit(now);
        r
    }

    /// A KeyUpdate requesting the client's, tried again until the server
    /// may send one: it waits for the ACK of its last flight (the session
    /// ticket; RFC 9147 §8).
    pub fn key_update_soon(&mut self) {
        let end = Instant::now() + Duration::from_secs(5);
        while let Err(e) = self.key_update(true) {
            assert_eq!(e, dtls13::server::Error::KeyUpdateInProgress);
            assert!(Instant::now() < end, "{}", self.dump());
            self.step(Duration::from_millis(20));
        }
    }

    /// close_notify.
    pub fn close(&mut self) {
        let now = Instant::now();
        if let Some(c) = self.conn.as_mut() {
            c.close(now);
        }
        self.transmit(now);
    }

    pub fn complete(&self) -> bool {
        self.events.contains(&Event::HandshakeComplete)
    }

    pub fn failure(&self) -> Option<&dtls13::server::Error> {
        self.events.iter().find_map(|e| match e {
            Event::Failed(err) => Some(err),
            _ => None,
        })
    }

    pub fn key_updated(&self, dir: KeyUpdateDirection) -> bool {
        self.events
            .iter()
            .any(|e| matches!(e, Event::KeyUpdated { direction, .. } if *direction == dir))
    }

    pub fn got(&self, text: &str) -> bool {
        self.received
            .iter()
            .any(|r| String::from_utf8_lossy(r).contains(text))
    }

    pub fn dump(&self) -> String {
        format!(
            "server: events {:?}\n--- server log\n{}",
            self.events,
            self.log.join("\n")
        )
    }

    /// Steps until `done`, failing on a failed server or after `limit`.
    /// The peer's process ends the wait only when `done` says so.
    pub fn until(
        &mut self,
        what: &str,
        limit: Duration,
        peer: &mut Process,
        mut done: impl FnMut(&Self, &mut Process) -> bool,
    ) {
        let end = Instant::now() + limit;
        while !done(self, peer) {
            assert!(
                Instant::now() < end,
                "timed out waiting for {what}\n{}\n{}",
                self.dump(),
                peer.dump()
            );
            if let Some(e) = self.failure() {
                panic!("the server failed: {e}\n{}\n{}", self.dump(), peer.dump());
            }
            self.step(Duration::from_millis(20));
        }
    }
}

// ------------------------------------------------------------ our client

/// The library's client on a UDP socket connected to a peer's server.
pub struct UdpClient {
    pub conn: ClientConnection,
    socket: UdpSocket,
    pub events: Vec<Event>,
    pub received: Vec<u8>,
    out: Vec<u8>,
    buf: Vec<u8>,
}

impl UdpClient {
    pub fn new(config: Arc<ClientConfig>, port: u16, name: &str) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(("127.0.0.1", port)).unwrap();
        let name = ServerName::try_from(name.to_owned()).unwrap();
        Self {
            conn: ClientConnection::new(config, name, Instant::now()).unwrap(),
            socket,
            events: Vec::new(),
            received: Vec::new(),
            out: vec![0u8; dtls13::server::MAX_RECORD_LEN],
            buf: vec![0u8; 65536],
        }
    }

    /// Sends what the client has, receives for up to `wait`, fires timers.
    pub fn step(&mut self, wait: Duration) {
        let now = Instant::now();
        while let Some(n) = self.conn.poll_transmit(now, &mut self.out) {
            let _ = self.socket.send(&self.out[..n]);
        }
        let wait = self
            .conn
            .poll_timeout()
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or(wait)
            .clamp(Duration::from_millis(1), wait);
        self.socket.set_read_timeout(Some(wait)).unwrap();
        if let Ok(n) = self.socket.recv(&mut self.buf) {
            let mut d = self.buf[..n].to_vec();
            let data: Vec<Vec<u8>> = self
                .conn
                .handle_datagram(Instant::now(), &mut d)
                .map(<[u8]>::to_vec)
                .collect();
            for x in data {
                self.received.extend(x);
            }
        }
        let now = Instant::now();
        if self.conn.poll_timeout().is_some_and(|t| t <= now) {
            self.conn.handle_timeout(now);
        }
        while let Some(n) = self.conn.poll_transmit(now, &mut self.out) {
            let _ = self.socket.send(&self.out[..n]);
        }
        while let Some(e) = self.conn.poll_event() {
            self.events.push(e);
        }
    }

    pub fn failure(&self) -> Option<&dtls13::server::Error> {
        self.events.iter().find_map(|e| match e {
            Event::Failed(err) => Some(err),
            _ => None,
        })
    }

    pub fn complete(&self) -> bool {
        self.events.contains(&Event::HandshakeComplete)
    }

    pub fn key_updated(&self, dir: KeyUpdateDirection) -> bool {
        self.events
            .iter()
            .any(|e| matches!(e, Event::KeyUpdated { direction, .. } if *direction == dir))
    }

    pub fn got(&self, text: &str) -> bool {
        String::from_utf8_lossy(&self.received).contains(text)
    }

    pub fn dump(&self) -> String {
        format!(
            "client: {:?}\nevents {:?}\nstats {:?}\nreceived {:?}",
            self.conn,
            self.events,
            self.conn.stats(),
            String::from_utf8_lossy(&self.received)
        )
    }

    /// Steps until `done`, failing on a failed client or after `limit`.
    pub fn until(
        &mut self,
        what: &str,
        limit: Duration,
        peer: &mut Process,
        mut done: impl FnMut(&Self, &mut Process) -> bool,
    ) {
        let end = Instant::now() + limit;
        while !done(self, peer) {
            assert!(
                Instant::now() < end,
                "timed out waiting for {what}\n{}\n{}",
                self.dump(),
                peer.dump()
            );
            if let Some(e) = self.failure() {
                panic!("the client failed: {e}\n{}\n{}", self.dump(), peer.dump());
            }
            self.step(Duration::from_millis(20));
        }
    }

    /// Application data, after what the connection has to send (its
    /// final flight first).
    pub fn send(&mut self, data: &[u8]) {
        self.step(Duration::from_millis(1));
        let n = self.conn.send(Instant::now(), data, &mut self.out).unwrap();
        let _ = self.socket.send(&self.out[..n]);
    }

    /// A KeyUpdate requesting the server's, tried again until the client
    /// may send one: it waits for the ACK of its final flight (RFC 9147
    /// §8).
    pub fn key_update_soon(&mut self) {
        let end = Instant::now() + Duration::from_secs(5);
        while let Err(e) = self.conn.key_update(Instant::now(), true) {
            assert_eq!(e, dtls13::server::Error::KeyUpdateInProgress);
            assert!(Instant::now() < end, "{}", self.dump());
            self.step(Duration::from_millis(20));
        }
    }

    pub fn close(&mut self) {
        self.conn.close(Instant::now());
        self.step(Duration::from_millis(10));
    }
}
