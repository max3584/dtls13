//! webrtc-rs `dtls` 0.17 as the DTLS 1.2 server and our client
//! (`dtls13::client`, M13), over UDP on the loopback (the mirror of
//! `webrtc_peer`). A case runs: the handshake, [`PING`] from the client,
//! the server's echo and [`GREETING`], the DTLS-SRTP exporter on both
//! sides, then a close_notify from the client.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::config::{ClientAuthType, Config, ExtendedMasterSecretType};
use dtls::conn::DTLSConn;
use dtls::crypto::{Certificate, CryptoPrivateKey, CryptoPrivateKeyKind};
use dtls13::cert::pki_types::ServerName;
use dtls13::client::{ClientConfigBuilder, ClientConnection, Error, Event, Negotiated, Stats};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
use rustls::pki_types::CertificateDer;
use webrtc_util::KeyingMaterialExporter;

use crate::{ClientKey, EXPORTER_LABEL, EXPORTER_LEN, GREETING, PING, ServerKey};

/// One case.
pub struct WebrtcServerCase {
    /// The server's key: P-256 or Ed25519 (webrtc-rs `dtls` has no P-384
    /// signing).
    pub key: ServerKey,
    /// Our client's configuration, from the default one.
    pub client: fn(ClientConfigBuilder) -> ClientConfigBuilder,
    /// Our client's certificate (the server then requires one).
    pub client_key: Option<ClientKey>,
    /// Lose the client's datagrams with these indexes, and the server's
    /// (as the client receives them).
    pub drop_out: &'static [usize],
    pub drop_in: &'static [usize],
}

impl WebrtcServerCase {
    /// A P-256 server, our client's defaults.
    pub fn new() -> Self {
        Self {
            key: ServerKey::P256,
            client: |b| b,
            client_key: None,
            drop_out: &[],
            drop_in: &[],
        }
    }
}

impl Default for WebrtcServerCase {
    fn default() -> Self {
        Self::new()
    }
}

/// What happened.
#[derive(Debug)]
pub struct WebrtcServerOutcome {
    /// Our client's events.
    pub events: Vec<Event>,
    pub stats: Stats,
    pub negotiated: Option<Negotiated>,
    pub version: dtls13::codec::DtlsVersion,
    /// The application data our client received.
    pub received: Vec<Vec<u8>>,
    /// Our client's DTLS-SRTP exporter.
    pub exporter: Option<Vec<u8>>,
    /// The server's handshake result, the data it received, its
    /// exporter, and whether its read ended (our close_notify).
    pub server: Result<(), String>,
    pub server_received: Vec<Vec<u8>>,
    pub server_exporter: Option<Vec<u8>>,
    pub server_closed: bool,
}

impl WebrtcServerOutcome {
    /// Both sides completed, the data went both ways, the exporters agree,
    /// and the close_notify arrived.
    pub fn assert_ok(&self) {
        assert!(self.failure().is_none(), "{self:#?}");
        assert_eq!(self.server, Ok(()), "{self:#?}");
        assert!(self.events.contains(&Event::HandshakeComplete), "{self:#?}");
        assert!(self.received.iter().any(|d| d == PING), "{self:#?}");
        assert!(self.received.iter().any(|d| d == GREETING), "{self:#?}");
        assert!(self.server_received.iter().any(|d| d == PING), "{self:#?}");
        assert!(self.exporter.is_some(), "{self:#?}");
        assert_eq!(self.exporter, self.server_exporter, "the exporters differ");
        assert!(self.server_closed, "{self:#?}");
    }

    pub fn failure(&self) -> Option<&Error> {
        self.events.iter().find_map(|e| match e {
            Event::Failed(e) => Some(e),
            _ => None,
        })
    }
}

fn server_certificate(key: ServerKey) -> Certificate {
    let der = key.key();
    let kind = match key {
        ServerKey::P256 => CryptoPrivateKeyKind::Ecdsa256(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &SystemRandom::new())
                .expect("P-256 key"),
        ),
        ServerKey::Ed25519 => CryptoPrivateKeyKind::Ed25519(
            Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).expect("Ed25519 key"),
        ),
        ServerKey::P384 => panic!("webrtc-rs dtls cannot sign with P-384"),
    };
    Certificate {
        certificate: key.chain().into_iter().map(CertificateDer::from).collect(),
        private_key: CryptoPrivateKey {
            kind,
            serialized_der: der,
        },
    }
}

/// The server's side: the handshake, the echo of what it reads (and the
/// greeting after the first), its exporter, until its read fails (our
/// close_notify) or 10 s pass.
async fn serve(
    socket: tokio::net::UdpSocket,
    config: Config,
) -> (Result<(), String>, Vec<Vec<u8>>, Option<Vec<u8>>, bool) {
    let conn = match tokio::time::timeout(
        Duration::from_secs(30),
        DTLSConn::new(Arc::new(socket), config, false, None),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return (Err(format!("{e}")), Vec::new(), None, false),
        Err(_) => {
            return (
                Err("no handshake within 30 s".into()),
                Vec::new(),
                None,
                false,
            );
        }
    };
    let exporter = conn
        .connection_state()
        .await
        .export_keying_material(EXPORTER_LABEL, &[], EXPORTER_LEN)
        .await
        .ok();
    let mut received = Vec::new();
    let mut buf = vec![0u8; 1 << 14];
    let end = Instant::now() + Duration::from_secs(10);
    let mut closed = false;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match conn.read(&mut buf, Some(left)).await {
            Ok(n) => {
                let d = buf[..n].to_vec();
                let _ = conn.write(&d, None).await;
                if received.is_empty() {
                    let _ = conn.write(GREETING, None).await;
                }
                received.push(d);
            }
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    let _ = conn.close().await;
    (Ok(()), received, exporter, closed)
}

/// Runs a case.
pub fn run(case: WebrtcServerCase) -> WebrtcServerOutcome {
    let client_socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let caddr = client_socket.local_addr().expect("address");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let server_socket = rt.block_on(async {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        s.connect(caddr).await.expect("connect");
        s
    });
    let saddr = server_socket.local_addr().expect("address");
    let mut roots = rustls::RootCertStore::empty();
    if let Some(k) = case.client_key {
        roots
            .add(CertificateDer::from(crate::fixture(match k {
                ClientKey::P256 => "root-p256.der",
                ClientKey::Ed25519 => "root-ed25519.der",
            })))
            .expect("root");
    }
    let config = Config {
        certificates: vec![server_certificate(case.key)],
        extended_master_secret: ExtendedMasterSecretType::Require,
        client_auth: if case.client_key.is_some() {
            ClientAuthType::RequireAndVerifyClientCert
        } else {
            ClientAuthType::NoClientCert
        },
        client_cas: roots,
        ..Config::default()
    };
    let server = rt.spawn(serve(server_socket, config));

    // our client, on this thread
    let mut builder = (case.client)(crate::dimpl_server::client_builder());
    if let Some(k) = case.client_key {
        builder = builder.with_client_cert(crate::dimpl_server::client_cert(k));
    }
    let config = Arc::new(builder.build().expect("client config"));
    client_socket.connect(saddr).expect("connect");
    let mut c = ClientConnection::new(
        config,
        ServerName::try_from("localhost").expect("name"),
        Instant::now(),
    )
    .expect("client");
    let mut out = vec![0u8; dtls13::client::MAX_RECORD_LEN];
    let mut buf = vec![0u8; 65536];
    let mut events = Vec::new();
    let mut received: Vec<Vec<u8>> = Vec::new();
    let (mut sent, mut got) = (0usize, 0usize);
    let (mut pinged, mut closing) = (false, false);
    let mut exporter = None;
    let end = Instant::now() + Duration::from_secs(40);
    while Instant::now() < end {
        let now = Instant::now();
        while let Some(n) = c.poll_transmit(now, &mut out) {
            let i = sent;
            sent += 1;
            if !case.drop_out.contains(&i) {
                let _ = client_socket.send(&out[..n]);
            }
        }
        while let Some(e) = c.poll_event() {
            events.push(e);
        }
        if events.iter().any(|e| matches!(e, Event::Failed(_))) {
            break;
        }
        if events.contains(&Event::HandshakeComplete) && !pinged {
            pinged = true;
            let n = c.send(Instant::now(), PING, &mut out).expect("send");
            let _ = client_socket.send(&out[..n]);
            let mut e = vec![0u8; EXPORTER_LEN];
            if c.export_keying_material(&mut e, EXPORTER_LABEL.as_bytes(), None)
                .is_ok()
            {
                exporter = Some(e);
            }
        }
        if !closing && received.iter().any(|d| d == PING) && received.iter().any(|d| d == GREETING)
        {
            closing = true;
            c.close(Instant::now());
            continue;
        }
        if closing {
            break;
        }
        let wait = c
            .poll_timeout()
            .map(|t| t.saturating_duration_since(now))
            .unwrap_or(Duration::from_millis(50))
            .clamp(Duration::from_millis(1), Duration::from_millis(50));
        client_socket.set_read_timeout(Some(wait)).expect("timeout");
        if let Ok(n) = client_socket.recv(&mut buf) {
            let i = got;
            got += 1;
            if !case.drop_in.contains(&i) {
                let mut d = buf[..n].to_vec();
                let data: Vec<Vec<u8>> = c
                    .handle_datagram(Instant::now(), &mut d)
                    .map(<[u8]>::to_vec)
                    .collect();
                received.extend(data);
            }
        }
        let now = Instant::now();
        if c.poll_timeout().is_some_and(|t| t <= now) {
            c.handle_timeout(now);
        }
    }
    while let Some(e) = c.poll_event() {
        events.push(e);
    }
    let (server, server_received, server_exporter, server_closed) =
        rt.block_on(server).expect("server task");
    rt.shutdown_timeout(Duration::from_secs(1));
    WebrtcServerOutcome {
        events,
        stats: c.stats(),
        negotiated: c.negotiated(),
        version: c.version(),
        received,
        exporter,
        server,
        server_received,
        server_exporter,
        server_closed,
    }
}
