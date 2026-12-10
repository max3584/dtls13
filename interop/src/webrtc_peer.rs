//! webrtc-rs `dtls` as the client, over UDP on the loopback, against
//! [`UdpServer`](crate::udp::UdpServer).
//!
//! A case runs: the handshake (`DTLSConn::new`), [`PING`], the server's
//! echo and [`GREETING`], the DTLS-SRTP exporter, then `close` (a
//! close_notify).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dtls::cipher_suite::CipherSuiteId;
use dtls::config::{Config, ExtendedMasterSecretType};
use dtls::conn::DTLSConn;
use dtls::crypto::{Certificate, CryptoPrivateKey, CryptoPrivateKeyKind};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
use rustls::pki_types::CertificateDer;
use webrtc_util::KeyingMaterialExporter;

use crate::udp::{UdpOutcome, UdpServer};
use crate::{ClientKey, EXPORTER_LABEL, EXPORTER_LEN, GREETING, Loss, PING, ServerOptions};

/// One case.
pub struct WebrtcCase {
    /// The server.
    pub server: ServerOptions,
    /// The network.
    pub loss: Loss,
    /// The client's extended_master_secret policy.
    pub ems: ExtendedMasterSecretType,
    /// The client's suites (empty: its defaults).
    pub suites: Vec<CipherSuiteId>,
    /// The client's certificate, if any.
    pub client_key: Option<ClientKey>,
    /// The client's MTU (0: its default, 1200).
    pub mtu: usize,
    /// The client's retransmission interval (0: its default, 1 s).
    pub flight_interval: Duration,
    /// How long the handshake may take.
    pub handshake_limit: Duration,
    /// More application data the client writes after [`PING`] (one record
    /// each, whatever the MTU); the case waits for the echoes of those
    /// that fit webrtc-rs's receive buffer ([`WEBRTC_RECEIVE_BUFFER`]).
    pub extra: Vec<Vec<u8>>,
}

/// webrtc-rs `dtls` 0.17 reads each datagram into a buffer of 8192 bytes
/// (`INBOUND_BUFFER_SIZE` in its `conn` module): a longer datagram is cut
/// short and its record fails authentication there. Its writes are not
/// limited this way (one record of up to 2^14 bytes per `write`).
pub const WEBRTC_RECEIVE_BUFFER: usize = 8192;

/// Whether a record with `len` bytes of data from our server fits
/// [`WEBRTC_RECEIVE_BUFFER`] (header 13, explicit nonce 8, tag 16).
pub fn fits_webrtc(len: usize) -> bool {
    len + 13 + 8 + 16 <= WEBRTC_RECEIVE_BUFFER
}

impl WebrtcCase {
    /// A case with the client's defaults, extended master secret required
    /// (as rproxy-api configures it), against the server's defaults.
    pub fn new(server: ServerOptions) -> Self {
        Self {
            server,
            loss: Loss::none(),
            ems: ExtendedMasterSecretType::Require,
            suites: Vec::new(),
            client_key: None,
            mtu: 0,
            flight_interval: Duration::ZERO,
            handshake_limit: Duration::from_secs(30),
            extra: Vec::new(),
        }
    }
}

/// What happened.
#[derive(Debug)]
pub struct WebrtcOutcome {
    /// The handshake's result on the client's side.
    pub handshake: Result<(), String>,
    /// How long the handshake took.
    pub handshake_time: Duration,
    /// The application data the client received.
    pub received: Vec<Vec<u8>>,
    /// The client's DTLS-SRTP exporter.
    pub exporter: Option<Vec<u8>>,
    /// The server's side and the network's drops.
    pub udp: UdpOutcome,
}

impl WebrtcOutcome {
    /// The handshake completed on both sides, the data went both ways, the
    /// exporters agree, and the client closed.
    pub fn assert_ok(&self) {
        assert_eq!(self.handshake, Ok(()), "{self:#?}");
        let obs = &self.udp.server;
        assert!(obs.complete(), "{self:#?}");
        assert!(
            self.received.iter().any(|d| d == PING),
            "no echo: {self:#?}"
        );
        assert!(
            self.received.iter().any(|d| d == GREETING),
            "no greeting: {self:#?}"
        );
        assert!(obs.received.iter().any(|d| d == PING), "{self:#?}");
        assert!(self.exporter.is_some(), "{self:#?}");
        assert_eq!(self.exporter, obs.exporter, "the exporters differ");
        assert!(
            obs.peer_closed(),
            "no close_notify reached the server: {self:#?}"
        );
    }
}

/// The client's certificate as webrtc-rs takes it.
pub fn certificate(key: ClientKey) -> Certificate {
    let der = key.key();
    let kind = match key {
        ClientKey::P256 => CryptoPrivateKeyKind::Ecdsa256(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &SystemRandom::new())
                .expect("P-256 key"),
        ),
        ClientKey::Ed25519 => CryptoPrivateKeyKind::Ed25519(
            Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).expect("Ed25519 key"),
        ),
    };
    Certificate {
        certificate: vec![CertificateDer::from(key.cert())],
        private_key: CryptoPrivateKey {
            kind,
            serialized_der: der,
        },
    }
}

/// Runs a case: starts the server, runs the client in a tokio runtime,
/// stops the server.
pub fn run(case: WebrtcCase) -> WebrtcOutcome {
    let WebrtcCase {
        server: options,
        loss,
        ems,
        suites,
        client_key,
        mtu,
        flight_interval,
        handshake_limit,
        extra,
    } = case;
    let server = UdpServer::spawn(&options, loss);
    let addr = server.addr;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(options.key.root()))
        .expect("root");
    let config = Config {
        certificates: client_key.map(certificate).into_iter().collect(),
        cipher_suites: suites,
        extended_master_secret: ems,
        roots_cas: roots,
        server_name: "localhost".into(),
        mtu,
        flight_interval,
        ..Config::default()
    };
    let (handshake, handshake_time, received, exporter) =
        rt.block_on(client(addr, config, handshake_limit, &extra));
    rt.shutdown_timeout(Duration::from_secs(1));
    WebrtcOutcome {
        handshake,
        handshake_time,
        received,
        exporter,
        udp: server.finish(),
    }
}

async fn client(
    addr: SocketAddr,
    config: Config,
    limit: Duration,
    extra: &[Vec<u8>],
) -> (Result<(), String>, Duration, Vec<Vec<u8>>, Option<Vec<u8>>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    socket.connect(addr).await.expect("connect");
    let start = Instant::now();
    let conn = match tokio::time::timeout(
        limit,
        DTLSConn::new(Arc::new(socket), config, true, None),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return (Err(format!("{e}")), start.elapsed(), Vec::new(), None),
        Err(_) => {
            return (
                Err(format!("no handshake within {limit:?}")),
                start.elapsed(),
                Vec::new(),
                None,
            );
        }
    };
    let handshake_time = start.elapsed();
    let mut received = Vec::new();
    conn.write(PING, None).await.expect("write");
    for d in extra {
        conn.write(d, None).await.expect("write");
    }
    let mut buf = vec![0u8; 1 << 14];
    let deadline = Instant::now() + Duration::from_secs(5);
    let echoed = |received: &[Vec<u8>]| {
        extra
            .iter()
            .filter(|e| fits_webrtc(e.len()))
            .all(|e| received.contains(e))
    };
    while !(received.iter().any(|d: &Vec<u8>| d == PING)
        && received.iter().any(|d| d == GREETING)
        && echoed(&received))
    {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match conn.read(&mut buf, Some(left)).await {
            Ok(n) => received.push(buf[..n].to_vec()),
            Err(_) => break,
        }
    }
    let exporter = conn
        .connection_state()
        .await
        .export_keying_material(EXPORTER_LABEL, &[], EXPORTER_LEN)
        .await
        .ok();
    let _ = conn.close().await;
    (Ok(()), handshake_time, received, exporter)
}
