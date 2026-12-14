//! A DTLS 1.3 client for the tests, built from the same crates as the
//! server (the real client comes with milestone M13). It follows RFC 9147
//! and RFC 8446 closely enough to drive the server through every path:
//! HelloRetryRequest, fragmented and lost flights, ACKs, retransmission,
//! application data and close. It checks what a client checks (the
//! server's CertificateVerify and Finished, the downgrade sentinel, the
//! HelloRetryRequest rules), so a server bug shows up as a client failure.
//!
//! Knobs in [`ClientConfig`] and [`Misbehave`] make it send what an
//! honest client would not, for the negative tests.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Instant;

use dtls13::cert::Side as CertSide;
use dtls13::codec::{
    Ack, Alert, AlertDescription, AlertLevel, CipherSuite, ClientHello, ContentType, Decode,
    DtlsVersion, Encode, EncryptedExtensions, Extension, ExtensionType, Extensions, Finished,
    HELLO_RETRY_REQUEST_RANDOM, HandshakeFragment, HandshakeMessage, HandshakeType, KeyShareEntry,
    List, NamedGroup, PlaintextRecord, ProtocolName, ProtocolVersion, RecordNumber, ServerHello,
    ServerName, SignatureScheme, Writer,
};
use dtls13::crypto::{CryptoProvider, KxPending, Tls13Suite};
use dtls13::fragment::{
    AckTracker, Flight, FlightConfig, Message, Protection, Push, Reassembler, ReassemblyLimits,
    RetransmitTimer, SendSequence, TimerAction, TimerConfig,
};
use dtls13::keys::{
    EPOCH_APPLICATION, EPOCH_HANDSHAKE, Exporter, KeySchedule, LabelPrefix, Side, TrafficSecret,
    Transcript,
};
use dtls13::record::{DatagramCursor, RecordConfig, RecordLayer13, SealOptions};

/// What the client offers.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub suites: Vec<CipherSuite>,
    /// supported_groups.
    pub groups: Vec<NamedGroup>,
    /// Groups with a share in the first ClientHello.
    pub key_shares: Vec<NamedGroup>,
    /// signature_algorithms.
    pub schemes: Vec<SignatureScheme>,
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub record_size_limit: Option<u16>,
    /// Largest datagram sent.
    pub mtu: usize,
    pub timer: TimerConfig,
    /// Extensions appended to every ClientHello, raw.
    pub extra_extensions: Vec<(u16, Vec<u8>)>,
    /// The client's certificate and key, sent when asked for.
    pub client_cert: Option<Arc<dtls13::cert::CertifiedKey>>,
    pub misbehave: Misbehave,
}

/// Ways to break the rules, for negative tests.
#[derive(Clone, Debug, Default)]
pub struct Misbehave {
    /// A non-empty legacy_cookie.
    pub legacy_cookie: Option<Vec<u8>>,
    /// Compression methods other than `[0]`.
    pub compression: Option<Vec<u8>>,
    /// Leave out signature_algorithms.
    pub no_signature_algorithms: bool,
    /// Leave out key_share.
    pub no_key_share: bool,
    /// Leave out supported_versions (a DTLS 1.2-only hello).
    pub no_supported_versions: bool,
    /// Change ClientHello2's random (RFC 8446 §4.1.2 forbids it).
    pub change_random_in_ch2: bool,
    /// ClientHello2 sends the shares of ClientHello1 even when the
    /// HelloRetryRequest asked for another group.
    pub ignore_hrr_group: bool,
    /// ClientHello2 drops this cipher suite.
    pub drop_suite_in_ch2: Option<CipherSuite>,
    /// Flip a bit of the Finished verify_data.
    pub bad_finished: bool,
    /// Replace the cookie in ClientHello2 with these bytes.
    pub replace_cookie: Option<Vec<u8>>,
    /// Corrupt the key share's bytes (a point not on the curve).
    pub bad_key_share: bool,
    /// Do not retransmit the final flight (to test the server's ACK on
    /// its own).
    pub no_final_retransmit: bool,
    /// Flip a bit of the CertificateVerify signature.
    pub bad_certificate_verify: bool,
    /// Sign the CertificateVerify with this scheme's code point instead.
    pub certificate_verify_scheme: Option<SignatureScheme>,
    /// The certificate_request_context of the client's Certificate.
    pub certificate_context: Option<Vec<u8>>,
    /// When asked for a certificate, send none at all (just Finished).
    pub skip_certificate: bool,
    /// Send the Certificate but no CertificateVerify.
    pub skip_certificate_verify: bool,
    /// Send an empty Certificate even with a certificate.
    pub empty_certificate: bool,
    /// Send these bytes as the key share of this group (in every
    /// ClientHello that has a share for it).
    pub share_bytes: Option<(NamedGroup, Vec<u8>)>,
}

impl ClientConfig {
    pub fn new() -> Self {
        Self {
            suites: vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
                CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            ],
            groups: vec![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
            ],
            key_shares: vec![NamedGroup::X25519],
            schemes: vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::ED25519,
            ],
            server_name: Some("server.test".to_owned()),
            alpn: Vec::new(),
            record_size_limit: None,
            mtu: 1200,
            timer: TimerConfig::default(),
            extra_extensions: Vec::new(),
            client_cert: None,
            misbehave: Misbehave::default(),
        }
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// What the client saw of a CertificateRequest: the context, the signature
/// schemes and the CA names.
pub type CertificateRequestSeen = (Vec<u8>, Vec<SignatureScheme>, Vec<Vec<u8>>);

/// Where the client is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientState {
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    /// The final flight is out, not acknowledged yet.
    WaitAck,
    /// The final flight is acknowledged.
    Connected,
    /// close_notify sent or received.
    Closed,
    /// The client gave up; the text says why. `alert` is what it sent or
    /// received.
    Failed {
        reason: String,
        alert: Option<AlertDescription>,
        received: bool,
    },
}

/// The test client.
pub struct TestClient {
    pub config: ClientConfig,
    provider: Arc<dyn CryptoProvider>,
    pub state: ClientState,
    record: RecordLayer13,
    reassembler: Reassembler,
    flight: Flight,
    flight_needs_arm: bool,
    timer: RetransmitTimer,
    acks: AckTracker,
    ack_now: bool,
    send_seq: SendSequence,
    plain_seq: u64,
    random: [u8; 32],
    pending: Vec<Box<dyn KxPending>>,
    ch1: Option<Vec<u8>>,
    after_hrr: Option<(CipherSuite, Option<NamedGroup>)>,
    suite: Option<&'static Tls13Suite>,
    transcript: Option<Transcript>,
    schedule: Option<dtls13::keys::HandshakeSchedule>,
    server_hs: Option<TrafficSecret>,
    client_hs: Option<TrafficSecret>,
    client_app: Option<TrafficSecret>,
    server_app: Option<TrafficSecret>,
    pub exporter: Option<Exporter>,
    server_cert: Option<Vec<u8>>,
    pub alpn: Option<Vec<u8>>,
    pub server_name_acked: bool,
    pub peer_record_size_limit: Option<u16>,
    pub hello_retry_requests: u32,
    /// Records the record layer dropped (for debugging).
    pub record_errors: Vec<String>,
    pub received: Vec<Vec<u8>>,
    pub alert_to_send: Option<AlertDescription>,
    pub retransmissions: u32,
    pub empty_acks_sent: u32,
    pub acks_received: u32,
    pub server_random: Option<[u8; 32]>,
    pub negotiated_group: Option<NamedGroup>,
    pub negotiated_suite: Option<CipherSuite>,
    pub server_scheme: Option<SignatureScheme>,
    /// The CertificateRequest: its context, signature schemes and CA names.
    pub certificate_request: Option<CertificateRequestSeen>,
    key_update_flight: Flight,
    key_update_timer: RetransmitTimer,
    key_update_needs_arm: bool,
    /// The epochs the client reads and writes now.
    pub read_epoch: u64,
    pub write_epoch: u64,
    /// Answer update_requested with a KeyUpdate.
    pub answer_key_updates: bool,
    pub key_updates_received: u32,
    started: bool,
    scratch: Vec<u8>,
}

fn fail_state(
    reason: impl Into<String>,
    alert: Option<AlertDescription>,
    received: bool,
) -> ClientState {
    ClientState::Failed {
        reason: reason.into(),
        alert,
        received,
    }
}

impl TestClient {
    pub fn new(provider: Arc<dyn CryptoProvider>, config: ClientConfig) -> Self {
        let mut random = [0u8; 32];
        provider.fill_random(&mut random).unwrap();
        // the record layer needs a suite before the ServerHello; it is
        // replaced by one of the negotiated suite then
        let first = provider
            .tls13_suite(CipherSuite::TLS_AES_128_GCM_SHA256)
            .unwrap();
        let timer = config.timer;
        Self {
            record: RecordLayer13::new(first, RecordConfig::default()).unwrap(),
            reassembler: Reassembler::new(ReassemblyLimits::default()).unwrap(),
            flight: Flight::new(FlightConfig::dtls13()).unwrap(),
            flight_needs_arm: false,
            timer: RetransmitTimer::new(timer).unwrap(),
            acks: AckTracker::default(),
            ack_now: false,
            send_seq: SendSequence::new(),
            plain_seq: 0,
            random,
            pending: Vec::new(),
            ch1: None,
            after_hrr: None,
            suite: None,
            transcript: None,
            schedule: None,
            server_hs: None,
            client_hs: None,
            client_app: None,
            server_app: None,
            exporter: None,
            server_cert: None,
            alpn: None,
            server_name_acked: false,
            peer_record_size_limit: None,
            hello_retry_requests: 0,
            record_errors: Vec::new(),
            received: Vec::new(),
            alert_to_send: None,
            retransmissions: 0,
            empty_acks_sent: 0,
            acks_received: 0,
            server_random: None,
            negotiated_group: None,
            negotiated_suite: None,
            server_scheme: None,
            certificate_request: None,
            key_update_flight: Flight::new(FlightConfig::dtls13()).unwrap(),
            key_update_timer: RetransmitTimer::new(timer).unwrap(),
            key_update_needs_arm: false,
            read_epoch: 0,
            write_epoch: 0,
            answer_key_updates: true,
            key_updates_received: 0,
            started: false,
            scratch: vec![0; 70_000],
            state: ClientState::WaitServerHello,
            provider,
            config,
        }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.state, ClientState::Connected | ClientState::WaitAck)
    }

    pub fn is_done(&self) -> bool {
        self.state == ClientState::Connected
    }

    pub fn is_failed(&self) -> bool {
        matches!(self.state, ClientState::Failed { .. })
    }

    pub fn failure(&self) -> Option<(&str, Option<AlertDescription>, bool)> {
        match &self.state {
            ClientState::Failed {
                reason,
                alert,
                received,
            } => Some((reason, *alert, *received)),
            _ => None,
        }
    }

    pub fn random(&self) -> [u8; 32] {
        self.random
    }

    pub fn epoch_write(&self) -> Option<u64> {
        self.record.current_write_epoch()
    }

    fn fail(&mut self, reason: impl Into<String>, alert: Option<AlertDescription>) {
        if matches!(self.state, ClientState::Failed { .. }) {
            return;
        }
        let reason = reason.into();
        self.alert_to_send = alert;
        self.state = fail_state(reason, alert, false);
    }

    // ---------------------------------------------------------- hello

    fn client_hello(&mut self, cookie: Option<&[u8]>, second: bool) -> Vec<u8> {
        let cfg = &self.config;
        let versions = [ProtocolVersion::DTLS1_3];
        let shares: Vec<KeyShareEntry<'_>> = self
            .pending
            .iter()
            .map(|p| KeyShareEntry {
                group: p.group(),
                key_exchange: p.share(),
            })
            .collect();
        let bad_shares: Vec<Vec<u8>>;
        let shares: Vec<KeyShareEntry<'_>> = if cfg.misbehave.bad_key_share {
            bad_shares = shares
                .iter()
                .map(|s| {
                    let mut v = s.key_exchange.to_vec();
                    if let Some(b) = v.last_mut() {
                        *b ^= 0x55;
                    }
                    if v.len() == 65 || v.len() == 97 {
                        // an uncompressed point with a wrong y: not on the curve
                        let n = v.len();
                        v[n / 2] ^= 0x01;
                    }
                    v
                })
                .collect();
            shares
                .iter()
                .zip(&bad_shares)
                .map(|(s, b)| KeyShareEntry {
                    group: s.group,
                    key_exchange: b,
                })
                .collect()
        } else {
            shares
        };
        let shares: Vec<KeyShareEntry<'_>> = match &cfg.misbehave.share_bytes {
            Some((g, bytes)) => shares
                .into_iter()
                .map(|s| {
                    if s.group == *g {
                        KeyShareEntry {
                            group: s.group,
                            key_exchange: bytes,
                        }
                    } else {
                        s
                    }
                })
                .collect(),
            None => shares,
        };
        let host = cfg.server_name.as_deref().map(|n| ServerName {
            name_type: ServerName::HOST_NAME,
            name: n.as_bytes(),
        });
        let host_list = host.map(|h| [h]);
        let alpn: Vec<ProtocolName<'_>> = cfg.alpn.iter().map(|p| ProtocolName(p)).collect();
        let mut suites = cfg.suites.clone();
        if second && let Some(drop) = cfg.misbehave.drop_suite_in_ch2 {
            suites.retain(|s| *s != drop);
        }
        let mut ext: Vec<Extension<'_>> = Vec::new();
        if let Some(list) = &host_list {
            ext.push(Extension::ServerName(List::from_items(list)));
        }
        if !cfg.misbehave.no_supported_versions {
            ext.push(Extension::SupportedVersions(List::from_items(&versions)));
        }
        ext.push(Extension::SupportedGroups(List::from_items(&cfg.groups)));
        if !cfg.misbehave.no_signature_algorithms {
            ext.push(Extension::SignatureAlgorithms(List::from_items(
                &cfg.schemes,
            )));
        }
        if !alpn.is_empty() {
            ext.push(Extension::Alpn(List::from_items(&alpn)));
        }
        if let Some(l) = cfg.record_size_limit {
            ext.push(Extension::RecordSizeLimit(l));
        }
        for (t, data) in &cfg.extra_extensions {
            ext.push(Extension::Unknown {
                ext_type: ExtensionType(*t),
                data,
            });
        }
        if let Some(c) = cookie {
            ext.push(Extension::Cookie(c));
        }
        if !cfg.misbehave.no_key_share {
            ext.push(Extension::KeyShareClient(List::from_items(&shares)));
        }
        let mut random = self.random;
        if second && cfg.misbehave.change_random_in_ch2 {
            random[0] ^= 1;
        }
        let ch = ClientHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random,
            legacy_session_id: &[],
            cookie: cfg.misbehave.legacy_cookie.as_deref().unwrap_or(&[]),
            cipher_suites: List::from_items(&suites),
            compression_methods: cfg.misbehave.compression.as_deref().unwrap_or(&[0]),
            extensions: Some(Extensions::new(&ext)),
        };
        ch.encode_to_vec().unwrap()
    }

    fn start_shares(&mut self, groups: &[NamedGroup]) {
        self.pending.clear();
        for g in groups {
            let group = self.provider.kx_group(*g).unwrap();
            self.pending.push(group.start().unwrap());
        }
    }

    /// Sends the first ClientHello (on the first poll).
    fn start(&mut self, now: Instant) {
        self.started = true;
        let groups = if self.config.misbehave.no_key_share {
            Vec::new()
        } else {
            self.config.key_shares.clone()
        };
        self.start_shares(&groups);
        let ch = self.client_hello(None, false);
        self.ch1 = Some(ch.clone());
        self.new_flight(now, 0, HandshakeType::CLIENT_HELLO, ch);
    }

    fn new_flight(&mut self, now: Instant, epoch: u64, t: HandshakeType, body: Vec<u8>) {
        self.new_flight_of(now, epoch, vec![(t, body)]);
    }

    fn new_flight_of(&mut self, now: Instant, epoch: u64, messages: Vec<(HandshakeType, Vec<u8>)>) {
        self.flight.clear();
        for (t, body) in messages {
            let seq = self.send_seq.next().unwrap();
            self.flight.push(epoch, t, seq, body.into()).unwrap();
        }
        self.flight.begin_transmission(now);
        self.flight_needs_arm = true;
    }

    // ---------------------------------------------------------- input

    pub fn handle_datagram(&mut self, now: Instant, datagram: &mut [u8]) {
        if matches!(self.state, ClientState::Failed { .. } | ClientState::Closed) {
            return;
        }
        let mut cursor = DatagramCursor::new();
        while let Some(r) = self.record.open_next(datagram, &mut cursor) {
            let opened = match r {
                Ok(o) => o,
                Err(e) => {
                    if e.is_fatal() {
                        self.fail(format!("record layer: {e}"), e.alert());
                        return;
                    }
                    self.record_errors.push(format!("{e:?}"));
                    // RFC 9147 §7.1: a record the client cannot decrypt yet
                    // (EncryptedExtensions before the ServerHello): an empty
                    // ACK shortcuts the server's timer
                    if self.state == ClientState::WaitServerHello
                        && e == dtls13::record::RecordError::Discarded(
                            dtls13::record::Discard::UnknownEpoch,
                        )
                        && self.empty_acks_sent < 3
                    {
                        self.empty_acks_sent += 1;
                        self.ack_now = true;
                    }
                    continue;
                }
            };
            let rn = RecordNumber {
                epoch: opened.epoch,
                sequence_number: opened.seq,
            };
            let body = datagram[opened.plaintext.clone()].to_vec();
            match opened.content_type {
                ContentType::HANDSHAKE => {
                    self.on_handshake_record(now, rn, opened.is_protected(), &body)
                }
                ContentType::ACK => self.on_ack(now, rn, opened.is_protected(), &body),
                ContentType::ALERT => {
                    if let Ok(a) = Alert::decode_exact(&body) {
                        if a.description == AlertDescription::CLOSE_NOTIFY {
                            self.state = ClientState::Closed;
                        } else {
                            self.state = fail_state("alert received", Some(a.description), true);
                        }
                    }
                    return;
                }
                ContentType::APPLICATION_DATA if rn.epoch >= EPOCH_APPLICATION => {
                    self.received.push(body);
                }
                _ => {}
            }
            if matches!(self.state, ClientState::Failed { .. }) {
                return;
            }
        }
    }

    fn on_handshake_record(
        &mut self,
        now: Instant,
        rn: RecordNumber,
        protected: bool,
        body: &[u8],
    ) {
        let protection = if protected {
            Protection::Protected
        } else {
            Protection::Unprotected
        };
        let mut buffered = false;
        let mut old = false;
        let mut out_of_order = false;
        for f in dtls13::codec::handshake_fragments(body) {
            let Ok(frag) = f else {
                if protected {
                    self.fail("bad fragment", Some(AlertDescription::DECODE_ERROR));
                }
                return;
            };
            match self.reassembler.push(&frag, protection) {
                Ok(Push::Old { .. }) => old = true,
                Ok(Push::Buffered {
                    out_of_order: o, ..
                }) => {
                    buffered = true;
                    out_of_order |= o;
                }
                Ok(_) => buffered = true,
                Err(e) if e.is_fatal() => {
                    self.fail(format!("fragment: {e}"), e.alert());
                    return;
                }
                Err(_) => {}
            }
        }
        if old && self.state == ClientState::WaitAck && !self.config.misbehave.no_final_retransmit {
            // the server retransmitted its flight: our final flight may be
            // lost (RFC 9147 §5.8.1 case 3)
            if self.timer.on_peer_retransmit(now) {
                self.flight.begin_transmission(now);
                self.retransmissions += 1;
            }
        }
        if protected && (buffered || (old && self.state == ClientState::Connected)) {
            self.acks.record(rn);
            if out_of_order || self.state == ClientState::Connected {
                self.ack_now = true;
            } else if self.acks.deadline().is_none() {
                self.acks.schedule(now + self.timer.ack_delay());
            }
        }
        // a ServerHello delivered (not a HelloRetryRequest) ends the
        // unprotected part of the server's messages
        while let Some(msg) = self.reassembler.pop() {
            if let Err((reason, alert)) = self.on_message(now, msg) {
                self.fail(reason, Some(alert));
                return;
            }
            if matches!(self.state, ClientState::Failed { .. }) {
                return;
            }
        }
    }

    fn on_message(&mut self, now: Instant, msg: Message) -> Result<(), (String, AlertDescription)> {
        let decoded = HandshakeMessage::decode(
            DtlsVersion::Dtls13,
            msg.msg_type,
            &msg.body,
            dtls13::codec::Limits::DEFAULT,
        )
        .map_err(|e| (format!("decode: {e}"), AlertDescription::DECODE_ERROR))?;
        let unexpected = || {
            (
                "unexpected message".to_string(),
                AlertDescription::UNEXPECTED_MESSAGE,
            )
        };
        match (&self.state, decoded) {
            (ClientState::WaitServerHello, HandshakeMessage::ServerHello(sh)) => {
                if sh.random == HELLO_RETRY_REQUEST_RANDOM {
                    self.on_hello_retry_request(now, &sh, &msg.body)
                } else {
                    self.on_server_hello(now, &sh, &msg.body)
                }
            }
            (ClientState::WaitEncryptedExtensions, HandshakeMessage::EncryptedExtensions(ee)) => {
                self.on_encrypted_extensions(&ee, &msg.body)
            }
            (ClientState::WaitCertificate, HandshakeMessage::CertificateRequest(cr))
                if self.certificate_request.is_none() =>
            {
                let schemes = match cr.extensions.get(ExtensionType::SIGNATURE_ALGORITHMS) {
                    Some(Extension::SignatureAlgorithms(l)) => l.iter().collect(),
                    _ => {
                        return Err((
                            "CertificateRequest without signature_algorithms".into(),
                            AlertDescription::MISSING_EXTENSION,
                        ));
                    }
                };
                let cas = match cr.extensions.get(ExtensionType::CERTIFICATE_AUTHORITIES) {
                    Some(Extension::CertificateAuthorities(l)) => {
                        l.iter().map(|d| d.0.to_vec()).collect()
                    }
                    _ => Vec::new(),
                };
                self.certificate_request =
                    Some((cr.certificate_request_context.to_vec(), schemes, cas));
                self.add(HandshakeType::CERTIFICATE_REQUEST, &msg.body);
                Ok(())
            }
            (ClientState::Connected | ClientState::WaitAck, HandshakeMessage::KeyUpdate(ku)) => {
                self.on_key_update(now, ku);
                Ok(())
            }
            (ClientState::WaitCertificate, HandshakeMessage::Certificate(c)) => {
                if !c.certificate_request_context.is_empty() {
                    return Err((
                        "certificate context".into(),
                        AlertDescription::ILLEGAL_PARAMETER,
                    ));
                }
                let first = c.certificate_list.iter().next().ok_or((
                    "empty server certificate".into(),
                    AlertDescription::DECODE_ERROR,
                ))?;
                self.server_cert = Some(first.cert_data.to_vec());
                self.add(HandshakeType::CERTIFICATE, &msg.body);
                self.state = ClientState::WaitCertificateVerify;
                Ok(())
            }
            (ClientState::WaitCertificateVerify, HandshakeMessage::CertificateVerify(cv)) => {
                let hash = self.transcript.as_ref().unwrap().current();
                let content = dtls13::cert::tls13_signed_content(CertSide::Server, hash.as_bytes());
                dtls13::cert::verify_signature(
                    self.provider.signature_verifier(),
                    DtlsVersion::Dtls13,
                    &self.config.schemes,
                    self.server_cert.as_deref().unwrap(),
                    cv.algorithm,
                    &content,
                    cv.signature,
                )
                .map_err(|e| {
                    (
                        format!("server CertificateVerify: {e}"),
                        AlertDescription::DECRYPT_ERROR,
                    )
                })?;
                self.server_scheme = Some(cv.algorithm);
                self.add(HandshakeType::CERTIFICATE_VERIFY, &msg.body);
                self.state = ClientState::WaitFinished;
                Ok(())
            }
            (ClientState::WaitFinished, HandshakeMessage::Finished(fin)) => {
                self.on_server_finished(now, &fin, &msg.body)
            }
            (
                ClientState::WaitAck | ClientState::Connected,
                HandshakeMessage::NewSessionTicket(_),
            ) => Ok(()),
            _ => Err(unexpected()),
        }
    }

    fn add(&mut self, t: HandshakeType, body: &[u8]) {
        self.transcript.as_mut().unwrap().add(t, body).unwrap();
    }

    fn on_hello_retry_request(
        &mut self,
        now: Instant,
        hrr: &ServerHello<'_>,
        body: &[u8],
    ) -> Result<(), (String, AlertDescription)> {
        // RFC 8446 §4.1.4: "If a client receives a second HelloRetryRequest
        // in the same connection ... it MUST abort the handshake with an
        // "unexpected_message" alert."
        if self.after_hrr.is_some() {
            return Err((
                "second HelloRetryRequest".into(),
                AlertDescription::UNEXPECTED_MESSAGE,
            ));
        }
        self.hello_retry_requests += 1;
        if hrr.legacy_version != ProtocolVersion::DTLS1_2 || !hrr.legacy_session_id_echo.is_empty()
        {
            return Err((
                "HelloRetryRequest header".into(),
                AlertDescription::ILLEGAL_PARAMETER,
            ));
        }
        if !self.config.suites.contains(&hrr.cipher_suite) {
            return Err((
                "HelloRetryRequest suite".into(),
                AlertDescription::ILLEGAL_PARAMETER,
            ));
        }
        let ext = hrr.extensions();
        if ext.get(ExtensionType::SUPPORTED_VERSIONS)
            != Some(Extension::SelectedVersion(ProtocolVersion::DTLS1_3))
        {
            return Err((
                "HelloRetryRequest version".into(),
                AlertDescription::ILLEGAL_PARAMETER,
            ));
        }
        let cookie = match ext.get(ExtensionType::COOKIE) {
            Some(Extension::Cookie(c)) => Some(c.to_vec()),
            _ => None,
        };
        let group = match ext.get(ExtensionType::KEY_SHARE) {
            Some(Extension::KeyShareHelloRetryRequest(g)) => Some(g),
            _ => None,
        };
        if let Some(g) = group {
            // RFC 8446 §4.2.8: the group must be offered and have no share
            // yet
            if !self.config.groups.contains(&g) || self.pending.iter().any(|p| p.group() == g) {
                return Err((
                    "HelloRetryRequest group".into(),
                    AlertDescription::ILLEGAL_PARAMETER,
                ));
            }
        }
        // RFC 8446 §4.1.4: a HelloRetryRequest must change something
        if cookie.is_none() && group.is_none() {
            return Err((
                "HelloRetryRequest changes nothing".into(),
                AlertDescription::ILLEGAL_PARAMETER,
            ));
        }
        let suite = self.provider.tls13_suite(hrr.cipher_suite).unwrap();
        self.suite = Some(suite);
        let mut t = Transcript::new(suite);
        t.add(HandshakeType::CLIENT_HELLO, self.ch1.as_ref().unwrap())
            .unwrap();
        t.add_hello_retry_request(body).unwrap();
        if let Some(g) = group
            && !self.config.misbehave.ignore_hrr_group
        {
            self.start_shares(&[g]);
        }
        let cookie = self.config.misbehave.replace_cookie.clone().or(cookie);
        let ch2 = self.client_hello(cookie.as_deref(), true);
        t.add(HandshakeType::CLIENT_HELLO, &ch2).unwrap();
        self.transcript = Some(t);
        self.after_hrr = Some((hrr.cipher_suite, group));
        // the HelloRetryRequest acknowledges ClientHello1 implicitly
        self.new_flight(now, 0, HandshakeType::CLIENT_HELLO, ch2);
        self.timer.disarm(now);
        Ok(())
    }

    fn on_server_hello(
        &mut self,
        now: Instant,
        sh: &ServerHello<'_>,
        body: &[u8],
    ) -> Result<(), (String, AlertDescription)> {
        let illegal = |r: &str| (r.to_string(), AlertDescription::ILLEGAL_PARAMETER);
        if sh.legacy_version != ProtocolVersion::DTLS1_2 {
            return Err(illegal("ServerHello legacy_version"));
        }
        // RFC 9147 §5: DTLS servers do not echo legacy_session_id
        if !sh.legacy_session_id_echo.is_empty() || sh.legacy_compression_method != 0 {
            return Err(illegal("ServerHello legacy fields"));
        }
        // RFC 8446 §4.1.3: a DTLS 1.3 client checks the downgrade sentinel
        if sh.random[24..] == dtls13::codec::DOWNGRADE_SENTINEL_DTLS12 {
            return Err(illegal("downgrade sentinel"));
        }
        let ext = sh.extensions();
        if ext.get(ExtensionType::SUPPORTED_VERSIONS)
            != Some(Extension::SelectedVersion(ProtocolVersion::DTLS1_3))
        {
            return Err(illegal("ServerHello version"));
        }
        if !self.config.suites.contains(&sh.cipher_suite) {
            return Err(illegal("ServerHello suite"));
        }
        if let Some((suite, group)) = self.after_hrr {
            // RFC 8446 §4.1.4: same suite as the HelloRetryRequest
            if suite != sh.cipher_suite {
                return Err(illegal("suite changed after HelloRetryRequest"));
            }
            let _ = group;
        }
        let Some(Extension::KeyShareServer(share)) = ext.get(ExtensionType::KEY_SHARE) else {
            return Err((
                "ServerHello without key_share".into(),
                AlertDescription::MISSING_EXTENSION,
            ));
        };
        let idx = self
            .pending
            .iter()
            .position(|p| p.group() == share.group)
            .ok_or_else(|| illegal("ServerHello group we did not send"))?;
        let pending = self.pending.remove(idx);
        let shared = pending
            .finish(share.key_exchange)
            .map_err(|_| illegal("server key share"))?;
        self.negotiated_group = Some(share.group);
        self.negotiated_suite = Some(sh.cipher_suite);
        self.server_random = Some(sh.random);
        let suite = self.provider.tls13_suite(sh.cipher_suite).unwrap();
        let mut t = match self.transcript.take() {
            Some(t) => t,
            None => {
                let mut t = Transcript::new(suite);
                t.add(HandshakeType::CLIENT_HELLO, self.ch1.as_ref().unwrap())
                    .unwrap();
                t
            }
        };
        t.add(HandshakeType::SERVER_HELLO, body).unwrap();
        let (schedule, secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)
            .unwrap()
            .into_handshake(&shared, &t.current())
            .unwrap();
        let (mut client_hs, server_hs) = secrets.into_write_read(Side::Client);
        // a record layer of the negotiated suite, which goes on with the
        // datagram's next record (the cursor is independent of the layer)
        let mut record = RecordLayer13::new(suite, RecordConfig::default()).unwrap();
        record.advance_write_seq(0, self.plain_seq).unwrap();
        record
            .install_write(client_hs.write_keys().unwrap())
            .unwrap();
        record.install_read(server_hs.read_keys().unwrap()).unwrap();
        self.record = record;
        self.suite = Some(suite);
        self.transcript = Some(t);
        self.schedule = Some(schedule);
        self.server_hs = Some(server_hs);
        self.client_hs = Some(client_hs);
        // the ServerHello acknowledges our ClientHello flight; the rest of
        // the server's messages are protected
        self.flight.acknowledge_all();
        self.timer.disarm(now);
        self.reassembler.refuse_unprotected();
        self.state = ClientState::WaitEncryptedExtensions;
        Ok(())
    }

    fn on_encrypted_extensions(
        &mut self,
        ee: &EncryptedExtensions<'_>,
        body: &[u8],
    ) -> Result<(), (String, AlertDescription)> {
        for e in ee.extensions.iter() {
            match e {
                Extension::Alpn(list) => {
                    let names: Vec<_> = list.iter().collect();
                    if names.len() != 1
                        || !self.config.alpn.iter().any(|p| p.as_slice() == names[0].0)
                    {
                        return Err(("ALPN answer".into(), AlertDescription::ILLEGAL_PARAMETER));
                    }
                    self.alpn = Some(names[0].0.to_vec());
                }
                Extension::ServerNameAck => self.server_name_acked = true,
                Extension::RecordSizeLimit(l) => {
                    self.peer_record_size_limit = Some(l);
                    self.record.set_peer_record_size_limit(l).map_err(|_| {
                        (
                            "record_size_limit".to_string(),
                            AlertDescription::ILLEGAL_PARAMETER,
                        )
                    })?;
                }
                Extension::Unknown { .. } => {}
                _ => {
                    return Err((
                        "unexpected extension in EE".into(),
                        AlertDescription::UNSUPPORTED_EXTENSION,
                    ));
                }
            }
        }
        if !self.config.alpn.is_empty() && self.alpn.is_none() {
            // fine: the server need not negotiate ALPN
        }
        self.add(HandshakeType::ENCRYPTED_EXTENSIONS, body);
        self.state = ClientState::WaitCertificate;
        Ok(())
    }

    fn on_server_finished(
        &mut self,
        now: Instant,
        fin: &Finished<'_>,
        body: &[u8],
    ) -> Result<(), (String, AlertDescription)> {
        let hash = self.transcript.as_ref().unwrap().current();
        self.server_hs
            .as_ref()
            .unwrap()
            .verify_finished(&*self.provider, &hash, fin.verify_data)
            .map_err(|_| {
                (
                    "server Finished".to_string(),
                    AlertDescription::DECRYPT_ERROR,
                )
            })?;
        self.add(HandshakeType::FINISHED, body);
        let (app, exporter) = self
            .schedule
            .take()
            .unwrap()
            .into_application(&self.transcript.as_ref().unwrap().current())
            .unwrap();
        let (client_app, server_app) = app.into_write_read(Side::Client);
        self.exporter = Some(exporter);
        let mut messages = Vec::new();
        let mb = self.config.misbehave.clone();
        if let Some((context, schemes, _)) = self.certificate_request.clone()
            && !mb.skip_certificate
        {
            let chain: Vec<Vec<u8>> = match (&self.config.client_cert, mb.empty_certificate) {
                (Some(k), false) => k.chain().iter().map(|c| c.as_ref().to_vec()).collect(),
                _ => Vec::new(),
            };
            let entries: Vec<dtls13::codec::CertificateEntry<'_>> = chain
                .iter()
                .map(|c| dtls13::codec::CertificateEntry {
                    cert_data: c,
                    extensions: Extensions::EMPTY,
                })
                .collect();
            let ctx = mb.certificate_context.clone().unwrap_or(context);
            let cert = dtls13::codec::Certificate {
                certificate_request_context: &ctx,
                certificate_list: List::from_items(&entries),
            }
            .encode_to_vec()
            .unwrap();
            self.add(HandshakeType::CERTIFICATE, &cert);
            messages.push((HandshakeType::CERTIFICATE, cert));
            if let (Some(key), false, false) = (
                &self.config.client_cert,
                chain.is_empty(),
                mb.skip_certificate_verify,
            ) {
                let hash = self.transcript.as_ref().unwrap().current();
                let (scheme, mut sig) = key
                    .sign_certificate_verify(CertSide::Client, hash.as_bytes())
                    .unwrap();
                assert!(schemes.contains(&scheme) || mb.certificate_verify_scheme.is_some());
                if mb.bad_certificate_verify {
                    let n = sig.len() / 2;
                    sig[n] ^= 0x01;
                }
                let cv = dtls13::codec::CertificateVerify {
                    algorithm: mb.certificate_verify_scheme.unwrap_or(scheme),
                    signature: &sig,
                }
                .encode_to_vec()
                .unwrap();
                self.add(HandshakeType::CERTIFICATE_VERIFY, &cv);
                messages.push((HandshakeType::CERTIFICATE_VERIFY, cv));
            }
        }
        // our Finished
        let mut verify = self
            .client_hs
            .as_ref()
            .unwrap()
            .finished_verify_data(&self.transcript.as_ref().unwrap().current())
            .unwrap()
            .as_bytes()
            .to_vec();
        if self.config.misbehave.bad_finished {
            verify[0] ^= 0x80;
        }
        let finished = Finished {
            verify_data: &verify,
        }
        .encode_to_vec()
        .unwrap();
        self.add(HandshakeType::FINISHED, &finished);
        messages.push((HandshakeType::FINISHED, finished));
        self.new_flight_of(now, EPOCH_HANDSHAKE, messages);
        // the server's flight is acknowledged by ours; our pending ACK of it
        // is moot
        self.acks.clear();
        self.ack_now = false;
        // the server's epoch-2 records are in use, so its epoch 3 can wait
        self.record
            .install_read(server_app.read_keys().unwrap())
            .unwrap();
        self.client_app = Some(client_app);
        self.server_app = Some(server_app);
        self.read_epoch = EPOCH_APPLICATION;
        self.write_epoch = EPOCH_HANDSHAKE;
        self.state = ClientState::WaitAck;
        Ok(())
    }

    // ---------------------------------------------------------- KeyUpdate

    /// The server's KeyUpdate: take its next keys; answer update_requested.
    fn on_key_update(&mut self, now: Instant, ku: dtls13::codec::KeyUpdate) {
        self.key_updates_received += 1;
        let next = self.server_app.take().unwrap().into_next().unwrap();
        self.record.install_read(next.read_keys().unwrap()).unwrap();
        self.read_epoch = next.epoch();
        self.server_app = Some(next);
        if ku.request_update == dtls13::codec::KeyUpdateRequest::Requested
            && self.answer_key_updates
            && self.key_update_flight.is_empty()
            && self.state == ClientState::Connected
        {
            self.key_update(now, false);
        }
    }

    /// Starts a KeyUpdate of the client's keys; returns false if one is in
    /// flight or the client is not connected.
    pub fn key_update(&mut self, now: Instant, request: bool) -> bool {
        if self.state != ClientState::Connected || !self.key_update_flight.is_empty() {
            return false;
        }
        let body = dtls13::codec::KeyUpdate {
            request_update: if request {
                dtls13::codec::KeyUpdateRequest::Requested
            } else {
                dtls13::codec::KeyUpdateRequest::NotRequested
            },
        }
        .encode_to_vec()
        .unwrap();
        let seq = self.send_seq.next().unwrap();
        let epoch = self.record.current_write_epoch().unwrap();
        self.key_update_flight
            .push(epoch, HandshakeType::KEY_UPDATE, seq, body.into())
            .unwrap();
        self.key_update_flight.begin_transmission(now);
        self.key_update_needs_arm = true;
        true
    }

    pub fn key_update_pending(&self) -> bool {
        !self.key_update_flight.is_empty()
    }

    fn on_ack(&mut self, now: Instant, rn: RecordNumber, protected: bool, body: &[u8]) {
        // an unprotected ACK only of ClientHello1's records, before any
        // ServerHello (the server's pool asking for the missing fragments,
        // RFC 9147 §7.3)
        let ch1_ack = !protected && rn.epoch == 0 && self.state == ClientState::WaitServerHello;
        if !protected && !ch1_ack {
            return;
        }
        if ch1_ack {
            let Ok(ack) = Ack::decode_exact(body) else {
                return;
            };
            self.acks_received += 1;
            if let Ok(o) = self.flight.on_ack(now, 0, ack.record_numbers.iter())
                && o.newly_acked
                && !o.complete
            {
                self.flight.begin_transmission(now);
            }
            return;
        }
        let Ok(ack) = Ack::decode_exact(body) else {
            self.fail("bad ACK", Some(AlertDescription::DECODE_ERROR));
            return;
        };
        self.acks_received += 1;
        let limit = if rn.epoch >= EPOCH_APPLICATION {
            u64::MAX
        } else {
            rn.epoch
        };
        if !self.key_update_flight.is_empty() {
            match self
                .key_update_flight
                .on_ack(now, limit, ack.record_numbers.iter())
            {
                Ok(o) if o.complete => {
                    self.key_update_flight.clear();
                    self.key_update_timer.disarm(now);
                    let next = self.client_app.take().unwrap().into_next().unwrap();
                    let mut next = next;
                    self.record
                        .install_write(next.write_keys().unwrap())
                        .unwrap();
                    self.write_epoch = next.epoch();
                    self.client_app = Some(next);
                }
                Ok(_) => {}
                Err(e) => {
                    self.fail(format!("ACK: {e}"), e.alert());
                    return;
                }
            }
        }
        match self.flight.on_ack(now, limit, ack.record_numbers.iter()) {
            Ok(outcome) => {
                if outcome.complete {
                    self.timer.disarm(now);
                    if self.state == ClientState::WaitAck {
                        self.finish_handshake();
                    }
                } else if outcome.newly_acked {
                    self.flight.begin_transmission(now);
                }
            }
            Err(e) => self.fail(format!("ACK: {e}"), e.alert()),
        }
    }

    /// The final flight is acknowledged: move to epoch 3 for sending.
    pub fn finish_handshake(&mut self) {
        let mut app = self.client_app.take().unwrap();
        self.record
            .install_write(app.write_keys().unwrap())
            .unwrap();
        self.client_app = Some(app);
        self.record.refuse_unprotected();
        self.write_epoch = EPOCH_APPLICATION;
        self.state = ClientState::Connected;
    }

    // ---------------------------------------------------------- timers

    pub fn poll_timeout(&self) -> Option<Instant> {
        if matches!(self.state, ClientState::Failed { .. } | ClientState::Closed) {
            return None;
        }
        [
            self.timer.deadline(),
            self.acks.deadline(),
            self.key_update_timer.deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if self.key_update_timer.deadline().is_some_and(|d| now >= d) {
            match self.key_update_timer.on_timeout(now) {
                TimerAction::Retransmit => self.key_update_flight.begin_transmission(now),
                TimerAction::GiveUp => self.state = fail_state("KeyUpdate gave up", None, false),
                _ => {}
            }
        }
        if self.timer.deadline().is_some_and(|d| now >= d) {
            match self.timer.on_timeout(now) {
                TimerAction::Retransmit => {
                    if self.state == ClientState::WaitAck
                        && self.config.misbehave.no_final_retransmit
                    {
                        return;
                    }
                    self.flight.begin_transmission(now);
                    self.retransmissions += 1;
                }
                TimerAction::GiveUp => {
                    self.state = fail_state("gave up", None, false);
                }
                _ => {}
            }
        }
    }

    // ---------------------------------------------------------- output

    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        if !self.started {
            self.start(now);
        }
        let limit = out.len().min(self.config.mtu);
        let out = &mut out[..limit];
        let mut pos = 0;
        if let Some(a) = self.alert_to_send.take() {
            pos += self.seal(ContentType::ALERT, &alert_bytes(a), out);
            return (pos > 0).then_some(pos);
        }
        if matches!(self.state, ClientState::Failed { .. } | ClientState::Closed) {
            return None;
        }
        if self.ack_now || self.acks.is_due(now) {
            self.ack_now = false;
            let epoch = self.record.current_write_epoch().unwrap_or(0);
            let mut buf = [0u8; 2 + 16 * 64];
            // after the handshake an ACK may name a higher epoch (the
            // server's KeyUpdates may be ahead), as the server does
            let names = if self.state == ClientState::Connected {
                u64::MAX
            } else {
                epoch
            };
            let n = self.acks.write_ack(names, &mut buf).unwrap();
            pos += self.seal(ContentType::ACK, &buf[..n], &mut out[pos..]);
        }
        let opts = SealOptions::default();
        let overhead = self.record.overhead(&opts).max(13);
        loop {
            let room = out.len().saturating_sub(pos);
            if room < overhead + 13 {
                break;
            }
            let max = (room - overhead).min(self.record.max_payload(&opts));
            let Ok(Some(p)) = self.flight.next_record(&mut self.scratch[..max]) else {
                break;
            };
            let payload = self.scratch[..p.len].to_vec();
            let (len, rn) = if p.epoch == 0 {
                let n = plaintext(p.content_type, self.plain_seq, &payload, &mut out[pos..]);
                let rn = RecordNumber {
                    epoch: 0,
                    sequence_number: self.plain_seq,
                };
                self.plain_seq += 1;
                // keep the record layer's counter in step
                let _ = self.record.advance_write_seq(0, self.plain_seq);
                (n, rn)
            } else {
                let s = self
                    .record
                    .seal(p.epoch, p.content_type, &payload, &opts, &mut out[pos..])
                    .unwrap();
                (
                    s.len,
                    RecordNumber {
                        epoch: s.epoch,
                        sequence_number: s.seq,
                    },
                )
            };
            pos += len;
            self.flight.record_sent(rn);
        }
        if pos > 0 && self.flight_needs_arm && !self.flight.has_pending() {
            self.timer.arm(now);
            self.flight_needs_arm = false;
        }
        let before = pos;
        loop {
            let room = out.len().saturating_sub(pos);
            if room < overhead + 13 || self.key_update_flight.is_empty() {
                break;
            }
            let max = (room - overhead).min(self.record.max_payload(&opts));
            let Ok(Some(p)) = self.key_update_flight.next_record(&mut self.scratch[..max]) else {
                break;
            };
            let payload = self.scratch[..p.len].to_vec();
            let s = self
                .record
                .seal(p.epoch, p.content_type, &payload, &opts, &mut out[pos..])
                .unwrap();
            pos += s.len;
            self.key_update_flight.record_sent(RecordNumber {
                epoch: s.epoch,
                sequence_number: s.seq,
            });
        }
        if pos > before && self.key_update_needs_arm && !self.key_update_flight.has_pending() {
            self.key_update_timer.arm(now);
            self.key_update_needs_arm = false;
        }
        (pos > 0).then_some(pos)
    }

    /// Seals one record in the highest write epoch (plaintext before keys).
    fn seal(&mut self, ct: ContentType, payload: &[u8], out: &mut [u8]) -> usize {
        match self.record.current_write_epoch() {
            Some(e) => self
                .record
                .seal(e, ct, payload, &SealOptions::default(), out)
                .map(|s| s.len)
                .unwrap_or(0),
            None => {
                let n = plaintext(ct, self.plain_seq, payload, out);
                self.plain_seq += 1;
                let _ = self.record.advance_write_seq(0, self.plain_seq);
                n
            }
        }
    }

    // ---------------------------------------------------------- app

    /// Seals application data in epoch 3 (only once connected).
    pub fn send(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        if !self.is_connected() {
            return None;
        }
        // before the final flight is acknowledged, epoch 3 is not installed
        // for writing yet
        let epoch = self.record.current_write_epoch()?;
        if epoch < EPOCH_APPLICATION {
            return None;
        }
        self.record
            .seal(
                epoch,
                ContentType::APPLICATION_DATA,
                data,
                &SealOptions::default(),
                out,
            )
            .ok()
            .map(|s| s.len)
    }

    /// Seals arbitrary content in the highest write epoch (for forged or
    /// misplaced records in tests).
    pub fn seal_raw(&mut self, ct: ContentType, payload: &[u8], out: &mut [u8]) -> usize {
        self.seal(ct, payload, out)
    }

    /// Seals a handshake message as one record in the given epoch, with the
    /// next message_seq.
    pub fn seal_handshake(
        &mut self,
        epoch: u64,
        t: HandshakeType,
        body: &[u8],
        out: &mut [u8],
    ) -> usize {
        let seq = self.send_seq.next().unwrap();
        let frag = HandshakeFragment::unfragmented(t, seq, body)
            .encode_to_vec()
            .unwrap();
        self.record
            .seal(
                epoch,
                ContentType::HANDSHAKE,
                &frag,
                &SealOptions::default(),
                out,
            )
            .unwrap()
            .len
    }

    /// Seals fragments as one record in `epoch` (they may be any bytes).
    pub fn seal_fragments(
        &mut self,
        epoch: u64,
        frags: &[HandshakeFragment<'_>],
        out: &mut [u8],
    ) -> usize {
        let mut payload = Vec::new();
        for f in frags {
            payload.extend(f.encode_to_vec().unwrap());
        }
        self.record
            .seal(
                epoch,
                ContentType::HANDSHAKE,
                &payload,
                &SealOptions::default(),
                out,
            )
            .unwrap()
            .len
    }

    /// Seals a payload of any content type in `epoch` (0 if the record
    /// layer refuses, for example content type 0).
    pub fn seal_in(
        &mut self,
        epoch: u64,
        ct: ContentType,
        payload: &[u8],
        out: &mut [u8],
    ) -> usize {
        self.record
            .seal(epoch, ct, payload, &SealOptions::default(), out)
            .map(|s| s.len)
            .unwrap_or(0)
    }

    /// The message_seq of the client's Finished (or the next message).
    pub fn next_message_seq(&self) -> u16 {
        self.send_seq.peek().unwrap()
    }

    pub fn close(&mut self) {
        self.alert_to_send = Some(AlertDescription::CLOSE_NOTIFY);
        self.state = ClientState::Closed;
    }
}

fn alert_bytes(a: AlertDescription) -> Vec<u8> {
    let level = if a == AlertDescription::CLOSE_NOTIFY {
        AlertLevel::WARNING
    } else {
        AlertLevel::FATAL
    };
    Alert {
        level,
        description: a,
    }
    .encode_to_vec()
    .unwrap()
}

/// A DTLSPlaintext record.
pub fn plaintext(ct: ContentType, seq: u64, payload: &[u8], out: &mut [u8]) -> usize {
    let mut w = Writer::new(out);
    PlaintextRecord {
        content_type: ct,
        version: ProtocolVersion::DTLS1_2,
        epoch: 0,
        sequence_number: seq,
        fragment: payload,
    }
    .encode(&mut w)
    .unwrap();
    w.written()
}

/// One unprotected record with one unfragmented handshake message.
pub fn plaintext_handshake(
    t: HandshakeType,
    message_seq: u16,
    record_seq: u64,
    body: &[u8],
) -> Vec<u8> {
    let frag = HandshakeFragment::unfragmented(t, message_seq, body)
        .encode_to_vec()
        .unwrap();
    let mut out = vec![0u8; frag.len() + 13];
    let n = plaintext(ContentType::HANDSHAKE, record_seq, &frag, &mut out);
    out.truncate(n);
    out
}
