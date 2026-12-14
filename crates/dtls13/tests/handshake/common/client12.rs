//! A DTLS 1.2 client for the tests, built from the same crates as the
//! server (the real client comes with milestone M13). It follows RFC 6347,
//! RFC 5246, RFC 8422 and RFC 7627 closely enough to drive the server
//! through every path: the HelloVerifyRequest, flights lost and resent,
//! client certificates, application data and close. It checks what a
//! client checks (the ServerKeyExchange signature, the server's Finished,
//! extended_master_secret, the downgrade sentinel), so a server bug shows
//! up as a client failure.
//!
//! Knobs in [`Misbehave12`] make it send what an honest client would not,
//! for the negative tests.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Instant;

use dtls13::codec::{
    Alert, AlertDescription, AlertLevel, CipherSuite, ClientHello, ClientKeyExchange, ContentType,
    Decode, DtlsVersion, Encode, Extension, ExtensionType, Extensions, Finished, HandshakeFragment,
    HandshakeMessage, HandshakeType, List, NamedGroup, ProtocolName, ProtocolVersion, ServerName,
    SignatureScheme,
};
use dtls13::crypto::{CryptoProvider, Tls12Suite};
use dtls13::fragment::{
    Flight, FlightConfig, Message, Protection, Push, Reassembler, ReassemblyLimits,
    RetransmitTimer, SendSequence, TimerAction, TimerConfig,
};
use dtls13::keys::{MasterSecret12, Side, Transcript12};
use dtls13::record::{DatagramCursor, RecordConfig, RecordLayer12};

use super::client::plaintext;

/// What the DTLS 1.2 client offers.
#[derive(Clone, Debug)]
pub struct Client12Config {
    pub suites: Vec<CipherSuite>,
    /// supported_groups (`None`: the extension is left out).
    pub groups: Option<Vec<NamedGroup>>,
    /// The group of the client's ECDHE (must be the server's choice; the
    /// client follows the ServerKeyExchange).
    pub schemes: Vec<SignatureScheme>,
    pub server_name: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub record_size_limit: Option<u16>,
    /// Offer DTLS 1.3 too (supported_versions [1.3, 1.2]): a dual-version
    /// client that a DTLS 1.2-only server answers.
    pub offer_dtls13: bool,
    /// supported_versions with exactly these (overrides `offer_dtls13`).
    pub versions: Option<Vec<ProtocolVersion>>,
    /// The downgrade sentinel the client expects in ServerHello.random
    /// (RFC 8446 §4.1.3): `Some(true)` must be there, `Some(false)` must
    /// not, `None` either.
    pub expect_sentinel: Option<bool>,
    pub extended_master_secret: bool,
    /// Signal secure renegotiation with the empty renegotiation_info
    /// extension (`Some(false)`: with TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    /// instead; `None`: neither).
    pub renegotiation_info: Option<bool>,
    pub ec_point_formats: Option<Vec<u8>>,
    pub mtu: usize,
    pub timer: TimerConfig,
    /// Extensions appended to every ClientHello, raw.
    pub extra_extensions: Vec<(u16, Vec<u8>)>,
    /// The client's certificate and key, sent when asked for.
    pub client_cert: Option<Arc<dtls13::cert::CertifiedKey>>,
    pub misbehave: Misbehave12,
}

/// Ways to break the rules, for negative tests.
#[derive(Clone, Debug, Default)]
pub struct Misbehave12 {
    /// Compression methods instead of `[0]`.
    pub compression: Option<Vec<u8>>,
    /// A non-empty renegotiation_info.
    pub renegotiation_info_data: Option<Vec<u8>>,
    /// TLS_FALLBACK_SCSV in the cipher suites (RFC 7507).
    pub fallback_scsv: bool,
    /// Replace the cookie of ClientHello2 with these bytes.
    pub replace_cookie: Option<Vec<u8>>,
    /// Change ClientHello2's random (the cookie binds it).
    pub change_random_in_ch2: bool,
    /// A ClientKeyExchange point that is not on the curve.
    pub bad_key_exchange: bool,
    /// Flip a bit of the Finished verify_data.
    pub bad_finished: bool,
    /// Flip a bit of the CertificateVerify signature.
    pub bad_certificate_verify: bool,
    /// When asked for a certificate, send none at all (no Certificate).
    pub skip_certificate: bool,
    /// Send an empty Certificate even with a certificate.
    pub empty_certificate: bool,
    /// Send the Certificate but no CertificateVerify.
    pub skip_certificate_verify: bool,
    /// Leave the ChangeCipherSpec out of flight 5.
    pub skip_change_cipher_spec: bool,
    /// Put the ChangeCipherSpec after the Finished in flight 5.
    pub change_cipher_spec_after_finished: bool,
    /// Send the Finished unprotected (epoch 0).
    pub unprotected_finished: bool,
    /// Do not retransmit flight 5.
    pub no_retransmit: bool,
    /// Replace the first occurrence of these bytes in every ClientHello
    /// body (for what the encoder refuses to write).
    pub patch_hello: Option<(Vec<u8>, Vec<u8>)>,
}

impl Client12Config {
    pub fn new() -> Self {
        Self {
            suites: vec![
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
            groups: Some(vec![
                NamedGroup::X25519,
                NamedGroup::SECP256R1,
                NamedGroup::SECP384R1,
            ]),
            schemes: vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::ED25519,
            ],
            server_name: Some("server.test".to_owned()),
            alpn: Vec::new(),
            record_size_limit: None,
            offer_dtls13: false,
            versions: None,
            expect_sentinel: None,
            extended_master_secret: true,
            renegotiation_info: Some(true),
            ec_point_formats: Some(vec![0]),
            mtu: 1200,
            timer: TimerConfig::default(),
            extra_extensions: Vec::new(),
            client_cert: None,
            misbehave: Misbehave12::default(),
        }
    }
}

impl Default for Client12Config {
    fn default() -> Self {
        Self::new()
    }
}

/// Where the client is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Client12State {
    /// ClientHello sent; a HelloVerifyRequest or the server's flight next.
    WaitServerHello,
    /// Taking flight 4 (ServerHello ... ServerHelloDone).
    WaitServerHelloDone,
    /// Flight 5 sent; the server's ChangeCipherSpec next.
    WaitChangeCipherSpec,
    /// The server's Finished next.
    WaitFinished,
    Connected,
    Closed,
    Failed {
        reason: String,
        alert: Option<AlertDescription>,
        received: bool,
    },
}

/// What the client saw of a CertificateRequest: the certificate types, the
/// signature schemes and the CA names.
pub type CertificateRequest12Seen = (Vec<u8>, Vec<SignatureScheme>, Vec<Vec<u8>>);

/// The DTLS 1.2 test client.
pub struct TestClient12 {
    pub config: Client12Config,
    provider: Arc<dyn CryptoProvider>,
    pub state: Client12State,
    record: RecordLayer12,
    plain_seq: u64,
    reassembler: Reassembler,
    flight: Flight,
    flight_needs_arm: bool,
    timer: RetransmitTimer,
    send_seq: SendSequence,
    random: [u8; 32],
    /// The last ClientHello sent: (message_seq, body).
    hello: Option<(u16, Vec<u8>)>,
    pub cookie: Option<Vec<u8>>,
    pub hello_verify_requests: u32,
    suite: Option<&'static Tls12Suite>,
    /// Every handshake message of the transcript: sender, type, seq, body.
    log: Vec<(Side, HandshakeType, u16, Vec<u8>)>,
    transcript: Option<Transcript12>,
    master: Option<MasterSecret12>,
    server_cert: Option<Vec<u8>>,
    server_kx: Option<(NamedGroup, Vec<u8>)>,
    pub server_random: Option<[u8; 32]>,
    pub server_extensions: Vec<ExtensionType>,
    pub negotiated_suite: Option<CipherSuite>,
    pub negotiated_group: Option<NamedGroup>,
    pub server_scheme: Option<SignatureScheme>,
    pub alpn: Option<Vec<u8>>,
    pub certificate_request: Option<CertificateRequest12Seen>,
    pub server_session_id: Option<Vec<u8>>,
    /// The server's ChangeCipherSpec was taken.
    ccs_received: bool,
    pub received: Vec<Vec<u8>>,
    pub alerts_received: Vec<Alert>,
    pub alert_to_send: Option<AlertDescription>,
    pub retransmissions: u32,
    pub record_errors: Vec<String>,
    started: bool,
    scratch: Vec<u8>,
}

fn failed(
    reason: impl Into<String>,
    alert: Option<AlertDescription>,
    received: bool,
) -> Client12State {
    Client12State::Failed {
        reason: reason.into(),
        alert,
        received,
    }
}

impl TestClient12 {
    pub fn new(provider: Arc<dyn CryptoProvider>, config: Client12Config) -> Self {
        let mut random = [0u8; 32];
        provider.fill_random(&mut random).unwrap();
        let first = provider
            .tls12_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
            .unwrap();
        let timer = config.timer;
        Self {
            record: RecordLayer12::new(first, RecordConfig::default()).unwrap(),
            plain_seq: 0,
            reassembler: Reassembler::new(ReassemblyLimits::default()).unwrap(),
            flight: Flight::new(FlightConfig::dtls12()).unwrap(),
            flight_needs_arm: false,
            timer: RetransmitTimer::new(timer).unwrap(),
            send_seq: SendSequence::new(),
            random,
            hello: None,
            cookie: None,
            hello_verify_requests: 0,
            suite: None,
            log: Vec::new(),
            transcript: None,
            master: None,
            server_cert: None,
            server_kx: None,
            server_random: None,
            server_extensions: Vec::new(),
            negotiated_suite: None,
            negotiated_group: None,
            server_scheme: None,
            alpn: None,
            certificate_request: None,
            server_session_id: None,
            ccs_received: false,
            received: Vec::new(),
            alerts_received: Vec::new(),
            alert_to_send: None,
            retransmissions: 0,
            record_errors: Vec::new(),
            started: false,
            scratch: vec![0; 70_000],
            state: Client12State::WaitServerHello,
            provider,
            config,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.state == Client12State::Connected
    }

    pub fn is_done(&self) -> bool {
        self.is_connected()
    }

    pub fn is_failed(&self) -> bool {
        matches!(self.state, Client12State::Failed { .. })
    }

    pub fn failure(&self) -> Option<(&str, Option<AlertDescription>, bool)> {
        match &self.state {
            Client12State::Failed {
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

    fn is_over(&self) -> bool {
        matches!(
            self.state,
            Client12State::Failed { .. } | Client12State::Closed
        )
    }

    fn fail(&mut self, reason: impl Into<String>, alert: Option<AlertDescription>) {
        if self.is_over() {
            return;
        }
        self.alert_to_send = alert;
        self.state = failed(reason, alert, false);
    }

    /// Exports keying material (RFC 5705) once connected.
    pub fn export(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> bool {
        match (&self.master, self.server_random) {
            (Some(m), Some(sr)) => m.export(label, &self.random, &sr, context, out).is_ok(),
            _ => false,
        }
    }

    // ---------------------------------------------------------- hello

    fn client_hello(&self, cookie: &[u8], second: bool) -> Vec<u8> {
        let cfg = &self.config;
        let host = cfg.server_name.as_deref().map(|n| ServerName {
            name_type: ServerName::HOST_NAME,
            name: n.as_bytes(),
        });
        let host_list = host.map(|h| [h]);
        let alpn: Vec<ProtocolName<'_>> = cfg.alpn.iter().map(|p| ProtocolName(p)).collect();
        let versions = [ProtocolVersion::DTLS1_3, ProtocolVersion::DTLS1_2];
        let mut suites = cfg.suites.clone();
        if cfg.renegotiation_info == Some(false) {
            suites.push(CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
        }
        if cfg.misbehave.fallback_scsv {
            suites.push(CipherSuite::TLS_FALLBACK_SCSV);
        }
        let mut ext: Vec<Extension<'_>> = Vec::new();
        if let Some(list) = &host_list {
            ext.push(Extension::ServerName(List::from_items(list)));
        }
        if let Some(v) = &cfg.versions {
            ext.push(Extension::SupportedVersions(List::from_items(v)));
        } else if cfg.offer_dtls13 {
            ext.push(Extension::SupportedVersions(List::from_items(&versions)));
        }
        if let Some(groups) = &cfg.groups {
            ext.push(Extension::SupportedGroups(List::from_items(groups)));
        }
        if let Some(f) = &cfg.ec_point_formats {
            ext.push(Extension::EcPointFormats(f));
        }
        ext.push(Extension::SignatureAlgorithms(List::from_items(
            &cfg.schemes,
        )));
        if !alpn.is_empty() {
            ext.push(Extension::Alpn(List::from_items(&alpn)));
        }
        if cfg.extended_master_secret {
            ext.push(Extension::ExtendedMasterSecret);
        }
        if let Some(data) = &cfg.misbehave.renegotiation_info_data {
            ext.push(Extension::RenegotiationInfo(data));
        } else if cfg.renegotiation_info == Some(true) {
            ext.push(Extension::RenegotiationInfo(&[]));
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
        let mut random = self.random;
        if second && cfg.misbehave.change_random_in_ch2 {
            random[0] ^= 1;
        }
        let body = ClientHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random,
            legacy_session_id: &[],
            cookie,
            cipher_suites: List::from_items(&suites),
            compression_methods: cfg.misbehave.compression.as_deref().unwrap_or(&[0]),
            extensions: Some(Extensions::new(&ext)),
        }
        .encode_to_vec()
        .unwrap();
        match &cfg.misbehave.patch_hello {
            Some((from, to)) => {
                let mut body = body;
                let at = body
                    .windows(from.len())
                    .position(|w| w == &from[..])
                    .expect("bytes to patch");
                body.splice(at..at + from.len(), to.iter().copied());
                body
            }
            None => body,
        }
    }

    fn send_hello(&mut self, now: Instant, cookie: &[u8], second: bool) {
        let body = self.client_hello(cookie, second);
        let seq = self.send_seq.next().unwrap();
        self.hello = Some((seq, body.clone()));
        self.flight.clear();
        self.flight
            .push(0, HandshakeType::CLIENT_HELLO, seq, body.into())
            .unwrap();
        self.flight.begin_transmission(now);
        self.flight_needs_arm = true;
    }

    fn start(&mut self, now: Instant) {
        self.started = true;
        self.send_hello(now, &[], false);
    }

    // ---------------------------------------------------------- input

    pub fn handle_datagram(&mut self, now: Instant, datagram: &mut [u8]) {
        if self.is_over() {
            return;
        }
        let mut cursor = DatagramCursor::new();
        while let Some(r) = self.record.open_next(datagram, &mut cursor) {
            let opened = match r {
                Ok(o) => o,
                Err(e) => {
                    self.record_errors.push(format!("{e}"));
                    continue;
                }
            };
            let protected = opened.is_protected();
            let body = datagram[opened.plaintext.clone()].to_vec();
            match opened.content_type {
                ContentType::HANDSHAKE => self.on_handshake(now, protected, &body),
                ContentType::CHANGE_CIPHER_SPEC => {
                    if !protected && self.state == Client12State::WaitChangeCipherSpec {
                        self.ccs_received = true;
                        self.state = Client12State::WaitFinished;
                        self.reassembler.refuse_unprotected();
                        self.take_messages(now);
                    }
                }
                ContentType::ALERT => {
                    let Ok(a) = Alert::decode_exact(&body) else {
                        continue;
                    };
                    self.alerts_received.push(a);
                    if a.description == AlertDescription::CLOSE_NOTIFY {
                        self.state = Client12State::Closed;
                    } else if a.level == AlertLevel::FATAL {
                        self.state = failed(
                            format!("received {:?}", a.description),
                            Some(a.description),
                            true,
                        );
                    }
                }
                ContentType::APPLICATION_DATA if protected && self.is_connected() => {
                    self.received.push(body);
                }
                _ => {}
            }
            if self.is_over() {
                return;
            }
        }
    }

    fn on_handshake(&mut self, now: Instant, protected: bool, body: &[u8]) {
        let protection = if protected {
            Protection::Protected
        } else {
            Protection::Unprotected
        };
        for f in dtls13::codec::handshake_fragments(body) {
            let Ok(f) = f else { return };
            // a HelloVerifyRequest is not part of the sequence the server
            // continues (RFC 6347 §4.2.2: it is message 0, the ServerHello
            // then message 1 as well)
            if f.msg_type == HandshakeType::HELLO_VERIFY_REQUEST {
                if self.state == Client12State::WaitServerHello && f.is_complete() {
                    self.on_hello_verify_request(now, f.fragment);
                }
                continue;
            }
            if let Ok(Push::Old { .. }) = self.reassembler.push(&f, protection) {
                // the server resent flight 4 or 6: ours may be lost
                if matches!(
                    self.state,
                    Client12State::WaitChangeCipherSpec | Client12State::WaitFinished
                ) && self.timer.on_peer_retransmit(now)
                {
                    self.flight.begin_transmission(now);
                    self.retransmissions += 1;
                }
            }
        }
        self.take_messages(now);
    }

    fn on_hello_verify_request(&mut self, now: Instant, body: &[u8]) {
        let Ok(HandshakeMessage::HelloVerifyRequest(hvr)) = HandshakeMessage::decode(
            DtlsVersion::Dtls12,
            HandshakeType::HELLO_VERIFY_REQUEST,
            body,
            dtls13::codec::Limits::DEFAULT,
        ) else {
            return self.fail(
                "bad HelloVerifyRequest",
                Some(AlertDescription::DECODE_ERROR),
            );
        };
        // a duplicate of the HelloVerifyRequest already answered: the
        // retransmission timer resends ClientHello2 if needed
        if self.cookie.as_deref() == Some(hvr.cookie) {
            return;
        }
        self.hello_verify_requests += 1;
        let cookie = self
            .config
            .misbehave
            .replace_cookie
            .clone()
            .unwrap_or_else(|| hvr.cookie.to_vec());
        self.cookie = Some(hvr.cookie.to_vec());
        self.send_hello(now, &cookie, true);
        // the server continues at message 1 (RFC 6347 §4.2.2)
        self.reassembler = Reassembler::starting_at(ReassemblyLimits::default(), 1).unwrap();
    }

    fn take_messages(&mut self, now: Instant) {
        loop {
            if self.is_over() {
                return;
            }
            if self.state == Client12State::WaitChangeCipherSpec {
                return;
            }
            let Some(m) = self.reassembler.pop() else {
                return;
            };
            self.on_message(now, m);
        }
    }

    fn on_message(&mut self, now: Instant, m: Message) {
        let decoded = match HandshakeMessage::decode(
            DtlsVersion::Dtls12,
            m.msg_type,
            &m.body,
            dtls13::codec::Limits::DEFAULT,
        ) {
            Ok(d) => d,
            Err(e) => return self.fail(format!("{e}"), e.alert()),
        };
        match (&self.state, decoded) {
            (Client12State::WaitServerHello, HandshakeMessage::ServerHello(sh)) => {
                self.on_server_hello(now, &m, sh)
            }
            (Client12State::WaitServerHelloDone, HandshakeMessage::Certificate12(c)) => {
                self.server_cert = c.certificate_list.iter().next().map(|c| c.0.to_vec());
                self.log_message(Side::Server, &m);
            }
            (Client12State::WaitServerHelloDone, HandshakeMessage::ServerKeyExchange(ske)) => {
                self.on_server_key_exchange(&m, ske)
            }
            (Client12State::WaitServerHelloDone, HandshakeMessage::CertificateRequest12(cr)) => {
                self.certificate_request = Some((
                    cr.certificate_types.to_vec(),
                    cr.supported_signature_algorithms.iter().collect(),
                    cr.certificate_authorities
                        .iter()
                        .map(|d| d.0.to_vec())
                        .collect(),
                ));
                self.log_message(Side::Server, &m);
            }
            (Client12State::WaitServerHelloDone, HandshakeMessage::ServerHelloDone) => {
                self.log_message(Side::Server, &m);
                self.send_flight5(now);
            }
            (Client12State::WaitFinished, HandshakeMessage::Finished(fin)) => {
                let master = self.master.as_ref().unwrap();
                let hash = self.transcript.as_ref().unwrap().current();
                if master
                    .verify_finished(&*self.provider, Side::Server, &hash, fin.verify_data)
                    .is_err()
                {
                    return self.fail("bad server Finished", Some(AlertDescription::DECRYPT_ERROR));
                }
                self.timer.disarm(now);
                self.state = Client12State::Connected;
            }
            (s, other) => {
                let reason = format!("unexpected {other:?} in {s:?}");
                self.fail(reason, Some(AlertDescription::UNEXPECTED_MESSAGE));
            }
        }
    }

    fn log_message(&mut self, sender: Side, m: &Message) {
        if let Some(t) = &mut self.transcript {
            t.add(sender, m.msg_type, m.message_seq, &m.body).unwrap();
        }
        self.log
            .push((sender, m.msg_type, m.message_seq, m.body.clone()));
    }

    fn on_server_hello(&mut self, _now: Instant, m: &Message, sh: dtls13::codec::ServerHello<'_>) {
        // ClientHello is resent until the whole flight 4 is here (RFC 6347
        // §4.2.4): the timer stops with flight 5
        if sh.legacy_version != ProtocolVersion::DTLS1_2 {
            return self.fail(
                "ServerHello version",
                Some(AlertDescription::PROTOCOL_VERSION),
            );
        }
        let sentinel = sh.random[24..] == dtls13::codec::DOWNGRADE_SENTINEL_DTLS12;
        if let Some(expected) = self.config.expect_sentinel
            && expected != sentinel
        {
            return self.fail(
                format!("downgrade sentinel {sentinel}, expected {expected}"),
                Some(AlertDescription::ILLEGAL_PARAMETER),
            );
        }
        let Some(suite) = self.provider.tls12_suite(sh.cipher_suite) else {
            return self.fail("unknown suite", Some(AlertDescription::ILLEGAL_PARAMETER));
        };
        if !self.config.suites.contains(&sh.cipher_suite) {
            return self.fail(
                "suite not offered",
                Some(AlertDescription::ILLEGAL_PARAMETER),
            );
        }
        self.server_extensions = sh.extensions().iter().map(|e| e.ext_type()).collect();
        let mut ems = false;
        for e in sh.extensions().iter() {
            match e {
                Extension::ExtendedMasterSecret => ems = true,
                Extension::Alpn(list) => self.alpn = list.iter().next().map(|p| p.0.to_vec()),
                Extension::RenegotiationInfo(d) if !d.is_empty() => {
                    return self.fail(
                        "renegotiation_info not empty",
                        Some(AlertDescription::HANDSHAKE_FAILURE),
                    );
                }
                _ => {}
            }
        }
        // RFC 7627 §5.3: a client that offered the extension aborts if the
        // server does not answer it
        if self.config.extended_master_secret && !ems {
            return self.fail(
                "no extended_master_secret",
                Some(AlertDescription::HANDSHAKE_FAILURE),
            );
        }
        self.server_session_id = Some(sh.legacy_session_id_echo.to_vec());
        self.server_random = Some(sh.random);
        self.negotiated_suite = Some(sh.cipher_suite);
        self.suite = Some(suite);
        // the record layer of the negotiated suite, the epoch-0 numbers
        // carried on
        let mut record = RecordLayer12::new(suite, RecordConfig::default()).unwrap();
        record.advance_write_seq(0, self.plain_seq).unwrap();
        if let Some(l) = self.config.record_size_limit {
            record.set_local_record_size_limit(l.max(64)).unwrap();
        }
        for e in sh.extensions().iter() {
            if let Extension::RecordSizeLimit(l) = e {
                record.set_peer_record_size_limit(l).unwrap();
            }
        }
        self.record = record;
        let mut transcript = Transcript12::new(suite);
        let (seq, body) = self.hello.clone().unwrap();
        transcript
            .add(Side::Client, HandshakeType::CLIENT_HELLO, seq, &body)
            .unwrap();
        self.log
            .push((Side::Client, HandshakeType::CLIENT_HELLO, seq, body));
        self.transcript = Some(transcript);
        self.log_message(Side::Server, m);
        self.state = Client12State::WaitServerHelloDone;
    }

    fn on_server_key_exchange(&mut self, m: &Message, ske: dtls13::codec::ServerKeyExchange<'_>) {
        let params = ske.params.encode_to_vec().unwrap();
        let content = dtls13::cert::dtls12_server_key_exchange_content(
            &self.random,
            &self.server_random.unwrap(),
            &params,
        );
        let Some(cert) = &self.server_cert else {
            return self.fail(
                "no server certificate",
                Some(AlertDescription::UNEXPECTED_MESSAGE),
            );
        };
        if let Err(e) = dtls13::cert::verify_signature(
            self.provider.signature_verifier(),
            DtlsVersion::Dtls12,
            &self.config.schemes,
            cert,
            ske.signed_params.algorithm,
            &content,
            ske.signed_params.signature,
        ) {
            return self.fail(format!("ServerKeyExchange: {e}"), e.alert());
        }
        if let Some(groups) = &self.config.groups
            && !groups.contains(&ske.params.named_curve)
        {
            return self.fail(
                "group not offered",
                Some(AlertDescription::ILLEGAL_PARAMETER),
            );
        }
        self.server_scheme = Some(ske.signed_params.algorithm);
        self.negotiated_group = Some(ske.params.named_curve);
        self.server_kx = Some((ske.params.named_curve, ske.params.public.to_vec()));
        self.log_message(Side::Server, m);
    }

    /// Flight 5 (RFC 6347 §4.2.4).
    fn send_flight5(&mut self, now: Instant) {
        let mis = self.config.misbehave.clone();
        let (group, server_public) = self.server_kx.clone().unwrap();
        let kx = self.provider.kx_group(group).unwrap().start().unwrap();
        let mut public = kx.share().to_vec();
        let shared = kx.finish(&server_public);
        let Ok(shared) = shared else {
            return self.fail("ECDHE", Some(AlertDescription::ILLEGAL_PARAMETER));
        };
        if mis.bad_key_exchange {
            let n = public.len();
            if n == 32 {
                // a small-order X25519 point: the all-zero result
                public = vec![0; 32];
            } else {
                public[n / 2] ^= 1;
            }
        }
        let mut messages: Vec<(HandshakeType, Vec<u8>)> = Vec::new();
        let asked = self.certificate_request.is_some();
        let cert_key = self.config.client_cert.clone();
        let mut sent_chain = false;
        if asked && !mis.skip_certificate {
            let body = match (&cert_key, mis.empty_certificate) {
                (Some(k), false) => {
                    sent_chain = true;
                    k.certificate_body(DtlsVersion::Dtls12).to_vec()
                }
                _ => dtls13::codec::Certificate12 {
                    certificate_list: List::from_items(&[]),
                }
                .encode_to_vec()
                .unwrap(),
            };
            messages.push((HandshakeType::CERTIFICATE, body));
        }
        messages.push((
            HandshakeType::CLIENT_KEY_EXCHANGE,
            ClientKeyExchange { public: &public }
                .encode_to_vec()
                .unwrap(),
        ));
        // the transcript and the log through the ClientKeyExchange
        let mut seqs = Vec::new();
        for (t, body) in &messages {
            let seq = self.send_seq.next().unwrap();
            seqs.push(seq);
            self.transcript
                .as_mut()
                .unwrap()
                .add(Side::Client, *t, seq, body)
                .unwrap();
            self.log.push((Side::Client, *t, seq, body.clone()));
        }
        let session_hash = self.transcript.as_ref().unwrap().current();
        let suite = self.suite.unwrap();
        let mut master = MasterSecret12::extended(suite, &shared, &session_hash).unwrap();
        let keys = master
            .key_block(Side::Client, &self.random, &self.server_random.unwrap())
            .unwrap();
        self.record.install_keys(keys).unwrap();
        if sent_chain && !mis.skip_certificate_verify {
            let k = cert_key.unwrap();
            let mut content = Vec::new();
            for (_, t, seq, body) in &self.log {
                let [_, a, b, c] = (body.len() as u32).to_be_bytes();
                let [s0, s1] = seq.to_be_bytes();
                content.extend_from_slice(&[t.0, a, b, c, s0, s1, 0, 0, 0, a, b, c]);
                content.extend_from_slice(body);
            }
            let mut sig = k.sign(&content).unwrap();
            if mis.bad_certificate_verify {
                let n = sig.len();
                sig[n - 1] ^= 1;
            }
            let body = dtls13::codec::CertificateVerify {
                algorithm: k.scheme(),
                signature: &sig,
            }
            .encode_to_vec()
            .unwrap();
            let seq = self.send_seq.next().unwrap();
            self.transcript
                .as_mut()
                .unwrap()
                .add(Side::Client, HandshakeType::CERTIFICATE_VERIFY, seq, &body)
                .unwrap();
            self.log.push((
                Side::Client,
                HandshakeType::CERTIFICATE_VERIFY,
                seq,
                body.clone(),
            ));
            messages.push((HandshakeType::CERTIFICATE_VERIFY, body));
            seqs.push(seq);
        }
        let hash = self.transcript.as_ref().unwrap().current();
        let mut verify = master
            .finished_verify_data(Side::Client, &hash)
            .unwrap()
            .as_bytes()
            .to_vec();
        if mis.bad_finished {
            verify[0] ^= 1;
        }
        let fin = Finished {
            verify_data: &verify,
        }
        .encode_to_vec()
        .unwrap();
        let fin_seq = self.send_seq.next().unwrap();
        self.transcript
            .as_mut()
            .unwrap()
            .add(Side::Client, HandshakeType::FINISHED, fin_seq, &fin)
            .unwrap();
        self.master = Some(master);
        // the flight
        self.flight.clear();
        for ((t, body), seq) in messages.into_iter().zip(seqs) {
            self.flight.push(0, t, seq, body.into()).unwrap();
        }
        let fin_epoch = if mis.unprotected_finished { 0 } else { 1 };
        if !mis.skip_change_cipher_spec && !mis.change_cipher_spec_after_finished {
            self.flight.push_change_cipher_spec(0).unwrap();
        }
        self.flight
            .push(fin_epoch, HandshakeType::FINISHED, fin_seq, fin.into())
            .unwrap();
        if mis.change_cipher_spec_after_finished {
            self.flight.push_change_cipher_spec(0).unwrap();
        }
        self.flight.begin_transmission(now);
        self.flight_needs_arm = true;
        self.state = Client12State::WaitChangeCipherSpec;
    }

    // ---------------------------------------------------------- timers

    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.is_over() {
            return None;
        }
        self.timer.deadline()
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if self.timer.deadline().is_some_and(|d| now >= d) {
            match self.timer.on_timeout(now) {
                TimerAction::Retransmit => {
                    if self.config.misbehave.no_retransmit
                        && self.state != Client12State::WaitServerHello
                    {
                        return;
                    }
                    self.flight.begin_transmission(now);
                    self.retransmissions += 1;
                }
                TimerAction::GiveUp => self.state = failed("gave up", None, false),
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
            pos += self.seal_alert(a, out);
            return (pos > 0).then_some(pos);
        }
        if self.is_over() {
            return None;
        }
        let overhead = self.record.overhead().max(13);
        loop {
            let room = out.len().saturating_sub(pos);
            if room < overhead + 13 {
                break;
            }
            let max = (room - overhead).min(self.record.max_payload());
            let Ok(Some(p)) = self.flight.next_record(&mut self.scratch[..max]) else {
                break;
            };
            let payload = self.scratch[..p.len].to_vec();
            let n = if p.epoch == 0 {
                let s = self
                    .record
                    .seal_plaintext(p.content_type, &payload, &mut out[pos..])
                    .unwrap();
                self.plain_seq = s.seq + 1;
                s.len
            } else {
                self.record
                    .seal(p.content_type, &payload, &mut out[pos..])
                    .unwrap()
                    .len
            };
            pos += n;
        }
        if pos > 0 && self.flight_needs_arm && !self.flight.has_pending() {
            self.timer.arm(now);
            self.flight_needs_arm = false;
        }
        (pos > 0).then_some(pos)
    }

    fn seal_alert(&mut self, a: AlertDescription, out: &mut [u8]) -> usize {
        let level = if a == AlertDescription::CLOSE_NOTIFY {
            AlertLevel::WARNING
        } else {
            AlertLevel::FATAL
        };
        let body = Alert {
            level,
            description: a,
        }
        .encode_to_vec()
        .unwrap();
        if self.record.has_keys() && self.is_connected_or_closing() {
            self.record
                .seal(ContentType::ALERT, &body, out)
                .map(|s| s.len)
                .unwrap_or(0)
        } else {
            let s = self.record.seal_plaintext(ContentType::ALERT, &body, out);
            match s {
                Ok(s) => {
                    self.plain_seq = s.seq + 1;
                    s.len
                }
                Err(_) => 0,
            }
        }
    }

    fn is_connected_or_closing(&self) -> bool {
        self.ccs_received
    }

    // ---------------------------------------------------------- app

    /// Seals application data in epoch 1 (only once connected).
    pub fn send(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        if !self.is_connected() {
            return None;
        }
        self.record
            .seal(ContentType::APPLICATION_DATA, data, out)
            .ok()
            .map(|s| s.len)
    }

    /// Seals any content in epoch 1 (keys must be installed).
    pub fn seal_protected(&mut self, ct: ContentType, payload: &[u8], out: &mut [u8]) -> usize {
        self.record
            .seal(ct, payload, out)
            .map(|s| s.len)
            .unwrap_or(0)
    }

    /// Seals a handshake message as one protected record with
    /// `message_seq`.
    pub fn seal_handshake(
        &mut self,
        t: HandshakeType,
        seq: u16,
        body: &[u8],
        out: &mut [u8],
    ) -> usize {
        let frag = HandshakeFragment::unfragmented(t, seq, body)
            .encode_to_vec()
            .unwrap();
        self.seal_protected(ContentType::HANDSHAKE, &frag, out)
    }

    /// The message_seq the client would use next.
    pub fn next_message_seq(&self) -> u16 {
        self.send_seq.peek().unwrap()
    }

    pub fn has_keys(&self) -> bool {
        self.record.has_keys()
    }

    pub fn close(&mut self) {
        self.alert_to_send = Some(AlertDescription::CLOSE_NOTIFY);
        self.state = Client12State::Closed;
    }
}

/// An unprotected record carrying `payload` (for forgeries).
pub fn forged_plaintext(ct: ContentType, seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; payload.len() + 13];
    let n = plaintext(ct, seq, payload, &mut out);
    out.truncate(n);
    out
}
