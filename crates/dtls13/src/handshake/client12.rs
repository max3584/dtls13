//! The DTLS 1.2 client connection (RFC 6347, RFC 5246, RFC 8422, RFC
//! 7627): what follows the server's flight 4 once the hello phase of
//! `client.rs` took it whole (the HelloVerifyRequest, the ServerHello,
//! Certificate, ServerKeyExchange, CertificateRequest and ServerHelloDone,
//! all unprotected, checked together: the chain for the connection's name
//! and the ServerKeyExchange signature over both randoms). Here: flight 5
//! (Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec,
//! Finished), the server's Finished, then application data and close.

use core::fmt;
use core::ops::Range;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use crate::cert::CertifiedKey;
use crate::cert::pki_types::{CertificateDer, ServerName};
use crate::codec::{
    Alert, AlertDescription, AlertLevel, Asn1Cert, Certificate12, CertificateVerify,
    ClientKeyExchange, ContentType, Decode, DtlsVersion, Encode, Finished, HandshakeType, List,
    NamedGroup, SignatureScheme,
};
use crate::crypto::{KxPending, Tls12Suite};
use crate::fragment::{
    Flight, FlightConfig, Message, Protection, Push, Reassembler, RetransmitTimer, TimerAction,
};
use crate::keys::{MasterSecret12, Side, Transcript12};
use crate::record::{DatagramCursor, Disposition as RecordDisposition, RecordLayer12};

use crate::handshake::client_config::ClientConfig;
use crate::handshake::error::Error;
use crate::handshake::server::{
    Event, Incoming, KEY_UPDATE_RESERVE, MAX_INCOMING_RECORDS, Negotiated, Stats, chain_bytes,
    encode, key_error, record_error,
};
use crate::handshake::wire;

/// The certificate type a DTLS 1.2 CertificateRequest must list for an
/// ECDSA or Ed25519 client key: `ecdsa_sign(64)` (RFC 8422 §5.5).
pub(crate) const ECDSA_SIGN: u8 = 64;

/// What the hello phase hands over once it took the server's flight 4.
pub(crate) struct Handoff12 {
    pub config: Arc<ClientConfig>,
    pub server_name: ServerName<'static>,
    pub deadline: Option<Instant>,
    pub client_random: [u8; 32],
    pub server_random: [u8; 32],
    pub suite: &'static Tls12Suite,
    /// The ServerKeyExchange's group and point.
    pub group: NamedGroup,
    pub server_point: Vec<u8>,
    /// The server's signature scheme (ServerKeyExchange).
    pub scheme: SignatureScheme,
    /// The transcript so far (RFC 6347 §4.2.6: from the ClientHello the
    /// ServerHello answers): (sender, type, message_seq, body).
    pub messages: Vec<(Side, HandshakeType, u16, Vec<u8>)>,
    /// The CertificateRequest's signature schemes, if the server asked
    /// for a certificate with `ecdsa_sign`.
    pub cert_request: Option<Vec<SignatureScheme>>,
    /// Other ClientHellos the server's ServerHello may answer (the
    /// ClientHello2s of earlier HelloVerifyRequests, newest first): their
    /// bodies, at the message_seq of `messages[0]`.
    pub alternatives: Vec<Vec<u8>>,
    pub server_chain: Vec<CertificateDer<'static>>,
    pub alpn: Option<Vec<u8>>,
    /// The server's record_size_limit (RFC 8449), when it sent one.
    pub peer_record_size_limit: Option<u16>,
    /// The next epoch-0 sequence number to seal.
    pub next_plain_seq: u64,
    /// The server's next message_seq (after its ServerHelloDone).
    pub server_next_seq: u16,
    /// Our next message_seq (after the ClientHello).
    pub client_next_seq: u16,
    pub stats: Stats,
    pub events: VecDeque<Event>,
    pub unprotected_alert: Option<AlertDescription>,
    pub mtu: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Flight 5 is out; the server's Finished is next.
    WaitFinished,
    Established,
    Closed,
    Failed,
}

/// One DTLS 1.2 client connection, behind
/// [`ClientConnection`](crate::handshake::ClientConnection).
pub(crate) struct Client12 {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    state: State,
    record: RecordLayer12,
    /// The server's protected messages (its Finished, then a HelloRequest
    /// at most).
    reassembler: Reassembler,
    flight: Flight,
    timer: RetransmitTimer,
    flight_needs_arm: bool,
    master: MasterSecret12,
    transcript: Option<Transcript12>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    /// The handshake completed (what it agreed on stays known after a
    /// later failure or close).
    completed: bool,
    negotiated: Negotiated,
    alpn: Option<Vec<u8>>,
    server_chain: Vec<CertificateDer<'static>>,
    peer_certificates: Option<Vec<CertificateDer<'static>>>,
    events: VecDeque<Event>,
    alert: Option<AlertDescription>,
    deadline: Option<Instant>,
    last_activity: Instant,
    unprotected_alert: Option<AlertDescription>,
    mtu: usize,
    scratch: Vec<u8>,
    stats: Stats,
    /// The other transcripts, until the server's Finished tells which is
    /// its (see `new`).
    alts: Vec<Alt12>,
    /// Their Finished records go out after the flight's next transmission.
    alts_pending: bool,
    /// Flight 5 but its Finished (Certificate and ClientKeyExchange; no
    /// CertificateVerify with alternatives) and the Finished's
    /// message_seq: the flight is made again with another transcript's
    /// Finished when that transcript is the server's.
    flight5: Vec<(HandshakeType, u16, Vec<u8>)>,
    finished_seq: u16,
}

/// At most this many other transcripts.
const MAX_ALTERNATIVES: usize = 3;

/// Another transcript of the handshake (another ClientHello2): its keys,
/// master secret and transcript, and its Finished (with its handshake
/// header), sealed under its keys at each transmission (a copy the server
/// opened before would be a replay to it, and only a new one makes it
/// send its Finished again).
struct Alt12 {
    record: RecordLayer12,
    master: MasterSecret12,
    transcript: Transcript12,
    finished: Vec<u8>,
}

/// The transcript, keys and sealed Finished of the handshake with
/// ClientHello `ch` in place of `h.messages[0]`.
fn alternative(
    h: &Handoff12,
    config: &ClientConfig,
    ch: &[u8],
    client_msgs: &[(HandshakeType, u16, Vec<u8>)],
    shared: &crate::crypto::SharedSecret,
    finished_seq: u16,
) -> Result<Alt12, Error> {
    let mut transcript = Transcript12::new(h.suite);
    for (i, (side, ty, seq, body)) in h.messages.iter().enumerate() {
        let body: &[u8] = if i == 0 { ch } else { body };
        transcript.add(*side, *ty, *seq, body).map_err(key_error)?;
    }
    for (ty, seq, body) in client_msgs {
        transcript
            .add(Side::Client, *ty, *seq, body)
            .map_err(key_error)?;
    }
    let mut master =
        MasterSecret12::extended(h.suite, shared, &transcript.current()).map_err(key_error)?;
    let keys = master
        .key_block(Side::Client, &h.client_random, &h.server_random)
        .map_err(key_error)?;
    let verify_data = master
        .finished_verify_data(Side::Client, &transcript.current())
        .map_err(key_error)?;
    let body = encode(&Finished {
        verify_data: verify_data.as_bytes(),
    })?;
    transcript
        .add(Side::Client, HandshakeType::FINISHED, finished_seq, &body)
        .map_err(key_error)?;
    let mut record = RecordLayer12::new(h.suite, config.record.clone()).map_err(record_error)?;
    record.install_keys(keys).map_err(record_error)?;
    if let Some(l) = h.peer_record_size_limit {
        record.set_peer_record_size_limit(l).map_err(record_error)?;
        if let Some(ours) = config.record_size_limit {
            record
                .set_local_record_size_limit(ours)
                .map_err(record_error)?;
        }
    }
    let m = Message {
        msg_type: HandshakeType::FINISHED,
        message_seq: finished_seq,
        body: body.clone(),
    };
    let mut finished = m.dtls12_header().to_vec();
    finished.extend_from_slice(&body);
    Ok(Alt12 {
        record,
        master,
        transcript,
        finished,
    })
}

impl fmt::Debug for Client12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client12")
            .field("state", &self.state)
            .field("server_name", &self.server_name)
            .field("negotiated", &self.negotiated)
            .finish_non_exhaustive()
    }
}

/// A DTLS 1.2 alert (RFC 5246 §7.2).
fn alert_bytes(a: AlertDescription) -> [u8; 2] {
    let level = if matches!(
        a,
        AlertDescription::CLOSE_NOTIFY
            | AlertDescription::USER_CANCELED
            | AlertDescription::NO_RENEGOTIATION
    ) {
        AlertLevel::WARNING
    } else {
        AlertLevel::FATAL
    };
    let mut b = [0u8; 2];
    let _ = Alert {
        level,
        description: a,
    }
    .encode_into(&mut b);
    b
}

impl Client12 {
    /// Takes over after flight 4 and queues flight 5 (RFC 6347 §4.2.4,
    /// RFC 5246 §7.3): Certificate (when asked for), ClientKeyExchange,
    /// CertificateVerify (with a certificate), ChangeCipherSpec, Finished.
    pub(crate) fn new(h: Handoff12, now: Instant) -> Result<Self, Error> {
        let config = h.config.clone();
        let provider = &*config.provider;
        let group = provider.kx_group(h.group).ok_or(Error::Internal("group"))?;
        let kx: Box<dyn KxPending> = group.start()?;
        // RFC 8422 §5.10: the point is checked by the group
        let shared = kx
            .agree(&h.server_point)
            .map_err(|e| Error::peer(e.alert(), "invalid server key share"))?;
        let mut transcript = Transcript12::new(h.suite);
        // the messages as DTLS 1.2 hashes them (RFC 6347 §4.2.6), kept
        // whole for a CertificateVerify, which signs them (RFC 5246
        // §7.4.8)
        let mut handshake_messages: Vec<u8> = Vec::new();
        let add = |t: &mut Transcript12,
                   all: &mut Vec<u8>,
                   side: Side,
                   ty: HandshakeType,
                   seq: u16,
                   body: &[u8]|
         -> Result<(), Error> {
            t.add(side, ty, seq, body).map_err(key_error)?;
            let m = Message {
                msg_type: ty,
                message_seq: seq,
                body: body.to_vec(),
            };
            all.extend_from_slice(&m.dtls12_header());
            all.extend_from_slice(body);
            Ok(())
        };
        for (side, ty, seq, body) in &h.messages {
            add(
                &mut transcript,
                &mut handshake_messages,
                *side,
                *ty,
                *seq,
                body,
            )?;
        }
        let mut seq = h.client_next_seq;
        let mut next_seq = || -> Result<u16, Error> {
            let s = seq;
            seq = seq.checked_add(1).ok_or(Error::Internal("message_seq"))?;
            Ok(s)
        };
        let mut flight =
            Flight::new(FlightConfig::dtls12()).map_err(|_| Error::Internal("flight"))?;
        // Certificate: the configured key when its scheme is asked for
        // (RFC 5246 §7.4.6: "If no suitable certificate is available, the
        // client MUST send a certificate message containing no
        // certificates")
        let mut signer: Option<Arc<CertifiedKey>> = None;
        // what the client sends before its Finished, for the alternatives
        let mut client_msgs: Vec<(HandshakeType, u16, Vec<u8>)> = Vec::new();
        if let Some(schemes) = &h.cert_request {
            signer = config
                .client_cert
                .as_ref()
                .filter(|k| {
                    schemes.contains(&k.scheme())
                        && crate::cert::usable_for_handshake(DtlsVersion::Dtls12, k.scheme())
                })
                .cloned();
            let body: Vec<u8> = match &signer {
                Some(k) => k.certificate_body(DtlsVersion::Dtls12).to_vec(),
                None => encode(&Certificate12 {
                    certificate_list: List::from_items(&[] as &[Asn1Cert<'_>]),
                })?,
            };
            let s = next_seq()?;
            add(
                &mut transcript,
                &mut handshake_messages,
                Side::Client,
                HandshakeType::CERTIFICATE,
                s,
                &body,
            )?;
            client_msgs.push((HandshakeType::CERTIFICATE, s, body.clone()));
            flight
                .push(0, HandshakeType::CERTIFICATE, s, body.into())
                .map_err(|_| Error::Internal("flight"))?;
        }
        // ClientKeyExchange (RFC 8422 §5.7)
        let cke = encode(&ClientKeyExchange { public: kx.share() })?;
        let s = next_seq()?;
        add(
            &mut transcript,
            &mut handshake_messages,
            Side::Client,
            HandshakeType::CLIENT_KEY_EXCHANGE,
            s,
            &cke,
        )?;
        client_msgs.push((HandshakeType::CLIENT_KEY_EXCHANGE, s, cke.clone()));
        flight
            .push(0, HandshakeType::CLIENT_KEY_EXCHANGE, s, cke.into())
            .map_err(|_| Error::Internal("flight"))?;
        // RFC 7627 §3: the session hash runs through the ClientKeyExchange
        let session_hash = transcript.current();
        let mut master =
            MasterSecret12::extended(h.suite, &shared, &session_hash).map_err(key_error)?;
        // CertificateVerify (RFC 5246 §7.4.8, RFC 8422 §5.8): the
        // handshake messages so far, signed
        if let Some(k) = &signer {
            let signature = k.sign(&handshake_messages).map_err(|e| match e {
                crate::cert::CertError::Crypto(c) => Error::Crypto(c),
                _ => Error::Internal("signing"),
            })?;
            let cv = encode(&CertificateVerify {
                algorithm: k.scheme(),
                signature: &signature,
            })?;
            let s = next_seq()?;
            add(
                &mut transcript,
                &mut handshake_messages,
                Side::Client,
                HandshakeType::CERTIFICATE_VERIFY,
                s,
                &cv,
            )?;
            flight
                .push(0, HandshakeType::CERTIFICATE_VERIFY, s, cv.into())
                .map_err(|_| Error::Internal("flight"))?;
        }
        // ChangeCipherSpec, then Finished in epoch 1 (RFC 5246 §7.4.9)
        let keys = master
            .key_block(Side::Client, &h.client_random, &h.server_random)
            .map_err(key_error)?;
        let verify_data = master
            .finished_verify_data(Side::Client, &transcript.current())
            .map_err(key_error)?;
        let finished = encode(&Finished {
            verify_data: verify_data.as_bytes(),
        })?;
        let s = next_seq()?;
        transcript
            .add(Side::Client, HandshakeType::FINISHED, s, &finished)
            .map_err(key_error)?;
        flight
            .push_change_cipher_spec(0)
            .map_err(|_| Error::Internal("flight"))?;
        flight
            .push(1, HandshakeType::FINISHED, s, finished.into())
            .map_err(|_| Error::Internal("flight"))?;
        flight.begin_transmission(now);
        let finished_seq = s;

        let mut record =
            RecordLayer12::new(h.suite, config.record.clone()).map_err(record_error)?;
        record
            .advance_write_seq(0, h.next_plain_seq)
            .map_err(record_error)?;
        record.install_keys(keys).map_err(record_error)?;
        if let Some(l) = h.peer_record_size_limit {
            record.set_peer_record_size_limit(l).map_err(record_error)?;
            if let Some(ours) = config.record_size_limit {
                record
                    .set_local_record_size_limit(ours)
                    .map_err(record_error)?;
            }
        }
        // The other ClientHellos the ServerHello may answer: their
        // transcripts give other master secrets (RFC 7627: the session hash
        // covers the ClientHello), so each has a Finished of its own, sealed
        // under its own keys. The server opens the one of its transcript
        // and drops the others as records that fail to deprotect (RFC 6347
        // §4.1.2.7); its Finished then opens under the same keys. Not with
        // a CertificateVerify, which is unprotected and signs the
        // transcript (one per message_seq).
        let mut alts = Vec::new();
        if signer.is_none() {
            for ch in h.alternatives.iter().take(MAX_ALTERNATIVES) {
                alts.push(alternative(
                    &h,
                    &config,
                    ch,
                    &client_msgs,
                    &shared,
                    finished_seq,
                )?);
            }
        }
        drop(shared);
        let alts_empty = alts.is_empty();
        let mut reassembler =
            Reassembler::starting_at(config.limits.reassembly.clone(), h.server_next_seq)
                .map_err(|_| Error::Internal("reassembler"))?;
        // what the server may still send in the handshake is its Finished,
        // protected
        reassembler.refuse_unprotected();
        Ok(Self {
            server_name: h.server_name,
            state: State::WaitFinished,
            record,
            reassembler,
            flight,
            timer: RetransmitTimer::new(config.timer).map_err(|_| Error::Internal("timer"))?,
            flight_needs_arm: true,
            master,
            transcript: Some(transcript),
            client_random: h.client_random,
            server_random: h.server_random,
            completed: false,
            negotiated: Negotiated {
                version: DtlsVersion::Dtls12,
                cipher_suite: h.suite.suite(),
                group: h.group,
                signature_scheme: h.scheme,
            },
            alpn: h.alpn,
            server_chain: h.server_chain,
            peer_certificates: None,
            events: h.events,
            alert: None,
            deadline: h.deadline,
            last_activity: now,
            unprotected_alert: h.unprotected_alert,
            mtu: h.mtu,
            scratch: vec![0; h.mtu.max(64)],
            stats: h.stats,
            alts,
            alts_pending: true,
            flight5: if alts_empty { Vec::new() } else { client_msgs },
            finished_seq,
            config,
        })
    }

    // ------------------------------------------------------------ state

    pub fn is_handshaking(&self) -> bool {
        self.state == State::WaitFinished
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    /// Known once the server's Finished verified (in DTLS 1.2 the
    /// ServerHello's choices are authenticated only by it).
    pub fn negotiated(&self) -> Option<Negotiated> {
        self.completed.then_some(self.negotiated)
    }

    pub fn server_name(&self) -> &ServerName<'static> {
        &self.server_name
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        if self.completed {
            self.alpn.as_deref()
        } else {
            None
        }
    }

    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.peer_certificates.as_deref()
    }

    pub fn client_random(&self) -> [u8; 32] {
        self.client_random
    }

    pub fn unprotected_alert(&self) -> Option<AlertDescription> {
        self.unprotected_alert
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }

    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu.max(crate::handshake::config::MIN_MTU);
        if self.scratch.len() < self.mtu {
            self.scratch.resize(self.mtu, 0);
        }
    }

    pub fn memory_usage(&self) -> usize {
        core::mem::size_of::<Self>()
            .saturating_add(self.reassembler.buffered_bytes())
            .saturating_add(self.flight.bytes())
            .saturating_add(self.scratch.capacity())
            .saturating_add(
                self.events
                    .len()
                    .saturating_mul(core::mem::size_of::<Event>()),
            )
            .saturating_add(self.alpn.as_ref().map_or(0, Vec::len))
            .saturating_add(chain_bytes(&self.server_chain))
            .saturating_add(self.peer_certificates.as_deref().map_or(0, chain_bytes))
            .saturating_add(
                self.alts
                    .iter()
                    .map(|a| core::mem::size_of::<Alt12>().saturating_add(a.finished.len()))
                    .sum(),
            )
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// RFC 5705 §4 (DTLS-SRTP uses no context, RFC 5764 §4.2).
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        if self.state != State::Established {
            return Err(Error::NotEstablished);
        }
        self.master
            .export(
                label,
                &self.client_random,
                &self.server_random,
                context,
                out,
            )
            .map_err(|_| Error::Config("exporter label or length"))
    }

    // ------------------------------------------------------------ failure

    fn is_terminal(&self) -> bool {
        self.is_closed()
    }

    fn fail(&mut self, error: Error) {
        if self.is_terminal() {
            return;
        }
        self.state = State::Failed;
        if let Some(a) = error.alert() {
            self.alert = Some(a);
        }
        self.events.push_back(Event::Failed(error));
    }

    /// Ends a handshake that did not complete in time (no alert).
    fn give_up(&mut self) {
        if self.is_terminal() {
            return;
        }
        self.state = State::Failed;
        let error = self
            .unprotected_alert
            .map(Error::AlertReceived)
            .unwrap_or(Error::HandshakeTimeout);
        self.events.push_back(Event::Failed(error));
    }

    // ------------------------------------------------------------ input

    pub fn handle_datagram<'d>(&mut self, now: Instant, datagram: &'d mut [u8]) -> Incoming<'d> {
        let mut items = [(0usize, 0usize); MAX_INCOMING_RECORDS];
        let mut numbers = [(0u64, 0u64); MAX_INCOMING_RECORDS];
        let mut len = 0usize;
        if self.is_terminal() {
            return Incoming::new(datagram, items, 0);
        }
        self.stats.datagrams_received += 1;
        self.stats.bytes_received += datagram.len() as u64;
        // a copy for the other transcripts' keys, before this one's opens
        // (in place) what it can
        let pristine =
            (self.state == State::WaitFinished && !self.alts.is_empty()).then(|| datagram.to_vec());
        let mut close_at: Option<(u64, u64)> = None;
        let mut cursor = DatagramCursor::new();
        while let Some(r) = self.record.open_next(datagram, &mut cursor) {
            let opened = match r {
                Ok(o) => o,
                Err(e) => {
                    if e.disposition() == RecordDisposition::Fatal {
                        self.fail(record_error(e));
                        break;
                    }
                    self.stats.records_discarded += 1;
                    continue;
                }
            };
            self.stats.records_received += 1;
            let protected = opened.is_protected();
            if protected {
                self.last_activity = now;
            }
            let rn = (opened.epoch, opened.seq);
            let range: Range<usize> = opened.plaintext.clone();
            let Some(body) = datagram.get(range.clone()) else {
                continue;
            };
            match (opened.content_type, protected) {
                (ContentType::HANDSHAKE, true) => self.on_handshake_record(now, body),
                // the server's flight 4 again: our flight 5 may be lost
                // (RFC 6347 §4.2.4); anyone can replay it, so the resend is
                // rate-limited
                (ContentType::HANDSHAKE, false) => {
                    self.stats.fragments_dropped += 1;
                    self.peer_retransmitted(now);
                }
                // the server's ChangeCipherSpec is unprotected (anyone can
                // send one): its Finished, protected, is what counts
                (ContentType::CHANGE_CIPHER_SPEC, false) => {
                    self.stats.unprotected_ignored += 1;
                }
                (ContentType::ALERT, _) => {
                    if self.on_alert(protected, body) {
                        close_at = Some(rn);
                    }
                }
                (ContentType::APPLICATION_DATA, true) if self.state == State::Established => {
                    if let (Some(slot), Some(n)) = (items.get_mut(len), numbers.get_mut(len)) {
                        *slot = (range.start, range.end);
                        *n = rn;
                        len += 1;
                    } else {
                        self.stats.records_discarded += 1;
                    }
                }
                (_, true)
                    if self.state == State::Established
                        || opened.content_type != ContentType::APPLICATION_DATA =>
                {
                    // RFC 5246 §6: an unexpected content type, protected
                    // (a ChangeCipherSpec in epoch 1 among them)
                    self.fail(Error::unexpected("unexpected record content type"));
                }
                _ => self.stats.records_discarded += 1,
            }
            if self.is_terminal() {
                break;
            }
        }
        if let Some(copy) = pristine
            && self.state == State::WaitFinished
        {
            self.try_alternatives(now, copy);
        }
        if let Some(close) = close_at {
            let mut kept = 0;
            for i in 0..len {
                if numbers[i] < close {
                    items[kept] = items[i];
                    kept += 1;
                } else {
                    self.stats.records_discarded += 1;
                }
            }
            len = kept;
        } else if self.state == State::Failed {
            self.stats.records_discarded += len as u64;
            len = 0;
        }
        Incoming::new(datagram, items, len)
    }

    /// Opens `datagram` with each other transcript's keys: the first that
    /// opens a record is the server's, and replaces this one (its records
    /// are taken; application data cannot come before the Finished).
    fn try_alternatives(&mut self, now: Instant, datagram: Vec<u8>) {
        for i in 0..self.alts.len() {
            let mut copy = datagram.clone();
            let mut opened: Vec<(ContentType, Vec<u8>)> = Vec::new();
            let Some(alt) = self.alts.get_mut(i) else {
                return;
            };
            let mut cursor = DatagramCursor::new();
            while let Some(r) = alt.record.open_next(&mut copy, &mut cursor) {
                if let Ok(o) = r
                    && o.is_protected()
                    && let Some(body) = copy.get(o.plaintext.clone())
                {
                    opened.push((o.content_type, body.to_vec()));
                }
            }
            if opened.is_empty() {
                continue;
            }
            let mut alt = self.alts.swap_remove(i);
            self.alts.clear();
            // the epoch-0 records sealed so far are this one's
            if let Some(next) = self.record.next_write_seq(0)
                && alt.record.advance_write_seq(0, next).is_err()
            {
                self.fail(Error::Internal("sequence"));
                return;
            }
            core::mem::swap(&mut self.record, &mut alt.record);
            core::mem::swap(&mut self.master, &mut alt.master);
            self.transcript = Some(alt.transcript);
            // the flight with this transcript's Finished: a retransmission
            // must not seal the other one's verify_data under these keys
            if let Err(e) = self.remake_flight(&alt.finished) {
                self.fail(e);
                return;
            }
            self.stats.transcript_switches += 1;
            for (ct, body) in opened {
                match ct {
                    ContentType::HANDSHAKE => self.on_handshake_record(now, &body),
                    ContentType::ALERT => {
                        self.on_alert(true, &body);
                    }
                    _ => self.stats.records_discarded += 1,
                }
                if self.is_terminal() {
                    break;
                }
            }
            return;
        }
    }

    /// Flight 5 again with `finished` (a Finished with its handshake
    /// header), not sent until the next retransmission.
    fn remake_flight(&mut self, finished: &[u8]) -> Result<(), Error> {
        let mut flight =
            Flight::new(FlightConfig::dtls12()).map_err(|_| Error::Internal("flight"))?;
        for (ty, seq, body) in &self.flight5 {
            flight
                .push(0, *ty, *seq, body.clone().into())
                .map_err(|_| Error::Internal("flight"))?;
        }
        flight
            .push_change_cipher_spec(0)
            .map_err(|_| Error::Internal("flight"))?;
        let body = finished
            .get(crate::fragment::HANDSHAKE_HEADER_LEN..)
            .ok_or(Error::Internal("finished"))?;
        flight
            .push(
                1,
                HandshakeType::FINISHED,
                self.finished_seq,
                body.to_vec().into(),
            )
            .map_err(|_| Error::Internal("flight"))?;
        self.flight = flight;
        Ok(())
    }

    fn on_handshake_record(&mut self, now: Instant, body: &[u8]) {
        for f in crate::codec::HandshakeFragments::with_limits(body, self.config.limits.codec) {
            let frag = match f {
                Ok(f) => f,
                Err(e) => {
                    let alert = e.alert().unwrap_or(AlertDescription::DECODE_ERROR);
                    self.fail(Error::peer(alert, "malformed handshake fragment"));
                    return;
                }
            };
            match self.reassembler.push(&frag, Protection::Protected) {
                Ok(Push::Old { .. }) => {
                    // the server's Finished again: our ... nothing to do
                    // after the handshake (RFC 6347 §4.2.4: the last flight
                    // is the server's)
                }
                Ok(_) => {}
                Err(e) if e.is_fatal() => {
                    let alert = e.alert().unwrap_or(AlertDescription::ILLEGAL_PARAMETER);
                    self.fail(Error::peer(alert, "invalid handshake fragment"));
                    return;
                }
                Err(_) => self.stats.fragments_dropped += 1,
            }
        }
        while !self.is_terminal() {
            let Some(msg) = self.reassembler.pop() else {
                break;
            };
            if let Err(e) = self.on_message(now, msg) {
                self.fail(e);
            }
        }
    }

    fn on_message(&mut self, now: Instant, msg: Message) -> Result<(), Error> {
        match (self.state, msg.msg_type) {
            (State::WaitFinished, HandshakeType::FINISHED) => self.on_finished(now, &msg),
            // RFC 5246 §7.4.1.1: a HelloRequest after the handshake asks
            // for a renegotiation, which this client never does: a
            // no_renegotiation warning (RFC 5246 §7.2.2), nothing else
            (State::Established, HandshakeType::HELLO_REQUEST) if msg.body.is_empty() => {
                self.alert = Some(AlertDescription::NO_RENEGOTIATION);
                Ok(())
            }
            _ => Err(Error::unexpected("unexpected handshake message")),
        }
    }

    /// The server's Finished (RFC 5246 §7.4.9), compared in constant time.
    fn on_finished(&mut self, now: Instant, msg: &Message) -> Result<(), Error> {
        let fin = Finished::decode_exact(&msg.body).map_err(|e| {
            Error::peer(
                e.alert().unwrap_or(AlertDescription::DECODE_ERROR),
                "malformed Finished",
            )
        })?;
        let transcript = self
            .transcript
            .take()
            .ok_or(Error::Internal("no transcript"))?;
        self.master
            .verify_finished(
                &*self.config.provider,
                Side::Server,
                &transcript.current(),
                fin.verify_data,
            )
            .map_err(key_error)?;
        // the handshake is complete: flight 5 is acknowledged by flight 6
        // (RFC 6347 §4.2.4), nothing unprotected is needed any more
        self.flight.clear();
        self.alts.clear();
        self.timer.disarm(now);
        self.record.refuse_unprotected();
        self.state = State::Established;
        self.completed = true;
        self.deadline = None;
        self.peer_certificates = Some(core::mem::take(&mut self.server_chain));
        self.events.push_back(Event::HandshakeComplete);
        Ok(())
    }

    /// Returns true for a valid close_notify.
    fn on_alert(&mut self, protected: bool, body: &[u8]) -> bool {
        let Ok(alert) = Alert::decode_exact(body) else {
            if protected {
                self.fail(Error::peer(
                    AlertDescription::DECODE_ERROR,
                    "malformed alert",
                ));
            }
            return false;
        };
        if !protected {
            // not authenticated (docs/DESIGN.md §5.7): remembered, ignored
            self.stats.unprotected_ignored += 1;
            if alert.level == AlertLevel::FATAL {
                self.unprotected_alert = Some(alert.description);
            }
            return false;
        }
        match alert.description {
            AlertDescription::CLOSE_NOTIFY => {
                if !self.is_terminal() {
                    self.state = State::Closed;
                    // RFC 5246 §7.2.1: answered with a close_notify
                    self.alert = Some(AlertDescription::CLOSE_NOTIFY);
                    self.events.push_back(Event::PeerClosed);
                }
                true
            }
            // RFC 5246 §7.2: warnings other than close_notify are ignored
            _ if alert.level == AlertLevel::WARNING => false,
            other => {
                if !self.is_terminal() {
                    self.state = State::Failed;
                    self.events
                        .push_back(Event::Failed(Error::AlertReceived(other)));
                }
                false
            }
        }
    }

    fn peer_retransmitted(&mut self, now: Instant) {
        if self.flight.is_empty() {
            return;
        }
        if self.timer.on_peer_retransmit(now) {
            self.flight.begin_transmission(now);
            self.alts_pending = true;
            self.stats.retransmissions += 1;
        }
    }

    // ------------------------------------------------------------ timers

    fn idle_deadline(&self) -> Option<Instant> {
        if self.state != State::Established {
            return None;
        }
        self.last_activity.checked_add(self.config.idle_timeout?)
    }

    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.is_terminal() {
            return None;
        }
        [
            self.timer.deadline(),
            if self.is_handshaking() {
                self.deadline
            } else {
                None
            },
            self.idle_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if self.is_terminal() {
            return;
        }
        if self.is_handshaking() && self.deadline.is_some_and(|d| now >= d) {
            self.give_up();
            return;
        }
        if self.idle_deadline().is_some_and(|d| now >= d) {
            self.alert = Some(AlertDescription::CLOSE_NOTIFY);
            self.fail(Error::IdleTimeout);
            return;
        }
        if self.timer.deadline().is_some_and(|d| now >= d) {
            match self.timer.on_timeout(now) {
                // RFC 6347 §4.2.4.1: the whole flight again
                TimerAction::Retransmit => {
                    self.flight.begin_transmission(now);
                    self.alts_pending = true;
                    self.stats.retransmissions += 1;
                }
                TimerAction::GiveUp => self.give_up(),
                _ => {}
            }
        }
    }

    // ------------------------------------------------------------ output

    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        let limit = out.len().min(self.mtu);
        let out = out.get_mut(..limit)?;
        let mut pos = 0usize;
        if let Some(a) = self.alert.take() {
            if let Some(n) = self.seal_alert(a, out) {
                pos += n;
            }
            if self.is_terminal() {
                return self.sent(pos);
            }
        }
        if self.is_terminal() {
            return None;
        }
        if !self.flight.is_empty() {
            if self.alts_pending && !self.alts.is_empty() && !self.flight.has_pending() {
                // the other transcripts' Finished records, after the flight
                for a in &mut self.alts {
                    let Some(dst) = out.get_mut(pos..) else {
                        break;
                    };
                    match a.record.seal(ContentType::HANDSHAKE, &a.finished, dst) {
                        Ok(sealed) => pos += sealed.len,
                        Err(_) => break,
                    }
                }
                self.alts_pending = false;
                return self.sent(pos);
            }
            match seal_flight12(
                &mut self.flight,
                &mut self.record,
                &mut self.scratch,
                out,
                pos,
            ) {
                Ok((end, sealed_any)) => {
                    if sealed_any && self.flight_needs_arm && !self.flight.has_pending() {
                        self.timer.arm(now);
                        self.flight_needs_arm = false;
                    }
                    pos = end;
                }
                Err(e) => {
                    self.fail(e);
                    return self.sent(pos);
                }
            }
        }
        self.sent(pos)
    }

    fn sent(&mut self, len: usize) -> Option<usize> {
        if len == 0 {
            return None;
        }
        self.stats.datagrams_sent += 1;
        self.stats.bytes_sent += len as u64;
        Some(len)
    }

    /// An alert, protected once the keys are installed (they are from the
    /// start of this state machine: flight 5 is sealed in epoch 1 after its
    /// ChangeCipherSpec).
    fn seal_alert(&mut self, a: AlertDescription, out: &mut [u8]) -> Option<usize> {
        let body = alert_bytes(a);
        let epoch = u64::from(self.state != State::WaitFinished || self.record.has_keys());
        let r = if epoch == 1 {
            self.record.seal(ContentType::ALERT, &body, out)
        } else {
            self.record.seal_plaintext(ContentType::ALERT, &body, out)
        };
        r.ok().map(|s| s.len)
    }

    // ------------------------------------------------------------ application

    pub fn send(&mut self, _now: Instant, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        match self.state {
            State::Established => {}
            State::WaitFinished => return Err(Error::NotEstablished),
            State::Closed | State::Failed => return Err(Error::Closed),
        }
        let max = self.record.max_payload();
        if data.len() > max {
            return Err(Error::PayloadTooLarge { max });
        }
        let needed = data.len().saturating_add(self.record.overhead());
        if out.len() < needed {
            return Err(Error::BufferTooSmall { needed });
        }
        // DTLS 1.2 has no key update: near the AEAD limit the connection
        // closes, with a close_notify sealed in the reserve
        // (docs/DESIGN.md §5.8)
        if let Some(u) = self.record.write_usage()
            && u.max_sealed.saturating_sub(u.sealed) <= KEY_UPDATE_RESERVE
        {
            self.state = State::Closed;
            self.alert = Some(AlertDescription::CLOSE_NOTIFY);
            return Err(Error::Closed);
        }
        match self.record.seal(ContentType::APPLICATION_DATA, data, out) {
            Ok(s) => {
                self.stats.datagrams_sent += 1;
                self.stats.bytes_sent += s.len as u64;
                Ok(s.len)
            }
            Err(crate::record::RecordError::BufferTooSmall { needed }) => {
                Err(Error::BufferTooSmall { needed })
            }
            Err(e) if e.is_fatal() => {
                let err = Error::Record(e);
                self.fail(err.clone());
                Err(err)
            }
            Err(_) => Err(Error::Internal("sealing application data")),
        }
    }

    pub fn close(&mut self, _now: Instant) {
        if self.is_terminal() {
            return;
        }
        self.state = State::Closed;
        self.alert = Some(AlertDescription::CLOSE_NOTIFY);
    }
}

/// Appends records of `flight`'s current transmission to `out` from `pos`:
/// the new end and whether anything was sealed (flight 5: epoch 0 up to
/// the ChangeCipherSpec, the Finished in epoch 1).
fn seal_flight12(
    flight: &mut Flight,
    record: &mut RecordLayer12,
    scratch: &mut [u8],
    out: &mut [u8],
    mut pos: usize,
) -> Result<(usize, bool), Error> {
    let overhead = record.overhead().max(wire::PLAINTEXT_HEADER_LEN);
    let mut sealed_any = false;
    loop {
        let room = out.len().saturating_sub(pos);
        let Some(payload_room) = room
            .checked_sub(overhead)
            .filter(|&r| r > crate::fragment::HANDSHAKE_HEADER_LEN)
        else {
            break;
        };
        let payload_room = payload_room.min(record.max_payload()).min(scratch.len());
        let Some(buf) = scratch.get_mut(..payload_room) else {
            break;
        };
        let payload = match flight.next_record(buf) {
            Ok(Some(p)) => p,
            Ok(None) | Err(crate::fragment::FragmentError::BufferTooSmall { .. }) => break,
            Err(_) => return Err(Error::Internal("flight")),
        };
        let (Some(data), Some(dst)) = (scratch.get(..payload.len), out.get_mut(pos..)) else {
            break;
        };
        let sealed = if payload.epoch == 0 {
            record.seal_plaintext(payload.content_type, data, dst)
        } else {
            record.seal(payload.content_type, data, dst)
        };
        match sealed {
            Ok(s) => {
                pos += s.len;
                sealed_any = true;
            }
            Err(e) => return Err(Error::Record(e)),
        }
    }
    Ok((pos, sealed_any))
}
