//! The DTLS 1.3 server connection: the state machine after the acceptor
//! validated the client's address.

use core::fmt;
use core::ops::Range;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use dtls13_cert::Side as CertSide;
use dtls13_codec::{
    Ack, Alert, AlertDescription, CertificateVerify, CipherSuite, ContentType, Decode, DtlsVersion,
    Encode, EncryptedExtensions, Extension, Extensions, Finished, HandshakeFragment,
    HandshakeMessage, HandshakeType, KeyShareEntry, List, NamedGroup, ProtocolName,
    ProtocolVersion, RecordNumber, ServerHello, SignatureScheme,
};
use dtls13_crypto::CryptoProvider;
use dtls13_fragment::{
    AckTracker, Flight, FlightConfig, FragmentError, Message, Protection, Push, Reassembler,
    RetransmitTimer, SendSequence, TimerAction,
};
use dtls13_keys::{
    ClientHello1Hash, EPOCH_HANDSHAKE, Exporter, KeyError, KeySchedule, LabelPrefix, Side,
    TrafficSecret, Transcript,
};
use dtls13_record::{DatagramCursor, Disposition as RecordDisposition, RecordLayer13, SealOptions};

use crate::config::ServerConfig;
use crate::error::Error;
use crate::hello::{self, Hello};
use crate::wire;

/// The most application data records one datagram yields
/// ([`Incoming`]); more are dropped and counted.
pub const MAX_INCOMING_RECORDS: usize = 64;

/// Something the application should know about.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// The client's Finished verified: application data can flow, and the
    /// negotiated parameters are final.
    HandshakeComplete,
    /// The client sent close_notify; the connection is closed (a
    /// close_notify was queued in return).
    PeerClosed,
    /// The connection failed; drain
    /// [`poll_transmit`](ServerConnection::poll_transmit), which may hold
    /// the alert, then drop it.
    Failed(Error),
    /// A ClientHello with another `random` arrived on this connection: the
    /// client may have started a new association (RFC 9147 §5.11). Pass
    /// the datagram to the acceptor; keep this connection until the new
    /// one completes its handshake.
    NewAssociationRequested,
}

/// The parameters the handshake agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Negotiated {
    /// The protocol version (always DTLS 1.3 here).
    pub version: DtlsVersion,
    /// The cipher suite.
    pub cipher_suite: CipherSuite,
    /// The key exchange group.
    pub group: NamedGroup,
    /// The server's signature scheme.
    pub signature_scheme: SignatureScheme,
}

/// Counters, for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Datagrams passed to `handle_datagram`.
    pub datagrams_received: u64,
    /// Bytes passed to `handle_datagram`.
    pub bytes_received: u64,
    /// Datagrams `poll_transmit` wrote.
    pub datagrams_sent: u64,
    /// Bytes `poll_transmit` wrote.
    pub bytes_sent: u64,
    /// Records opened (protected and authentic, or unprotected).
    pub records_received: u64,
    /// Records discarded silently: undecryptable, replayed, unknown epoch,
    /// unprotected after the handshake (RFC 9147 §4.5.2), and application
    /// data that could not be delivered.
    pub records_discarded: u64,
    /// Handshake fragments dropped (over a limit, or unprotected and
    /// refused).
    pub fragments_dropped: u64,
    /// Unprotected records ignored: alerts and ACKs in epoch 0, which are
    /// not authenticated.
    pub unprotected_ignored: u64,
    /// Retransmissions of the server's flight.
    pub retransmissions: u64,
    /// ACK records sent.
    pub acks_sent: u64,
}

/// Decrypted application data of one datagram, in place in the caller's
/// buffer: an iterator over the records' contents, in the order they
/// arrived.
#[derive(Clone, Debug)]
pub struct Incoming<'a> {
    datagram: &'a [u8],
    items: [(usize, usize); MAX_INCOMING_RECORDS],
    len: usize,
    next: usize,
}

impl<'a> Incoming<'a> {
    fn new(datagram: &'a [u8], items: [(usize, usize); MAX_INCOMING_RECORDS], len: usize) -> Self {
        Self {
            datagram,
            items,
            len,
            next: 0,
        }
    }

    /// Records not yet returned.
    pub fn remaining(&self) -> usize {
        self.len.saturating_sub(self.next)
    }
}

impl<'a> Iterator for Incoming<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.next >= self.len {
            return None;
        }
        let (start, end) = *self.items.get(self.next)?;
        self.next += 1;
        self.datagram.get(start..end)
    }
}

/// The state of the handshake (RFC 9147 §5.8.1 for the flights).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The server's flight is out; the client's Finished is next.
    WaitFinished,
    /// The handshake is complete.
    Established,
    /// close_notify was sent or received.
    Closed,
    /// A fatal error, sent or received.
    Failed,
}

/// The HelloRetryRequest the connection's transcript starts with.
pub(crate) struct Retry<'a> {
    pub client_hello1_hash: ClientHello1Hash,
    pub hello_retry_request: &'a [u8],
}

/// Everything the acceptor hands to a new connection.
pub(crate) struct Setup<'a> {
    pub now: Instant,
    pub hello: &'a Hello<'a>,
    pub client_hello: &'a [u8],
    pub message_seq: u16,
    pub record_seq: u64,
    pub retry: Option<Retry<'a>>,
    pub negotiated: hello::Negotiated<'a>,
    pub validated: bool,
    pub datagram_len: usize,
}

/// The anti-amplification budget of a connection whose address is not
/// validated yet (RFC 9147 §5.1: three times what the client sent).
#[derive(Clone, Copy, Debug)]
struct Budget {
    received: u64,
    sent: u64,
}

impl Budget {
    fn left(&self) -> usize {
        let allowed = self.received.saturating_mul(3);
        usize::try_from(allowed.saturating_sub(self.sent)).unwrap_or(usize::MAX)
    }
}

/// An alert waiting to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingAlert {
    description: AlertDescription,
}

/// One DTLS 1.3 server connection (docs/DESIGN.md §4.2), made by the
/// [`Acceptor`](crate::Acceptor) once the client's address is validated.
///
/// Sans-I/O: feed it datagrams ([`handle_datagram`](Self::handle_datagram))
/// and timeouts ([`handle_timeout`](Self::handle_timeout) at
/// [`poll_timeout`](Self::poll_timeout)), send what
/// [`poll_transmit`](Self::poll_transmit) writes, and read
/// [`poll_event`](Self::poll_event). Every call takes the current
/// `Instant`; the connection never reads a clock.
pub struct ServerConnection {
    config: Arc<ServerConfig>,
    state: State,
    record: RecordLayer13,
    reassembler: Reassembler,
    flight: Flight,
    timer: RetransmitTimer,
    flight_needs_arm: bool,
    acks: AckTracker,
    ack_now: bool,
    transcript: Option<Transcript>,
    client_handshake: Option<TrafficSecret>,
    server_application: Option<TrafficSecret>,
    client_application: Option<TrafficSecret>,
    exporter: Option<Exporter>,
    negotiated: Negotiated,
    server_name: Option<String>,
    alpn: Option<Vec<u8>>,
    client_random: [u8; 32],
    events: VecDeque<Event>,
    alert: Option<PendingAlert>,
    deadline: Option<Instant>,
    retire_handshake_at: Option<Instant>,
    budget: Option<Budget>,
    mtu: usize,
    scratch: Vec<u8>,
    stats: Stats,
    new_association_reported: bool,
}

impl fmt::Debug for ServerConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConnection")
            .field("state", &self.state)
            .field("negotiated", &self.negotiated)
            .field("server_name", &self.server_name)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

fn key_error(e: KeyError) -> Error {
    match e {
        KeyError::BadFinished => {
            Error::peer(AlertDescription::DECRYPT_ERROR, "Finished does not verify")
        }
        _ => Error::Internal("key schedule"),
    }
}

fn record_error(e: dtls13_record::RecordError) -> Error {
    if e.is_fatal() {
        match e {
            dtls13_record::RecordError::InvalidRecordSizeLimit(_) => {
                Error::illegal("record_size_limit below 64")
            }
            _ => Error::Record(e),
        }
    } else {
        Error::Internal("record layer refused")
    }
}

fn encode(msg: &impl Encode) -> Result<Vec<u8>, Error> {
    msg.encode_to_vec().map_err(|_| Error::Internal("encoding"))
}

impl ServerConnection {
    /// Makes the connection for a ClientHello the acceptor validated, and
    /// its first flight: ServerHello (epoch 0), then EncryptedExtensions,
    /// Certificate, CertificateVerify and Finished (epoch 2) (RFC 8446
    /// §2, RFC 9147 §5.7).
    pub(crate) fn accept(config: &Arc<ServerConfig>, setup: Setup<'_>) -> Result<Self, Error> {
        let Setup {
            now,
            hello,
            client_hello,
            message_seq,
            record_seq,
            retry,
            negotiated: neg,
            validated,
            datagram_len,
        } = setup;
        let suite = neg.suite;
        let provider: &dyn CryptoProvider = &*config.provider;
        // RFC 8446 §4.2.8.1, §7.4.2: the share is checked by the group
        // (length, point on the curve, uncompressed, X25519 all-zero)
        let (share, shared) = neg
            .group
            .accept(neg.share)
            .map_err(|e| Error::peer(e.alert(), "invalid key share"))?
            .into_parts();

        let mut transcript = match &retry {
            Some(r) => {
                Transcript::after_hello_retry(suite, &r.client_hello1_hash, r.hello_retry_request)
                    .map_err(key_error)?
            }
            None => Transcript::new(suite),
        };
        transcript
            .add(HandshakeType::CLIENT_HELLO, client_hello)
            .map_err(key_error)?;

        let mut random = [0u8; 32];
        provider.fill_random(&mut random)?;
        let sh_ext = [
            Extension::SelectedVersion(ProtocolVersion::DTLS1_3),
            Extension::KeyShareServer(KeyShareEntry {
                group: neg.group.name(),
                key_exchange: &share,
            }),
        ];
        let server_hello = encode(&ServerHello {
            legacy_version: ProtocolVersion::DTLS1_2,
            random,
            // RFC 9147 §5: "DTLS servers MUST NOT echo the
            // "legacy_session_id" value from the client"
            legacy_session_id_echo: &[],
            cipher_suite: suite.suite(),
            legacy_compression_method: 0,
            extensions: Some(Extensions::new(&sh_ext)),
        })?;
        transcript
            .add(HandshakeType::SERVER_HELLO, &server_hello)
            .map_err(key_error)?;

        let (handshake_schedule, handshake_secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)
            .and_then(|k| k.into_handshake(&shared, &transcript.current()))
            .map_err(key_error)?;
        drop(shared);
        let (mut server_hs, client_hs) = handshake_secrets.into_write_read(Side::Server);

        let mut record = RecordLayer13::new(suite, config.record.clone()).map_err(record_error)?;
        record
            .install_write(server_hs.write_keys().map_err(key_error)?)
            .map_err(record_error)?;
        record
            .install_read(client_hs.read_keys().map_err(key_error)?)
            .map_err(record_error)?;
        if let Some(limit) = hello.record_size_limit {
            record
                .set_peer_record_size_limit(limit)
                .map_err(record_error)?;
            record
                .set_local_record_size_limit(config.record_size_limit)
                .map_err(record_error)?;
        }
        // The ServerHello record takes the ClientHello's record number, as
        // RFC 6347 §4.2.1 asks of DTLS 1.2 (RFC 9147 has no rule; any
        // number is valid for the client).
        record
            .advance_write_seq(0, record_seq)
            .map_err(record_error)?;

        // EncryptedExtensions (RFC 8446 §4.3.1)
        let alpn_name = neg.alpn.as_deref().map(ProtocolName);
        let alpn_items = alpn_name.map(|p| [p]);
        let mut ee_items: Vec<Extension<'_>> = Vec::with_capacity(3);
        if hello.server_name.is_some() {
            // RFC 6066 §3: a server that used the name "SHALL include an
            // extension of type "server_name" in the (extended) server
            // hello" with empty data (in EncryptedExtensions for TLS 1.3)
            ee_items.push(Extension::ServerNameAck);
        }
        if let Some(items) = &alpn_items {
            ee_items.push(Extension::Alpn(List::from_items(items)));
        }
        if hello.record_size_limit.is_some() {
            // RFC 8449 §4: an endpoint that receives the extension sends
            // its own
            ee_items.push(Extension::RecordSizeLimit(config.record_size_limit));
        }
        let encrypted_extensions = encode(&EncryptedExtensions {
            extensions: Extensions::new(&ee_items),
        })?;
        transcript
            .add(HandshakeType::ENCRYPTED_EXTENSIONS, &encrypted_extensions)
            .map_err(key_error)?;

        // Certificate: the body shared by every connection with this key
        let certificate = Arc::clone(neg.key.certificate_body(DtlsVersion::Dtls13));
        transcript
            .add(HandshakeType::CERTIFICATE, &certificate)
            .map_err(key_error)?;

        // CertificateVerify (RFC 8446 §4.4.3)
        let (scheme, signature) = neg
            .key
            .sign_certificate_verify(CertSide::Server, transcript.current().as_bytes())
            .map_err(|e| match e {
                dtls13_cert::CertError::Crypto(c) => Error::Crypto(c),
                _ => Error::Internal("signing"),
            })?;
        let certificate_verify = encode(&CertificateVerify {
            algorithm: scheme,
            signature: &signature,
        })?;
        transcript
            .add(HandshakeType::CERTIFICATE_VERIFY, &certificate_verify)
            .map_err(key_error)?;

        // Finished (RFC 8446 §4.4.4)
        let verify_data = server_hs
            .finished_verify_data(&transcript.current())
            .map_err(key_error)?;
        let finished = encode(&Finished {
            verify_data: verify_data.as_bytes(),
        })?;
        transcript
            .add(HandshakeType::FINISHED, &finished)
            .map_err(key_error)?;
        drop(server_hs);

        let (application_secrets, exporter) = handshake_schedule
            .into_application(&transcript.current())
            .map_err(key_error)?;
        let (server_app, client_app) = application_secrets.into_write_read(Side::Server);

        // the first flight (RFC 9147 §5.7): ServerHello in epoch 0, the rest
        // in epoch 2
        let mut send_seq = SendSequence::starting_at(u16::from(retry.is_some()));
        let mut flight =
            Flight::new(FlightConfig::dtls13()).map_err(|_| Error::Internal("flight"))?;
        let mut push = |epoch: u64, t: HandshakeType, body: Arc<[u8]>| -> Result<(), Error> {
            let seq = send_seq
                .next()
                .map_err(|_| Error::Internal("message_seq"))?;
            flight
                .push(epoch, t, seq, body)
                .map_err(|_| Error::Internal("flight"))
        };
        push(0, HandshakeType::SERVER_HELLO, server_hello.into())?;
        push(
            EPOCH_HANDSHAKE,
            HandshakeType::ENCRYPTED_EXTENSIONS,
            encrypted_extensions.into(),
        )?;
        push(EPOCH_HANDSHAKE, HandshakeType::CERTIFICATE, certificate)?;
        push(
            EPOCH_HANDSHAKE,
            HandshakeType::CERTIFICATE_VERIFY,
            certificate_verify.into(),
        )?;
        push(EPOCH_HANDSHAKE, HandshakeType::FINISHED, finished.into())?;
        flight.begin_transmission(now);

        // the client's next message follows its ClientHello
        let next = message_seq
            .checked_add(1)
            .ok_or(Error::illegal("ClientHello with the last message_seq"))?;
        let mut reassembler = Reassembler::starting_at(config.limits.reassembly.clone(), next)
            .map_err(|_| Error::Internal("reassembler"))?;
        // Every message the client may still send is protected (epoch 2 and
        // up), so unprotected fragments can only be replays or forgeries
        // (dtls13-fragment, `refuse_unprotected`).
        reassembler.refuse_unprotected();

        let negotiated = Negotiated {
            version: DtlsVersion::Dtls13,
            cipher_suite: suite.suite(),
            group: neg.group.name(),
            signature_scheme: scheme,
        };
        Ok(Self {
            config: Arc::clone(config),
            state: State::WaitFinished,
            record,
            reassembler,
            flight,
            timer: RetransmitTimer::new(config.timer).map_err(|_| Error::Internal("timer"))?,
            flight_needs_arm: true,
            acks: AckTracker::new(config.limits.max_ack_records)
                .map_err(|_| Error::Internal("ack tracker"))?,
            ack_now: false,
            transcript: Some(transcript),
            client_handshake: Some(client_hs),
            server_application: Some(server_app),
            client_application: Some(client_app),
            exporter: Some(exporter),
            negotiated,
            server_name: hello.server_name.map(str::to_owned),
            alpn: neg.alpn,
            client_random: hello.ch.random,
            events: VecDeque::new(),
            alert: None,
            deadline: now.checked_add(config.handshake_timeout),
            retire_handshake_at: None,
            budget: (!validated).then_some(Budget {
                received: datagram_len as u64,
                sent: 0,
            }),
            mtu: config.mtu,
            scratch: vec![0; config.mtu.max(64)],
            stats: Stats {
                datagrams_received: 1,
                bytes_received: datagram_len as u64,
                records_received: 1,
                ..Stats::default()
            },
            new_association_reported: false,
        })
    }

    // ------------------------------------------------------------ state

    /// Whether the handshake is still running.
    pub fn is_handshaking(&self) -> bool {
        self.state == State::WaitFinished
    }

    /// Whether the connection is over (closed or failed). Drain
    /// [`poll_transmit`](Self::poll_transmit) once more: it may hold a
    /// close_notify or a fatal alert.
    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    /// The parameters the handshake agreed on.
    pub fn negotiated(&self) -> Negotiated {
        self.negotiated
    }

    /// The host name the client asked for (server_name), if any.
    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    /// The negotiated application protocol (ALPN), if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// The `random` of the client's ClientHello: a ClientHello datagram
    /// with this random (see [`Acceptor::client_hello_random`](crate::Acceptor::client_hello_random))
    /// is a retransmission for this connection.
    pub fn client_random(&self) -> [u8; 32] {
        self.client_random
    }

    /// The counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The largest datagram [`poll_transmit`](Self::poll_transmit) writes.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Changes the largest datagram this connection sends, for example
    /// after a path MTU change. Retransmissions use the new size with
    /// smaller, overlapping fragments (RFC 9147 §5.5). Values below
    /// [`MIN_MTU`](crate::MIN_MTU) are raised to it.
    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu.max(crate::config::MIN_MTU);
        if self.scratch.len() < self.mtu {
            self.scratch.resize(self.mtu, 0);
        }
    }

    /// Bytes this connection holds, approximately: the fixed part, the
    /// reassembly buffer, the flight (shared bodies counted in full), the
    /// scratch buffer and the queues (docs/DESIGN.md §5.4).
    pub fn memory_usage(&self) -> usize {
        core::mem::size_of::<Self>()
            .saturating_add(self.reassembler.buffered_bytes())
            .saturating_add(self.flight.bytes())
            .saturating_add(self.scratch.capacity())
            .saturating_add(self.acks.len().saturating_mul(16))
            .saturating_add(
                self.events
                    .len()
                    .saturating_mul(core::mem::size_of::<Event>()),
            )
            .saturating_add(self.server_name.as_ref().map_or(0, String::len))
            .saturating_add(self.alpn.as_ref().map_or(0, Vec::len))
    }

    /// The next event, if any.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Exports keying material (RFC 8446 §7.5; for example DTLS-SRTP keys,
    /// RFC 5764). Available once the handshake is complete. No context and
    /// an empty context give the same output (RFC 8446 §7.5).
    ///
    /// # Errors
    ///
    /// [`Error::NotEstablished`] before the handshake is complete;
    /// [`Error::Config`] for an empty or too long label or output.
    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        if self.state != State::Established {
            return Err(Error::NotEstablished);
        }
        let exporter = self.exporter.as_ref().ok_or(Error::NotEstablished)?;
        exporter
            .export(label, context.unwrap_or(&[]), out)
            .map_err(|_| Error::Config("exporter label or length"))
    }

    // ------------------------------------------------------------ failure

    fn is_terminal(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    /// Ends the connection with `error`, queuing its alert (RFC 9147
    /// §5.10: alerts are sent once, not retransmitted).
    fn fail(&mut self, error: Error) {
        if self.is_terminal() {
            return;
        }
        self.state = State::Failed;
        if let Some(a) = error.alert() {
            self.alert = Some(PendingAlert { description: a });
        }
        self.events.push_back(Event::Failed(error));
    }

    // ------------------------------------------------------------ input

    /// Processes a datagram from the client: handshake messages, ACKs,
    /// alerts and application data. The application data is decrypted in
    /// place and returned as slices of `datagram`.
    ///
    /// Records that fail deprotection, replays, records of unknown epochs
    /// and unprotected records after the handshake are dropped silently
    /// (RFC 9147 §4.5.2) and counted in [`stats`](Self::stats).
    pub fn handle_datagram<'d>(&mut self, now: Instant, datagram: &'d mut [u8]) -> Incoming<'d> {
        let mut items = [(0usize, 0usize); MAX_INCOMING_RECORDS];
        let mut numbers = [(0u64, 0u64); MAX_INCOMING_RECORDS];
        let mut len = 0usize;
        if self.is_terminal() {
            return Incoming::new(datagram, items, 0);
        }
        self.stats.datagrams_received += 1;
        self.stats.bytes_received += datagram.len() as u64;
        if let Some(b) = &mut self.budget {
            b.received = b.received.saturating_add(datagram.len() as u64);
        }
        if let Some((_, frag)) = wire::first_client_hello(datagram) {
            self.on_client_hello(now, &frag);
            return Incoming::new(datagram, items, 0);
        }
        let mut close_at: Option<(u64, u64)> = None;
        let mut cursor = DatagramCursor::new();
        while let Some(r) = self.record.open_next(datagram, &mut cursor) {
            let opened = match r {
                Ok(o) => o,
                Err(e) => {
                    match e.disposition() {
                        RecordDisposition::Fatal => {
                            self.fail(record_error(e));
                            break;
                        }
                        _ => self.stats.records_discarded += 1,
                    }
                    continue;
                }
            };
            self.stats.records_received += 1;
            let rn = RecordNumber {
                epoch: opened.epoch,
                sequence_number: opened.seq,
            };
            let protected = opened.is_protected();
            let range: Range<usize> = opened.plaintext.clone();
            let Some(body) = datagram.get(range.clone()) else {
                continue;
            };
            match opened.content_type {
                ContentType::HANDSHAKE => self.on_handshake_record(now, rn, protected, body),
                ContentType::ACK => self.on_ack_record(now, rn, protected, body),
                ContentType::ALERT => {
                    if self.on_alert_record(rn, protected, body) {
                        close_at = Some((rn.epoch, rn.sequence_number));
                    }
                }
                ContentType::APPLICATION_DATA => {
                    // RFC 9147 §5.8.1: "Implementations MUST either discard
                    // or buffer all application data records for epoch 3
                    // and above until they have received the Finished
                    // message from the peer." Epoch-3 keys are installed
                    // only then, so earlier records fail as unknown epoch.
                    if self.state == State::Established && rn.epoch >= 3 {
                        if let (Some(slot), Some(n)) = (items.get_mut(len), numbers.get_mut(len)) {
                            *slot = (range.start, range.end);
                            *n = (rn.epoch, rn.sequence_number);
                            len += 1;
                        } else {
                            self.stats.records_discarded += 1;
                        }
                    } else if protected && rn.epoch == EPOCH_HANDSHAKE {
                        // RFC 8446 §2: application data is never protected
                        // with handshake keys
                        self.fail(Error::unexpected("application data in the handshake epoch"));
                    } else {
                        self.stats.records_discarded += 1;
                    }
                }
                _ => {
                    // RFC 8446 §5: "If a TLS implementation receives an
                    // unexpected record type, it MUST terminate the
                    // connection with an "unexpected_message" alert."
                    // (ChangeCipherSpec is not used in DTLS 1.3, RFC 9147
                    // §5.)
                    if protected {
                        self.fail(Error::unexpected("unexpected record content type"));
                    } else {
                        self.stats.records_discarded += 1;
                    }
                }
            }
            if self.is_terminal() {
                break;
            }
        }
        // RFC 9147 §5.10: "Any data received with an epoch/sequence number
        // pair after that of a valid received closure alert MUST be
        // ignored."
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

    /// A ClientHello reached this connection.
    fn on_client_hello(&mut self, now: Instant, frag: &HandshakeFragment<'_>) {
        if wire::client_hello_random(frag) == Some(self.client_random) {
            // The client retransmitted its ClientHello: our flight may be
            // lost (RFC 9147 §5.8.1, case 3). Anyone can replay it, so the
            // resend is rate-limited (docs/DESIGN.md §5.5).
            if self.state == State::WaitFinished
                && !self.flight.is_fully_acked()
                && self.timer.on_peer_retransmit(now)
            {
                self.flight.begin_transmission(now);
                self.stats.retransmissions += 1;
            }
        } else if !self.new_association_reported {
            self.new_association_reported = true;
            self.events.push_back(Event::NewAssociationRequested);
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
        let mut dropped = false;
        let mut out_of_order = false;
        let mut frags =
            dtls13_codec::HandshakeFragments::with_limits(body, self.config.limits.codec)
                .peekable();
        while let Some(f) = frags.next() {
            let frag = match f {
                Ok(f) => f,
                Err(e) => {
                    if protected {
                        let alert = e.alert().unwrap_or(AlertDescription::DECODE_ERROR);
                        self.fail(Error::peer(alert, "malformed handshake fragment"));
                    } else {
                        self.stats.fragments_dropped += 1;
                    }
                    return;
                }
            };
            // RFC 8446 §5.1: "Handshake messages MUST NOT span key changes.
            // Implementations MUST verify that all messages immediately
            // preceding a key change align with a record boundary; if not,
            // then they MUST terminate the connection with an
            // "unexpected_message" alert." Finished and KeyUpdate precede
            // key changes.
            if protected
                && matches!(
                    frag.msg_type,
                    HandshakeType::FINISHED | HandshakeType::KEY_UPDATE
                )
                && frag.fragment_end() == u64::from(frag.length)
                && frags.peek().is_some()
            {
                self.fail(Error::unexpected(
                    "a message after Finished or KeyUpdate in one record",
                ));
                return;
            }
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
                    let alert = e.alert().unwrap_or(AlertDescription::ILLEGAL_PARAMETER);
                    self.fail(Error::peer(alert, fragment_reason(&e)));
                    return;
                }
                Err(_) => {
                    dropped = true;
                    self.stats.fragments_dropped += 1;
                }
            }
        }
        if protected && !dropped && (buffered || old) {
            // RFC 9147 §7: ACK what was processed or buffered, never what
            // was dropped ("Implementations MUST NOT acknowledge records
            // containing handshake messages or fragments which have not
            // been processed or buffered")
            self.acks.record(rn);
            if self.state == State::Established || out_of_order {
                // after the handshake every record is acknowledged (§7:
                // "ACKs SHOULD be sent once for each received and processed
                // handshake record"), and a gap is a sign of disruption
                // (§7.1)
                self.ack_now = true;
            } else if self.acks.deadline().is_none() {
                // §7.1: "set a timer for 1/4 the current retransmit timer
                // value when the first record in the flight is received"
                self.acks.schedule(now + self.timer.ack_delay());
            }
        }
        if !protected && old {
            // an unprotected old fragment: a replayed or retransmitted
            // ClientHello in a datagram that did not start with it
            self.stats.fragments_dropped += 1;
        }
        // RFC 9147 §7.2: "the receipt of any record responding to a given
        // flight MUST be taken as an implicit acknowledgement for the
        // entire flight to which it is responding" (only protected
        // fragments count, dtls13-fragment `has_started`)
        if self.state == State::WaitFinished
            && self.reassembler.has_started()
            && !self.flight.is_fully_acked()
        {
            self.flight.acknowledge_all();
            self.timer.disarm(now);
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
        let decoded = HandshakeMessage::decode(
            DtlsVersion::Dtls13,
            msg.msg_type,
            &msg.body,
            self.config.limits.codec,
        )
        .map_err(|e| {
            Error::peer(
                e.alert().unwrap_or(AlertDescription::DECODE_ERROR),
                "malformed handshake message",
            )
        })?;
        match (self.state, decoded) {
            (State::WaitFinished, HandshakeMessage::Finished(fin)) => {
                self.on_finished(now, fin, &msg.body)
            }
            // RFC 8446 §4.6.3 KeyUpdate and the other post-handshake
            // messages a client may send come with a later change; a
            // client's NewSessionTicket, a second ClientHello, or any
            // message out of order is unexpected (RFC 8446 §4: "a peer
            // which receives a handshake message in an unexpected order
            // MUST abort the handshake with an "unexpected_message"
            // alert").
            _ => Err(Error::unexpected("unexpected handshake message")),
        }
    }

    fn on_finished(&mut self, now: Instant, fin: Finished<'_>, body: &[u8]) -> Result<(), Error> {
        let transcript = self
            .transcript
            .as_mut()
            .ok_or(Error::Internal("no transcript"))?;
        let client_hs = self
            .client_handshake
            .as_ref()
            .ok_or(Error::Internal("no handshake secret"))?;
        // RFC 8446 §4.4.4: "Recipients of Finished messages MUST verify
        // that the contents are correct and if incorrect MUST terminate the
        // connection with a "decrypt_error" alert." Compared in constant
        // time by dtls13-keys.
        client_hs
            .verify_finished(
                &*self.config.provider,
                &transcript.current(),
                fin.verify_data,
            )
            .map_err(key_error)?;
        transcript
            .add(HandshakeType::FINISHED, body)
            .map_err(key_error)?;
        self.complete(now)
    }

    /// The client's Finished verified: switch to the application keys.
    fn complete(&mut self, now: Instant) -> Result<(), Error> {
        let client_app = self
            .client_application
            .as_ref()
            .ok_or(Error::Internal("no application secret"))?;
        // The client's epoch-2 records are in use now, so its epoch-3 keys
        // can be installed (dtls13-record `install_read`).
        self.record
            .install_read(client_app.read_keys().map_err(key_error)?)
            .map_err(record_error)?;
        let server_app = self
            .server_application
            .as_mut()
            .ok_or(Error::Internal("no application secret"))?;
        self.record
            .install_write(server_app.write_keys().map_err(key_error)?)
            .map_err(record_error)?;
        // Nothing of this connection is unprotected any more (dtls13-record
        // `refuse_unprotected`: a server calls it once the client's
        // Finished has verified).
        self.record.refuse_unprotected();
        self.state = State::Established;
        self.budget = None;
        self.deadline = None;
        self.transcript = None;
        self.client_handshake = None;
        // the flight is acknowledged by the client's flight (RFC 9147 §7.2);
        // nothing of it is sent again
        self.flight.clear();
        self.timer.disarm(now);
        // RFC 9147 §5.8.1: the server keeps answering a retransmitted final
        // flight with an ACK "for at least twice the default MSL"; then the
        // client's handshake keys go
        self.retire_handshake_at = now.checked_add(self.config.final_flight_linger);
        // RFC 9147 §5.7: the client's final flight "must be acknowledged
        // with an ACK message"
        self.ack_now = true;
        self.events.push_back(Event::HandshakeComplete);
        Ok(())
    }

    fn on_ack_record(&mut self, now: Instant, rn: RecordNumber, protected: bool, body: &[u8]) {
        if !protected {
            // An ACK in epoch 0 is not authenticated (dtls13-fragment
            // `on_ack`): its contents are never applied. A client that
            // cannot read our flight yet (EncryptedExtensions before the
            // ServerHello) sends an empty one (RFC 9147 §7.1), so it is
            // taken as a hint to resend, rate-limited like a retransmitted
            // ClientHello.
            self.stats.unprotected_ignored += 1;
            if self.state == State::WaitFinished
                && !self.flight.is_fully_acked()
                && self.timer.on_peer_retransmit(now)
            {
                self.flight.begin_transmission(now);
                self.stats.retransmissions += 1;
            }
            return;
        }
        let ack = match Ack::decode_exact(body) {
            Ok(a) => a,
            Err(e) => {
                let alert = e.alert().unwrap_or(AlertDescription::DECODE_ERROR);
                self.fail(Error::peer(alert, "malformed ACK"));
                return;
            }
        };
        match self.flight.on_ack(now, rn.epoch, ack.record_numbers.iter()) {
            Ok(outcome) => {
                if let Some(rtt) = outcome.rtt_sample {
                    self.timer.on_rtt_sample(rtt);
                }
                if outcome.complete {
                    self.timer.disarm(now);
                } else if self.state == State::WaitFinished {
                    // RFC 9147 §5.8.1 case 2: "upon receiving an ACK for a
                    // partial flight ... retransmits the unacknowledged
                    // portion of the flight"
                    self.flight.begin_transmission(now);
                }
            }
            Err(e) => {
                // RFC 9147 §7 and erratum 8108: an ACK naming a record of a
                // higher epoch than its own
                let alert = e.alert().unwrap_or(AlertDescription::ILLEGAL_PARAMETER);
                self.fail(Error::peer(alert, "ACK names a record of a higher epoch"));
            }
        }
    }

    /// Returns true for a valid close_notify.
    fn on_alert_record(&mut self, _rn: RecordNumber, protected: bool, body: &[u8]) -> bool {
        if !protected {
            // An unprotected alert is not authenticated: anyone who knows
            // the addresses can send one. It is ignored; a client that
            // really gave up stops answering and the handshake deadline
            // ends the connection.
            self.stats.unprotected_ignored += 1;
            return false;
        }
        let alert = match Alert::decode_exact(body) {
            Ok(a) => a,
            Err(e) => {
                let alert = e.alert().unwrap_or(AlertDescription::DECODE_ERROR);
                self.fail(Error::peer(alert, "malformed alert"));
                return false;
            }
        };
        match alert.description {
            AlertDescription::CLOSE_NOTIFY => {
                // RFC 8446 §6.1: "Each party MUST send a "close_notify"
                // alert before closing its write side of the connection"
                if !self.is_terminal() {
                    self.state = State::Closed;
                    self.alert = Some(PendingAlert {
                        description: AlertDescription::CLOSE_NOTIFY,
                    });
                    self.events.push_back(Event::PeerClosed);
                }
                true
            }
            // RFC 8446 §6.1: user_canceled is followed by close_notify
            AlertDescription::USER_CANCELED => false,
            other => {
                // RFC 8446 §6: all other alerts are fatal in TLS 1.3 ("Upon
                // receiving an error alert, the TLS implementation SHOULD
                // indicate an error to the application and MUST NOT allow
                // any further data to be sent or received")
                if !self.is_terminal() {
                    self.state = State::Failed;
                    self.events
                        .push_back(Event::Failed(Error::AlertReceived(other)));
                }
                false
            }
        }
    }

    // ------------------------------------------------------------ timers

    /// When [`handle_timeout`](Self::handle_timeout) should be called next:
    /// the retransmission timer, a delayed ACK, the handshake deadline, the
    /// end of the handshake keys' grace period.
    pub fn poll_timeout(&self) -> Option<Instant> {
        if self.is_terminal() {
            return None;
        }
        [
            self.timer.deadline(),
            self.acks.deadline(),
            if self.state == State::WaitFinished {
                self.deadline
            } else {
                None
            },
            self.retire_handshake_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Time passed: retransmits the flight on timeout (RFC 9147 §5.8.1),
    /// ends a handshake past its deadline or its retransmission limit
    /// ([`Error::HandshakeTimeout`]), and retires the client's handshake
    /// keys after the grace period.
    pub fn handle_timeout(&mut self, now: Instant) {
        if self.is_terminal() {
            return;
        }
        if self.state == State::WaitFinished && self.deadline.is_some_and(|d| now >= d) {
            self.fail(Error::HandshakeTimeout);
            return;
        }
        if self.timer.deadline().is_some_and(|d| now >= d) {
            match self.timer.on_timeout(now) {
                TimerAction::Retransmit => {
                    self.flight.begin_transmission(now);
                    self.stats.retransmissions += 1;
                }
                TimerAction::GiveUp if self.state == State::WaitFinished => {
                    self.fail(Error::HandshakeTimeout);
                    return;
                }
                _ => {}
            }
        }
        if self.retire_handshake_at.is_some_and(|t| now >= t) {
            self.retire_handshake_at = None;
            // fails only if the client never used epoch 3; then the keys
            // stay until it does
            let _ = self.record.retire_read(EPOCH_HANDSHAKE);
        }
    }

    // ------------------------------------------------------------ output

    /// Writes the next datagram to send into `out` (at most
    /// [`mtu`](Self::mtu) bytes) and returns its length, or `None` when
    /// there is nothing to send now. Call it until it returns `None` after
    /// every other call.
    ///
    /// A datagram packs, in order: a pending alert (sent once, RFC 9147
    /// §5.10), a due ACK, and records of the flight being transmitted (at
    /// most 10 records per transmission, RFC 9147 §5.8.3).
    pub fn poll_transmit(&mut self, now: Instant, out: &mut [u8]) -> Option<usize> {
        let limit = out.len().min(self.mtu);
        let out = out.get_mut(..limit)?;
        let mut pos = 0usize;
        if let Some(a) = self.alert.take() {
            if let Some(n) = self.seal_alert(a.description, out) {
                pos += n;
            }
            if self.is_terminal() {
                return self.sent(pos);
            }
        }
        if self.is_terminal() {
            return None;
        }
        if (self.ack_now || self.acks.is_due(now))
            && let Some(n) = out.get_mut(pos..).and_then(|o| self.seal_ack(o))
        {
            pos += n;
            self.ack_now = false;
            self.stats.acks_sent += 1;
        }
        pos = self.write_flight(now, out, pos);
        self.sent(pos)
    }

    fn sent(&mut self, len: usize) -> Option<usize> {
        if len == 0 {
            return None;
        }
        self.stats.datagrams_sent += 1;
        self.stats.bytes_sent += len as u64;
        if let Some(b) = &mut self.budget {
            b.sent = b.sent.saturating_add(len as u64);
        }
        Some(len)
    }

    /// Appends flight records to `out` from `pos`; returns the new end.
    fn write_flight(&mut self, now: Instant, out: &mut [u8], mut pos: usize) -> usize {
        let opts = SealOptions::default();
        // a protected record costs more than a DTLSPlaintext header (13)
        let overhead = self.record.overhead(&opts).max(wire::PLAINTEXT_HEADER_LEN);
        let mut sealed_any = false;
        loop {
            let mut room = out.len().saturating_sub(pos);
            if let Some(b) = &self.budget {
                // RFC 9147 §5.1: before the address is validated, at most
                // three times what the client sent
                room = room.min(b.left().saturating_sub(pos));
            }
            // a record with at least a handshake fragment header and a byte
            let Some(payload_room) = room
                .checked_sub(overhead)
                .filter(|&r| r > dtls13_fragment::HANDSHAKE_HEADER_LEN)
            else {
                break;
            };
            let payload_room = payload_room
                .min(self.record.max_payload(&opts))
                .min(self.scratch.len());
            let Some(buf) = self.scratch.get_mut(..payload_room) else {
                break;
            };
            let payload = match self.flight.next_record(buf) {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(FragmentError::BufferTooSmall { .. }) => break,
                Err(_) => {
                    self.fail(Error::Internal("flight"));
                    break;
                }
            };
            let Some(data) = self.scratch.get(..payload.len) else {
                break;
            };
            let Some(dst) = out.get_mut(pos..) else {
                break;
            };
            let sealed = if payload.epoch == 0 {
                self.record.seal_plaintext(payload.content_type, data, dst)
            } else {
                self.record
                    .seal(payload.epoch, payload.content_type, data, &opts, dst)
            };
            match sealed {
                Ok(s) => {
                    pos += s.len;
                    sealed_any = true;
                    self.flight.record_sent(RecordNumber {
                        epoch: s.epoch,
                        sequence_number: s.seq,
                    });
                }
                Err(e) => {
                    self.fail(if e.is_fatal() {
                        Error::Record(e)
                    } else {
                        Error::Internal("sealing a flight record")
                    });
                    break;
                }
            }
        }
        if sealed_any && self.flight_needs_arm && !self.flight.has_pending() {
            // RFC 9147 §5.8.1: "Once the messages have been sent, the
            // implementation then sets a retransmit timer and enters the
            // WAITING state."
            self.timer.arm(now);
            self.flight_needs_arm = false;
        }
        pos
    }

    /// Seals an ACK of the recorded records into `out`, in the highest
    /// sending epoch (RFC 9147 §7: "Implementations SHOULD simply use the
    /// highest current sending epoch ... After the handshake,
    /// implementations MUST use the highest available sending epoch").
    fn seal_ack(&mut self, out: &mut [u8]) -> Option<usize> {
        let epoch = self.record.current_write_epoch()?;
        let opts = SealOptions::default();
        let room = out
            .len()
            .checked_sub(self.record.overhead(&opts))?
            .min(self.record.max_payload(&opts))
            .min(self.scratch.len());
        let buf = self.scratch.get_mut(..room)?;
        let n = self.acks.write_ack(epoch, buf).ok()?;
        let body = self.scratch.get(..n)?;
        match self.record.seal(epoch, ContentType::ACK, body, &opts, out) {
            Ok(s) => Some(s.len),
            Err(e) => {
                if e.is_fatal() {
                    self.fail(Error::Record(e));
                }
                None
            }
        }
    }

    /// Seals an alert in the current write epoch (protected), or
    /// unprotected before any keys exist (docs/DESIGN.md §5.7).
    fn seal_alert(&mut self, description: AlertDescription, out: &mut [u8]) -> Option<usize> {
        let mut body = [0u8; 2];
        wire::fatal_alert(description).encode_into(&mut body).ok()?;
        let r = match self.record.current_write_epoch() {
            Some(epoch) => self.record.seal(
                epoch,
                ContentType::ALERT,
                &body,
                &SealOptions::default(),
                out,
            ),
            None => self.record.seal_plaintext(ContentType::ALERT, &body, out),
        };
        r.ok().map(|s| s.len)
    }

    // ------------------------------------------------------------ application

    /// Seals `data` as one application data record into `out` (one
    /// datagram) and returns its length. No internal queue: the record is
    /// in `out` when this returns.
    ///
    /// # Errors
    ///
    /// [`Error::NotEstablished`] before the handshake is complete;
    /// [`Error::Closed`] after it ended; [`Error::PayloadTooLarge`] when
    /// `data` does not fit in one record of one datagram (the MTU, `out`,
    /// the client's record_size_limit); [`Error::KeysExhausted`] when the
    /// sending keys reached their limit; a fatal record error ends the
    /// connection.
    pub fn send(&mut self, _now: Instant, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        match self.state {
            State::Established => {}
            State::WaitFinished => return Err(Error::NotEstablished),
            State::Closed | State::Failed => return Err(Error::Closed),
        }
        let epoch = self
            .record
            .current_write_epoch()
            .ok_or(Error::Internal("no write epoch"))?;
        let opts = SealOptions::default();
        let space = out.len().min(self.mtu);
        let max = self.record.max_payload_within(space, &opts);
        if data.len() > max {
            return Err(Error::PayloadTooLarge { max });
        }
        let out = out
            .get_mut(..space)
            .ok_or(Error::BufferTooSmall { needed: space })?;
        match self
            .record
            .seal(epoch, ContentType::APPLICATION_DATA, data, &opts, out)
        {
            Ok(s) => {
                self.stats.datagrams_sent += 1;
                self.stats.bytes_sent += s.len as u64;
                Ok(s.len)
            }
            Err(dtls13_record::RecordError::KeyExhausted { .. }) => Err(Error::KeysExhausted),
            Err(dtls13_record::RecordError::BufferTooSmall { needed }) => {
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

    /// Closes the connection: queues a close_notify (RFC 8446 §6.1) for
    /// [`poll_transmit`](Self::poll_transmit). Nothing is received or sent
    /// afterwards.
    pub fn close(&mut self, _now: Instant) {
        if self.is_terminal() {
            return;
        }
        self.state = State::Closed;
        self.alert = Some(PendingAlert {
            description: AlertDescription::CLOSE_NOTIFY,
        });
    }
}

fn fragment_reason(e: &FragmentError) -> &'static str {
    match e {
        FragmentError::MessageTooLarge { .. } => "handshake message too large",
        FragmentError::InconsistentLength { .. } => "fragments disagree on the length",
        FragmentError::InconsistentType { .. } => "fragments disagree on the type",
        FragmentError::ConflictingBytes { .. } => "retransmitted bytes changed",
        _ => "invalid handshake fragment",
    }
}
