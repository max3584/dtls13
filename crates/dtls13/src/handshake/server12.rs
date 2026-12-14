//! The DTLS 1.2 server connection (RFC 6347 §4.2, RFC 5246 §7.4, RFC 8422
//! §5, RFC 7627): the state machine after the acceptor validated the
//! client's address with a HelloVerifyRequest cookie.
//!
//! The handshake (RFC 6347 §4.2.4, after the cookie exchange):
//!
//! ```text
//! ClientHello (with cookie)       -->
//!                                      ServerHello
//!                                      Certificate
//!                                      ServerKeyExchange
//!                                      CertificateRequest*
//!                                 <--  ServerHelloDone          (flight 4)
//! Certificate*
//! ClientKeyExchange
//! CertificateVerify*
//! [ChangeCipherSpec]
//! Finished                        -->                           (flight 5)
//!                                      [ChangeCipherSpec]
//!                                 <--  Finished                 (flight 6)
//! ```
//!
//! Everything the client sends before its Finished is unprotected, so
//! anyone who knows the addresses can forge it. The connection therefore
//! takes the client's flight provisionally (docs/DESIGN.md §3.12, "As
//! implemented (M11)"): a refused message or a retransmission that
//! differs from what was taken starts the flight again instead of ending
//! the connection, and the faults of messages that do not stop the key
//! exchange (a refused certificate, a bad CertificateVerify, a message out
//! of order) are held until the client's Finished verifies, which proves
//! that the client sent them, and only then end the handshake.

use core::fmt;
use core::ops::Range;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use crate::cert::pki_types::{CertificateDer, UnixTime};
use crate::cert::{CertError, CertifiedKey, DTLS12_CLIENT_CERTIFICATE_TYPES};
use crate::codec::{
    Alert, AlertDescription, AlertLevel, Certificate12, CertificateRequest12, CertificateVerify,
    ClientKeyExchange, ContentType, Decode, DistinguishedName, DtlsVersion, Encode, Extension,
    Extensions, Finished, HandshakeFragment, HandshakeMessage, HandshakeType, List, NamedGroup,
    ProtocolName, ProtocolVersion, RecordNumber, ServerEcdhParams, ServerHello, ServerKeyExchange,
};
use crate::crypto::{KxGroup, KxPending, Tls12Suite};
use crate::fragment::{
    Flight, FlightConfig, FragmentError, Message, Protection, Push, Reassembler, RetransmitTimer,
    SendSequence, TimerAction,
};
use crate::keys::{KeyError, MasterSecret12, Side, Transcript12};
use crate::record::{DatagramCursor, Disposition as RecordDisposition, RecordError, RecordLayer12};

use crate::handshake::config::ServerConfig;
use crate::handshake::error::Error;
use crate::handshake::hello::Hello;
use crate::handshake::own_hello::{HelloSeen, OwnHello};
use crate::handshake::server::{
    Event, Incoming, KEY_UPDATE_RESERVE, MAX_INCOMING_RECORDS, Negotiated, Stats,
};
use crate::handshake::wire;

/// The groups DTLS 1.2 can use: the elliptic curves of RFC 8422 §5.1.1
/// (hybrid groups are TLS 1.3 only, docs/DESIGN.md §7.4).
const DTLS12_GROUPS: [NamedGroup; 3] = [
    NamedGroup::X25519,
    NamedGroup::SECP256R1,
    NamedGroup::SECP384R1,
];

/// The most messages of the client's flight 5 the connection keeps before
/// its ChangeCipherSpec: Certificate, ClientKeyExchange, CertificateVerify,
/// and a few out of order (each held as a fault until the Finished).
const MAX_FLIGHT_MESSAGES: usize = 8;

/// The most handshake fragments read from one record.
const MAX_FRAGMENTS_PER_RECORD: usize = 64;

/// What a DTLS 1.2 handshake negotiated from the ClientHello.
pub(crate) struct Params12 {
    pub suite: &'static Tls12Suite,
    pub group: &'static dyn KxGroup,
    pub key: Arc<CertifiedKey>,
    pub alpn: Option<Vec<u8>>,
}

/// The cipher suite: the server's first DTLS 1.2 suite the client offers.
pub(crate) fn choose_suite12(
    config: &ServerConfig,
    hello: &Hello<'_>,
) -> Option<&'static Tls12Suite> {
    config
        .suites12
        .iter()
        .copied()
        .find(|s| hello.ch.cipher_suites.contains(&s.suite()))
}

/// Negotiates a DTLS 1.2 handshake.
///
/// # Errors
///
/// The alert to send: protocol_version when the client does not offer
/// DTLS 1.2; inappropriate_fallback for TLS_FALLBACK_SCSV while the server
/// speaks DTLS 1.3 (RFC 7507 §3); the first rule the hello breaks;
/// handshake_failure without extended_master_secret (RFC 7627 §5.2) or
/// when nothing is in common; no_application_protocol (RFC 7301 §3.2).
pub(crate) fn negotiate12(config: &ServerConfig, hello: &Hello<'_>) -> Result<Params12, Error> {
    if !hello.offers_dtls12 {
        return Err(Error::NoCommonParameters {
            alert: AlertDescription::PROTOCOL_VERSION,
            what: "protocol version",
        });
    }
    // RFC 7507 §3: "If TLS_FALLBACK_SCSV appears in ClientHello.cipher_suites
    // and the highest protocol version supported by the server is higher
    // than the version indicated in ClientHello.client_version, the server
    // MUST respond with a fatal inappropriate_fallback alert". This path is
    // taken only when the client does not offer DTLS 1.3.
    if hello.fallback_scsv && config.supports(DtlsVersion::Dtls13) {
        return Err(Error::peer(
            AlertDescription::INAPPROPRIATE_FALLBACK,
            "TLS_FALLBACK_SCSV while DTLS 1.3 is supported",
        ));
    }
    if let Some(p) = hello.problem12 {
        return Err(p.into_error());
    }
    let no = |what| Error::NoCommonParameters {
        alert: AlertDescription::HANDSHAKE_FAILURE,
        what,
    };
    // RFC 7627 §5.2: "If the server receives a ClientHello without the
    // extension, it SHOULD abort the handshake if it does not wish to
    // interoperate with legacy clients." The server requires it
    // (docs/DESIGN.md §2, §5.9).
    if !hello.extended_master_secret {
        return Err(no("extended_master_secret"));
    }
    let suite = choose_suite12(config, hello).ok_or(no("cipher suite"))?;
    // RFC 8422 §5.1.1: the client's supported_groups; without it (§5.1:
    // the extension "SHOULD be sent") nothing restricts the server
    let group = config
        .groups
        .iter()
        .copied()
        .filter(|g| DTLS12_GROUPS.contains(&g.name()))
        .find(|g| !hello.sent_supported_groups || hello.groups.as_slice().contains(&g.name()))
        .ok_or(no("key exchange group"))?;
    let key = config
        .cert_resolver
        .resolve(&hello.info(DtlsVersion::Dtls12))
        .ok_or(no("certificate or signature scheme"))?;
    let alpn = if config.alpn.is_empty() || hello.alpn.as_slice().is_empty() {
        None
    } else {
        let chosen = config
            .alpn
            .iter()
            .find(|p| hello.alpn.as_slice().contains(&p.as_slice()))
            .ok_or(Error::NoCommonParameters {
                alert: AlertDescription::NO_APPLICATION_PROTOCOL,
                what: "application protocol",
            })?;
        Some(chosen.clone())
    };
    Ok(Params12 {
        suite,
        group,
        key,
        alpn,
    })
}

/// Everything the acceptor hands to a new DTLS 1.2 connection.
pub(crate) struct Setup12<'a> {
    pub now: Instant,
    pub hello: &'a Hello<'a>,
    pub client_hello: &'a [u8],
    pub message_seq: u16,
    pub record_seq: u64,
    pub params: Params12,
    /// The cookie exchange took place (the ServerHello then has
    /// message_seq 1, RFC 6347 §4.2.2) and validated the address.
    pub validated: bool,
    pub datagram_len: usize,
}

/// The ServerHello body (RFC 5246 §7.4.1.3) and its extensions.
fn server_hello_body(
    config: &ServerConfig,
    hello: &Hello<'_>,
    params: &Params12,
    random: [u8; 32],
) -> Result<Vec<u8>, Error> {
    let alpn_name = params.alpn.as_deref().map(ProtocolName);
    let alpn_items = alpn_name.map(|p| [p]);
    let mut ext: Vec<Extension<'_>> = Vec::with_capacity(6);
    // RFC 5746 §3.6: "the server MUST include an empty "renegotiation_info"
    // extension in the ServerHello message" when the client signalled
    // secure renegotiation (renegotiation itself is refused)
    if hello.secure_renegotiation {
        ext.push(Extension::RenegotiationInfo(&[]));
    }
    // RFC 7627 §5.2: the server "MUST include the "extended_master_secret"
    // extension in its ServerHello message"
    ext.push(Extension::ExtendedMasterSecret);
    // RFC 8422 §5.2: answered when the client sent it; uncompressed only
    if hello.sent_ec_point_formats {
        ext.push(Extension::EcPointFormats(&[0]));
    }
    // RFC 6066 §3: an empty server_name when the server used the name
    if hello.server_name.is_some() {
        ext.push(Extension::ServerNameAck);
    }
    if let Some(items) = &alpn_items {
        ext.push(Extension::Alpn(List::from_items(items)));
    }
    // RFC 8449 §4: an endpoint that receives record_size_limit sends its own
    if hello.record_size_limit.is_some() {
        ext.push(Extension::RecordSizeLimit(
            config
                .record_size_limit
                .min(crate::record::MAX_PLAINTEXT_LEN as u16),
        ));
    }
    encode(&ServerHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random,
        // no session resumption (docs/DESIGN.md §2): an empty session_id
        // (RFC 5246 §7.4.1.3: "the session will not be cached")
        legacy_session_id_echo: &[],
        cipher_suite: params.suite.suite(),
        legacy_compression_method: 0,
        extensions: Some(Extensions::new(&ext)),
    })
}

/// The CertificateRequest body (RFC 5246 §7.4.4, RFC 8422 §5.5), if the
/// configuration asks for client certificates: `ecdsa_sign` (which covers
/// Ed25519 too, RFC 8422 §5.5), the verifier's schemes that DTLS 1.2 may
/// use and its CA names.
fn certificate_request_body(config: &ServerConfig) -> Result<Option<Vec<u8>>, Error> {
    let Some(v) = config
        .client_verifier
        .as_ref()
        .filter(|v| v.offer_client_auth() || v.client_auth_mandatory())
    else {
        return Ok(None);
    };
    let schemes: Vec<_> = v
        .supported_schemes()
        .iter()
        .copied()
        .filter(|s| crate::cert::usable_for_handshake(DtlsVersion::Dtls12, *s))
        .collect();
    if schemes.is_empty() {
        return Err(Error::Config(
            "the client certificate verifier has no DTLS 1.2 signature scheme",
        ));
    }
    let hints: Vec<DistinguishedName<'_>> = v
        .root_hint_subjects()
        .iter()
        .map(|d| d.as_codec())
        .collect();
    encode(&CertificateRequest12 {
        certificate_types: DTLS12_CLIENT_CERTIFICATE_TYPES,
        supported_signature_algorithms: List::from_items(&schemes),
        certificate_authorities: List::from_items(&hints),
    })
    .map(Some)
}

/// The longest signature of the supported key types (DER ECDSA P-384).
const MAX_SIGNATURE_LEN: usize = 104;

/// The bytes a handshake fragment adds on the wire besides its data, at
/// most: the record header (13), the handshake header (12), and for a
/// protected record the explicit nonce and the tag (24), rounded up.
const FRAGMENT_OVERHEAD: usize = 50;

/// An upper bound of the bytes one transmission of the server's flight 4
/// takes, computed before the key exchange and the signature (as
/// `first_flight_bound` for DTLS 1.3, docs/DESIGN.md §3.13, "As implemented
/// (M9)").
pub(crate) fn first_flight_bound12(
    config: &ServerConfig,
    hello: &Hello<'_>,
    params: &Params12,
) -> Result<usize, Error> {
    let server_hello = server_hello_body(config, hello, params, [0; 32])?.len();
    let certificate = params.key.certificate_body(DtlsVersion::Dtls12).len();
    let share = params.group.name().server_share_len().unwrap_or(97);
    // curve_type, named_curve, the point, scheme, the signature
    let ske = 1 + 2 + 1 + share + 2 + 2 + MAX_SIGNATURE_LEN;
    let cr = certificate_request_body(config)?.map_or(0, |b| b.len());
    let bodies = [server_hello, certificate, ske, cr, 0];
    let bytes: usize = bodies.iter().sum();
    let room = config.mtu.saturating_sub(FRAGMENT_OVERHEAD).max(1);
    let fragments = bodies
        .len()
        .saturating_add(bytes.div_ceil(room))
        .saturating_add(bytes.div_ceil(room));
    Ok(bytes.saturating_add(fragments.saturating_mul(FRAGMENT_OVERHEAD)))
}

fn encode(msg: &impl Encode) -> Result<Vec<u8>, Error> {
    msg.encode_to_vec().map_err(|_| Error::Internal("encoding"))
}

fn key_error(e: KeyError) -> Error {
    match e {
        KeyError::BadFinished => {
            Error::peer(AlertDescription::DECRYPT_ERROR, "Finished does not verify")
        }
        _ => Error::Internal("key schedule"),
    }
}

fn record_error(e: RecordError) -> Error {
    if e.is_fatal() {
        match e {
            RecordError::InvalidRecordSizeLimit(_) => Error::illegal("record_size_limit below 64"),
            _ => Error::Record(e),
        }
    } else {
        Error::Internal("record layer refused")
    }
}

/// The state of the handshake: which message of the client's flight 5
/// comes next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// A CertificateRequest was sent: the client's Certificate.
    WaitCertificate,
    /// The ClientKeyExchange.
    WaitClientKeyExchange,
    /// The client sent a certificate: its CertificateVerify.
    WaitCertificateVerify,
    /// The ChangeCipherSpec (RFC 6347 §4.1: it moves the client to epoch 1).
    WaitChangeCipherSpec,
    /// The Finished, protected.
    WaitFinished,
    /// The handshake is complete.
    Established,
    /// close_notify was sent or received.
    Closed,
    /// A fatal error, sent or received.
    Failed,
}

/// An alert waiting to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingAlert {
    description: AlertDescription,
}

/// A handshake message the connection keeps: who sent it, its type, its
/// `message_seq` and its body.
#[derive(Clone, Debug)]
struct Logged {
    sender: Side,
    msg_type: HandshakeType,
    seq: u16,
    body: Arc<[u8]>,
}

impl Logged {
    /// The message as the transcript has it: the DTLS header as if
    /// unfragmented, then the body (RFC 6347 §4.2.6).
    fn append_to(&self, out: &mut Vec<u8>) {
        let [_, a, b, c] = u32::try_from(self.body.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes();
        let [s0, s1] = self.seq.to_be_bytes();
        out.extend_from_slice(&[self.msg_type.0, a, b, c, s0, s1, 0, 0, 0, a, b, c]);
        out.extend_from_slice(&self.body);
    }
}

/// The anti-amplification budget of a connection whose address is not
/// validated yet (RFC 6347 §4.2.1; RFC 9147 §5.1: three times what the
/// client sent).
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

/// One DTLS 1.2 server connection, behind
/// [`ServerConnection`](crate::handshake::ServerConnection).
pub(crate) struct Connection12 {
    config: Arc<ServerConfig>,
    state: State,
    record: RecordLayer12,
    /// The next sequence number of an unprotected record we send, carried
    /// to a new record layer when the client's flight starts again.
    plain_next: u64,
    /// The epoch we send in: 0 until our ChangeCipherSpec, then 1.
    write_epoch: u64,
    reassembler: Reassembler,
    /// Flight 4, then flight 6.
    flight: Flight,
    timer: RetransmitTimer,
    flight_needs_arm: bool,
    send_seq: SendSequence,
    suite: &'static Tls12Suite,
    /// Our ECDHE key pair, kept until the handshake completes: a
    /// ClientKeyExchange that turns out to be forged leaves it for the
    /// genuine one.
    kx: Option<Box<dyn KxPending>>,
    /// The ClientHello and our flight 4: the start of every transcript.
    prefix: Vec<Logged>,
    /// The message_seq of the first message of the client's flight 5.
    flight_start: u16,
    /// The messages of flight 5 taken so far (before the ChangeCipherSpec).
    client_msgs: Vec<Logged>,
    transcript: Option<Transcript12>,
    master: Option<MasterSecret12>,
    /// We sent a CertificateRequest.
    asks_certificate: bool,
    client_chain: Vec<CertificateDer<'static>>,
    client_verified: bool,
    /// A fault of an unprotected message that did not stop the key
    /// exchange; it ends the handshake once the client's Finished proves
    /// that the client sent it.
    pending_failure: Option<Error>,
    /// The last unprotected message refused (it started the flight again);
    /// reported if the handshake times out.
    rejected: Option<Error>,
    /// A ChangeCipherSpec arrived before the messages before it were all
    /// taken (reordering).
    ccs_seen: bool,
    /// A protected record of the client deprotected: its flight 5 is
    /// genuine and is never started again.
    confirmed: bool,
    /// The client started its flight 5 (the first message was taken): our
    /// flight 4 needs no more retransmissions on the timer.
    flight4_answered: bool,
    peer_record_size_limit: Option<u16>,
    peer_certificates: Option<Vec<CertificateDer<'static>>>,
    negotiated: Negotiated,
    server_name: Option<String>,
    alpn: Option<Vec<u8>>,
    own_hello: OwnHello,
    server_random: [u8; 32],
    events: VecDeque<Event>,
    alert: Option<PendingAlert>,
    /// Warning alerts to send (no_renegotiation).
    warnings: u8,
    deadline: Option<Instant>,
    /// When flight 6 is dropped: the client's retransmitted flight 5 is
    /// answered with it until then (RFC 6347 §4.2.4: "for at least twice
    /// the default MSL").
    final_flight_until: Option<Instant>,
    last_activity: Instant,
    budget: Option<Budget>,
    mtu: usize,
    scratch: Vec<u8>,
    stats: Stats,
    new_association_reported: bool,
}

impl fmt::Debug for Connection12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection12")
            .field("state", &self.state)
            .field("negotiated", &self.negotiated)
            .field("server_name", &self.server_name)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

impl Connection12 {
    /// Makes the connection for a ClientHello the acceptor validated, and
    /// its flight 4: ServerHello, Certificate, ServerKeyExchange,
    /// CertificateRequest (with a client certificate verifier),
    /// ServerHelloDone, all unprotected (RFC 6347 §4.2.4, RFC 8422 §2).
    pub(crate) fn accept(config: &Arc<ServerConfig>, setup: Setup12<'_>) -> Result<Self, Error> {
        let Setup12 {
            now,
            hello,
            client_hello,
            message_seq,
            record_seq,
            params,
            validated,
            datagram_len,
        } = setup;
        let suite = params.suite;
        let provider = &*config.provider;
        let kx = params.group.start()?;

        let mut random = [0u8; 32];
        provider.fill_random(&mut random)?;
        if config.supports(DtlsVersion::Dtls13) {
            // RFC 8446 §4.1.3 (RFC 9147 §5.3 applies it to DTLS): "If
            // negotiating TLS 1.2, TLS 1.3 servers MUST set the last 8
            // bytes of their Random value to the bytes: 44 4F 57 4E 47 52
            // 44 01"
            random[24..].copy_from_slice(&crate::codec::DOWNGRADE_SENTINEL_DTLS12);
        }
        let server_hello = server_hello_body(config, hello, &params, random)?;
        let certificate = Arc::clone(params.key.certificate_body(DtlsVersion::Dtls12));
        // ServerKeyExchange (RFC 8422 §5.4): the ECDH parameters signed
        // with the client's and our random
        let ecdh_params = ServerEcdhParams {
            named_curve: params.group.name(),
            public: kx.share(),
        };
        let params_bytes = encode(&ecdh_params)?;
        let content = crate::cert::dtls12_server_key_exchange_content(
            &hello.ch.random,
            &random,
            &params_bytes,
        );
        let signature = params.key.sign(&content).map_err(|e| match e {
            CertError::Crypto(c) => Error::Crypto(c),
            _ => Error::Internal("signing"),
        })?;
        let scheme = params.key.scheme();
        let server_key_exchange = encode(&ServerKeyExchange {
            params: ecdh_params,
            signed_params: CertificateVerify {
                algorithm: scheme,
                signature: &signature,
            },
        })?;
        let certificate_request = certificate_request_body(config)?;

        // RFC 6347 §4.2.2: after a HelloVerifyRequest (message_seq 0) the
        // ServerHello is message 1, whatever message_seq ClientHello2 has
        // (a validated hello came after our HelloVerifyRequest)
        let mut send_seq = SendSequence::starting_at(u16::from(validated));
        let mut flight =
            Flight::new(FlightConfig::dtls12()).map_err(|_| Error::Internal("flight"))?;
        let mut prefix = vec![Logged {
            sender: Side::Client,
            msg_type: HandshakeType::CLIENT_HELLO,
            seq: message_seq,
            body: client_hello.into(),
        }];
        let mut messages: Vec<(HandshakeType, Arc<[u8]>)> = vec![
            (HandshakeType::SERVER_HELLO, server_hello.into()),
            (HandshakeType::CERTIFICATE, certificate),
            (
                HandshakeType::SERVER_KEY_EXCHANGE,
                server_key_exchange.into(),
            ),
        ];
        let asks_certificate = certificate_request.is_some();
        if let Some(cr) = certificate_request {
            messages.push((HandshakeType::CERTIFICATE_REQUEST, cr.into()));
        }
        messages.push((HandshakeType::SERVER_HELLO_DONE, Arc::from(&[][..])));
        for (msg_type, body) in messages {
            let seq = send_seq
                .next()
                .map_err(|_| Error::Internal("message_seq"))?;
            flight
                .push(0, msg_type, seq, Arc::clone(&body))
                .map_err(|_| Error::Internal("flight"))?;
            prefix.push(Logged {
                sender: Side::Server,
                msg_type,
                seq,
                body,
            });
        }
        flight.begin_transmission(now);

        let flight_start = message_seq
            .checked_add(1)
            .ok_or(Error::illegal("ClientHello with the last message_seq"))?;
        let reassembler = Reassembler::starting_at(config.limits.reassembly.clone(), flight_start)
            .map_err(|_| Error::Internal("reassembler"))?;
        let mut record = new_record_layer(config, suite, hello.record_size_limit)?;
        // RFC 6347 §4.2.1 asks the HelloVerifyRequest to reuse the
        // ClientHello's record number; the ServerHello reuses ClientHello2's
        // (as dimpl and OpenSSL do), so the server's epoch-0 numbers stay
        // unique without state
        record
            .advance_write_seq(0, record_seq)
            .map_err(record_error)?;
        let negotiated = Negotiated {
            version: DtlsVersion::Dtls12,
            cipher_suite: suite.suite(),
            group: params.group.name(),
            signature_scheme: scheme,
        };
        let mut conn = Self {
            config: Arc::clone(config),
            state: State::WaitClientKeyExchange,
            record,
            plain_next: record_seq,
            write_epoch: 0,
            reassembler,
            flight,
            timer: RetransmitTimer::new(config.timer).map_err(|_| Error::Internal("timer"))?,
            flight_needs_arm: true,
            send_seq,
            suite,
            kx: Some(kx),
            prefix,
            flight_start,
            client_msgs: Vec::new(),
            transcript: None,
            master: None,
            asks_certificate,
            client_chain: Vec::new(),
            client_verified: false,
            pending_failure: None,
            rejected: None,
            ccs_seen: false,
            confirmed: false,
            flight4_answered: false,
            peer_record_size_limit: hello.record_size_limit,
            peer_certificates: None,
            negotiated,
            server_name: hello.server_name.map(str::to_owned),
            alpn: params.alpn,
            own_hello: OwnHello::new(message_seq, client_hello, hello.ch.random),
            server_random: random,
            events: VecDeque::new(),
            alert: None,
            warnings: 0,
            deadline: now.checked_add(config.handshake_timeout),
            final_flight_until: None,
            last_activity: now,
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
        };
        conn.start_flight5()?;
        Ok(conn)
    }

    /// (Re)starts taking the client's flight 5: the transcript from the
    /// ClientHello and flight 4, nothing of the client's flight yet.
    fn start_flight5(&mut self) -> Result<(), Error> {
        let mut transcript = Transcript12::new(self.suite);
        for m in &self.prefix {
            transcript
                .add(m.sender, m.msg_type, m.seq, &m.body)
                .map_err(key_error)?;
        }
        self.transcript = Some(transcript);
        self.master = None;
        self.client_msgs.clear();
        self.client_chain.clear();
        self.client_verified = false;
        self.pending_failure = None;
        self.ccs_seen = false;
        self.state = if self.asks_certificate {
            State::WaitCertificate
        } else {
            State::WaitClientKeyExchange
        };
        Ok(())
    }

    /// Starts the client's flight 5 again after an unprotected message was
    /// refused or a retransmission differed from what was taken: a new
    /// record layer (the keys came from a ClientKeyExchange that may be
    /// forged; a layer takes its keys once), a new reassembler from the
    /// flight's first message, the transcript of flight 4.
    fn restart_flight5(&mut self, now: Instant) -> Result<(), Error> {
        let mut record = new_record_layer(&self.config, self.suite, self.peer_record_size_limit)?;
        record
            .advance_write_seq(0, self.plain_next)
            .map_err(record_error)?;
        self.record = record;
        self.reassembler =
            Reassembler::starting_at(self.config.limits.reassembly.clone(), self.flight_start)
                .map_err(|_| Error::Internal("reassembler"))?;
        // what answered flight 4 may have been forged: retransmit it on the
        // timer again until the client's flight is taken anew (a client
        // that has flight 4 answers a retransmission of it by resending its
        // own, RFC 6347 §4.2.4)
        if self.flight4_answered {
            self.flight4_answered = false;
            self.timer.arm(now);
        }
        self.start_flight5()
    }

    // ------------------------------------------------------------ state

    pub fn is_handshaking(&self) -> bool {
        matches!(
            self.state,
            State::WaitCertificate
                | State::WaitClientKeyExchange
                | State::WaitCertificateVerify
                | State::WaitChangeCipherSpec
                | State::WaitFinished
        )
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    fn is_terminal(&self) -> bool {
        self.is_closed()
    }

    pub fn negotiated(&self) -> Negotiated {
        self.negotiated
    }

    pub fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.peer_certificates.as_deref()
    }

    pub fn client_random(&self) -> [u8; 32] {
        self.own_hello.random()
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
        let logged = |v: &[Logged]| v.iter().map(|m| m.body.len()).sum::<usize>();
        core::mem::size_of::<Self>()
            .saturating_add(self.reassembler.buffered_bytes())
            .saturating_add(self.flight.bytes())
            .saturating_add(self.scratch.capacity())
            .saturating_add(logged(&self.prefix))
            .saturating_add(logged(&self.client_msgs))
            .saturating_add(
                self.events
                    .len()
                    .saturating_mul(core::mem::size_of::<Event>()),
            )
            .saturating_add(self.server_name.as_ref().map_or(0, String::len))
            .saturating_add(self.own_hello.len())
            .saturating_add(self.alpn.as_ref().map_or(0, Vec::len))
            .saturating_add(chain_bytes(&self.client_chain))
            .saturating_add(self.peer_certificates.as_deref().map_or(0, chain_bytes))
    }

    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), Error> {
        if self.state != State::Established {
            return Err(Error::NotEstablished);
        }
        let master = self.master.as_ref().ok_or(Error::NotEstablished)?;
        master
            .export(
                label,
                &self.own_hello.random(),
                &self.server_random,
                context,
                out,
            )
            .map_err(|_| Error::Config("exporter label, context or length"))
    }

    pub(crate) fn claims_client_hello(&self, frag: &HandshakeFragment<'_>) -> bool {
        self.own_hello.claims(frag)
    }

    // ------------------------------------------------------------ failure

    /// Ends the connection with `error`, queuing its alert (sent once).
    fn fail(&mut self, error: Error) {
        if self.is_terminal() {
            return;
        }
        self.state = State::Failed;
        // DTLS 1.2 has no certificate_required (RFC 5246 §7.4.6)
        let alert = match &error {
            Error::Certificate(e) => e.alert_for(DtlsVersion::Dtls12),
            e => e.alert(),
        };
        if let Some(a) = alert {
            self.alert = Some(PendingAlert { description: a });
        }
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
            let protected = opened.is_protected();
            if protected {
                self.last_activity = now;
                // the client has keys from our ServerKeyExchange and the
                // ClientKeyExchange taken: both are genuine
                self.own_hello.confirm();
                self.confirmed = true;
            }
            let rn = RecordNumber {
                epoch: opened.epoch,
                sequence_number: opened.seq,
            };
            let range: Range<usize> = opened.plaintext.clone();
            let Some(body) = datagram.get(range.clone()) else {
                continue;
            };
            match opened.content_type {
                ContentType::HANDSHAKE => self.on_handshake_record(now, protected, body),
                ContentType::CHANGE_CIPHER_SPEC => self.on_change_cipher_spec(now, protected, body),
                ContentType::ALERT => {
                    if self.on_alert_record(protected, body) {
                        close_at = Some((rn.epoch, rn.sequence_number));
                    }
                }
                ContentType::APPLICATION_DATA => {
                    // RFC 6347 §4.1: application data of a new epoch before
                    // the handshake completes may be discarded; it never
                    // comes unprotected
                    if self.state == State::Established && protected {
                        if let (Some(slot), Some(n)) = (items.get_mut(len), numbers.get_mut(len)) {
                            *slot = (range.start, range.end);
                            *n = (rn.epoch, rn.sequence_number);
                            len += 1;
                        } else {
                            self.stats.records_discarded += 1;
                        }
                    } else {
                        self.stats.records_discarded += 1;
                    }
                }
                _ => {
                    // RFC 5246 §6: "If a TLS implementation receives an
                    // unexpected record type, it MUST send an
                    // unexpected_message alert" (heartbeat, ACK, connection
                    // ID records: none was negotiated)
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
        // RFC 9147 §5.10 (and RFC 5246 §7.2.1): data after a valid
        // close_notify is ignored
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
        match self.own_hello.seen(frag) {
            HelloSeen::Other => {}
            HelloSeen::Retransmission => {
                // RFC 6347 §4.2.4: the client retransmitted ClientHello2,
                // so flight 4 may be lost. Anyone can replay it, so the
                // resend is rate-limited (docs/DESIGN.md §5.5).
                if self.is_handshaking() && self.timer.on_peer_retransmit(now) {
                    self.resend_flight(now);
                }
            }
            HelloSeen::NewAssociation => {
                if !self.new_association_reported {
                    self.new_association_reported = true;
                    self.events.push_back(Event::NewAssociationRequested);
                }
            }
        }
    }

    fn resend_flight(&mut self, now: Instant) {
        self.flight.begin_transmission(now);
        self.stats.retransmissions += 1;
    }

    /// Whether an unprotected fragment of a message of flight 5 that was
    /// already taken agrees with what was taken.
    fn agrees_with_taken(&self, frag: &HandshakeFragment<'_>) -> bool {
        let Some(m) = self.client_msgs.iter().find(|m| m.seq == frag.message_seq) else {
            return true;
        };
        let start = frag.fragment_offset as usize;
        m.msg_type == frag.msg_type
            && frag.length as usize == m.body.len()
            && start
                .checked_add(frag.fragment.len())
                .and_then(|end| m.body.get(start..end))
                == Some(frag.fragment)
    }

    fn on_handshake_record(&mut self, now: Instant, protected: bool, body: &[u8]) {
        let mut frags: Vec<HandshakeFragment<'_>> = Vec::new();
        for f in crate::codec::HandshakeFragments::with_limits(body, self.config.limits.codec) {
            match f {
                Ok(f) if frags.len() < MAX_FRAGMENTS_PER_RECORD => frags.push(f),
                Ok(_) => {
                    self.stats.fragments_dropped += 1;
                }
                Err(e) => {
                    if protected {
                        let alert = e.alert().unwrap_or(AlertDescription::DECODE_ERROR);
                        self.fail(Error::peer(alert, "malformed handshake fragment"));
                        return;
                    }
                    self.stats.fragments_dropped += 1;
                    break;
                }
            }
        }
        // A retransmission of the client's flight that differs from what was
        // taken: what was taken may be forged (it came unprotected). Until a
        // protected record of the client deprotects, start the flight
        // again from this record (docs/DESIGN.md §3.12, "As implemented
        // (M11)"). A forged differing copy costs the genuine client one
        // retransmission; nothing taken unprotected ends the connection.
        if !protected && self.is_handshaking() && !self.confirmed {
            let next = self.reassembler.next_seq();
            let differs = frags.iter().any(|f| {
                f.message_seq >= self.flight_start
                    && u32::from(f.message_seq) < next
                    && !self.agrees_with_taken(f)
            });
            if differs {
                self.stats.flight_restarts += 1;
                if let Err(e) = self.restart_flight5(now) {
                    self.fail(e);
                    return;
                }
            }
        }
        let protection = if protected {
            Protection::Protected
        } else {
            Protection::Unprotected
        };
        for frag in &frags {
            match self.reassembler.push(frag, protection) {
                Ok(Push::Old { .. }) => {
                    if !protected {
                        self.stats.fragments_dropped += 1;
                        continue;
                    }
                    self.on_old_protected(now, frag);
                }
                Ok(_) => {}
                Err(e) if e.is_fatal() => {
                    let alert = e.alert().unwrap_or(AlertDescription::ILLEGAL_PARAMETER);
                    self.fail(Error::peer(alert, fragment_reason(&e)));
                    return;
                }
                Err(_) => self.stats.fragments_dropped += 1,
            }
            if self.is_terminal() {
                return;
            }
        }
        self.process_messages(now);
    }

    /// A protected fragment of a message already taken.
    fn on_old_protected(&mut self, now: Instant, frag: &HandshakeFragment<'_>) {
        if self.state != State::Established {
            return;
        }
        if frag.msg_type == HandshakeType::FINISHED {
            // RFC 6347 §4.2.4: the client retransmitted flight 5, so our
            // flight 6 may be lost; the server "MUST respond to a retransmit
            // of the peer's last flight with a retransmit of the last
            // flight".
            // Rate-limited like every resend the peer causes.
            if self.final_flight_until.is_some() && self.timer.on_peer_retransmit(now) {
                self.resend_flight(now);
            }
        } else if frag.msg_type == HandshakeType::CLIENT_HELLO && frag.fragment_offset == 0 {
            // a renegotiating ClientHello starts again at message_seq 0
            // (RFC 6347 §4.2.2)
            self.refuse_renegotiation();
        }
    }

    /// RFC 5746 §4.4 / docs/DESIGN.md §2: renegotiation is never accepted;
    /// a no_renegotiation warning (RFC 5246 §7.2.2) and nothing else.
    fn refuse_renegotiation(&mut self) {
        self.warnings = self.warnings.saturating_add(1).min(4);
    }

    /// Takes the messages the reassembler completed, in order.
    fn process_messages(&mut self, now: Instant) {
        while !self.is_terminal() {
            match self.state {
                State::WaitCertificate
                | State::WaitClientKeyExchange
                | State::WaitCertificateVerify => {
                    // the unprotected part of flight 5; a protected message
                    // (the Finished, early) waits for the ChangeCipherSpec
                    if self.reassembler.next_ready_protection() != Some(Protection::Unprotected) {
                        return;
                    }
                    let Some(msg) = self.reassembler.pop() else {
                        return;
                    };
                    if !self.flight4_answered {
                        // RFC 6347 §4.2.4: the client's next flight answers
                        // ours; from the first message taken, not from an
                        // unprotected fragment alone (docs/DESIGN.md §3.12)
                        self.flight4_answered = true;
                        self.timer.disarm(now);
                    }
                    if let Err(e) = self.on_unprotected(msg) {
                        self.reject(now, e);
                        return;
                    }
                }
                State::WaitChangeCipherSpec => {
                    if !self.ccs_seen {
                        return;
                    }
                    self.accept_change_cipher_spec();
                }
                State::WaitFinished | State::Established => {
                    let Some(msg) = self.reassembler.pop() else {
                        return;
                    };
                    let r = if self.state == State::WaitFinished {
                        self.on_finished(now, &msg)
                    } else {
                        self.on_post_handshake(&msg)
                    };
                    if let Err(e) = r {
                        self.fail(e);
                    }
                }
                State::Closed | State::Failed => return,
            }
        }
    }

    /// An unprotected message of flight 5 was refused: the flight starts
    /// again (it may be forged), and the refusal is reported if the
    /// handshake times out.
    fn reject(&mut self, now: Instant, e: Error) {
        self.rejected = Some(e);
        self.stats.flight_restarts += 1;
        if let Err(e) = self.restart_flight5(now) {
            self.fail(e);
        }
    }

    /// Holds a fault for the client's Finished to confirm.
    fn hold(&mut self, e: Error) {
        if self.pending_failure.is_none() {
            self.pending_failure = Some(e);
        }
    }

    /// One unprotected message of flight 5. An `Err` refuses it (and
    /// restarts the flight); faults that leave the key exchange possible
    /// are held instead.
    fn on_unprotected(&mut self, msg: Message) -> Result<(), Error> {
        if self.client_msgs.len() >= MAX_FLIGHT_MESSAGES {
            return Err(Error::unexpected(
                "too many messages in the client's flight",
            ));
        }
        let body: Arc<[u8]> = msg.body.into();
        let decoded = HandshakeMessage::decode(
            DtlsVersion::Dtls12,
            msg.msg_type,
            &body,
            self.config.limits.codec,
        )
        .map_err(|e| {
            Error::peer(
                e.alert().unwrap_or(AlertDescription::DECODE_ERROR),
                "malformed handshake message",
            )
        })?;
        let logged = Logged {
            sender: Side::Client,
            msg_type: msg.msg_type,
            seq: msg.message_seq,
            body: Arc::clone(&body),
        };
        let mut shared = None;
        match (self.state, decoded) {
            (State::WaitCertificate, HandshakeMessage::Certificate12(cert)) => {
                self.on_certificate(cert)?;
            }
            (State::WaitClientKeyExchange, HandshakeMessage::ClientKeyExchange(cke)) => {
                shared = Some(self.on_client_key_exchange(cke)?);
            }
            (State::WaitCertificate, HandshakeMessage::ClientKeyExchange(cke)) => {
                // RFC 5246 §7.4.6: "If no suitable certificate is
                // available, the client MUST send a certificate message
                // containing no certificates"
                let s = self.on_client_key_exchange(cke)?;
                self.hold(Error::unexpected("ClientKeyExchange without Certificate"));
                shared = Some(s);
            }
            (State::WaitCertificateVerify, HandshakeMessage::CertificateVerify(cv)) => {
                self.on_certificate_verify(cv)?;
            }
            (State::WaitCertificate | State::WaitClientKeyExchange, _) => {
                // nothing to make keys from: the client's Finished could
                // not be read
                return Err(Error::unexpected("unexpected handshake message"));
            }
            (State::WaitCertificateVerify, _) => {
                // the keys do not cover it (RFC 7627 §3: the session hash
                // ends at the ClientKeyExchange), so a forgery here would
                // only spoil the transcript the genuine Finished is checked
                // against: refused, and the flight starts again
                return Err(Error::unexpected("CertificateVerify expected"));
            }
            (_, _) => {
                // after the ClientKeyExchange the Finished will tell
                self.hold(Error::unexpected("unexpected handshake message"));
            }
        }
        let transcript = self
            .transcript
            .as_mut()
            .ok_or(Error::Internal("no transcript"))?;
        transcript
            .add(Side::Client, logged.msg_type, logged.seq, &logged.body)
            .map_err(|_| Error::unexpected("handshake message out of order"))?;
        if let Some(shared) = shared {
            // RFC 7627 §3: the session hash runs through the
            // ClientKeyExchange
            let session_hash = transcript.current();
            let mut master =
                MasterSecret12::extended(self.suite, &shared, &session_hash).map_err(key_error)?;
            // RFC 5246 §6.3: the epoch-1 keys
            let keys = master
                .key_block(Side::Server, &self.own_hello.random(), &self.server_random)
                .map_err(key_error)?;
            self.record.install_keys(keys).map_err(record_error)?;
            self.master = Some(master);
        }
        self.client_msgs.push(logged);
        Ok(())
    }

    /// The client's Certificate (RFC 5246 §7.4.6, RFC 8422 §5.6).
    fn on_certificate(&mut self, cert: Certificate12<'_>) -> Result<(), Error> {
        let verifier = self
            .config
            .client_verifier
            .clone()
            .ok_or(Error::Internal("no client verifier"))?;
        let chain: Vec<CertificateDer<'static>> = cert
            .certificate_list
            .iter()
            .map(|c| CertificateDer::from(c.0.to_vec()))
            .collect();
        self.state = State::WaitClientKeyExchange;
        let Some((end_entity, intermediates)) = chain.split_first() else {
            // RFC 5246 §7.4.6: "If the client does not send any
            // certificates, the server MAY at its discretion either
            // continue the handshake without client authentication, or
            // respond with a fatal handshake_failure alert."
            if verifier.client_auth_mandatory() {
                self.hold(Error::Certificate(CertError::CertificateRequired));
            }
            return Ok(());
        };
        let now = UnixTime::since_unix_epoch(self.config.time.now());
        match verifier.verify_client_cert(end_entity, intermediates, now) {
            Ok(_) => self.client_verified = true,
            Err(e) if verifier.client_auth_mandatory() => self.hold(Error::Certificate(e)),
            Err(_) => self.client_verified = false,
        }
        self.client_chain = chain;
        Ok(())
    }

    /// The ClientKeyExchange (RFC 8422 §5.7): the ECDHE with our key pair.
    /// A point that is not on the curve (or the X25519 all-zero result)
    /// is refused (illegal_parameter, held as the refusal).
    fn on_client_key_exchange(
        &mut self,
        cke: ClientKeyExchange<'_>,
    ) -> Result<crate::crypto::SharedSecret, Error> {
        let kx = self.kx.as_ref().ok_or(Error::Internal("no key pair"))?;
        let shared = kx
            .agree(cke.public)
            .map_err(|e| Error::peer(e.alert(), "invalid ClientKeyExchange"))?;
        self.state = if self.client_chain.is_empty() {
            State::WaitChangeCipherSpec
        } else {
            State::WaitCertificateVerify
        };
        Ok(shared)
    }

    /// The client's CertificateVerify (RFC 5246 §7.4.8, RFC 8422 §5.8): a
    /// signature over every handshake message so far, in the form of RFC
    /// 6347 §4.2.6.
    fn on_certificate_verify(&mut self, cv: CertificateVerify<'_>) -> Result<(), Error> {
        self.state = State::WaitChangeCipherSpec;
        let verifier = self
            .config
            .client_verifier
            .clone()
            .ok_or(Error::Internal("no client verifier"))?;
        let mut content = Vec::new();
        for m in self.prefix.iter().chain(self.client_msgs.iter()) {
            m.append_to(&mut content);
        }
        let end_entity = self
            .client_chain
            .first()
            .ok_or(Error::Internal("no client certificate"))?;
        // RFC 5246 §7.4.8: a signature that fails ends the handshake (held
        // until the Finished shows it is the client's)
        if let Err(e) = verifier.verify_signature(
            DtlsVersion::Dtls12,
            &content,
            end_entity,
            cv.algorithm,
            cv.signature,
        ) {
            self.hold(Error::Certificate(e));
        }
        Ok(())
    }

    fn on_change_cipher_spec(&mut self, now: Instant, protected: bool, body: &[u8]) {
        if protected {
            // RFC 5246 §7.1: the ChangeCipherSpec moves to the next epoch,
            // so it is never protected by the keys it activates; there is
            // no renegotiation (docs/DESIGN.md §2)
            self.fail(Error::unexpected("ChangeCipherSpec in epoch 1"));
            return;
        }
        // RFC 5246 §7.1: "The message consists of a single byte of value 1"
        if body != [1] {
            self.stats.unprotected_ignored += 1;
            return;
        }
        match self.state {
            State::WaitChangeCipherSpec => {
                self.accept_change_cipher_spec();
                self.process_messages(now);
            }
            State::WaitCertificate
            | State::WaitClientKeyExchange
            | State::WaitCertificateVerify => {
                // early (reordered, or forged): taken once the messages
                // before it are (refuse_unprotected only then,
                // `dtls13::fragment`)
                self.ccs_seen = true;
            }
            // a retransmission, or a forgery
            _ => self.stats.unprotected_ignored += 1,
        }
    }

    /// The client's ChangeCipherSpec, after every message before it: what
    /// follows (the Finished) is protected, so unprotected fragments are
    /// refused from now on (`dtls13::fragment` `refuse_unprotected`).
    fn accept_change_cipher_spec(&mut self) {
        self.ccs_seen = false;
        self.state = State::WaitFinished;
        self.reassembler.refuse_unprotected();
    }

    /// The client's Finished (RFC 5246 §7.4.9): it proves the flight is the
    /// client's, so a held fault now ends the handshake; otherwise our
    /// ChangeCipherSpec and Finished (flight 6) complete it.
    fn on_finished(&mut self, now: Instant, msg: &Message) -> Result<(), Error> {
        if msg.msg_type != HandshakeType::FINISHED {
            return Err(Error::unexpected("unexpected handshake message"));
        }
        let fin = Finished::decode_exact(&msg.body).map_err(|e| {
            Error::peer(
                e.alert().unwrap_or(AlertDescription::DECODE_ERROR),
                "malformed Finished",
            )
        })?;
        let master = self.master.as_ref().ok_or(Error::Internal("no master"))?;
        let transcript = self
            .transcript
            .as_mut()
            .ok_or(Error::Internal("no transcript"))?;
        // compared in constant time by `dtls13::keys`
        let verified = master.verify_finished(
            &*self.config.provider,
            Side::Client,
            &transcript.current(),
            fin.verify_data,
        );
        if let Err(e) = verified {
            // The keys cover the flight only through the ClientKeyExchange
            // (RFC 7627 §3), so a Finished that decrypts proves those
            // messages but not the unprotected ones after it: a forged
            // CertificateVerify taken before the genuine one (lost, or
            // behind the Finished) makes the genuine Finished fail. Then
            // the flight starts again, as for any refused unprotected
            // message, and decrypt_error is the error if the handshake
            // times out (docs/DESIGN.md §3.12, "As implemented (M11)").
            let after_cke = self
                .client_msgs
                .last()
                .is_some_and(|m| m.msg_type != HandshakeType::CLIENT_KEY_EXCHANGE);
            if after_cke && matches!(e, KeyError::BadFinished) {
                self.reject(now, key_error(e));
                return Ok(());
            }
            return Err(key_error(e));
        }
        let master = self.master.as_ref().ok_or(Error::Internal("no master"))?;
        let transcript = self
            .transcript
            .as_mut()
            .ok_or(Error::Internal("no transcript"))?;
        if let Some(e) = self.pending_failure.take() {
            return Err(e);
        }
        transcript
            .add(
                Side::Client,
                HandshakeType::FINISHED,
                msg.message_seq,
                &msg.body,
            )
            .map_err(key_error)?;
        let verify_data = master
            .finished_verify_data(Side::Server, &transcript.current())
            .map_err(key_error)?;
        let finished = encode(&Finished {
            verify_data: verify_data.as_bytes(),
        })?;
        // flight 6: ChangeCipherSpec (epoch 0), Finished (epoch 1)
        let seq = self
            .send_seq
            .next()
            .map_err(|_| Error::Internal("message_seq"))?;
        let mut flight =
            Flight::new(FlightConfig::dtls12()).map_err(|_| Error::Internal("flight"))?;
        flight
            .push_change_cipher_spec(0)
            .map_err(|_| Error::Internal("flight"))?;
        flight
            .push(1, HandshakeType::FINISHED, seq, finished.into())
            .map_err(|_| Error::Internal("flight"))?;
        flight.begin_transmission(now);
        self.flight = flight;
        self.complete(now);
        Ok(())
    }

    /// The handshake is complete.
    fn complete(&mut self, now: Instant) {
        self.state = State::Established;
        self.write_epoch = 1;
        // RFC 6347 §4.2.4: the server's last flight has no timer; it is
        // sent again when the client retransmits flight 5, rate-limited
        // (a fresh count for this flight)
        self.flight_needs_arm = false;
        self.timer.arm(now);
        self.timer.disarm(now);
        self.final_flight_until = now.checked_add(self.config.final_flight_linger);
        // nothing unprotected is needed any more: a retransmitted flight 5
        // is recognised by its Finished, and a new ClientHello goes to the
        // acceptor (Acceptor::route)
        self.record.refuse_unprotected();
        self.budget = None;
        self.deadline = None;
        self.kx = None;
        self.prefix = Vec::new();
        self.client_msgs = Vec::new();
        self.transcript = None;
        self.rejected = None;
        self.own_hello.forget();
        let chain = core::mem::take(&mut self.client_chain);
        if self.client_verified && !chain.is_empty() {
            self.peer_certificates = Some(chain);
        }
        self.events.push_back(Event::HandshakeComplete);
    }

    /// A protected handshake message after the handshake.
    fn on_post_handshake(&mut self, msg: &Message) -> Result<(), Error> {
        match msg.msg_type {
            // docs/DESIGN.md §2: "A ClientHello or HelloRequest on an
            // established 1.2 connection is refused with a no_renegotiation
            // warning alert and otherwise ignored."
            HandshakeType::CLIENT_HELLO | HandshakeType::HELLO_REQUEST => {
                self.refuse_renegotiation();
                Ok(())
            }
            _ => Err(Error::unexpected("handshake message after the handshake")),
        }
    }

    /// Returns true for a valid close_notify.
    fn on_alert_record(&mut self, protected: bool, body: &[u8]) -> bool {
        if !protected {
            // not authenticated: ignored, as for DTLS 1.3 (docs/DESIGN.md
            // §3.12): a client that gave up stops answering and the
            // handshake deadline ends the connection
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
        if alert.description == AlertDescription::CLOSE_NOTIFY {
            // RFC 5246 §7.2.1: "The other party MUST respond with a
            // close_notify alert of its own"
            if !self.is_terminal() {
                self.state = State::Closed;
                self.alert = Some(PendingAlert {
                    description: AlertDescription::CLOSE_NOTIFY,
                });
                self.events.push_back(Event::PeerClosed);
            }
            return true;
        }
        if alert.level == AlertLevel::WARNING {
            // docs/DESIGN.md §5.7: other warnings are ignored in DTLS 1.2
            return false;
        }
        // RFC 5246 §7.2: a fatal alert ends the connection at once
        if !self.is_terminal() {
            self.state = State::Failed;
            self.events
                .push_back(Event::Failed(Error::AlertReceived(alert.description)));
        }
        false
    }

    // ------------------------------------------------------------ timers

    fn idle_deadline(&self) -> Option<Instant> {
        if self.is_handshaking() || self.is_terminal() {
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
            self.final_flight_until,
            self.idle_deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The handshake gave up: with the refusal of an unprotected message if
    /// there was one (it may have been the client's), else a timeout.
    fn time_out(&mut self) {
        let e = self.rejected.take().unwrap_or(Error::HandshakeTimeout);
        self.fail(e);
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        if self.is_terminal() {
            return;
        }
        if self.is_handshaking() && self.deadline.is_some_and(|d| now >= d) {
            self.time_out();
            return;
        }
        if self.idle_deadline().is_some_and(|d| now >= d) {
            self.alert = Some(PendingAlert {
                description: AlertDescription::CLOSE_NOTIFY,
            });
            self.fail(Error::IdleTimeout);
            return;
        }
        if self.timer.deadline().is_some_and(|d| now >= d) {
            match self.timer.on_timeout(now) {
                TimerAction::Retransmit => self.resend_flight(now),
                TimerAction::GiveUp if self.is_handshaking() => {
                    self.time_out();
                    return;
                }
                _ => {}
            }
        }
        if self.final_flight_until.is_some_and(|t| now >= t) {
            // RFC 6347 §4.2.4: "for at least twice the default MSL"
            self.final_flight_until = None;
            self.flight.clear();
        }
    }

    // ------------------------------------------------------------ output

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
        while self.warnings > 0 {
            let Some(n) = out
                .get_mut(pos..)
                .and_then(|o| self.seal_alert(AlertDescription::NO_RENEGOTIATION, o))
            else {
                break;
            };
            pos += n;
            self.warnings -= 1;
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

    /// Seals an alert in our current write epoch: unprotected before our
    /// ChangeCipherSpec, protected after it (RFC 5246 §7.2: alerts "are
    /// encrypted and compressed, as specified by the current connection
    /// state").
    fn seal_alert(&mut self, description: AlertDescription, out: &mut [u8]) -> Option<usize> {
        let mut body = [0u8; 2];
        wire::alert12(description).encode_into(&mut body).ok()?;
        if self.write_epoch == 1 {
            self.record
                .seal(ContentType::ALERT, &body, out)
                .ok()
                .map(|s| s.len)
        } else {
            let s = self
                .record
                .seal_plaintext(ContentType::ALERT, &body, out)
                .ok()?;
            self.plain_next = s.seq.saturating_add(1);
            Some(s.len)
        }
    }

    /// Appends records of the flight being transmitted to `out` from `pos`.
    fn write_flight(&mut self, now: Instant, out: &mut [u8], pos: usize) -> usize {
        let budget = self.budget.map(|b| b.left());
        match seal_flight12(
            &mut self.flight,
            &mut self.record,
            &mut self.scratch,
            budget,
            out,
            pos,
            &mut self.plain_next,
        ) {
            Ok((end, sealed_any)) => {
                if sealed_any && self.flight_needs_arm && !self.flight.has_pending() {
                    // RFC 6347 §4.2.4: once the flight is sent, the timer
                    self.timer.arm(now);
                    self.flight_needs_arm = false;
                }
                end
            }
            Err(e) => {
                self.fail(e);
                pos
            }
        }
    }

    // ------------------------------------------------------------ application

    pub fn send(&mut self, now: Instant, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        match self.state {
            State::Established => {}
            State::Closed | State::Failed => return Err(Error::Closed),
            _ => return Err(Error::NotEstablished),
        }
        // bounded by the protocol (the client's record_size_limit, else
        // 2^14 bytes; RFC 8449 §4, RFC 5246 §6.2.1), not by the MTU: see
        // `Connection13::send`
        let max = self.record.max_payload();
        if data.len() > max {
            return Err(Error::PayloadTooLarge { max });
        }
        let needed = data.len().saturating_add(self.record.overhead());
        if out.len() < needed {
            return Err(Error::BufferTooSmall { needed });
        }
        // DTLS 1.2 has no key update (docs/DESIGN.md §5.8): "the connection
        // is closed before a sequence number or AEAD limit is reached",
        // with KEY_UPDATE_RESERVE sequence numbers left for the
        // close_notify
        if let Some(u) = self.record.write_usage()
            && u.max_sealed.saturating_sub(u.sealed) <= KEY_UPDATE_RESERVE
        {
            self.close(now);
            return Err(Error::Closed);
        }
        match self.record.seal(ContentType::APPLICATION_DATA, data, out) {
            Ok(s) => {
                self.stats.datagrams_sent += 1;
                self.stats.bytes_sent += s.len as u64;
                Ok(s.len)
            }
            Err(RecordError::KeyExhausted { .. }) => {
                self.close(now);
                Err(Error::Closed)
            }
            Err(RecordError::BufferTooSmall { needed }) => Err(Error::BufferTooSmall { needed }),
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
        self.alert = Some(PendingAlert {
            description: AlertDescription::CLOSE_NOTIFY,
        });
    }
}

/// A record layer for `suite` with the record_size_limit of both sides
/// (RFC 8449 §4), when the client sent one.
fn new_record_layer(
    config: &ServerConfig,
    suite: &'static Tls12Suite,
    peer_limit: Option<u16>,
) -> Result<RecordLayer12, Error> {
    let mut record = RecordLayer12::new(suite, config.record.clone()).map_err(record_error)?;
    if let Some(limit) = peer_limit {
        record
            .set_peer_record_size_limit(limit)
            .map_err(record_error)?;
        record
            .set_local_record_size_limit(config.record_size_limit)
            .map_err(record_error)?;
    }
    Ok(record)
}

/// Appends records of `flight`'s current transmission to `out` from `pos`
/// (at most `budget` bytes in all, when the address is not validated):
/// the new end and whether anything was sealed.
fn seal_flight12(
    flight: &mut Flight,
    record: &mut RecordLayer12,
    scratch: &mut [u8],
    budget: Option<usize>,
    out: &mut [u8],
    mut pos: usize,
    plain_next: &mut u64,
) -> Result<(usize, bool), Error> {
    let overhead = record.overhead().max(wire::PLAINTEXT_HEADER_LEN);
    let mut sealed_any = false;
    loop {
        let mut room = out.len().saturating_sub(pos);
        if let Some(left) = budget {
            room = room.min(left.saturating_sub(pos));
        }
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
            Ok(None) | Err(FragmentError::BufferTooSmall { .. }) => break,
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
                if payload.epoch == 0 {
                    *plain_next = s.seq.saturating_add(1);
                }
                pos += s.len;
                sealed_any = true;
            }
            Err(e) if e.is_fatal() || matches!(e, RecordError::KeyExhausted { .. }) => {
                return Err(Error::Record(e));
            }
            Err(_) => return Err(Error::Internal("sealing a flight record")),
        }
    }
    Ok((pos, sealed_any))
}

fn chain_bytes(chain: &[CertificateDer<'static>]) -> usize {
    chain.iter().map(|c| c.as_ref().len()).sum()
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
