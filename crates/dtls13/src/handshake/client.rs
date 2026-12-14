//! The DTLS 1.3 client connection (RFC 9147, RFC 8446): the ClientHello
//! (and ClientHello2 after a HelloRetryRequest), the server's flight, the
//! client's final flight, then application data, KeyUpdates and close.
//!
//! **Unprotected input is provisional** (docs/DESIGN.md §3.12, "As
//! implemented (M13)"). Everything the server sends before its keys are in
//! use is unauthenticated: the HelloRetryRequest, the ServerHello, epoch-0
//! alerts and ACKs. Anyone who knows the two addresses can send those, so
//! none of them may end the handshake or keep it from completing:
//!
//! - epoch-0 alerts are ignored (remembered, and reported if the handshake
//!   then times out); epoch-0 ACKs are only a hint to resend;
//! - the HelloRetryRequest and the ServerHello are taken provisionally: a
//!   copy with other bytes at the same `message_seq` replaces them (the
//!   client goes back to that point, the newest copy wins) until a record
//!   of the server deprotects with the handshake keys of the ServerHello
//!   taken, which only a sender that saw the ClientHello can make;
//! - one that breaks a rule is refused without an alert and the client
//!   waits for another copy; the refusal is the error if the handshake
//!   times out.

use core::fmt;
use core::ops::Range;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

use crate::cert::pki_types::{CertificateDer, ServerName, UnixTime};
use crate::cert::{CertError, Side as CertSide};
use crate::codec::{
    Ack, Alert, AlertDescription, Certificate, CertificateRequest, CertificateVerify, CipherSuite,
    ClientHello, ContentType, Decode, DtlsVersion, Encode, EncryptedExtensions, Extension,
    ExtensionType, Extensions, Finished, HandshakeFragment, HandshakeMessage, HandshakeType,
    KeyShareEntry, KeyUpdate, KeyUpdateRequest, List, NamedGroup, ProtocolName, ProtocolVersion,
    RecordNumber, ServerHello, ServerName as SniName, SignatureScheme,
};
use crate::crypto::{CryptoProvider, KxPending, Tls13Suite};
use crate::fragment::{
    AckTracker, Flight, FlightConfig, Message, Protection, Push, Reassembler, RetransmitTimer,
    SendSequence, TimerAction,
};
use crate::keys::{
    EPOCH_APPLICATION, EPOCH_HANDSHAKE, Exporter, HandshakeSchedule, KeySchedule, LabelPrefix,
    Side, TrafficSecret, Transcript,
};
use crate::record::{
    DatagramCursor, Discard, Disposition as RecordDisposition, MAX_SEND_EPOCH, RecordError,
    RecordLayer13, SealOptions,
};

use crate::handshake::client_config::ClientConfig;
use crate::handshake::error::Error;
use crate::handshake::server::{
    Event, Incoming, KEY_UPDATE_RESERVE, KeyUpdateDirection, MAX_INCOMING_RECORDS,
    NO_LIMIT_INNER_PLAINTEXT, Negotiated, Stats, chain_bytes, encode, fragment_reason, key_error,
    record_error, seal_flight,
};
use crate::handshake::wire;

/// Where the handshake is (RFC 8446 §2, the client's side).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// A ClientHello is out; a HelloRetryRequest or ServerHello is next.
    WaitServerHello,
    /// The ServerHello was taken; EncryptedExtensions is next.
    WaitEncryptedExtensions,
    /// A CertificateRequest or the server's Certificate is next.
    WaitCertificateOrRequest,
    /// The CertificateRequest was taken; the server's Certificate is next.
    WaitCertificate,
    /// The server's CertificateVerify is next.
    WaitCertificateVerify,
    /// The server's Finished is next.
    WaitFinished,
    /// The handshake is complete; the final flight may still be waiting
    /// for its ACK.
    Established,
    /// close_notify was sent or received.
    Closed,
    /// A fatal error, sent or received.
    Failed,
}

/// A whole epoch-0 message of the server, as received.
#[derive(Clone, Debug)]
struct Taken {
    msg_type: HandshakeType,
    message_seq: u16,
    body: Vec<u8>,
}

impl Taken {
    /// Whether `frag` is a piece of this message with the same bytes.
    fn matches(&self, frag: &HandshakeFragment<'_>) -> bool {
        if frag.msg_type != self.msg_type
            || frag.message_seq != self.message_seq
            || frag.length as usize != self.body.len()
        {
            return false;
        }
        let start = frag.fragment_offset as usize;
        let Some(end) = start.checked_add(frag.fragment.len()) else {
            return false;
        };
        self.body.get(start..end) == Some(frag.fragment)
    }
}

/// The most ServerHellos the client keeps trial keys for before the
/// server's keys are confirmed (docs/DESIGN.md §3.12, "As implemented
/// (M13)").
const MAX_CANDIDATES: usize = 16;

/// The most HelloRetryRequests the client keeps. Only those whose
/// ClientHello2 went out make candidates of a ServerHello at message_seq
/// 1, so the forged ones the client never answered cost no candidates.
/// The table stays large: a genuine HelloRetryRequest not answered yet
/// (a forged one was first) is answered when the flight is ClientHello1
/// again and its copy comes, and with four entries forged ones pushed it
/// out first (tried: the simulator's adaptive forger stalled 34 of 10,000
/// seeds instead of 2).
const MAX_RETRIES: usize = 16;

/// The most epoch-0 messages of the server reassembled at once, and their
/// buffered bytes in all (each up to the ServerHello limit of
/// `ReassemblyLimits`, 4 KiB by default). The least recently added to gives
/// way (`on_hello_fragment`).
const MAX_COPIES: usize = 32;
const MAX_COPY_BYTES: usize = 64 * 1024;
/// New copies one datagram may start (more pieces of other lengths in it
/// are dropped): a genuine datagram carries a piece of one message, or of
/// two, so pushing out a copy in progress takes MAX_COPIES /
/// MAX_NEW_COPIES datagrams, not one datagram of many tiny pieces.
const MAX_NEW_COPIES: usize = 2;

/// The most protected records kept while no candidate's keys open them
/// (records of the server's flight that came before their ServerHello, or
/// while it was being reassembled), and their bytes in all.
const MAX_EARLY_RECORDS: usize = 16;
/// DTLS 1.2: the timer retransmissions of a ClientHello2 after which a
/// HelloVerifyRequest with another cookie is taken, without and with a
/// client certificate (`take_hello_verify_request`).
const HVR_SWITCH_AFTER: u32 = 2;
const HVR_SWITCH_AFTER_SIGNED: u32 = 3;
/// DTLS 1.2: whole messages of flight 4 kept (when full, one that is not
/// the newest of its slot gives way, `flight4_victim`).
const MAX_FLIGHT4_MESSAGES: usize = 16;
/// DTLS 1.2: their bytes in all.
const MAX_FLIGHT4_BYTES: usize = 64 * 1024;
/// DTLS 1.2: the flights checked and ruled out that are remembered.
const MAX_FLIGHT4_TRIED: usize = 1024;
/// DTLS 1.2: the flights checked when a message comes.
const MAX_FLIGHT4_CHECKS: usize = 8;
/// DTLS 1.2: the flights looked at per call (decoded; the signature only
/// counts towards `MAX_FLIGHT4_CHECKS`).
const MAX_FLIGHT4_SCAN: usize = 64;
/// DTLS 1.2: the earlier ClientHello2s kept.
const MAX_PREVIOUS_HELLOS: usize = 3;
const MAX_EARLY_BYTES: usize = 16 * 1024;

/// Which entry of a full table gives way to a new one: one picked at
/// random among those older than `min_age`; when every entry is younger,
/// one at random among all. Nothing the peer can count up decides
/// it (the review of the M13 pull request steered the earlier rule, the
/// least seen first, with replayed copies, and the fewest bytes first with
/// large forged pieces).
fn evictable(
    ages: impl Iterator<Item = Instant>,
    now: Instant,
    min_age: core::time::Duration,
    random: u8,
) -> Option<usize> {
    let ages: Vec<Instant> = ages.collect();
    let count = ages.len();
    let old: Vec<usize> = ages
        .into_iter()
        .enumerate()
        .filter(|(_, t)| now.saturating_duration_since(*t) >= min_age)
        .map(|(i, _)| i)
        .collect();
    let n = old.len();
    if n > 0 {
        return Some(old[usize::from(random) % n]);
    }
    // every entry is fresh
    let all = count;
    (all > 0).then(|| usize::from(random) % all)
}

/// DTLS 1.2: which of the ServerHellos or messages of flight 4 gives way
/// to one of slot `incoming`, given each one's slot (message_seq and
/// type), whether it came again and when it was added, oldest first.
/// Never the newest of its slot (the newcomer is the newest of its own),
/// when the count is full (`fits_flight4`: there are fewer slots than
/// entries): forgeries that come before the server's message cannot push
/// it out, whether copies of it or of other messages (the server's
/// Certificate or ServerHelloDone gave way at random to its own later
/// messages behind 24 forged ones: 1 run in 20 of the probe of
/// `forged_flights_ahead_of_the_server_s_do_not_starve_it`). Of those, one
/// that did not come again if there is one (the server's do with its
/// retransmission, a forger's only if it replays them), picked by
/// `evictable`. When only the newest are left (the bytes are full), any of
/// them.
fn flight4_victim(
    entries: &[((u16, HandshakeType), bool, Instant)],
    incoming: (u16, HandshakeType),
    now: Instant,
    min_age: core::time::Duration,
    random: u8,
) -> Option<usize> {
    let older: Vec<usize> = (0..entries.len())
        .filter(|&i| {
            let slot = entries[i].0;
            slot == incoming || entries[i + 1..].iter().any(|e| e.0 == slot)
        })
        .collect();
    let pool = if older.is_empty() {
        (0..entries.len()).collect()
    } else {
        older
    };
    let not_resent: Vec<usize> = pool.iter().copied().filter(|&i| !entries[i].1).collect();
    let pool = if not_resent.is_empty() {
        pool
    } else {
        not_resent
    };
    let i = evictable(pool.iter().map(|&i| entries[i].2), now, min_age, random)?;
    pool.get(i).copied()
}

/// Removes the copy least recently added to (not the one of `keep`);
/// false when there is none.
fn evict_least_recent(
    copies: &mut Vec<Copy>,
    class: bool,
    keep: Option<(u16, HandshakeType, u32)>,
) -> bool {
    let i = copies
        .iter()
        .enumerate()
        .filter(|(_, c)| is_flight4_rest(c.msg_type) == class)
        .filter(|(_, c)| Some((c.message_seq, c.msg_type, c.length)) != keep)
        .min_by_key(|(_, c)| c.updated)
        .map(|(i, _)| i);
    match i {
        Some(i) => {
            copies.remove(i);
            true
        }
        None => false,
    }
}

/// A HelloRetryRequest taken, with the ClientHello2 that answers it.
#[derive(Clone)]
struct Retry {
    msg: Taken,
    /// ClientHello2's body.
    ch2: Vec<u8>,
    /// The groups ClientHello2 has shares for.
    groups: Vec<NamedGroup>,
    suite: CipherSuite,
    /// The group it asked for, if any.
    group: Option<NamedGroup>,
    /// Its ClientHello2 is the flight.
    answered: bool,
    /// Its ClientHello2 went out (now or before): only then can a
    /// ServerHello answer it.
    sent: bool,
    /// When it was taken.
    added: Instant,
}

/// The handshake state that follows from one ServerHello.
struct Keyed {
    sh: Taken,
    /// The `message_seq` of the ClientHello it answers (0 or 1).
    answers: u16,
    suite: &'static Tls13Suite,
    group: NamedGroup,
    record: RecordLayer13,
    /// A layer with the server's handshake read keys alone, on which
    /// records are tried before the candidate is picked.
    trial: RecordLayer13,
    transcript: Transcript,
    schedule: HandshakeSchedule,
    client_hs: TrafficSecret,
    server_hs: TrafficSecret,
}

/// A ServerHello taken as a candidate: what is needed to try records
/// with its keys. Its whole state ([`Keyed`]) is derived again when it is
/// picked (the key pairs are kept), so a candidate costs a few hundred
/// bytes and many fit.
struct Candidate {
    sh: Taken,
    /// The HelloRetryRequest whose ClientHello2 it answers, if any (a
    /// copy: the table of HelloRetryRequests may drop it meanwhile).
    retry: Option<Retry>,
    suite: &'static Tls13Suite,
    group: NamedGroup,
    trial: RecordLayer13,
    /// When it was taken.
    added: Instant,
    /// Its number in the order taken: the kept records are tried only
    /// with the candidates added since they were last tried.
    serial: u64,
}

/// What the CertificateRequest asked for (RFC 8446 §4.3.2).
#[derive(Clone, Debug)]
struct CertRequest {
    schemes: Vec<SignatureScheme>,
}

/// The handshake before the server's keys are confirmed: the ClientHellos
/// and key pairs, every HelloRetryRequest and ServerHello taken (each is a
/// candidate; the first one whose keys deprotect a record of the server is
/// the server's), and the reassembly of the server's epoch-0 messages.
struct HelloPhase {
    /// ClientHello1's body.
    ch1: Vec<u8>,
    /// Every key pair made so far, one per group (CH1's shares, and the
    /// groups HelloRetryRequests asked for). `agree` does not consume
    /// them, so several ServerHellos can be completed with the same pair.
    shares: Vec<Box<dyn KxPending>>,
    /// The groups ClientHello1 has shares for.
    ch1_groups: Vec<NamedGroup>,
    retries: Vec<Retry>,
    candidates: Vec<Candidate>,
    /// Epoch-0 messages being reassembled, by message_seq, type and length
    /// (unprotected: last writer wins on conflicting bytes).
    copies: Vec<Copy>,
    /// Protected records that no candidate's keys opened yet, in arrival
    /// order, tried again when a candidate is added.
    early: VecDeque<Vec<u8>>,
    early_bytes: usize,
    /// The serial of the next candidate, and the first one the kept
    /// records were not tried with yet.
    next_serial: u64,
    early_tried: u64,
    /// New reassembly copies started by the datagram being processed.
    /// (per table: the ServerHellos', DTLS 1.2's rest of flight 4).
    new_copies: [usize; 2],
    /// DTLS 1.2: the ClientHello2 answering the HelloVerifyRequest taken
    /// (RFC 6347 §4.2.1), with its message_seq.
    hvr: Option<(u16, Vec<u8>)>,
    /// How many times the flight went out again on the timer since it was
    /// made (see `take_hello_verify_request`).
    hvr_retransmissions: u32,
    /// The ClientHello2s of earlier cookies, newest first (a few): the
    /// server may have taken one of them (see `Client12`'s alternatives).
    hvr_previous: Vec<Vec<u8>>,
    /// DTLS 1.2: the server's flight 4 being assembled.
    flight4: Option<Flight4>,
}

/// DTLS 1.2: the server's flight 4 (ServerHello, Certificate,
/// ServerKeyExchange, CertificateRequest, ServerHelloDone, RFC 5246 §7.3),
/// all unprotected. Every DTLS 1.2 ServerHello taken is a candidate, as in
/// DTLS 1.3, and so is every whole message of the rest of the flight
/// (reassembled like the ServerHellos, one copy per message_seq, type and
/// length). When a new one comes, the flights it completes are checked as
/// a whole: the ServerKeyExchange signature over both randoms (RFC 8422
/// §5.4) picks the server's, which a blind forger, knowing neither random,
/// can neither pass nor push out.
struct Flight4 {
    hellos: Vec<Hello12>,
    msgs: Vec<Msg12>,
    /// The serial of the next ServerHello or message taken.
    next_serial: u64,
    /// The flights checked and refused, by the serials of their
    /// ServerHello and messages (u64::MAX for no CertificateRequest):
    /// never checked again.
    tried: VecDeque<[u64; 5]>,
    /// When all the flights not tried yet were last swept, on a
    /// retransmission of the server (`try_flight4`).
    last_sweep: Option<Instant>,
}

impl Flight4 {
    fn bytes(&self) -> usize {
        self.hellos
            .iter()
            .map(|h| h.sh.body.len() + h.answers.1.len())
            .sum::<usize>()
            + self.msg_bytes()
            + self.tried.len() * 40
    }

    fn msg_bytes(&self) -> usize {
        self.msgs.iter().map(|m| m.msg.body.len() + 64).sum()
    }
}

/// Which flights `try_flight4` checks.
#[derive(Clone, Copy)]
enum Sweep {
    /// Those with this ServerHello (an index into `hellos`), newest first.
    Hello(usize),
    /// Those with this message (an index into `msgs`): with the
    /// ServerHellos that came again first, then newest first.
    Msg(usize),
    /// All not tried yet, oldest first: on a retransmission of the server
    /// (a copy of a ServerHello or message taken). `marked`: the copy
    /// marked one as sent again for the first time.
    Retransmission { marked: bool },
}

/// A DTLS 1.2 ServerHello taken.
struct Hello12 {
    sh: Taken,
    /// The ClientHello it answers: message_seq and body.
    answers: (u16, Vec<u8>),
    added: Instant,
    serial: u64,
    /// A copy came again (the server's retransmission, or a replay).
    resent: bool,
}

/// A whole message of flight 4 after the ServerHello.
struct Msg12 {
    msg: Message,
    added: Instant,
    serial: u64,
    /// A copy came again (the server's retransmission, or a replay).
    resent: bool,
}

/// An epoch-0 message of the server being reassembled.
struct Copy {
    message_seq: u16,
    msg_type: HandshakeType,
    length: u32,
    /// When a piece was last added to it.
    updated: Instant,
    reassembler: Reassembler,
}

impl HelloPhase {
    /// Whether `frag` belongs to a message already taken, with its bytes.
    fn known(&self, frag: &HandshakeFragment<'_>) -> bool {
        self.retries.iter().any(|r| r.msg.matches(frag))
            || self.candidates.iter().any(|k| k.sh.matches(frag))
            || self.flight4.as_ref().is_some_and(|f| {
                f.hellos.iter().any(|h| h.sh.matches(frag))
                    || f.msgs.iter().any(|m| {
                        Taken {
                            msg_type: m.msg.msg_type,
                            message_seq: m.msg.message_seq,
                            body: m.msg.body.clone(),
                        }
                        .matches(frag)
                    })
            })
    }

    /// DTLS 1.2: marks the flight-4 entries that `frag` is a piece of, or
    /// `msg` a copy of, as sent again; whether one was not marked before.
    fn mark_resent(&mut self, frag: Option<&HandshakeFragment<'_>>, msg: Option<&Message>) -> bool {
        let Some(f) = self.flight4.as_mut() else {
            return false;
        };
        let mut marked = false;
        let hit = |t: &Taken| {
            frag.is_some_and(|fr| t.matches(fr))
                || msg.is_some_and(|m| {
                    t.msg_type == m.msg_type && t.message_seq == m.message_seq && t.body == m.body
                })
        };
        for h in &mut f.hellos {
            if hit(&h.sh) {
                marked |= !h.resent;
                h.resent = true;
            }
        }
        for m in &mut f.msgs {
            let t = Taken {
                msg_type: m.msg.msg_type,
                message_seq: m.msg.message_seq,
                body: core::mem::take(&mut m.msg.body),
            };
            if hit(&t) {
                marked |= !m.resent;
                m.resent = true;
            }
            m.msg.body = t.body;
        }
        marked
    }

    fn known_message(&self, msg: &Message) -> bool {
        let same = |t: &Taken| {
            t.msg_type == msg.msg_type && t.message_seq == msg.message_seq && t.body == *msg.body
        };
        self.retries.iter().any(|r| same(&r.msg))
            || self.candidates.iter().any(|k| same(&k.sh))
            || self.flight4.as_ref().is_some_and(|f| {
                f.hellos.iter().any(|h| same(&h.sh))
                    || f.msgs.iter().any(|m| {
                        m.msg.msg_type == msg.msg_type
                            && m.msg.message_seq == msg.message_seq
                            && m.msg.body == msg.body
                    })
            })
    }

    /// Keeps a protected record no candidate opened. When full, one kept
    /// record at random gives way (`random`), not the oldest: junk records
    /// behind a genuine reordered one then push it out only by chance.
    fn keep_early(&mut self, record: &[u8], random: u8) {
        if record.len() > MAX_EARLY_BYTES {
            return;
        }
        let mut r = usize::from(random);
        while self.early.len() >= MAX_EARLY_RECORDS
            || self.early_bytes + record.len() > MAX_EARLY_BYTES
        {
            let n = self.early.len();
            if n == 0 {
                break;
            }
            if let Some(old) = self.early.remove(r % n) {
                self.early_bytes -= old.len();
            }
            r = r.wrapping_mul(31).wrapping_add(7);
        }
        self.early_bytes += record.len();
        self.early.push_back(record.to_vec());
    }

    /// Whether a message was taken at `seq` already.
    fn taken_at(&self, seq: u16) -> bool {
        self.retries.iter().any(|r| r.msg.message_seq == seq)
            || self.candidates.iter().any(|k| k.sh.message_seq == seq)
    }

    fn share(&self, group: NamedGroup) -> Option<&dyn KxPending> {
        self.shares
            .iter()
            .find(|p| p.group() == group)
            .map(|b| &**b)
    }

    fn bytes(&self) -> usize {
        self.ch1.len()
            + self.shares.iter().map(|s| s.share().len()).sum::<usize>()
            + self
                .retries
                .iter()
                .map(|r| r.msg.body.len() + r.ch2.len())
                .sum::<usize>()
            + self
                .candidates
                .iter()
                .map(|k| {
                    k.sh.body.len()
                        + core::mem::size_of::<Candidate>()
                        + 512
                        + k.retry
                            .as_ref()
                            .map_or(0, |r| r.msg.body.len() + r.ch2.len())
                })
                .sum::<usize>()
            + self
                .copies
                .iter()
                .map(|c| c.reassembler.buffered_bytes())
                .sum::<usize>()
            + self.early_bytes
            + self.flight4.as_ref().map_or(0, Flight4::bytes)
            + self.hvr.as_ref().map_or(0, |(_, b)| b.len())
            + self.hvr_previous.iter().map(Vec::len).sum::<usize>()
    }
}

/// An alert waiting to be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingAlert {
    description: AlertDescription,
}

/// One DTLS 1.3 client connection, behind
/// [`ClientConnection`](crate::handshake::ClientConnection).
pub(crate) struct Client13 {
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
    state: State,
    record: RecordLayer13,
    /// Before the keys are confirmed; `None` afterwards.
    hello: Option<HelloPhase>,
    /// The server's protected messages (epoch 2 and up), from the
    /// ServerHello on.
    reassembler: Option<Reassembler>,
    flight: Flight,
    /// The flight holds ClientHellos (until the server's keys are
    /// confirmed).
    hello_flight: bool,
    /// The flight holds ClientHello1 (not a ClientHello2).
    flight_holds_ch1: bool,
    /// A candidate was added: the early records are tried again.
    early_retry: bool,
    /// DTLS 1.2: the server's flight 4 was taken; the connection goes on
    /// as `Client12` (`ClientConnection` swaps it in).
    handoff: Option<Box<crate::handshake::client12::Handoff12>>,

    timer: RetransmitTimer,
    flight_needs_arm: bool,
    /// The final flight (Certificate, CertificateVerify, Finished) is not
    /// acknowledged yet.
    final_pending: bool,
    acks: AckTracker,
    ack_now: bool,
    send_seq: SendSequence,
    key_update: Flight,
    key_update_timer: RetransmitTimer,
    key_update_needs_arm: bool,
    /// The epoch the server sends in now (3 after the handshake).
    peer_epoch: u64,
    completed_in: Vec<(u16, u64)>,
    last_key_update_answer: Option<Instant>,
    answer_owed: bool,
    read_in_use: Option<u64>,
    retire_read_at: Option<(u64, Instant)>,
    suite: Option<&'static Tls13Suite>,
    group: Option<NamedGroup>,
    transcript: Option<Transcript>,
    schedule: Option<HandshakeSchedule>,
    client_handshake: Option<TrafficSecret>,
    server_handshake: Option<TrafficSecret>,
    client_application: Option<TrafficSecret>,
    server_application: Option<TrafficSecret>,
    exporter: Option<Exporter>,
    cert_request: Option<CertRequest>,
    server_chain: Vec<CertificateDer<'static>>,
    peer_certificates: Option<Vec<CertificateDer<'static>>>,
    negotiated: Option<Negotiated>,
    alpn: Option<Vec<u8>>,
    /// The extension types the ClientHello carries (RFC 8446 §4.2: a
    /// response may only carry those).
    offered: Vec<ExtensionType>,
    random: [u8; 32],
    events: VecDeque<Event>,
    alert: Option<PendingAlert>,
    deadline: Option<Instant>,
    last_activity: Instant,
    /// The last provisional message refused, and the last unprotected
    /// alert: what the handshake failed on if it times out.
    last_refusal: Option<Error>,
    unprotected_alert: Option<AlertDescription>,
    mtu: usize,
    scratch: Vec<u8>,
    stats: Stats,
}

impl fmt::Debug for Client13 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client13")
            .field("state", &self.state)
            .field("server_name", &self.server_name)
            .field("negotiated", &self.negotiated)
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

/// The host name for server_name (RFC 6066 §3), without a trailing dot;
/// `None` for an IP address ("Literal IPv4 and IPv6 addresses are not
/// permitted in "HostName"").
fn sni_host(name: &ServerName<'_>) -> Option<String> {
    match name {
        ServerName::DnsName(d) => {
            let s = d.as_ref();
            Some(s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase())
        }
        _ => None,
    }
}

/// The ClientHello's message body (RFC 8446 §4.1.2, RFC 9147 §5.3):
/// `legacy_version` DTLS 1.2, an empty legacy_session_id and
/// legacy_cookie, the null compression method only, then server_name,
/// supported_versions, supported_groups, signature_algorithms, ALPN,
/// record_size_limit, cookie (ClientHello2) and key_share. ClientHello2
/// repeats ClientHello1 but for the cookie and the shares (RFC 8446
/// §4.1.2).
fn client_hello_body(
    config: &ClientConfig,
    random: [u8; 32],
    host: Option<&str>,
    shares: &[KeyShareEntry<'_>],
    cookie: Option<&[u8]>,
    legacy_cookie: &[u8],
) -> Result<(Vec<u8>, Vec<ExtensionType>), Error> {
    let offer13 = config.supports(DtlsVersion::Dtls13);
    let offer12 = config.supports(DtlsVersion::Dtls12);
    let versions: &[ProtocolVersion] = if offer12 {
        &[ProtocolVersion::DTLS1_3, ProtocolVersion::DTLS1_2]
    } else {
        &[ProtocolVersion::DTLS1_3]
    };
    let mut suites: Vec<CipherSuite> = Vec::new();
    if offer13 {
        suites.extend(config.suites.iter().map(|s| s.suite()));
    }
    if offer12 {
        suites.extend(config.suites12.iter().map(|s| s.suite()));
        // RFC 5746 §3.4: secure renegotiation signalled by the SCSV (the
        // client never renegotiates)
        suites.push(CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
    }
    // hybrid groups are TLS 1.3 only (docs/DESIGN.md §7.4)
    let groups: Vec<NamedGroup> = config
        .groups
        .iter()
        .map(|g| g.name())
        .filter(|g| offer13 || !crate::handshake::client_config::is_hybrid(*g))
        .collect();
    let host_item = host.map(|h| SniName {
        name_type: SniName::HOST_NAME,
        name: h.as_bytes(),
    });
    let host_list = host_item.map(|h| [h]);
    let alpn: Vec<ProtocolName<'_>> = config.alpn.iter().map(|p| ProtocolName(p)).collect();
    let mut ext: Vec<Extension<'_>> = Vec::with_capacity(12);
    if let Some(list) = &host_list {
        ext.push(Extension::ServerName(List::from_items(list)));
    }
    if offer13 {
        ext.push(Extension::SupportedVersions(List::from_items(versions)));
    }
    ext.push(Extension::SupportedGroups(List::from_items(&groups)));
    if offer12 {
        // RFC 8422 §5.1.2: uncompressed points only
        ext.push(Extension::EcPointFormats(&[0]));
    }
    ext.push(Extension::SignatureAlgorithms(List::from_items(
        config.verifier.supported_schemes(),
    )));
    if !alpn.is_empty() {
        ext.push(Extension::Alpn(List::from_items(&alpn)));
    }
    if offer12 {
        // RFC 7627 §5.1, required (docs/DESIGN.md §2)
        ext.push(Extension::ExtendedMasterSecret);
    }
    if let Some(l) = config.record_size_limit {
        ext.push(Extension::RecordSizeLimit(l));
    }
    if let Some(c) = cookie {
        ext.push(Extension::Cookie(c));
    }
    if offer13 {
        ext.push(Extension::KeyShareClient(List::from_items(shares)));
    }
    let mut offered: Vec<ExtensionType> = ext.iter().map(|e| e.ext_type()).collect();
    if offer12 {
        // the SCSV asks for renegotiation_info (RFC 5746 §3.6)
        offered.push(ExtensionType::RENEGOTIATION_INFO);
    }
    let body = encode(&ClientHello {
        legacy_version: ProtocolVersion::DTLS1_2,
        random,
        legacy_session_id: &[],
        // RFC 6347 §4.2.1: the HelloVerifyRequest's cookie (empty in DTLS
        // 1.3, RFC 9147 §5.3)
        cookie: legacy_cookie,
        cipher_suites: List::from_items(&suites),
        compression_methods: &[0],
        extensions: Some(Extensions::new(&ext)),
    })?;
    Ok((body, offered))
}

/// The refusal of a provisional epoch-0 message: an illegal_parameter (or
/// other) error that is remembered, not sent.
fn refuse(alert: AlertDescription, reason: &'static str) -> Error {
    Error::peer(alert, reason)
}

/// Checks the extensions of a server message against what the client
/// offered (RFC 8446 §4.2: "Implementations MUST NOT send extension
/// responses if the remote endpoint did not send the corresponding
/// extension requests ... Upon receiving such an extension, an endpoint
/// MUST abort the handshake with an "unsupported_extension" alert"), and
/// against the types allowed in the message (illegal_parameter).
fn check_extensions(
    ext: Extensions<'_>,
    offered: &[ExtensionType],
    allowed: &[ExtensionType],
) -> Result<(), Error> {
    for e in ext.iter() {
        let t = e.ext_type();
        if allowed.contains(&t) {
            // the server may send these unasked: supported_groups in
            // EncryptedExtensions (RFC 8446 §4.2.7), the cookie in a
            // HelloRetryRequest (§4.2.2)
            let unasked = matches!(t, ExtensionType::SUPPORTED_GROUPS | ExtensionType::COOKIE);
            if !unasked && !offered.contains(&t) {
                return Err(Error::peer(
                    AlertDescription::UNSUPPORTED_EXTENSION,
                    "an extension the client did not offer",
                ));
            }
        } else if offered.contains(&t) {
            return Err(Error::illegal("an extension in the wrong message"));
        } else {
            return Err(Error::peer(
                AlertDescription::UNSUPPORTED_EXTENSION,
                "an extension the client did not offer",
            ));
        }
    }
    Ok(())
}

/// DTLS 1.2: the messages of flight 4 after the ServerHello.
fn is_flight4_rest(t: HandshakeType) -> bool {
    matches!(
        t,
        HandshakeType::CERTIFICATE
            | HandshakeType::SERVER_KEY_EXCHANGE
            | HandshakeType::CERTIFICATE_REQUEST
            | HandshakeType::SERVER_HELLO_DONE
    )
}

/// DTLS 1.2: whether a message of the rest of flight 4 may come at
/// `seq`, after a ServerHello at message_seq 0 or 1: a Certificate one
/// after it, a ServerKeyExchange two, a CertificateRequest three, a
/// ServerHelloDone three or four. Nine slots (message_seq and type) in
/// all, fewer than `MAX_FLIGHT4_MESSAGES`, so a full table has a slot
/// with two at least (`flight4_victim` keeps the newest of each).
fn fits_flight4(t: HandshakeType, seq: u16) -> bool {
    let after: &[u16] = match t {
        HandshakeType::CERTIFICATE => &[1],
        HandshakeType::SERVER_KEY_EXCHANGE => &[2],
        HandshakeType::CERTIFICATE_REQUEST => &[3],
        HandshakeType::SERVER_HELLO_DONE => &[3, 4],
        _ => return false,
    };
    after.iter().any(|&a| seq == a || seq == a + 1)
}

/// Decodes a DTLS 1.2 message of the server's flight 4.
fn decode12(m: &Message, codec: crate::codec::Limits) -> Result<HandshakeMessage<'_>, Error> {
    HandshakeMessage::decode(DtlsVersion::Dtls12, m.msg_type, &m.body, codec).map_err(|e| {
        Error::peer(
            e.alert().unwrap_or(AlertDescription::DECODE_ERROR),
            "malformed handshake message",
        )
    })
}

/// RFC 5246 §7.4.1.4, RFC 7627 §5.1, RFC 5746 §3.4, RFC 8422 §5.1.2,
/// RFC 7301 §3.1: the extensions of a DTLS 1.2 ServerHello.
fn check_server_hello12_extensions(
    sh: &ServerHello<'_>,
    offered: &[ExtensionType],
    config: &ClientConfig,
) -> Result<(), Error> {
    let ext = sh.extensions();
    check_extensions(
        ext,
        offered,
        &[
            ExtensionType::EXTENDED_MASTER_SECRET,
            ExtensionType::RENEGOTIATION_INFO,
            ExtensionType::EC_POINT_FORMATS,
            ExtensionType::ALPN,
            ExtensionType::SERVER_NAME,
            ExtensionType::RECORD_SIZE_LIMIT,
            // not defined in a DTLS 1.2 ServerHello (RFC 8422 §5.2), but
            // webrtc-rs `dtls` sends its groups there: ignored
            ExtensionType::SUPPORTED_GROUPS,
        ],
    )?;
    // the extended master secret is required (docs/DESIGN.md §2; RFC 7627
    // §5.3: a client that requires it "MUST abort the handshake")
    if ext.get(ExtensionType::EXTENDED_MASTER_SECRET).is_none() {
        return Err(Error::NoCommonParameters {
            alert: AlertDescription::HANDSHAKE_FAILURE,
            what: "extended master secret",
        });
    }
    for e in ext.iter() {
        match e {
            // RFC 5746 §3.4: "the client MUST verify that the length of the
            // "renegotiated_connection" field is zero"
            Extension::RenegotiationInfo(d) if !d.is_empty() => {
                return Err(Error::NoCommonParameters {
                    alert: AlertDescription::HANDSHAKE_FAILURE,
                    what: "renegotiation",
                });
            }
            // RFC 8422 §5.2: the server's list must include uncompressed
            Extension::EcPointFormats(f) if !f.contains(&0) => {
                return Err(Error::illegal("no uncompressed point format"));
            }
            Extension::Alpn(list) => {
                let mut names = list.iter();
                let (Some(name), None) = (names.next(), names.next()) else {
                    return Err(Error::illegal("ALPN answer with other than one name"));
                };
                if !config.alpn.iter().any(|p| p.as_slice() == name.0) {
                    return Err(Error::illegal("ALPN protocol the client did not offer"));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl Client13 {
    /// A new connection to `server_name`, with its ClientHello ready to be
    /// sent.
    pub(crate) fn new(
        config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        now: Instant,
    ) -> Result<Self, Error> {
        let provider: &dyn CryptoProvider = &*config.provider;
        let mut random = [0u8; 32];
        provider.fill_random(&mut random)?;
        let mut shares: Vec<Box<dyn KxPending>> = Vec::with_capacity(config.key_shares.len());
        if config.supports(DtlsVersion::Dtls13) {
            for g in &config.key_shares {
                shares.push(g.start()?);
            }
        }
        let ch1_groups: Vec<NamedGroup> = shares.iter().map(|s| s.group()).collect();
        let host = sni_host(&server_name);
        let entries: Vec<KeyShareEntry<'_>> = shares
            .iter()
            .map(|p| KeyShareEntry {
                group: p.group(),
                key_exchange: p.share(),
            })
            .collect();
        let (ch1, offered) =
            client_hello_body(&config, random, host.as_deref(), &entries, None, &[])?;
        drop(entries);
        // a layer for epoch 0 until a suite is chosen (any DTLS 1.3 suite
        // will do: it seals and opens nothing but DTLSPlaintext)
        let first = config
            .suites
            .first()
            .copied()
            .or_else(|| provider.tls13_suite(CipherSuite::TLS_AES_128_GCM_SHA256))
            .ok_or(Error::Config("no cipher suite"))?;
        let record = RecordLayer13::new(first, config.record.clone()).map_err(record_error)?;
        let mut flight =
            Flight::new(FlightConfig::dtls13()).map_err(|_| Error::Internal("flight"))?;
        flight
            .push(0, HandshakeType::CLIENT_HELLO, 0, ch1.clone().into())
            .map_err(|_| Error::Internal("flight"))?;
        flight.begin_transmission(now);
        Ok(Self {
            state: State::WaitServerHello,
            record,
            hello: Some(HelloPhase {
                ch1,
                shares,
                ch1_groups,
                retries: Vec::new(),
                candidates: Vec::new(),
                copies: Vec::new(),
                early: VecDeque::new(),
                early_bytes: 0,
                next_serial: 0,
                early_tried: 0,
                new_copies: [0; 2],
                hvr: None,
                hvr_retransmissions: 0,
                hvr_previous: Vec::new(),
                flight4: None,
            }),
            reassembler: None,
            flight,
            hello_flight: true,
            flight_holds_ch1: true,
            early_retry: false,
            handoff: None,
            timer: RetransmitTimer::new(config.timer).map_err(|_| Error::Internal("timer"))?,
            flight_needs_arm: true,
            final_pending: false,
            acks: AckTracker::new(config.limits.max_ack_records)
                .map_err(|_| Error::Internal("ack tracker"))?,
            ack_now: false,
            send_seq: SendSequence::starting_at(1),
            key_update: Flight::new(FlightConfig::dtls13())
                .map_err(|_| Error::Internal("flight"))?,
            key_update_timer: RetransmitTimer::new(config.timer)
                .map_err(|_| Error::Internal("timer"))?,
            key_update_needs_arm: false,
            peer_epoch: EPOCH_APPLICATION,
            completed_in: Vec::new(),
            last_key_update_answer: None,
            answer_owed: false,
            read_in_use: None,
            retire_read_at: None,
            suite: None,
            group: None,
            transcript: None,
            schedule: None,
            client_handshake: None,
            server_handshake: None,
            client_application: None,
            server_application: None,
            exporter: None,
            cert_request: None,
            server_chain: Vec::new(),
            peer_certificates: None,
            negotiated: None,
            alpn: None,
            offered,
            random,
            events: VecDeque::new(),
            alert: None,
            deadline: now.checked_add(config.handshake_timeout),
            last_activity: now,
            last_refusal: None,
            unprotected_alert: None,
            mtu: config.mtu,
            scratch: vec![0; config.mtu.max(64)],
            stats: Stats::default(),
            server_name,
            config,
        })
    }

    // ------------------------------------------------------------ state

    pub fn is_handshaking(&self) -> bool {
        matches!(
            self.state,
            State::WaitServerHello
                | State::WaitEncryptedExtensions
                | State::WaitCertificateOrRequest
                | State::WaitCertificate
                | State::WaitCertificateVerify
                | State::WaitFinished
        )
    }

    pub fn is_closed(&self) -> bool {
        matches!(self.state, State::Closed | State::Failed)
    }

    fn is_terminal(&self) -> bool {
        self.is_closed() || self.handoff.is_some()
    }

    /// DTLS 1.2 was negotiated: what `Client12` takes over.
    pub(crate) fn take_handoff(&mut self) -> Option<Box<crate::handshake::client12::Handoff12>> {
        self.handoff.take()
    }

    pub fn negotiated(&self) -> Option<Negotiated> {
        self.negotiated
    }

    pub fn server_name(&self) -> &ServerName<'static> {
        &self.server_name
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.peer_certificates.as_deref()
    }

    pub fn client_random(&self) -> [u8; 32] {
        self.random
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

    pub fn unprotected_alert(&self) -> Option<AlertDescription> {
        self.unprotected_alert
    }

    pub fn memory_usage(&self) -> usize {
        core::mem::size_of::<Self>()
            .saturating_add(self.hello.as_ref().map_or(0, HelloPhase::bytes))
            .saturating_add(
                self.reassembler
                    .as_ref()
                    .map_or(0, Reassembler::buffered_bytes),
            )
            .saturating_add(self.flight.bytes())
            .saturating_add(self.key_update.bytes())
            .saturating_add(self.scratch.capacity())
            .saturating_add(self.acks.len().saturating_mul(16))
            .saturating_add(
                self.events
                    .len()
                    .saturating_mul(core::mem::size_of::<Event>()),
            )
            .saturating_add(self.alpn.as_ref().map_or(0, Vec::len))
            .saturating_add(chain_bytes(&self.server_chain))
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
        let exporter = self.exporter.as_ref().ok_or(Error::NotEstablished)?;
        exporter
            .export(label, context.unwrap_or(&[]), out)
            .map_err(|_| Error::Config("exporter label or length"))
    }

    // ------------------------------------------------------------ failure

    /// Ends the connection with `error`, queuing its alert (RFC 9147
    /// §5.10: alerts are sent once).
    pub(crate) fn fail(&mut self, error: Error) {
        if self.is_terminal() {
            return;
        }
        self.forget_unfinished();
        self.state = State::Failed;
        if let Some(a) = error.alert() {
            self.alert = Some(PendingAlert { description: a });
        }
        self.hello = None;
        self.events.push_back(Event::Failed(error));
    }

    /// A handshake that ends before it completed agreed on nothing:
    /// `negotiated` and `alpn` (set as the server's messages came) are
    /// cleared.
    fn forget_unfinished(&mut self) {
        if self.is_handshaking() {
            self.negotiated = None;
            self.alpn = None;
        }
    }

    /// Ends a handshake that did not complete in time, without an alert:
    /// with the last refusal of a provisional message, else the last
    /// unprotected alert, else [`Error::HandshakeTimeout`].
    fn give_up(&mut self) {
        if self.is_terminal() {
            return;
        }
        let error = self
            .last_refusal
            .clone()
            .or(self.unprotected_alert.map(Error::AlertReceived))
            .unwrap_or(Error::HandshakeTimeout);
        self.forget_unfinished();
        self.state = State::Failed;
        self.hello = None;
        self.events.push_back(Event::Failed(error));
    }

    // ------------------------------------------------------------ input

    pub fn handle_datagram<'d>(&mut self, now: Instant, datagram: &'d mut [u8]) -> Incoming<'d> {
        if !self.is_terminal() {
            self.stats.datagrams_received += 1;
            self.stats.bytes_received += datagram.len() as u64;
        }
        if let Some(h) = self.hello.as_mut() {
            h.new_copies = [0; 2];
        }
        let incoming = self.process(now, datagram);
        // a candidate was added: the records that came before its keys
        // were known (reordered, or while its ServerHello was being
        // reassembled) may be its
        if self.early_retry {
            self.early_retry = false;
            self.retry_early(now);
        }
        incoming
    }

    /// Tries the kept protected records with the candidates added since
    /// they were last tried (the others did not open them); once one opens
    /// under a candidate's keys, that candidate is the server's and they
    /// are all processed, in the order they came.
    fn retry_early(&mut self, now: Instant) {
        let Some(hello) = self.hello.as_mut() else {
            return;
        };
        let since = hello.early_tried;
        hello.early_tried = hello.next_serial;
        let early = core::mem::take(&mut hello.early);
        hello.early_bytes = 0;
        let picked = early
            .iter()
            .any(|rec| self.hello.is_some() && self.try_candidates(now, rec, false, since));
        if picked {
            for mut rec in early {
                if self.is_terminal() {
                    break;
                }
                let _ = self.process(now, &mut rec);
            }
        } else if let Some(hello) = self.hello.as_mut() {
            // put back as they were (no more than fitted before)
            hello.early_bytes = early.iter().map(Vec::len).sum();
            hello.early = early;
        }
    }

    /// The records of a datagram (or of a kept record).
    fn process<'d>(&mut self, now: Instant, datagram: &'d mut [u8]) -> Incoming<'d> {
        let mut items = [(0usize, 0usize); MAX_INCOMING_RECORDS];
        let mut numbers = [(0u64, 0u64); MAX_INCOMING_RECORDS];
        let mut len = 0usize;
        if self.is_terminal() {
            return Incoming::new(datagram, items, 0);
        }
        let mut close_at: Option<(u64, u64)> = None;
        let mut cursor = DatagramCursor::new();
        let mut start = cursor.offset();
        // the record layer is replaced between two records when the
        // server's keys are confirmed, so the cursor is kept apart from it
        while let Some(r) = self.record.open_next(datagram, &mut cursor) {
            let (record_start, record_end) = (start, cursor.offset());
            start = record_end;
            let opened = match r {
                Ok(o) => o,
                Err(e) => {
                    if e.disposition() == RecordDisposition::Fatal {
                        self.fail(record_error(e));
                        break;
                    }
                    // before the server's keys are confirmed the layer has
                    // none: a protected record may be the first under the
                    // keys of one of the ServerHellos taken
                    // (only a unified header of epoch 2's low bits can be
                    // a candidate's: RFC 9147 §4, the first byte is
                    // 001CSLEE)
                    let unknown = e == RecordError::Discarded(Discard::UnknownEpoch)
                        && datagram
                            .get(record_start)
                            .is_some_and(|b| b & 0xe0 == 0x20 && b & 0x03 == 0x02);
                    let confirmed = unknown
                        && self.hello.is_some()
                        && datagram
                            .get(record_start..record_end)
                            .is_some_and(|rec| self.try_candidates(now, rec, true, 0));
                    if !confirmed {
                        self.stats.records_discarded += 1;
                        continue;
                    }
                    let Some(sub) = datagram.get_mut(record_start..record_end) else {
                        continue;
                    };
                    match self.record.open_next(sub, &mut DatagramCursor::new()) {
                        Some(Ok(mut o)) => {
                            o.plaintext =
                                o.plaintext.start + record_start..o.plaintext.end + record_start;
                            o.record = o.record.start + record_start..o.record.end + record_start;
                            o
                        }
                        _ => {
                            self.stats.records_discarded += 1;
                            continue;
                        }
                    }
                }
            };
            self.stats.records_received += 1;
            let protected = opened.is_protected();
            let rn = RecordNumber {
                epoch: opened.epoch,
                sequence_number: opened.seq,
            };
            if protected {
                self.last_activity = now;
            }
            let range: Range<usize> = opened.plaintext.clone();
            let Some(body) = datagram.get(range.clone()) else {
                continue;
            };
            match opened.content_type {
                ContentType::HANDSHAKE if protected => {
                    self.on_handshake_record(now, rn, body);
                }
                ContentType::HANDSHAKE => self.on_unprotected_handshake(now, body),
                ContentType::ACK => self.on_ack_record(now, rn, protected, body),
                ContentType::ALERT => {
                    if !protected {
                        self.unprotected_alert_hint(now);
                    }
                    if self.on_alert_record(protected, body) {
                        close_at = Some((rn.epoch, rn.sequence_number));
                    }
                }
                ContentType::APPLICATION_DATA => {
                    if self.state == State::Established && rn.epoch >= EPOCH_APPLICATION {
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
        if self.state == State::Established {
            self.track_read_epoch(now);
            self.maybe_key_update(now);
        }
        Incoming::new(datagram, items, len)
    }

    /// A protected record that the layer could not open before the
    /// server's keys are confirmed (the layer has none): tries it with the
    /// handshake keys of every ServerHello taken, on a copy. The first
    /// whose keys deprotect it is the server's (its sender saw our key
    /// share): its state becomes the connection's.
    fn try_candidates(&mut self, now: Instant, record: &[u8], keep: bool, since: u64) -> bool {
        let mut random = [0u8; 1];
        if keep && let Err(e) = self.config.provider.fill_random(&mut random) {
            self.fail(e.into());
            return false;
        }
        let Some(hello) = self.hello.as_mut() else {
            return false;
        };
        let mut winner = None;
        let mut copy = Vec::with_capacity(record.len());
        for (i, k) in hello.candidates.iter_mut().enumerate().rev() {
            if k.serial < since {
                continue;
            }
            copy.clear();
            copy.extend_from_slice(record);
            let mut cursor = DatagramCursor::new();
            if let Some(Ok(o)) = k.trial.open_next(&mut copy, &mut cursor)
                && o.is_protected()
            {
                winner = Some(i);
                break;
            }
        }
        if winner.is_none() && keep {
            // its candidate may come later (a reordered flight, or a
            // ServerHello still being reassembled)
            hello.keep_early(record, random[0]);
        }
        let Some(i) = winner else {
            return false;
        };
        let full = self.promote(i);
        self.hello = None;
        if let Some(k) = full
            && self.activate(now, k)
        {
            return true;
        }
        // only a broken invariant gets here (a message_seq at its end, a
        // reassembler or record layer that refuses its own settings)
        self.fail(Error::Internal("taking the server's keys"));
        false
    }

    /// The whole state of candidate `i`, derived again from its ServerHello
    /// with the key pair kept for its group.
    fn promote(&self, i: usize) -> Option<Keyed> {
        let hello = self.hello.as_ref()?;
        let c = hello.candidates.get(i)?;
        let sh = ServerHello::decode_exact_with(&c.sh.body, self.config.limits.codec).ok()?;
        let Some(Extension::KeyShareServer(share)) = sh.extensions().get(ExtensionType::KEY_SHARE)
        else {
            return None;
        };
        let shared = hello.share(share.group)?.agree(share.key_exchange).ok()?;
        let msg = Message {
            msg_type: c.sh.msg_type,
            message_seq: c.sh.message_seq,
            body: c.sh.body.clone(),
        };
        self.derive(&msg, c.suite, c.retry.as_ref(), c.group, &shared)
            .ok()
    }

    /// The ServerHello `k` is the server's: its keys and transcript become
    /// the connection's, the ClientHello flight is acknowledged (RFC 9147
    /// §7.2), and from now on nothing unprotected is looked at but as a
    /// hint to resend.
    fn activate(&mut self, now: Instant, k: Keyed) -> bool {
        let next = match k.sh.message_seq.checked_add(1) {
            Some(n) => n,
            None => return false,
        };
        let mut reassembler =
            match Reassembler::starting_at(self.config.limits.reassembly.clone(), next) {
                Ok(r) => r,
                Err(_) => return false,
            };
        // the rest of the server's handshake is protected (RFC 9147 §6.1)
        reassembler.refuse_unprotected();
        // carry the epoch-0 numbering over to the layer of the suite
        let next_plain = self.record.next_write_seq(0).unwrap_or(0);
        let mut record = k.record;
        if record.advance_write_seq(0, next_plain).is_err() {
            return false;
        }
        self.record = record;
        self.reassembler = Some(reassembler);
        self.transcript = Some(k.transcript);
        self.schedule = Some(k.schedule);
        self.client_handshake = Some(k.client_hs);
        self.server_handshake = Some(k.server_hs);
        self.suite = Some(k.suite);
        self.group = Some(k.group);
        self.send_seq = SendSequence::starting_at(k.answers.saturating_add(1));
        self.state = State::WaitEncryptedExtensions;
        if self.hello_flight {
            self.hello_flight = false;
            self.flight.acknowledge_all();
            self.timer.disarm(now);
        }
        true
    }

    // ------------------------------------------------- the epoch-0 part

    /// An unprotected handshake record: before the keys are confirmed, a
    /// fragment of a HelloRetryRequest or ServerHello (of the server, a
    /// copy, or a forgery); afterwards a retransmission of the server's
    /// ServerHello.
    fn on_unprotected_handshake(&mut self, now: Instant, body: &[u8]) {
        for f in crate::codec::HandshakeFragments::with_limits(body, self.config.limits.codec) {
            let Ok(frag) = f else {
                self.stats.fragments_dropped += 1;
                return;
            };
            if self.hello.is_none() {
                // the server retransmitted its flight: our final flight may
                // be lost (RFC 9147 §5.8.1 case 3); anyone can replay it,
                // so the resend is rate-limited
                self.peer_retransmitted(now);
                continue;
            }
            self.on_hello_fragment(now, &frag);
            if self.is_terminal() {
                return;
            }
        }
    }

    fn on_hello_fragment(&mut self, now: Instant, frag: &HandshakeFragment<'_>) {
        let limits = self.config.limits.reassembly.clone();
        let Some(hello) = self.hello.as_mut() else {
            return;
        };
        // only the server's first two messages are unprotected (RFC 9147
        // §6.1: a HelloRetryRequest at message_seq 0, a ServerHello at 0 or
        // 1; DTLS 1.2: a HelloVerifyRequest at 0, RFC 6347 §4.2.1), and in
        // DTLS 1.2 the rest of the server's flight 4 after a ServerHello
        let hvr = frag.msg_type == HandshakeType::HELLO_VERIFY_REQUEST
            && self.config.supports(DtlsVersion::Dtls12);
        let rest12 = is_flight4_rest(frag.msg_type)
            && hello.flight4.is_some()
            && fits_flight4(frag.msg_type, frag.message_seq);
        if !rest12
            && (!(frag.msg_type == HandshakeType::SERVER_HELLO || hvr) || frag.message_seq > 1)
        {
            self.stats.fragments_dropped += 1;
            return;
        }
        // a whole message is taken as it is, without touching a partial
        // reassembly of the same length (a forged whole message must not
        // spoil the pieces of a genuine one)
        if frag.fragment_offset == 0 && frag.fragment.len() == frag.length as usize {
            let msg = Message {
                msg_type: frag.msg_type,
                message_seq: frag.message_seq,
                body: frag.fragment.to_vec(),
            };
            self.on_hello_message(now, msg);
            return;
        }
        // a piece of a message already taken, with its bytes: the server
        // retransmitted (or anyone replayed it)
        if hello.known(frag) {
            let flight4 = hello.flight4.is_some();
            let marked = hello.mark_resent(Some(frag), None);
            self.peer_retransmitted(now);
            if flight4 {
                // DTLS 1.2: flight 4 again (see `on_hello_message`)
                self.try_flight4(now, Sweep::Retransmission { marked });
            }
            return;
        }
        let key = (frag.message_seq, frag.msg_type, frag.length);
        let same = |c: &Copy| (c.message_seq, c.msg_type, c.length) == key;
        // DTLS 1.2: the rest of flight 4 has a table of its own (the same
        // size), so that forged ServerHello pieces cannot push out a
        // Certificate in pieces that takes several retransmissions to
        // complete under loss, nor the other way round
        let class = is_flight4_rest(frag.msg_type);
        let in_class = |c: &&Copy| is_flight4_rest(c.msg_type) == class;
        if !hello.copies.iter().any(same) {
            if hello.new_copies[usize::from(class)] >= MAX_NEW_COPIES {
                self.stats.fragments_dropped += 1;
                return;
            }
            hello.new_copies[usize::from(class)] += 1;
            let Ok(r) = Reassembler::starting_at(limits, frag.message_seq) else {
                return;
            };
            // A newcomer is always taken (two per datagram at most); the
            // copy least recently added to gives way. The pieces of a
            // genuine message come close together (one flight), so a forger
            // must send MAX_COPIES / MAX_NEW_COPIES datagrams between two of
            // them to push it out. Refusing a newcomer while
            // the table was fresh let a slow trickle of forged pieces keep
            // the genuine message out (review of the M13 pull request).
            if hello.copies.iter().filter(in_class).count() >= MAX_COPIES {
                evict_least_recent(&mut hello.copies, class, None);
            }
            hello.copies.push(Copy {
                message_seq: key.0,
                msg_type: key.1,
                length: key.2,
                updated: now,
                reassembler: r,
            });
        }
        // the bytes held in all are bounded too: the least recent other
        // copies give way
        while hello
            .copies
            .iter()
            .filter(in_class)
            .map(|c| c.reassembler.buffered_bytes())
            .sum::<usize>()
            .saturating_add(frag.fragment.len())
            > MAX_COPY_BYTES
            && evict_least_recent(&mut hello.copies, class, Some(key))
        {}
        let Some(slot) = hello.copies.iter().position(same) else {
            return;
        };
        let Some(c) = hello.copies.get_mut(slot) else {
            return;
        };
        if c.reassembler.push(frag, Protection::Unprotected).is_err() {
            self.stats.fragments_dropped += 1;
            return;
        }
        c.updated = now;
        let Some(msg) = c.reassembler.pop() else {
            return;
        };
        hello.copies.remove(slot);
        self.on_hello_message(now, msg);
    }

    /// A whole epoch-0 message: a copy of one taken, or a new candidate.
    fn on_hello_message(&mut self, now: Instant, msg: Message) {
        let Some(hello) = self.hello.as_mut() else {
            return;
        };
        if is_flight4_rest(msg.msg_type) && !hello.known_message(&msg) {
            self.on_flight4_message(now, msg);
            return;
        }
        if hello.known_message(&msg) {
            // a HelloRetryRequest taken before, again while the flight is
            // ClientHello1: it is the answer to ClientHello1 now
            let again = self
                .flight_holds_ch1
                .then(|| {
                    hello.retries.iter().position(|r| {
                        r.msg.message_seq == msg.message_seq && r.msg.body == *msg.body
                    })
                })
                .flatten();
            let flight4 = hello.flight4.is_some()
                && (is_flight4_rest(msg.msg_type) || msg.msg_type == HandshakeType::SERVER_HELLO);
            let marked = hello.mark_resent(None, Some(&msg));
            match again {
                Some(i) => {
                    if let Err(e) = self.answer_retry(now, i) {
                        self.fail(e);
                    }
                }
                None => self.peer_retransmitted(now),
            }
            // DTLS 1.2: the server sent its flight 4 again; the flights not
            // checked yet are
            if flight4 {
                self.try_flight4(now, Sweep::Retransmission { marked });
            }
            return;
        }
        let r = self.take_hello_message(now, &msg);
        if let Err(e) = r {
            match e {
                Error::Internal(_) | Error::Crypto(_) | Error::Config(_) | Error::Record(_) => {
                    self.fail(e)
                }
                // refused: not taken, and no alert (it may be forged)
                _ => self.last_refusal = Some(e),
            }
        }
    }

    /// Takes (or refuses) a whole epoch-0 ServerHello or
    /// HelloRetryRequest.
    fn take_hello_message(&mut self, now: Instant, msg: &Message) -> Result<(), Error> {
        if msg.msg_type == HandshakeType::HELLO_VERIFY_REQUEST {
            return self.take_hello_verify_request(now, msg);
        }
        let sh =
            ServerHello::decode_exact_with(&msg.body, self.config.limits.codec).map_err(|e| {
                refuse(
                    e.alert().unwrap_or(AlertDescription::DECODE_ERROR),
                    "malformed ServerHello",
                )
            })?;
        // RFC 8446 §4.1.3, §4.1.4; RFC 9147 §5: legacy_version is DTLS 1.2,
        // no session id is echoed, the null compression method
        if sh.legacy_version != ProtocolVersion::DTLS1_2 {
            return Err(refuse(
                AlertDescription::PROTOCOL_VERSION,
                "a ServerHello that is not DTLS 1.3",
            ));
        }
        let ext = sh.extensions();
        // RFC 8446 §4.2.1: without supported_versions the server chose
        // DTLS 1.2 (legacy_version)
        if ext.get(ExtensionType::SUPPORTED_VERSIONS).is_none()
            && self.config.supports(DtlsVersion::Dtls12)
        {
            return self.take_server_hello12(now, msg, &sh);
        }
        if !self.config.supports(DtlsVersion::Dtls13) {
            return Err(refuse(
                AlertDescription::PROTOCOL_VERSION,
                "a DTLS 1.3 ServerHello to a DTLS 1.2 client",
            ));
        }
        if !sh.legacy_session_id_echo.is_empty() || sh.legacy_compression_method != 0 {
            return Err(Error::illegal("ServerHello legacy fields"));
        }
        // RFC 8446 §4.2.1: a version not offered, or one before TLS 1.3, is
        // illegal_parameter
        match ext.get(ExtensionType::SUPPORTED_VERSIONS) {
            Some(Extension::SelectedVersion(ProtocolVersion::DTLS1_3)) => {}
            Some(_) => return Err(Error::illegal("ServerHello selects another version")),
            None => {
                return Err(refuse(
                    AlertDescription::PROTOCOL_VERSION,
                    "a DTLS 1.2 ServerHello",
                ));
            }
        }
        let suite = self
            .config
            .suite(sh.cipher_suite)
            .ok_or(Error::illegal("a cipher suite the client did not offer"))?;
        if sh.is_hello_retry_request() {
            return self.take_hello_retry_request(now, msg, &sh, suite);
        }
        // RFC 9147 §5.2: the ServerHello is the server's first message
        // (message_seq 0), or follows a HelloRetryRequest (1)
        let hello = self.hello.as_ref().ok_or(Error::Internal("no hello"))?;
        if msg.message_seq != 0 && hello.retries.is_empty() {
            return Err(Error::unexpected(
                "ServerHello with an unexpected message_seq",
            ));
        }
        // the share is completed once, whatever HelloRetryRequests it may
        // answer (one ML-KEM decapsulation per ServerHello with the hybrid
        // group)
        let ext = sh.extensions();
        check_extensions(
            ext,
            &self.offered,
            &[ExtensionType::SUPPORTED_VERSIONS, ExtensionType::KEY_SHARE],
        )?;
        let Some(Extension::KeyShareServer(share)) = ext.get(ExtensionType::KEY_SHARE) else {
            // no PSK: the key share is mandatory (RFC 8446 §9.2)
            return Err(Error::peer(
                AlertDescription::MISSING_EXTENSION,
                "ServerHello without key_share",
            ));
        };
        let kx = hello
            .share(share.group)
            .ok_or(Error::illegal("ServerHello key share of another group"))?;
        let shared = kx
            .agree(share.key_exchange)
            .map_err(|e| Error::peer(e.alert(), "invalid server key share"))?;
        let mut made = Vec::new();
        let mut first_error = None;
        // a ServerHello at message_seq 1 answers a ClientHello2 that went
        // out: the HelloRetryRequests whose ClientHello2 was never sent
        // (forged ones the client did not answer, say) are not tried. The
        // one answered now first
        let answers: Vec<Option<usize>> = if msg.message_seq == 0 {
            vec![None]
        } else {
            let mut v: Vec<usize> = (0..hello.retries.len())
                .filter(|&i| hello.retries.get(i).is_some_and(|r| r.sent))
                .collect();
            v.sort_by_key(|&i| !hello.retries.get(i).is_some_and(|r| r.answered));
            v.into_iter().map(Some).collect()
        };
        for retry in answers {
            let retry = retry.and_then(|i| hello.retries.get(i));
            match self.derive(msg, suite, retry, share.group, &shared) {
                Ok(k) => made.push((k, retry.cloned())),
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        drop(shared);
        if made.is_empty() {
            // refused, never fatal: a forged ServerHello at message_seq 1
            // when no ClientHello2 went out answers nothing
            return Err(first_error.unwrap_or(Error::unexpected(
                "a ServerHello answering no ClientHello sent",
            )));
        }
        let min_age = self.timer.ack_delay();
        let hello = self.hello.as_mut().ok_or(Error::Internal("no hello"))?;
        if hello.taken_at(msg.message_seq) {
            self.stats.flight_restarts += 1;
        }
        // A ServerHello makes one candidate per ClientHello it may answer:
        // ClientHello1, or a ClientHello2 that went out (a few at most;
        // review of the M13 pull request: one per stored HelloRetryRequest,
        // forged ones never answered among them, let a few forged
        // datagrams flush the table). Limiting a ServerHello to one
        // eviction was tried and made the adaptive forger of the simulator
        // succeed more often (the genuine ServerHello's second candidate
        // was dropped).
        for (k, retry) in made {
            if hello.candidates.len() >= MAX_CANDIDATES {
                let mut random = [0u8; 1];
                self.config.provider.fill_random(&mut random)?;
                // a candidate is cheap and is picked by the first record
                // its keys open, so the table is large and the one that
                // gives way is random, also among fresh ones: forgeries
                // that race ahead of the genuine ServerHello cannot keep it
                // out, and each forged ServerHello behind it removes it
                // with probability 1/MAX_CANDIDATES
                if let Some(i) = evictable(
                    hello.candidates.iter().map(|c| c.added),
                    now,
                    min_age,
                    random[0],
                ) {
                    hello.candidates.remove(i);
                }
            }
            let serial = hello.next_serial;
            hello.next_serial += 1;
            hello.candidates.push(Candidate {
                sh: k.sh,
                retry,
                suite: k.suite,
                group: k.group,
                trial: k.trial,
                added: now,
                serial,
            });
            self.early_retry = true;
        }
        Ok(())
    }

    /// RFC 8446 §4.1.4: a HelloRetryRequest; its ClientHello2 joins the
    /// flight.
    fn take_hello_retry_request(
        &mut self,
        now: Instant,
        msg: &Message,
        hrr: &ServerHello<'_>,
        suite: &'static Tls13Suite,
    ) -> Result<(), Error> {
        let hello = self.hello.as_ref().ok_or(Error::Internal("no hello"))?;
        // RFC 9147 §5.2: the server's first message has message_seq 0; a
        // HelloRetryRequest after it is a second one (RFC 8446 §4.1.4: "If a
        // client receives a second HelloRetryRequest in the same connection
        // ... it MUST abort")
        if msg.message_seq != 0 {
            return Err(Error::unexpected("a second HelloRetryRequest"));
        }
        let ext = hrr.extensions();
        check_extensions(
            ext,
            &self.offered,
            &[
                ExtensionType::SUPPORTED_VERSIONS,
                ExtensionType::KEY_SHARE,
                ExtensionType::COOKIE,
            ],
        )?;
        let cookie = match ext.get(ExtensionType::COOKIE) {
            Some(Extension::Cookie(c)) => Some(c.to_vec()),
            _ => None,
        };
        let group = match ext.get(ExtensionType::KEY_SHARE) {
            Some(Extension::KeyShareHelloRetryRequest(g)) => Some(g),
            _ => None,
        };
        if let Some(g) = group {
            // RFC 8446 §4.2.8: the group "MUST be in the "supported_groups"
            // extension in the original ClientHello" and "MUST NOT
            // correspond to a group which was provided in the "key_share"
            // extension in the original ClientHello"
            if self.config.group(g).is_none() || hello.ch1_groups.contains(&g) {
                return Err(Error::illegal("HelloRetryRequest asks for a bad group"));
            }
        }
        // RFC 8446 §4.1.4: "Clients MUST abort the handshake with an
        // "illegal_parameter" alert if the HelloRetryRequest would not
        // result in any change in the ClientHello."
        if cookie.is_none() && group.is_none() {
            return Err(Error::illegal("HelloRetryRequest changes nothing"));
        }
        let groups: Vec<NamedGroup> = match group {
            Some(g) => vec![g],
            None => hello.ch1_groups.clone(),
        };
        // a key pair for the requested group, unless one exists
        if let Some(g) = group
            && hello.share(g).is_none()
        {
            let kx = self
                .config
                .group(g)
                .ok_or(Error::Internal("group"))?
                .start()?;
            if let Some(h) = self.hello.as_mut() {
                h.shares.push(kx);
            }
        }
        let hello = self.hello.as_ref().ok_or(Error::Internal("no hello"))?;
        let host = sni_host(&self.server_name);
        let entries: Vec<KeyShareEntry<'_>> = groups
            .iter()
            .filter_map(|g| hello.share(*g))
            .map(|p| KeyShareEntry {
                group: p.group(),
                key_exchange: p.share(),
            })
            .collect();
        let (ch2, _) = client_hello_body(
            &self.config,
            self.random,
            host.as_deref(),
            &entries,
            cookie.as_deref(),
            &[],
        )?;
        drop(entries);
        let hello = self.hello.as_mut().ok_or(Error::Internal("no hello"))?;
        if hello.taken_at(msg.message_seq) {
            self.stats.flight_restarts += 1;
        }
        if hello.retries.len() >= MAX_RETRIES {
            // one whose ClientHello2 never went out gives way, at random
            // (a sent one only when there is none: a ServerHello may still
            // answer it); never the one answered now
            let mut random = [0u8; 1];
            self.config.provider.fill_random(&mut random)?;
            let min_age = self.timer.ack_delay();
            let pick = |sent: bool| -> Vec<(usize, Instant)> {
                hello
                    .retries
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| !r.answered && r.sent == sent)
                    .map(|(i, r)| (i, r.added))
                    .collect()
            };
            let mut unanswered = pick(false);
            if unanswered.is_empty() {
                unanswered = pick(true);
            }
            match evictable(unanswered.iter().map(|(_, t)| *t), now, min_age, random[0]) {
                Some(j) => {
                    if let Some(&(i, _)) = unanswered.get(j) {
                        hello.retries.remove(i);
                    }
                }
                // only the answered one is left (MAX_RETRIES is 1)
                None => return Err(Error::unexpected("too many HelloRetryRequests")),
            }
        }
        // the first HelloRetryRequest after ClientHello1 went out is
        // answered; later ones only while the flight is ClientHello1 again
        // (`unprotected_alert_hint`): a forger who sends many cannot choose
        // which ClientHello2 goes out
        let answer = self.flight_holds_ch1;
        hello.retries.push(Retry {
            msg: Taken {
                msg_type: msg.msg_type,
                message_seq: msg.message_seq,
                body: msg.body.to_vec(),
            },
            ch2,
            groups,
            suite: suite.suite(),
            group,
            answered: false,
            sent: false,
            added: now,
        });
        self.stats.hello_retry_requests += 1;
        if answer {
            let last = hello.retries.len().saturating_sub(1);
            self.answer_retry(now, last)?;
        }
        Ok(())
    }

    /// Answers HelloRetryRequest `i` of the retries: the flight becomes its
    /// ClientHello2 (message_seq 1). One ClientHello2 at a time: a server
    /// that sees two of one random may take the second for a new
    /// association (ours does, `Acceptor::route`); the HelloRetryRequests
    /// not answered stay candidates for the ServerHello, which answers
    /// whichever ClientHello2 the server got.
    fn answer_retry(&mut self, now: Instant, i: usize) -> Result<(), Error> {
        let hello = self.hello.as_mut().ok_or(Error::Internal("no hello"))?;
        for r in &mut hello.retries {
            r.answered = false;
        }
        let r = hello.retries.get_mut(i).ok_or(Error::Internal("retry"))?;
        r.answered = true;
        r.sent = true;
        let ch2 = r.ch2.clone();
        self.set_hello_flight(now, 1, ch2)
    }

    /// RFC 6347 §4.2.1: a HelloVerifyRequest; ClientHello1 with its cookie
    /// is the new flight (message_seq 1, RFC 6347 §4.2.2). Unprotected, so
    /// the newest one is used: a server that refuses a cookie answers with
    /// a new HelloVerifyRequest (§4.2.1), and a forged one costs one round
    /// trip.
    fn take_hello_verify_request(&mut self, now: Instant, msg: &Message) -> Result<(), Error> {
        let hvr = crate::codec::HelloVerifyRequest::decode_exact_with(
            &msg.body,
            self.config.limits.codec,
        )
        .map_err(|e| {
            refuse(
                e.alert().unwrap_or(AlertDescription::DECODE_ERROR),
                "malformed HelloVerifyRequest",
            )
        })?;
        // RFC 6347 §4.2.1: "DTLS 1.2 server implementations SHOULD use DTLS
        // version 1.0 regardless"; 1.2 is taken too
        if !matches!(
            hvr.server_version,
            ProtocolVersion::DTLS1_0 | ProtocolVersion::DTLS1_2
        ) {
            return Err(refuse(
                AlertDescription::PROTOCOL_VERSION,
                "a HelloVerifyRequest of another version",
            ));
        }
        let hello = self.hello.as_ref().ok_or(Error::Internal("no hello"))?;
        // the ServerHellos taken may be forged: they do not stop a
        // HelloVerifyRequest. A ClientHello2 answering a HelloRetryRequest
        // does (the server is a DTLS 1.3 one), unless the flight is
        // ClientHello1 again, or that ClientHello2 went out twice more on
        // the timer unanswered (the HelloRetryRequest may have been forged
        // and the server is a DTLS 1.2 one: refusing then stalled the
        // handshake, found by the simulator)
        if !self.flight_holds_ch1
            && hello.retries.iter().any(|r| r.answered)
            && hello.hvr_retransmissions < HVR_SWITCH_AFTER
        {
            return Err(refuse(
                AlertDescription::UNEXPECTED_MESSAGE,
                "a HelloVerifyRequest after a HelloRetryRequest",
            ));
        }
        let host = sni_host(&self.server_name);
        let entries: Vec<KeyShareEntry<'_>> = hello
            .ch1_groups
            .iter()
            .filter_map(|g| hello.share(*g))
            .map(|p| KeyShareEntry {
                group: p.group(),
                key_exchange: p.share(),
            })
            .collect();
        let (ch2, _) = client_hello_body(
            &self.config,
            self.random,
            host.as_deref(),
            &entries,
            None,
            hvr.cookie,
        )?;
        drop(entries);
        let hello = self.hello.as_mut().ok_or(Error::Internal("no hello"))?;
        if hello.hvr.as_ref().is_some_and(|(_, b)| *b == ch2) {
            // the same cookie again: the server's retransmission
            self.peer_retransmitted(now);
            return Ok(());
        }
        // Another cookie is taken once the current ClientHello2 went out
        // again on the timer twice without an answer (a server that refuses the
        // cookie answers every ClientHello2 with a new HelloVerifyRequest,
        // RFC 6347 §4.2.1), not at once: the ServerHello does not say which
        // ClientHello2 it answers, and the transcript holds it (§4.2.6).
        // The earlier ClientHello2s are kept: `Client12` sends a Finished
        // for each, and the server's Finished tells which one it took. With
        // a client certificate the CertificateVerify signs one transcript
        // only, so the client waits longer before it switches
        // (docs/DESIGN.md §3.12, "As implemented (M13)").
        let wait = if self.config.client_cert.is_some() {
            HVR_SWITCH_AFTER_SIGNED
        } else {
            HVR_SWITCH_AFTER
        };
        if hello.hvr.is_some() && hello.hvr_retransmissions < wait {
            return Err(refuse(
                AlertDescription::UNEXPECTED_MESSAGE,
                "a HelloVerifyRequest with another cookie",
            ));
        }
        if let Some((_, old)) = hello.hvr.take() {
            hello.hvr_previous.insert(0, old);
            hello.hvr_previous.truncate(MAX_PREVIOUS_HELLOS);
        }
        hello.hvr = Some((1, ch2.clone()));
        hello.hvr_retransmissions = 0;
        self.stats.hello_verify_requests += 1;
        self.set_hello_flight(now, 1, ch2)
    }

    /// RFC 5246 §7.4.1.3, RFC 8446 §4.1.3: a DTLS 1.2 ServerHello starts
    /// a flight 4 (a newer one replaces the one being assembled).
    fn take_server_hello12(
        &mut self,
        now: Instant,
        msg: &Message,
        sh: &ServerHello<'_>,
    ) -> Result<(), Error> {
        if sh.legacy_version != ProtocolVersion::DTLS1_2 {
            return Err(refuse(
                AlertDescription::PROTOCOL_VERSION,
                "a ServerHello of another version",
            ));
        }
        // RFC 8446 §4.1.3 (RFC 9147 §5): "TLS 1.3 clients receiving a
        // ServerHello indicating TLS 1.2 or below MUST check that the last
        // 8 bytes are not equal to either of these values ... If a match
        // is found, the client MUST abort the handshake with an
        // "illegal_parameter" alert." The ServerHello is unprotected, so it
        // is refused (not taken, no alert): the server's own ServerHello
        // may still come.
        if self.config.supports(DtlsVersion::Dtls13)
            && sh.random[24..] == crate::codec::DOWNGRADE_SENTINEL_DTLS12
        {
            return Err(Error::illegal("the downgrade sentinel"));
        }
        if self.config.suite12(sh.cipher_suite).is_none() {
            return Err(Error::illegal(
                "a DTLS 1.2 cipher suite the client did not offer",
            ));
        }
        if sh.legacy_compression_method != 0 {
            return Err(Error::illegal("compression"));
        }
        check_server_hello12_extensions(sh, &self.offered, &self.config)?;
        let hello = self.hello.as_ref().ok_or(Error::Internal("no hello"))?;
        // the ClientHello it answers: ClientHello1 (message 0) or the one
        // with the HelloVerifyRequest's cookie (message 1, RFC 6347 §4.2.2)
        let answers = match (msg.message_seq, &hello.hvr) {
            (0, _) => (0, hello.ch1.clone()),
            (1, Some((seq, ch2))) => (*seq, ch2.clone()),
            _ => {
                return Err(Error::unexpected(
                    "ServerHello with an unexpected message_seq",
                ));
            }
        };
        let mut random = [0u8; 1];
        self.config.provider.fill_random(&mut random)?;
        let min_age = self.timer.ack_delay();
        let hello = self.hello.as_mut().ok_or(Error::Internal("no hello"))?;
        // (the count of the flight's retransmissions is not reset here:
        // the ServerHello may be forged, and a forger that sent one per
        // retransmission kept the server's HelloVerifyRequest out, the
        // final re-review)
        let f4 = hello.flight4.get_or_insert_with(|| Flight4 {
            hellos: Vec::new(),
            msgs: Vec::new(),
            next_serial: 0,
            tried: VecDeque::new(),
            last_sweep: None,
        });
        if f4.hellos.len() >= MAX_CANDIDATES {
            // as for the DTLS 1.3 candidates, one taken before the last
            // acknowledgement delay gives way, at random, but one that did
            // not come again first, and not the newest at the other
            // message_seq (`flight4_victim`): the server's ServerHello,
            // once it came again, stays while forged ones that are not
            // replayed come
            let entries: Vec<_> = f4
                .hellos
                .iter()
                .map(|h| ((h.sh.message_seq, h.sh.msg_type), h.resent, h.added))
                .collect();
            let slot = (msg.message_seq, msg.msg_type);
            if let Some(i) = flight4_victim(&entries, slot, now, min_age, random[0]) {
                f4.hellos.remove(i);
            }
        }
        f4.hellos.push(Hello12 {
            sh: Taken {
                msg_type: msg.msg_type,
                message_seq: msg.message_seq,
                body: msg.body.to_vec(),
            },
            answers,
            added: now,
            serial: f4.next_serial,
            resent: false,
        });
        f4.next_serial += 1;
        let new = f4.hellos.len() - 1;
        self.try_flight4(now, Sweep::Hello(new));
        Ok(())
    }

    /// A whole message of flight 4 after a ServerHello: kept (when the
    /// count or the bytes are full, one that is not the newest of its slot
    /// gives way, `flight4_victim`), and the flights it completes are
    /// checked.
    fn on_flight4_message(&mut self, now: Instant, msg: Message) {
        let min_age = self.timer.ack_delay();
        let mut random = [0u8; 1];
        if let Err(e) = self.config.provider.fill_random(&mut random) {
            self.fail(e.into());
            return;
        }
        let Some(f4) = self.hello.as_mut().and_then(|h| h.flight4.as_mut()) else {
            return;
        };
        let size = msg.body.len() + 64;
        if size > MAX_FLIGHT4_BYTES {
            return;
        }
        let mut r = random[0];
        while f4.msgs.len() >= MAX_FLIGHT4_MESSAGES || f4.msg_bytes() + size > MAX_FLIGHT4_BYTES {
            let entries: Vec<_> = f4
                .msgs
                .iter()
                .map(|m| ((m.msg.message_seq, m.msg.msg_type), m.resent, m.added))
                .collect();
            match flight4_victim(&entries, (msg.message_seq, msg.msg_type), now, min_age, r) {
                Some(i) => {
                    f4.msgs.remove(i);
                }
                None => return,
            }
            r = r.wrapping_mul(31).wrapping_add(7);
        }
        f4.msgs.push(Msg12 {
            msg,
            added: now,
            serial: f4.next_serial,
            resent: false,
        });
        f4.next_serial += 1;
        let new = f4.msgs.len() - 1;
        self.try_flight4(now, Sweep::Msg(new));
    }

    /// Checks flights of a ServerHello, then a Certificate, a
    /// ServerKeyExchange, a CertificateRequest perhaps and a
    /// ServerHelloDone at the message_seqs that follow it: those with a
    /// new ServerHello or message (`Sweep::Hello`, `Sweep::Msg`), newest
    /// first (the ServerHellos that came again before the others), or on
    /// a retransmission of the server all of them, oldest first (at most
    /// once per acknowledgement delay; in between, when a copy marks a
    /// ServerHello or message as sent again for the first time, those all
    /// of whose messages came again). Never one checked
    /// before; at most `MAX_FLIGHT4_CHECKS` per call, the rest at the
    /// next retransmission. The first that passes is taken. Forged
    /// ServerHellos and messages taken with the server's cannot keep its
    /// flight from being checked: each server retransmission checks more
    /// of the flights not tried yet, from the oldest (the re-review of
    /// the DTLS 1.2 pull request had sixteen forgeries fill the only
    /// checks of a newest-first pass, and retransmissions were ignored as
    /// known copies).
    fn try_flight4(&mut self, now: Instant, sweep: Sweep) {
        let ack_delay = self.timer.ack_delay();
        let newest_first = !matches!(sweep, Sweep::Retransmission { .. });
        // on a retransmission, first the flights all of whose messages came
        // again: the server's retransmission sends its whole flight, a
        // forger's copies come again only if it replays them (the final
        // re-review starved the server's flight behind older forged ones)
        let mut passes: &[bool] = if newest_first {
            &[false]
        } else {
            &[true, false]
        };
        if let Sweep::Retransmission { marked } = sweep {
            let Some(f4) = self.hello.as_mut().and_then(|h| h.flight4.as_mut()) else {
                return;
            };
            if f4
                .last_sweep
                .is_some_and(|t| now.saturating_duration_since(t) < ack_delay)
            {
                // the whole sweep is done once per acknowledgement delay,
                // but the server's flight comes in order, its ServerHello
                // first: the copies behind it, each marked once, complete
                // the flights that came again only after that sweep (it
                // was skipped for them, and the server's flight waited for
                // the next retransmission or was starved)
                if !marked {
                    return;
                }
                passes = &[true];
            } else {
                f4.last_sweep = Some(now);
            }
        }
        let Some(f4) = self.hello.as_ref().and_then(|h| h.flight4.as_ref()) else {
            return;
        };
        let serial = |i: usize| f4.msgs.get(i).map_or(u64::MAX, |m| m.serial);
        let mut order: Vec<usize> = (0..f4.hellos.len()).collect();
        if newest_first {
            // newest first, but those that came again before the others:
            // the scan stops at MAX_FLIGHT4_SCAN flights, and forged
            // ServerHellos taken after the server's put it beyond that
            // (the probe: fifteen of them, with forged Certificates and
            // ServerKeyExchanges); a forger's come again only if it
            // replays them
            order.reverse();
            order.sort_by_key(|&i| !f4.hellos[i].resent);
        }
        let mut flights: Vec<(usize, Vec<usize>, [u64; 5])> = Vec::new();
        for &only_resent in passes {
            let at = |seq: u16, t: HandshakeType| -> Vec<usize> {
                let mut v: Vec<usize> = f4
                    .msgs
                    .iter()
                    .enumerate()
                    .filter(|(_, m)| m.msg.message_seq == seq && m.msg.msg_type == t)
                    .filter(|(_, m)| !only_resent || m.resent)
                    .map(|(i, _)| i)
                    .collect();
                if newest_first {
                    v.reverse();
                }
                v
            };
            'outer: for &hi in &order {
                let Some(h) = f4.hellos.get(hi) else {
                    continue;
                };
                if only_resent && !h.resent {
                    continue;
                }
                if let Sweep::Hello(n) = sweep
                    && n != hi
                {
                    continue;
                }
                let s = h.sh.message_seq;
                let (Some(s1), Some(s2), Some(s3), Some(s4)) = (
                    s.checked_add(1),
                    s.checked_add(2),
                    s.checked_add(3),
                    s.checked_add(4),
                ) else {
                    continue;
                };
                for c in at(s1, HandshakeType::CERTIFICATE) {
                    for k in at(s2, HandshakeType::SERVER_KEY_EXCHANGE) {
                        let mut tails: Vec<Vec<usize>> = at(s3, HandshakeType::SERVER_HELLO_DONE)
                            .into_iter()
                            .map(|d| vec![d])
                            .collect();
                        for r in at(s3, HandshakeType::CERTIFICATE_REQUEST) {
                            for d in at(s4, HandshakeType::SERVER_HELLO_DONE) {
                                tails.push(vec![r, d]);
                            }
                        }
                        for tail in tails {
                            let mut set = vec![c, k];
                            set.extend(tail);
                            if let Sweep::Msg(n) = sweep
                                && !set.contains(&n)
                            {
                                continue;
                            }
                            let key = match set.as_slice() {
                                [c, k, d] => {
                                    [h.serial, serial(*c), serial(*k), u64::MAX, serial(*d)]
                                }
                                [c, k, r, d] => {
                                    [h.serial, serial(*c), serial(*k), serial(*r), serial(*d)]
                                }
                                _ => continue,
                            };
                            if f4.tried.contains(&key) || flights.iter().any(|f| f.2 == key) {
                                continue;
                            }
                            flights.push((hi, set, key));
                            if flights.len() >= MAX_FLIGHT4_SCAN {
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
        let mut result = None;
        let mut refused = Vec::new();
        let mut verifies = 0usize;
        for (hi, set, key) in flights {
            if verifies >= MAX_FLIGHT4_CHECKS {
                break;
            }
            let (Some(h), Some(msgs)) = (
                f4.hellos.get(hi),
                set.iter()
                    .map(|&i| f4.msgs.get(i).map(|m| m.msg.clone()))
                    .collect::<Option<Vec<Message>>>(),
            ) else {
                continue;
            };
            match self.check_flight4(h, &msgs, &mut verifies) {
                Ok(handoff) => {
                    result = Some(Ok(handoff));
                    break;
                }
                Err(e) => {
                    refused.push(key);
                    result = Some(Err(e));
                }
            }
        }
        if let Some(f4) = self.hello.as_mut().and_then(|h| h.flight4.as_mut()) {
            for key in refused {
                if f4.tried.len() >= MAX_FLIGHT4_TRIED {
                    f4.tried.pop_front();
                }
                f4.tried.push_back(key);
            }
        }
        match result {
            None => {}
            Some(Ok(mut h)) => {
                // RFC 5246 §7.4.2: the chain, for the connection's name. The
                // ServerKeyExchange signature verified under it, so the
                // flight is not a blind forgery: a refusal is fatal (the
                // server's own misconfiguration fails at once, not at the
                // deadline)
                let unix = UnixTime::since_unix_epoch(self.config.time.now());
                let checked = match h.server_chain.split_first() {
                    Some((end_entity, intermediates)) => self
                        .config
                        .verifier
                        .verify_server_cert(end_entity, intermediates, &self.server_name, unix)
                        .map(|_| ())
                        .map_err(Error::Certificate),
                    None => Err(Error::Internal("no chain")),
                };
                match checked {
                    Ok(()) => {
                        h.stats = self.stats;
                        h.events = core::mem::take(&mut self.events);
                        h.unprotected_alert = self.unprotected_alert;
                        h.next_plain_seq = self.record.next_write_seq(0).unwrap_or(0);
                        self.handoff = Some(Box::new(h));
                    }
                    Err(e) => self.fail(e),
                }
            }
            Some(Err(
                e @ (Error::Internal(_) | Error::Crypto(_) | Error::Config(_) | Error::Record(_)),
            )) => self.fail(e),
            // refused (forged pieces, or no candidate is the server's): the
            // messages stay, for the server's retransmission
            Some(Err(e)) => self.last_refusal = Some(e),
        }
    }

    /// Checks the whole of flight 4 (RFC 5246 §7.3, §7.4; RFC 8422 §5.4)
    /// and makes what `Client12` takes over.
    fn check_flight4(
        &self,
        f4: &Hello12,
        msgs: &[Message],
        verifies: &mut usize,
    ) -> Result<crate::handshake::client12::Handoff12, Error> {
        let codec = self.config.limits.codec;
        let sh = ServerHello::decode_exact_with(&f4.sh.body, codec)
            .map_err(|_| Error::Internal("ServerHello"))?;
        let suite = self
            .config
            .suite12(sh.cipher_suite)
            .ok_or(Error::Internal("suite"))?;
        let decode = |m| decode12(m, codec);
        let mut it = msgs.iter();
        // Certificate (RFC 5246 §7.4.2: the ECDHE_ECDSA suites need one)
        let cert_msg = it.next().ok_or(Error::unexpected("no Certificate"))?;
        let HandshakeMessage::Certificate12(cert) = decode(cert_msg)? else {
            return Err(Error::unexpected("Certificate expected"));
        };
        let chain: Vec<CertificateDer<'static>> = cert
            .certificate_list
            .iter()
            .map(|c| CertificateDer::from(c.0.to_vec()))
            .collect();
        let Some((end_entity, _)) = chain.split_first() else {
            return Err(Error::peer(
                AlertDescription::DECODE_ERROR,
                "the server sent no certificate",
            ));
        };
        // ServerKeyExchange: a classical group the client offered (the
        // hybrid ones are TLS 1.3 only), signed over both randoms
        let ske_msg = it.next().ok_or(Error::unexpected("no ServerKeyExchange"))?;
        let HandshakeMessage::ServerKeyExchange(ske) = decode(ske_msg)? else {
            return Err(Error::unexpected("ServerKeyExchange expected"));
        };
        let group = ske.params.named_curve;
        if crate::handshake::client_config::is_hybrid(group) || self.config.group(group).is_none() {
            return Err(Error::illegal(
                "a ServerKeyExchange group the client did not offer",
            ));
        }
        // the signature over both randoms tells the flight of whoever saw
        // the ClientHello from a blind forgery: the chain is verified after
        // (`on_flight4_fragment`), and its failure is fatal
        let params_bytes = encode(&ske.params)?;
        let content = crate::cert::dtls12_server_key_exchange_content(
            &self.random,
            &sh.random,
            &params_bytes,
        );
        *verifies += 1;
        self.config
            .verifier
            .verify_signature(
                DtlsVersion::Dtls12,
                &content,
                end_entity,
                ske.signed_params.algorithm,
                ske.signed_params.signature,
            )
            .map_err(Error::Certificate)?;
        // CertificateRequest (optional), then ServerHelloDone
        let mut next = it.next().ok_or(Error::unexpected("no ServerHelloDone"))?;
        let mut cert_request = None;
        if next.msg_type == HandshakeType::CERTIFICATE_REQUEST {
            let HandshakeMessage::CertificateRequest12(cr) = decode(next)? else {
                return Err(Error::unexpected("CertificateRequest expected"));
            };
            // RFC 8422 §5.5: ecdsa_sign(64) covers ECDSA and Ed25519 keys;
            // a request without it gets an empty Certificate
            let schemes: Vec<SignatureScheme> = if cr
                .certificate_types
                .contains(&crate::handshake::client12::ECDSA_SIGN)
            {
                cr.supported_signature_algorithms.iter().collect()
            } else {
                Vec::new()
            };
            cert_request = Some(schemes);
            next = it.next().ok_or(Error::unexpected("no ServerHelloDone"))?;
        }
        if next.msg_type != HandshakeType::SERVER_HELLO_DONE || !next.body.is_empty() {
            return Err(Error::unexpected("ServerHelloDone expected"));
        }
        if it.next().is_some() {
            return Err(Error::unexpected("a message after ServerHelloDone"));
        }
        let mut alpn = None;
        let mut peer_record_size_limit = None;
        for e in sh.extensions().iter() {
            match e {
                Extension::Alpn(list) => alpn = list.iter().next().map(|p| p.0.to_vec()),
                Extension::RecordSizeLimit(l) => peer_record_size_limit = Some(l),
                _ => {}
            }
        }
        let mut messages = vec![
            (
                Side::Client,
                HandshakeType::CLIENT_HELLO,
                f4.answers.0,
                f4.answers.1.clone(),
            ),
            (
                Side::Server,
                f4.sh.msg_type,
                f4.sh.message_seq,
                f4.sh.body.clone(),
            ),
        ];
        for m in msgs {
            messages.push((Side::Server, m.msg_type, m.message_seq, m.body.to_vec()));
        }
        let server_next_seq = next
            .message_seq
            .checked_add(1)
            .ok_or(Error::Internal("message_seq"))?;
        let client_next_seq = f4
            .answers
            .0
            .checked_add(1)
            .ok_or(Error::Internal("message_seq"))?;
        let mut server_random = [0u8; 32];
        server_random.copy_from_slice(&sh.random[..]);
        let server_point = ske.params.public.to_vec();
        let scheme = ske.signed_params.algorithm;
        Ok(crate::handshake::client12::Handoff12 {
            config: self.config.clone(),
            server_name: self.server_name.clone(),
            deadline: self.deadline,
            client_random: self.random,
            server_random,
            suite,
            group,
            server_point,
            scheme,
            messages,
            cert_request,
            alternatives: if f4.answers.0 == 1 {
                self.hello
                    .as_ref()
                    .map(|h| {
                        h.hvr
                            .iter()
                            .map(|(_, b)| b)
                            .chain(h.hvr_previous.iter())
                            .filter(|b| **b != f4.answers.1)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            },
            server_chain: chain.clone(),
            alpn,
            peer_record_size_limit,
            // set when it is taken
            next_plain_seq: 0,
            server_next_seq,
            client_next_seq,
            stats: Stats::default(),
            events: VecDeque::new(),
            unprotected_alert: None,
            mtu: self.mtu,
        })
    }

    /// RFC 8446 §4.1.3: the keys and transcript that follow from a
    /// ServerHello answering ClientHello1 (`retry` None) or the
    /// ClientHello2 of `retry`.
    fn derive(
        &self,
        msg: &Message,
        suite: &'static Tls13Suite,
        retry: Option<&Retry>,
        group: NamedGroup,
        shared: &crate::crypto::SharedSecret,
    ) -> Result<Keyed, Error> {
        let hello = self.hello.as_ref().ok_or(Error::Internal("no hello"))?;
        let groups = match retry {
            Some(r) => {
                // RFC 8446 §4.1.4: "the client MUST check that the
                // cipher_suite ... is the same as that in the
                // HelloRetryRequest"
                if r.suite != suite.suite() {
                    return Err(Error::illegal(
                        "cipher suite changed after HelloRetryRequest",
                    ));
                }
                &r.groups
            }
            None => &hello.ch1_groups,
        };
        // RFC 8446 §4.2.8: the share is of a group the client sent a share
        // for, the one the HelloRetryRequest asked for if it did
        if !groups.contains(&group) || retry.and_then(|r| r.group).is_some_and(|g| g != group) {
            return Err(Error::illegal("ServerHello key share of another group"));
        }
        let mut transcript = Transcript::new(suite);
        transcript
            .add(HandshakeType::CLIENT_HELLO, &hello.ch1)
            .map_err(key_error)?;
        if let Some(r) = retry {
            transcript
                .add_hello_retry_request(&r.msg.body)
                .map_err(key_error)?;
            transcript
                .add(HandshakeType::CLIENT_HELLO, &r.ch2)
                .map_err(key_error)?;
        }
        transcript
            .add(HandshakeType::SERVER_HELLO, &msg.body)
            .map_err(key_error)?;
        let (schedule, secrets) = KeySchedule::new(suite, LabelPrefix::DTLS13)
            .and_then(|k| k.into_handshake(shared, &transcript.current()))
            .map_err(key_error)?;
        let (mut client_hs, server_hs) = secrets.into_write_read(Side::Client);
        let mut trial =
            RecordLayer13::new(suite, self.config.record.clone()).map_err(record_error)?;
        trial
            .install_read(server_hs.read_keys().map_err(key_error)?)
            .map_err(record_error)?;
        let mut record =
            RecordLayer13::new(suite, self.config.record.clone()).map_err(record_error)?;
        record
            .install_write(client_hs.write_keys().map_err(key_error)?)
            .map_err(record_error)?;
        record
            .install_read(server_hs.read_keys().map_err(key_error)?)
            .map_err(record_error)?;
        // a server that announces no record_size_limit gets
        // DTLSInnerPlaintext of at most 2^14, as on the server side
        // (OpenSSL's DTLS 1.3 receiver refuses the full 2^14 + 1;
        // docs/DESIGN.md §4.2)
        record
            .set_peer_record_size_limit(NO_LIMIT_INNER_PLAINTEXT)
            .map_err(record_error)?;
        Ok(Keyed {
            sh: Taken {
                msg_type: msg.msg_type,
                message_seq: msg.message_seq,
                body: msg.body.to_vec(),
            },
            answers: u16::from(retry.is_some()),
            suite,
            group,
            record,
            trial,
            transcript,
            schedule,
            client_hs,
            server_hs,
        })
    }

    // ---------------------------------------------- the protected part

    fn on_handshake_record(&mut self, now: Instant, rn: RecordNumber, body: &[u8]) {
        let mut buffered = false;
        let mut old = false;
        let mut dropped = false;
        let mut out_of_order = false;
        let Some(reassembler) = self.reassembler.as_mut() else {
            return;
        };
        let mut frags =
            crate::codec::HandshakeFragments::with_limits(body, self.config.limits.codec)
                .peekable();
        while let Some(f) = frags.next() {
            let frag = match f {
                Ok(f) => f,
                Err(e) => {
                    let alert = e.alert().unwrap_or(AlertDescription::DECODE_ERROR);
                    self.fail(Error::peer(alert, "malformed handshake fragment"));
                    return;
                }
            };
            // RFC 8446 §5.1: messages before a key change end their record
            if matches!(
                frag.msg_type,
                HandshakeType::FINISHED | HandshakeType::KEY_UPDATE
            ) && frag.fragment_end() == u64::from(frag.length)
                && frags.peek().is_some()
            {
                self.fail(Error::unexpected(
                    "a message after Finished or KeyUpdate in one record",
                ));
                return;
            }
            match reassembler.push(&frag, Protection::Protected) {
                Ok(Push::Old { .. }) => old = true,
                Ok(Push::Buffered {
                    out_of_order: o,
                    complete,
                    ..
                }) => {
                    buffered = true;
                    out_of_order |= o;
                    if complete
                        && !self
                            .completed_in
                            .iter()
                            .any(|&(q, _)| q == frag.message_seq)
                        && self.completed_in.len() < 64
                    {
                        self.completed_in.push((frag.message_seq, rn.epoch));
                    }
                }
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
        let established = self.state == State::Established;
        if !dropped && (buffered || (old && established)) {
            // RFC 9147 §7: ACK what was processed or buffered
            self.acks.record(rn);
            if established || out_of_order {
                self.ack_now = true;
            } else if self.acks.deadline().is_none() {
                self.acks.schedule(now + self.timer.ack_delay());
            }
        }
        if old && established && rn.epoch == EPOCH_HANDSHAKE {
            // the server retransmitted its flight: our final flight may be
            // lost (RFC 9147 §5.8.1 case 3)
            self.peer_retransmitted(now);
        }
        while !self.is_terminal() {
            let Some(msg) = self.reassembler.as_mut().and_then(Reassembler::pop) else {
                break;
            };
            let epoch = match self
                .completed_in
                .iter()
                .position(|&(q, _)| q == msg.message_seq)
            {
                Some(i) => self.completed_in.swap_remove(i).1,
                None => rn.epoch,
            };
            if let Err(e) = self.on_message(now, msg, epoch) {
                self.fail(e);
            }
        }
    }

    fn on_message(&mut self, now: Instant, msg: Message, epoch: u64) -> Result<(), Error> {
        // the type first, the body after: a message that comes out of
        // order is unexpected whatever its body holds (RFC 8446 §4), and
        // the body of a message the state cannot take is never parsed
        let t = msg.msg_type;
        let expected = match self.state {
            State::WaitEncryptedExtensions => t == HandshakeType::ENCRYPTED_EXTENSIONS,
            State::WaitCertificateOrRequest => {
                t == HandshakeType::CERTIFICATE_REQUEST || t == HandshakeType::CERTIFICATE
            }
            State::WaitCertificate => t == HandshakeType::CERTIFICATE,
            State::WaitCertificateVerify => t == HandshakeType::CERTIFICATE_VERIFY,
            State::WaitFinished => t == HandshakeType::FINISHED,
            State::Established => {
                t == HandshakeType::KEY_UPDATE || t == HandshakeType::NEW_SESSION_TICKET
            }
            State::WaitServerHello => false,
            State::Closed | State::Failed => return Ok(()),
        };
        if !expected {
            return Err(Error::unexpected("unexpected handshake message"));
        }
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
        // the handshake messages come in epoch 2, the post-handshake ones
        // in epoch 3 and up (RFC 9147 §6.1)
        let handshake_epoch = epoch == EPOCH_HANDSHAKE;
        match (self.state, decoded) {
            (State::WaitEncryptedExtensions, HandshakeMessage::EncryptedExtensions(ee))
                if handshake_epoch =>
            {
                self.on_encrypted_extensions(ee, &msg.body)
            }
            (State::WaitCertificateOrRequest, HandshakeMessage::CertificateRequest(cr))
                if handshake_epoch =>
            {
                self.on_certificate_request(cr, &msg.body)
            }
            (
                State::WaitCertificateOrRequest | State::WaitCertificate,
                HandshakeMessage::Certificate(c),
            ) if handshake_epoch => self.on_certificate(c, &msg.body),
            (State::WaitCertificateVerify, HandshakeMessage::CertificateVerify(cv))
                if handshake_epoch =>
            {
                self.on_certificate_verify(cv, &msg.body)
            }
            (State::WaitFinished, HandshakeMessage::Finished(fin)) if handshake_epoch => {
                self.on_finished(now, fin, &msg.body)
            }
            (State::Established, HandshakeMessage::KeyUpdate(ku)) if epoch >= EPOCH_APPLICATION => {
                self.post_handshake_message(now);
                self.on_key_update(now, ku, epoch)
            }
            (State::Established, HandshakeMessage::NewSessionTicket(_))
                if epoch >= EPOCH_APPLICATION =>
            {
                // no resumption (docs/DESIGN.md §2): the ticket is
                // acknowledged and thrown away
                self.post_handshake_message(now);
                Ok(())
            }
            // post-handshake authentication is not offered, so a
            // CertificateRequest after the handshake is unexpected too
            _ => Err(Error::unexpected("unexpected handshake message")),
        }
    }

    /// A post-handshake message of the server: the server has our
    /// Finished (RFC 8446 §4.6: sent after the handshake), so our final
    /// flight is acknowledged.
    fn post_handshake_message(&mut self, now: Instant) {
        if self.final_pending {
            self.final_acknowledged(now);
        }
    }

    /// RFC 8446 §4.3.1.
    fn on_encrypted_extensions(
        &mut self,
        ee: EncryptedExtensions<'_>,
        body: &[u8],
    ) -> Result<(), Error> {
        check_extensions(
            ee.extensions,
            &self.offered,
            &[
                ExtensionType::SERVER_NAME,
                ExtensionType::SUPPORTED_GROUPS,
                ExtensionType::ALPN,
                ExtensionType::RECORD_SIZE_LIMIT,
            ],
        )?;
        for e in ee.extensions.iter() {
            match e {
                Extension::Alpn(list) => {
                    // RFC 7301 §3.1: "The "ProtocolNameList" MUST contain
                    // exactly one "ProtocolName"", one the client offered
                    let mut names = list.iter();
                    let (Some(name), None) = (names.next(), names.next()) else {
                        return Err(Error::illegal("ALPN answer with other than one name"));
                    };
                    if !self.config.alpn.iter().any(|p| p.as_slice() == name.0) {
                        return Err(Error::illegal("ALPN protocol the client did not offer"));
                    }
                    self.alpn = Some(name.0.to_vec());
                }
                Extension::RecordSizeLimit(l) => {
                    // RFC 8449 §4: the server's limit bounds what we send;
                    // ours, which the server now knows, what we accept
                    self.record
                        .set_peer_record_size_limit(l)
                        .map_err(record_error)?;
                    if let Some(ours) = self.config.record_size_limit {
                        self.record
                            .set_local_record_size_limit(ours)
                            .map_err(record_error)?;
                    }
                }
                Extension::ServerNameAck | Extension::SupportedGroups(_) => {}
                _ => return Err(Error::illegal("malformed extension in EncryptedExtensions")),
            }
        }
        self.add_transcript(HandshakeType::ENCRYPTED_EXTENSIONS, body)?;
        self.state = State::WaitCertificateOrRequest;
        Ok(())
    }

    /// RFC 8446 §4.3.2.
    fn on_certificate_request(
        &mut self,
        cr: CertificateRequest<'_>,
        body: &[u8],
    ) -> Result<(), Error> {
        // "certificate_request_context ... SHALL be zero length unless used
        // for the post-handshake authentication exchanges"
        if !cr.certificate_request_context.is_empty() {
            return Err(Error::illegal("certificate_request_context is not empty"));
        }
        let schemes = match cr.extensions.get(ExtensionType::SIGNATURE_ALGORITHMS) {
            Some(Extension::SignatureAlgorithms(l)) => l.iter().collect(),
            _ => {
                // "The "signature_algorithms" extension MUST be specified"
                return Err(Error::peer(
                    AlertDescription::MISSING_EXTENSION,
                    "CertificateRequest without signature_algorithms",
                ));
            }
        };
        self.add_transcript(HandshakeType::CERTIFICATE_REQUEST, body)?;
        self.cert_request = Some(CertRequest { schemes });
        self.state = State::WaitCertificate;
        Ok(())
    }

    /// RFC 8446 §4.4.2: the server's chain, verified for the name the
    /// client connects to.
    fn on_certificate(&mut self, cert: Certificate<'_>, body: &[u8]) -> Result<(), Error> {
        // "In the case of server authentication, this field SHALL be zero
        // length."
        if !cert.certificate_request_context.is_empty() {
            return Err(Error::illegal("certificate_request_context is not empty"));
        }
        // RFC 8446 §4.4.2: CertificateEntry extensions "MUST correspond to
        // ones from the client's ClientHello message"; the client offers
        // none of status_request, signed_certificate_timestamp and the like
        // ("an endpoint MUST abort the handshake with an
        // "unsupported_extension" alert" otherwise, §4.2)
        if cert
            .certificate_list
            .iter()
            .any(|e| e.extensions.iter().next().is_some())
        {
            return Err(Error::peer(
                AlertDescription::UNSUPPORTED_EXTENSION,
                "a CertificateEntry extension the client did not offer",
            ));
        }
        let chain: Vec<CertificateDer<'static>> = cert
            .certificate_list
            .iter()
            .map(|e| CertificateDer::from(e.cert_data.to_vec()))
            .collect();
        let Some((end_entity, intermediates)) = chain.split_first() else {
            // RFC 8446 §4.4.2.4: "If the server supplies an empty
            // Certificate message, the client MUST abort the handshake with
            // a "decode_error" alert."
            return Err(Error::peer(
                AlertDescription::DECODE_ERROR,
                "the server sent no certificate",
            ));
        };
        let now = UnixTime::since_unix_epoch(self.config.time.now());
        self.config
            .verifier
            .verify_server_cert(end_entity, intermediates, &self.server_name, now)
            .map_err(Error::Certificate)?;
        self.add_transcript(HandshakeType::CERTIFICATE, body)?;
        self.server_chain = chain;
        self.state = State::WaitCertificateVerify;
        Ok(())
    }

    /// RFC 8446 §4.4.3.
    fn on_certificate_verify(
        &mut self,
        cv: CertificateVerify<'_>,
        body: &[u8],
    ) -> Result<(), Error> {
        let transcript = self
            .transcript
            .as_mut()
            .ok_or(Error::Internal("no transcript"))?;
        let content =
            crate::cert::tls13_signed_content(CertSide::Server, transcript.current().as_bytes());
        let end_entity = self
            .server_chain
            .first()
            .ok_or(Error::Internal("no server certificate"))?;
        self.config
            .verifier
            .verify_signature(
                DtlsVersion::Dtls13,
                &content,
                end_entity,
                cv.algorithm,
                cv.signature,
            )
            .map_err(Error::Certificate)?;
        transcript
            .add(HandshakeType::CERTIFICATE_VERIFY, body)
            .map_err(key_error)?;
        if let (Some(suite), Some(group)) = (self.suite, self.group) {
            self.negotiated = Some(Negotiated {
                version: DtlsVersion::Dtls13,
                cipher_suite: suite.suite(),
                group,
                signature_scheme: cv.algorithm,
            });
        }
        self.state = State::WaitFinished;
        Ok(())
    }

    /// RFC 8446 §4.4.4: the server's Finished; the client's final flight
    /// goes out and the handshake is complete on the client's side.
    fn on_finished(&mut self, now: Instant, fin: Finished<'_>, body: &[u8]) -> Result<(), Error> {
        let transcript = self
            .transcript
            .as_mut()
            .ok_or(Error::Internal("no transcript"))?;
        let server_hs = self
            .server_handshake
            .as_ref()
            .ok_or(Error::Internal("no handshake secret"))?;
        server_hs
            .verify_finished(
                &*self.config.provider,
                &transcript.current(),
                fin.verify_data,
            )
            .map_err(key_error)?;
        transcript
            .add(HandshakeType::FINISHED, body)
            .map_err(key_error)?;
        let (application, exporter) = self
            .schedule
            .take()
            .ok_or(Error::Internal("no key schedule"))?
            .into_application(&transcript.current())
            .map_err(key_error)?;
        let (mut client_app, server_app) = application.into_write_read(Side::Client);

        // the client's final flight (RFC 8446 §4.4: Certificate and
        // CertificateVerify when asked, then Finished)
        let mut messages: Vec<(HandshakeType, Vec<u8>)> = Vec::with_capacity(3);
        if let Some(req) = self.cert_request.take() {
            let key = self
                .config
                .client_cert
                .as_ref()
                .filter(|k| req.schemes.contains(&k.scheme()))
                .cloned();
            let certificate: Vec<u8> = match &key {
                Some(k) => k.certificate_body(DtlsVersion::Dtls13).to_vec(),
                // RFC 8446 §4.4.2: "If the server requests client
                // authentication but no suitable certificate is available,
                // the client MUST send a Certificate message containing no
                // certificates."
                None => encode(&Certificate {
                    certificate_request_context: &[],
                    certificate_list: List::from_items(&[]),
                })?,
            };
            transcript
                .add(HandshakeType::CERTIFICATE, &certificate)
                .map_err(key_error)?;
            messages.push((HandshakeType::CERTIFICATE, certificate));
            if let Some(k) = key {
                let (scheme, signature) = k
                    .sign_certificate_verify(CertSide::Client, transcript.current().as_bytes())
                    .map_err(|e| match e {
                        CertError::Crypto(c) => Error::Crypto(c),
                        _ => Error::Internal("signing"),
                    })?;
                let cv = encode(&CertificateVerify {
                    algorithm: scheme,
                    signature: &signature,
                })?;
                transcript
                    .add(HandshakeType::CERTIFICATE_VERIFY, &cv)
                    .map_err(key_error)?;
                messages.push((HandshakeType::CERTIFICATE_VERIFY, cv));
            }
        }
        let client_hs = self
            .client_handshake
            .as_ref()
            .ok_or(Error::Internal("no handshake secret"))?;
        let verify_data = client_hs
            .finished_verify_data(&transcript.current())
            .map_err(key_error)?;
        let finished = encode(&Finished {
            verify_data: verify_data.as_bytes(),
        })?;
        messages.push((HandshakeType::FINISHED, finished));

        self.flight.clear();
        for (t, b) in messages {
            let seq = self
                .send_seq
                .next()
                .map_err(|_| Error::Internal("message_seq"))?;
            self.flight
                .push(EPOCH_HANDSHAKE, t, seq, b.into())
                .map_err(|_| Error::Internal("flight"))?;
        }
        self.flight.begin_transmission(now);
        self.flight_needs_arm = true;
        self.final_pending = true;
        // the server's epoch-2 records are in use, so its epoch 3 can be
        // installed; ours goes in for application data at once (RFC 8446
        // §4.4.4: after its Finished the client may send application data),
        // the final flight stays in epoch 2 (RFC 9147 §4.2.1)
        self.record
            .install_read(server_app.read_keys().map_err(key_error)?)
            .map_err(record_error)?;
        self.record
            .install_write(client_app.write_keys().map_err(key_error)?)
            .map_err(record_error)?;
        // the server's flight is acknowledged by ours (RFC 9147 §7.2)
        self.acks.clear();
        self.ack_now = false;
        self.client_application = Some(client_app);
        self.server_application = Some(server_app);
        self.exporter = Some(exporter);
        self.transcript = None;
        self.server_handshake = None;
        self.peer_certificates = Some(core::mem::take(&mut self.server_chain));
        self.state = State::Established;
        self.deadline = None;
        self.events.push_back(Event::HandshakeComplete);
        Ok(())
    }

    /// The final flight is acknowledged (by an ACK, or by a post-handshake
    /// message of the server).
    fn final_acknowledged(&mut self, now: Instant) {
        self.final_pending = false;
        self.flight.clear();
        self.timer.disarm(now);
        self.client_handshake = None;
        // nothing of this connection is unprotected any more
        self.record.refuse_unprotected();
        // the server's handshake keys go after a grace period, for
        // reordered records of its flight
        self.retire_read_at = now
            .checked_add(self.config.old_epoch_linger)
            .map(|t| (EPOCH_HANDSHAKE, t));
        if let Err(e) = self.answer_if_due(now) {
            self.fail(e);
            return;
        }
        self.maybe_key_update(now);
    }

    fn add_transcript(&mut self, t: HandshakeType, body: &[u8]) -> Result<(), Error> {
        self.transcript
            .as_mut()
            .ok_or(Error::Internal("no transcript"))?
            .add(t, body)
            .map_err(key_error)
    }

    /// The server retransmitted (a copy of an epoch-0 message, or of its
    /// epoch-2 flight): resend what is unacknowledged of ours, at most once
    /// per timer value (anyone can replay those, docs/DESIGN.md §5.5).
    fn peer_retransmitted(&mut self, now: Instant) {
        if self.flight.is_empty() || self.flight.is_fully_acked() {
            return;
        }
        if self.timer.on_peer_retransmit(now) {
            self.retransmit(now);
        }
    }

    /// Sends the flight again.
    fn retransmit(&mut self, now: Instant) {
        self.flight.begin_transmission(now);
        self.stats.retransmissions += 1;
    }

    // ------------------------------------------------------------ KeyUpdate

    /// The server's KeyUpdate (RFC 8446 §4.6.3, RFC 9147 §8).
    fn on_key_update(&mut self, now: Instant, ku: KeyUpdate, epoch: u64) -> Result<(), Error> {
        if epoch != self.peer_epoch || self.record.has_waiting_read_epoch() {
            return Err(Error::unexpected(
                "KeyUpdate outside the server's current epoch",
            ));
        }
        let current = self
            .server_application
            .take()
            .ok_or(Error::Internal("no application secret"))?;
        let next = current.into_next().map_err(key_error)?;
        self.record
            .install_read(next.read_keys().map_err(key_error)?)
            .map_err(record_error)?;
        self.peer_epoch = next.epoch();
        self.server_application = Some(next);
        self.events.push_back(Event::KeyUpdated {
            direction: KeyUpdateDirection::Receiving,
            epoch: self.peer_epoch,
        });
        if ku.request_update == KeyUpdateRequest::Requested {
            self.answer_owed = true;
            self.answer_if_due(now)?;
        }
        Ok(())
    }

    /// Whether a KeyUpdate of ours may start now: the handshake is
    /// acknowledged and no other is unacknowledged (RFC 9147 §8 and
    /// erratum 8047: new keys only once every earlier message is
    /// acknowledged; the record layer keeps two write epochs).
    fn may_start_key_update(&self) -> bool {
        self.state == State::Established && !self.final_pending && self.key_update.is_empty()
    }

    fn answer_due_at(&self) -> Option<Instant> {
        if !self.answer_owed || !self.may_start_key_update() {
            return None;
        }
        let last = self.last_key_update_answer?;
        Some(
            last.checked_add(self.config.key_update_answer_interval)
                .unwrap_or(last),
        )
    }

    fn answer_if_due(&mut self, now: Instant) -> Result<(), Error> {
        if !self.answer_owed || !self.may_start_key_update() {
            return Ok(());
        }
        if !self.next_send_epoch_allowed() {
            self.answer_owed = false;
            return Ok(());
        }
        let answered_lately = self.last_key_update_answer.is_some_and(|t| {
            now.saturating_duration_since(t) < self.config.key_update_answer_interval
        });
        if answered_lately {
            return Ok(());
        }
        self.answer_owed = false;
        self.last_key_update_answer = Some(now);
        self.start_key_update(now, false)
    }

    fn next_send_epoch_allowed(&self) -> bool {
        self.send_seq.peek().is_some()
            && self
                .record
                .current_write_epoch()
                .and_then(|e| e.checked_add(1))
                .is_some_and(|e| e <= MAX_SEND_EPOCH)
    }

    pub fn key_update(&mut self, now: Instant, request_peer: bool) -> Result<(), Error> {
        match self.state {
            State::Established => {}
            State::Closed | State::Failed => return Err(Error::Closed),
            _ => return Err(Error::NotEstablished),
        }
        if !self.may_start_key_update() {
            return Err(Error::KeyUpdateInProgress);
        }
        if !self.next_send_epoch_allowed() {
            return Err(Error::EpochsExhausted);
        }
        self.start_key_update(now, request_peer)
    }

    fn start_key_update(&mut self, now: Instant, request_peer: bool) -> Result<(), Error> {
        let epoch = self
            .record
            .current_write_epoch()
            .ok_or(Error::Internal("no write epoch"))?;
        let request_update = if request_peer {
            KeyUpdateRequest::Requested
        } else {
            KeyUpdateRequest::NotRequested
        };
        let body = encode(&KeyUpdate { request_update })?;
        let seq = self
            .send_seq
            .next()
            .map_err(|_| Error::Internal("message_seq exhausted"))?;
        self.key_update
            .push(epoch, HandshakeType::KEY_UPDATE, seq, body.into())
            .map_err(|_| Error::Internal("flight"))?;
        self.key_update.begin_transmission(now);
        self.key_update_needs_arm = true;
        Ok(())
    }

    fn finish_key_update(&mut self, now: Instant) -> Result<(), Error> {
        self.key_update.clear();
        self.key_update_timer.disarm(now);
        let current = self
            .client_application
            .take()
            .ok_or(Error::Internal("no application secret"))?;
        let mut next = current.into_next().map_err(key_error)?;
        self.record
            .install_write(next.write_keys().map_err(key_error)?)
            .map_err(record_error)?;
        let epoch = next.epoch();
        self.client_application = Some(next);
        self.events.push_back(Event::KeyUpdated {
            direction: KeyUpdateDirection::Sending,
            epoch,
        });
        self.answer_if_due(now)?;
        Ok(())
    }

    fn maybe_key_update(&mut self, now: Instant) {
        if self.state != State::Established {
            return;
        }
        if let Err(e) = self.answer_if_due(now) {
            self.fail(e);
            return;
        }
        if !self.may_start_key_update() {
            return;
        }
        let request = self.record.should_request_key_update();
        if (self.record.needs_key_update() || request)
            && self.next_send_epoch_allowed()
            && let Err(e) = self.start_key_update(now, request)
        {
            self.fail(e);
        }
    }

    fn track_read_epoch(&mut self, now: Instant) {
        let in_use = self.record.read_epoch_in_use();
        if in_use > self.read_in_use {
            self.read_in_use = in_use;
            if let Some(e) = in_use.filter(|&e| e > EPOCH_APPLICATION) {
                self.retire_read_at = now
                    .checked_add(self.config.old_epoch_linger)
                    .map(|t| (e - 1, t));
            }
        }
    }

    fn on_ack_record(&mut self, now: Instant, rn: RecordNumber, protected: bool, body: &[u8]) {
        if !protected {
            // not authenticated: never applied; while our ClientHello is
            // out it may be the server asking for missing fragments (RFC
            // 9147 §7.3), so it is a hint to resend, rate-limited
            self.stats.unprotected_ignored += 1;
            if self.hello_flight {
                self.peer_retransmitted(now);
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
        // as on the server side (docs/DESIGN.md §3.12, "As implemented
        // (M8)"): during the handshake an ACK names records of its own
        // epoch or lower (RFC 9147 §7, erratum 8108); after it, any record
        // we sent
        let limit = if rn.epoch >= EPOCH_APPLICATION {
            rn.epoch
                .max(self.record.current_write_epoch().unwrap_or(rn.epoch))
        } else {
            rn.epoch
        };
        if !self.hello_flight && !self.flight.is_empty() {
            match self.flight.on_ack(now, limit, ack.record_numbers.iter()) {
                Ok(outcome) => {
                    if let Some(rtt) = outcome.rtt_sample {
                        self.timer.on_rtt_sample(rtt);
                    }
                    if outcome.complete {
                        if self.final_pending {
                            // an ACK of any transmission of the final
                            // flight completes it, and nothing more is
                            // waited for (the drop pattern of OpenSSL
                            // issue 34329, where OpenSSL's blocking client
                            // goes on to read application data instead)
                            self.final_acknowledged(now);
                        } else {
                            self.timer.disarm(now);
                        }
                    } else if outcome.newly_acked {
                        // RFC 9147 §5.8.1: resend the unacknowledged rest
                        self.flight.begin_transmission(now);
                    }
                }
                Err(e) => {
                    let alert = e.alert().unwrap_or(AlertDescription::ILLEGAL_PARAMETER);
                    self.fail(Error::peer(alert, "ACK names a record of a higher epoch"));
                    return;
                }
            }
        }
        if self.key_update.is_empty() || self.is_terminal() {
            return;
        }
        match self
            .key_update
            .on_ack(now, limit, ack.record_numbers.iter())
        {
            Ok(outcome) if outcome.complete => {
                if let Err(e) = self.finish_key_update(now) {
                    self.fail(e);
                }
            }
            Ok(outcome) => {
                if let Some(rtt) = outcome.rtt_sample {
                    self.key_update_timer.on_rtt_sample(rtt);
                }
                if outcome.newly_acked {
                    self.key_update.begin_transmission(now);
                }
            }
            Err(e) => {
                let alert = e.alert().unwrap_or(AlertDescription::ILLEGAL_PARAMETER);
                self.fail(Error::peer(alert, "ACK names a record of a higher epoch"));
            }
        }
    }

    /// An unprotected alert while a ClientHello2 is out: the server may
    /// have refused it (an invalid or expired cookie gets
    /// illegal_parameter, RFC 9147 §5.1, which "allows the client to
    /// restart the connection from scratch without a cookie"; or the
    /// HelloRetryRequest it answers was forged and the genuine one lost).
    /// The flight goes back to ClientHello1, which a stateless server
    /// answers with a fresh HelloRetryRequest; that one becomes the newest
    /// candidate and its ClientHello2 the flight. The HelloRetryRequests
    /// taken stay candidates for a ServerHello. The alert may be forged
    /// too: this is rate-limited like any resend the peer can cause.
    fn unprotected_alert_hint(&mut self, now: Instant) {
        let Some(hello) = self.hello.as_ref() else {
            return;
        };
        if hello.retries.is_empty() || self.flight_holds_ch1 || !self.hello_flight {
            return;
        }
        if !self.timer.on_peer_retransmit(now) {
            return;
        }
        let ch1 = hello.ch1.clone();
        if self.set_hello_flight(now, 0, ch1).is_err() {
            return;
        }
        self.stats.retransmissions += 1;
    }

    /// Makes the flight the ClientHello `body` (message_seq `seq`).
    fn set_hello_flight(&mut self, now: Instant, seq: u16, body: Vec<u8>) -> Result<(), Error> {
        if let Some(h) = self.hello.as_mut() {
            // the count of the new flight's retransmissions
            h.hvr_retransmissions = 0;
        }
        self.flight.clear();
        self.flight
            .push(0, HandshakeType::CLIENT_HELLO, seq, body.into())
            .map_err(|_| Error::Internal("flight"))?;
        self.flight.begin_transmission(now);
        self.flight_needs_arm = true;
        self.flight_holds_ch1 = seq == 0;
        self.timer.disarm(now);
        Ok(())
    }

    /// Returns true for a valid close_notify.
    fn on_alert_record(&mut self, protected: bool, body: &[u8]) -> bool {
        if !protected {
            // not authenticated (docs/DESIGN.md §5.7): ignored, and
            // remembered for the error if the handshake times out
            self.stats.unprotected_ignored += 1;
            if let Ok(a) = Alert::decode_exact(body)
                && a.description != AlertDescription::CLOSE_NOTIFY
                && a.description != AlertDescription::USER_CANCELED
            {
                self.unprotected_alert = Some(a.description);
            }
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
                if !self.is_terminal() {
                    self.state = State::Closed;
                    self.hello = None;
                    self.alert = Some(PendingAlert {
                        description: AlertDescription::CLOSE_NOTIFY,
                    });
                    self.events.push_back(Event::PeerClosed);
                }
                true
            }
            AlertDescription::USER_CANCELED => false,
            other => {
                if !self.is_terminal() {
                    self.forget_unfinished();
                    self.state = State::Failed;
                    self.hello = None;
                    self.events
                        .push_back(Event::Failed(Error::AlertReceived(other)));
                }
                false
            }
        }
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
            self.acks.deadline(),
            if self.is_handshaking() {
                self.deadline
            } else {
                None
            },
            self.key_update_timer.deadline(),
            self.answer_due_at(),
            self.retire_read_at.map(|(_, t)| t),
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
            self.alert = Some(PendingAlert {
                description: AlertDescription::CLOSE_NOTIFY,
            });
            self.fail(Error::IdleTimeout);
            return;
        }
        if self.timer.deadline().is_some_and(|d| now >= d) {
            match self.timer.on_timeout(now) {
                TimerAction::Retransmit => {
                    // on the timer only: a copy of anything the server
                    // sent (which anyone can replay) does not count
                    if let Some(h) = self.hello.as_mut() {
                        h.hvr_retransmissions = h.hvr_retransmissions.saturating_add(1);
                    }
                    self.retransmit(now)
                }
                TimerAction::GiveUp if self.is_handshaking() => {
                    self.give_up();
                    return;
                }
                TimerAction::GiveUp if self.final_pending => {
                    // the final flight was never acknowledged: the server
                    // most likely never got our Finished
                    self.fail(Error::HandshakeTimeout);
                    return;
                }
                _ => {}
            }
        }
        if self.key_update_timer.deadline().is_some_and(|d| now >= d) {
            match self.key_update_timer.on_timeout(now) {
                TimerAction::Retransmit => {
                    self.key_update.begin_transmission(now);
                    self.stats.retransmissions += 1;
                }
                TimerAction::GiveUp => {
                    self.fail(Error::KeyUpdateTimeout);
                    return;
                }
                _ => {}
            }
        }
        if self.answer_due_at().is_some_and(|t| now >= t)
            && let Err(e) = self.answer_if_due(now)
        {
            self.fail(e);
            return;
        }
        if let Some((epoch, t)) = self.retire_read_at
            && now >= t
        {
            self.retire_read_at = None;
            let _ = self.record.retire_read(epoch);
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
        if (self.ack_now || self.acks.is_due(now))
            && let Some(n) = out.get_mut(pos..).and_then(|o| self.seal_ack(o))
        {
            pos += n;
            self.ack_now = false;
            self.stats.acks_sent += 1;
        }
        pos = self.write_flight(now, out, pos);
        pos = self.write_key_update(now, out, pos);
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

    fn write_flight(&mut self, now: Instant, out: &mut [u8], pos: usize) -> usize {
        if self.flight.is_empty() {
            return pos;
        }
        match seal_flight(
            &mut self.flight,
            &mut self.record,
            &mut self.scratch,
            None,
            out,
            pos,
        ) {
            Ok((end, sealed_any)) => {
                if sealed_any && self.flight_needs_arm && !self.flight.has_pending() {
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

    fn write_key_update(&mut self, now: Instant, out: &mut [u8], pos: usize) -> usize {
        if self.key_update.is_empty() || self.is_terminal() {
            return pos;
        }
        match seal_flight(
            &mut self.key_update,
            &mut self.record,
            &mut self.scratch,
            None,
            out,
            pos,
        ) {
            Ok((end, sealed_any)) => {
                if sealed_any && self.key_update_needs_arm && !self.key_update.has_pending() {
                    self.key_update_timer.arm(now);
                    self.key_update_needs_arm = false;
                }
                end
            }
            Err(e) => {
                self.fail(e);
                pos
            }
        }
    }

    /// Seals an ACK in the highest sending epoch (RFC 9147 §7).
    fn seal_ack(&mut self, out: &mut [u8]) -> Option<usize> {
        let epoch = self.record.current_write_epoch()?;
        let opts = SealOptions::default();
        let room = out
            .len()
            .checked_sub(self.record.overhead(&opts))?
            .min(self.record.max_payload(&opts))
            .min(self.scratch.len());
        let buf = self.scratch.get_mut(..room)?;
        let names = if self.state == State::Established {
            u64::MAX
        } else {
            epoch
        };
        let n = self.acks.write_ack(names, buf).ok()?;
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

    pub fn send(&mut self, now: Instant, data: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        match self.state {
            State::Established => {}
            State::Closed | State::Failed => return Err(Error::Closed),
            _ => return Err(Error::NotEstablished),
        }
        let epoch = self
            .record
            .current_write_epoch()
            .ok_or(Error::Internal("no write epoch"))?;
        let opts = SealOptions::default();
        let max = self.record.max_payload(&opts);
        if data.len() > max {
            return Err(Error::PayloadTooLarge { max });
        }
        let needed = data.len().saturating_add(self.record.overhead(&opts));
        if out.len() < needed {
            return Err(Error::BufferTooSmall { needed });
        }
        if let Some(u) = self.record.write_usage(epoch)
            && u.max_sealed.saturating_sub(u.sealed) <= KEY_UPDATE_RESERVE
        {
            if self.may_start_key_update()
                && self.next_send_epoch_allowed()
                && let Err(e) = self.start_key_update(now, false)
            {
                self.fail(e.clone());
                return Err(e);
            }
            return Err(Error::KeysExhausted);
        }
        match self
            .record
            .seal(epoch, ContentType::APPLICATION_DATA, data, &opts, out)
        {
            Ok(s) => {
                self.stats.datagrams_sent += 1;
                self.stats.bytes_sent += s.len as u64;
                self.maybe_key_update(now);
                Ok(s.len)
            }
            Err(crate::record::RecordError::KeyExhausted { .. }) => Err(Error::KeysExhausted),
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
        self.hello = None;
        self.alert = Some(PendingAlert {
            description: AlertDescription::CLOSE_NOTIFY,
        });
    }
}
