//! The outgoing flight: what to send, what to retransmit, and what the peer
//! acknowledged (RFC 9147 §5.7, §5.8, §7.2; RFC 6347 §4.2.4).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::codec::{ContentType, Encode, HandshakeFragment, HandshakeType, RecordNumber};

use crate::fragment::error::FragmentError;
use crate::fragment::fragmenter::{HANDSHAKE_HEADER_LEN, message_length};

/// Records per transmission: 10 (RFC 9147 §5.8.3: "DTLS stacks SHOULD NOT
/// send more than 10 records in a single transmission").
pub const DEFAULT_MAX_RECORDS_PER_TRANSMISSION: usize = 10;
/// Messages per flight: 16 (the largest handshake flight, a DTLS 1.2
/// client's or a DTLS 1.3 server's, has 6).
pub const DEFAULT_MAX_FLIGHT_MESSAGES: usize = 16;
/// Bytes of message bodies per flight: 64 KiB.
pub const DEFAULT_MAX_FLIGHT_BYTES: usize = 64 * 1024;
/// Sent fragments remembered for ACKs: 256 (a flight of 10 records sent
/// eight times with a few messages per record).
pub const DEFAULT_MAX_TRACKED_FRAGMENTS: usize = 256;

/// Settings of a [`Flight`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FlightConfig {
    /// The most entries (messages and ChangeCipherSpec) in a flight.
    pub max_messages: usize,
    /// The most bytes of message bodies in a flight.
    pub max_bytes: usize,
    /// The most records [`Flight::next_record`] gives per transmission
    /// (RFC 9147 §5.8.3). A transmission that stops at the cap goes on
    /// with the next one ([`Flight::round_pending`]). `usize::MAX` sends
    /// the whole flight at once, as DTLS 1.2 does
    /// ([`FlightConfig::dtls12`]).
    pub max_records_per_transmission: usize,
    /// The most sent fragments remembered so that an ACK can name them
    /// (RFC 9147 §7.2: "this requires implementations to track which
    /// messages appear in which records"). The oldest are forgotten
    /// first; an ACK for a forgotten record has no effect, so its bytes
    /// are sent again.
    pub max_tracked_fragments: usize,
    /// A fragment that is not a whole message is the last one in its
    /// record. Records may carry several fragments (RFC 6347 §4.2.3, RFC
    /// 9147 §5.5), but webrtc-rs `dtls` 0.17 (the DTLS 1.2 client of
    /// webrtc-rs) slices each fragment of a record by its *message*
    /// length, so a partial fragment swallows whatever follows it. Costs
    /// one record header per message that is split. On in
    /// [`FlightConfig::dtls12`], off in [`FlightConfig::dtls13`].
    pub partial_fragment_ends_record: bool,
}

impl Default for FlightConfig {
    /// [`FlightConfig::dtls13`].
    fn default() -> Self {
        Self::dtls13()
    }
}

impl FlightConfig {
    /// For DTLS 1.3: at most 10 records per transmission (RFC 9147
    /// §5.8.3); the rest goes out when the peer's ACKs ask for it, or with
    /// the next transmission.
    pub const fn dtls13() -> Self {
        Self {
            max_messages: DEFAULT_MAX_FLIGHT_MESSAGES,
            max_bytes: DEFAULT_MAX_FLIGHT_BYTES,
            max_records_per_transmission: DEFAULT_MAX_RECORDS_PER_TRANSMISSION,
            max_tracked_fragments: DEFAULT_MAX_TRACKED_FRAGMENTS,
            partial_fragment_ends_record: false,
        }
    }

    /// For DTLS 1.2: no cap on records per transmission. DTLS 1.2 has no
    /// ACKs, so every transmission sends the whole flight (RFC 6347
    /// §4.2.4: flights "should be viewed as monolithic for the purpose of
    /// timeout and retransmission").
    pub const fn dtls12() -> Self {
        let mut c = Self::dtls13();
        c.max_records_per_transmission = usize::MAX;
        c.partial_fragment_ends_record = true;
        c
    }

    /// Checks that every count is at least 1.
    pub fn validate(&self) -> Result<(), FragmentError> {
        if self.max_messages == 0
            || self.max_records_per_transmission == 0
            || self.max_tracked_fragments == 0
        {
            return Err(FragmentError::InvalidConfig(
                "flight counts must be at least 1",
            ));
        }
        Ok(())
    }
}

/// One record's payload written by [`Flight::next_record`]: seal
/// `out[..len]` as `content_type` in `epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecordPayload {
    /// The epoch to seal in: the epoch the message was first sent in (RFC
    /// 9147 §4.2.1: "Implementations MUST send retransmissions of lost
    /// messages using the same epoch and keying material as the original
    /// transmission").
    pub epoch: u64,
    /// `handshake`, or `change_cipher_spec` (DTLS 1.2).
    pub content_type: ContentType,
    /// The payload length.
    pub len: usize,
}

/// What an ACK did ([`Flight::on_ack`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AckOutcome {
    /// The ACK acknowledged bytes not acknowledged before.
    pub newly_acked: bool,
    /// Every entry of the flight is acknowledged now: cancel the
    /// retransmissions (RFC 9147 §7.2: "Once all the messages in a flight
    /// have been acknowledged, the implementation MUST cancel all
    /// retransmissions of that flight").
    pub complete: bool,
    /// The time from the transmission of the newly acknowledged records to
    /// this ACK (the shortest, if several), if no byte of the flight was
    /// sent twice: a round-trip sample for
    /// [`RetransmitTimer::on_rtt_sample`](crate::fragment::RetransmitTimer::on_rtt_sample)
    /// (RFC 9147 §5.8.2).
    pub rtt_sample: Option<Duration>,
}

/// Sorted, disjoint, non-adjacent `[start, end)` ranges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ranges(Vec<(usize, usize)>);

impl Ranges {
    fn full(extent: usize) -> Self {
        Self(vec![(0, extent)])
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn covers(&self, extent: usize) -> bool {
        self.0.as_slice() == [(0, extent)]
    }

    fn first(&self) -> Option<(usize, usize)> {
        self.0.first().copied()
    }

    fn total(&self) -> usize {
        self.0.iter().map(|&(a, b)| b.saturating_sub(a)).sum()
    }

    fn add(&mut self, start: usize, end: usize) {
        if start >= end {
            return;
        }
        let (mut lo, mut hi) = (start, end);
        let mut out = Vec::with_capacity(self.0.len().saturating_add(1));
        let mut placed = false;
        for &(a, b) in &self.0 {
            if b < lo {
                out.push((a, b));
            } else if a > hi {
                if !placed {
                    out.push((lo, hi));
                    placed = true;
                }
                out.push((a, b));
            } else {
                lo = lo.min(a);
                hi = hi.max(b);
            }
        }
        if !placed {
            out.push((lo, hi));
        }
        self.0 = out;
    }

    fn remove(&mut self, start: usize, end: usize) {
        if start >= end {
            return;
        }
        let mut out = Vec::with_capacity(self.0.len().saturating_add(1));
        for &(a, b) in &self.0 {
            if b <= start || a >= end {
                out.push((a, b));
                continue;
            }
            if a < start {
                out.push((a, start));
            }
            if b > end {
                out.push((end, b));
            }
        }
        self.0 = out;
    }

    /// `[0, extent)` without `other`.
    fn complement(other: &Self, extent: usize) -> Self {
        let mut r = Self::full(extent);
        for &(a, b) in &other.0 {
            r.remove(a, b);
        }
        r
    }
}

#[derive(Clone, Debug)]
enum Kind {
    Handshake {
        msg_type: HandshakeType,
        message_seq: u16,
        length: u32,
        body: Arc<[u8]>,
    },
    ChangeCipherSpec,
}

#[derive(Clone, Debug)]
struct Entry {
    epoch: u64,
    kind: Kind,
    /// Acknowledged by the peer, in units of [`Entry::extent`].
    acked: Ranges,
    /// Still to send in the current round.
    pending: Ranges,
}

impl Entry {
    /// The bookkeeping size: the body length, or 1 for an empty message
    /// or a ChangeCipherSpec (one unit that is sent or acknowledged as a
    /// whole).
    fn extent(&self) -> usize {
        match &self.kind {
            Kind::Handshake { body, .. } => body.len().max(1),
            Kind::ChangeCipherSpec => 1,
        }
    }

    fn is_acked(&self) -> bool {
        self.acked.covers(self.extent())
    }
}

/// A fragment we sent: its entry and range, and when its transmission
/// began.
#[derive(Clone, Copy, Debug)]
struct SentFragment {
    entry: usize,
    start: usize,
    end: usize,
    at: Instant,
}

/// The current outgoing flight, kept for retransmission (RFC 9147 §5.7,
/// §5.8.1; RFC 6347 §4.2.4).
///
/// The handshake layer pushes the flight's messages (and, in DTLS 1.2, the
/// ChangeCipherSpec between them) with the epoch they are sent in, then
/// for each transmission (the first, after a timeout, after a partial ACK,
/// or when the peer retransmits):
///
/// 1. [`begin_transmission`](Self::begin_transmission);
/// 2. [`next_record`](Self::next_record) as long as it gives a payload:
///    seal it as a record of the given epoch and content type, put it in
///    a datagram, and (DTLS 1.3) tell the flight its record number with
///    [`record_sent`](Self::record_sent).
///
/// A transmission sends every byte not acknowledged and not sent yet in
/// the current round, at most
/// [`max_records_per_transmission`](FlightConfig::max_records_per_transmission)
/// records; a round ends when every unacknowledged byte was sent once, and
/// the next transmission starts a new round. With the DTLS 1.3 cap of 10
/// (RFC 9147 §5.8.3) a longer flight is sent across transmissions:
/// [`round_pending`](Self::round_pending) says when part of the round is
/// still unsent, and a partial ACK or the next timeout begins the next
/// transmission. [`FlightConfig::dtls12`] has no cap, so a DTLS 1.2 flight
/// is sent whole every time (RFC 6347 §4.2.4).
///
/// [`on_ack`](Self::on_ack) (DTLS 1.3) drops acknowledged fragments from
/// later transmissions (RFC 9147 §7.2); [`acknowledge_all`](Self::acknowledge_all)
/// marks the whole flight acknowledged when the peer's next flight arrives
/// ("the receipt of any record responding to a given flight MUST be taken
/// as an implicit acknowledgement for the entire flight").
///
/// Fragment sizes come from the room the caller gives each record, so a
/// smaller path MTU can be used for a retransmission: the fragments then
/// overlap the earlier ones, which receivers must handle (RFC 9147 §5.5).
/// The bytes never change.
///
/// # Example
///
/// A flight of two messages crosses a path that loses the first datagram.
/// The receiver acknowledges what it got, and the retransmission carries
/// only the rest.
///
/// ```
/// # #[cfg(feature = "unstable-internals")]
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use std::sync::Arc;
/// use std::time::Instant;
/// use dtls13::codec::{HandshakeType, RecordNumber, handshake_fragments};
/// use dtls13::fragment::{
///     AckTracker, Flight, FlightConfig, Protection, Reassembler, ReassemblyLimits, RetransmitTimer,
///     TimerAction, TimerConfig,
/// };
///
/// let now = Instant::now();
/// let mut flight = Flight::new(FlightConfig::default())?;
/// let mut timer = RetransmitTimer::new(TimerConfig::default())?;
/// flight.push(2, HandshakeType::ENCRYPTED_EXTENSIONS, 0, Arc::from(&[0u8; 30][..]))?;
/// flight.push(2, HandshakeType::CERTIFICATE, 1, Arc::from(&[7u8; 900][..]))?;
///
/// // SENDING: records of at most 500 bytes of handshake data
/// let mut records = Vec::new();
/// flight.begin_transmission(now);
/// let mut seq = 0;
/// loop {
///     let mut payload = [0u8; 500];
///     let Some(p) = flight.next_record(&mut payload)? else { break };
///     let rn = RecordNumber { epoch: p.epoch, sequence_number: seq };
///     seq += 1;
///     flight.record_sent(rn); // the record layer sealed it as `rn`
///     records.push((rn, payload[..p.len].to_vec()));
/// }
/// timer.arm(now);
/// assert_eq!(records.len(), 2); // EE and the first 446 bytes of Certificate, then the rest
///
/// // the first record is lost; the peer buffers the others and ACKs them
/// let mut peer = Reassembler::new(ReassemblyLimits::default())?;
/// let mut acks = AckTracker::default();
/// for (rn, payload) in &records[1..] {
///     for frag in handshake_fragments(payload) {
///         assert!(peer.push(&frag?, Protection::Protected)?.is_buffered());
///     }
///     acks.record(*rn);
/// }
/// let outcome = flight.on_ack(now, 2, acks.records().collect::<Vec<_>>())?;
/// assert!(outcome.newly_acked && !outcome.complete);
///
/// // WAITING -> SENDING on the partial ACK: only the lost bytes again
/// flight.begin_transmission(now);
/// let mut payload = [0u8; 500];
/// let p = flight.next_record(&mut payload)?.expect("the lost record");
/// for frag in handshake_fragments(&payload[..p.len]) {
///     peer.push(&frag?, Protection::Protected)?;
/// }
/// assert!(flight.next_record(&mut payload)?.is_none());
/// assert_eq!(peer.pop().map(|m| m.msg_type), Some(HandshakeType::ENCRYPTED_EXTENSIONS));
/// assert_eq!(peer.pop().map(|m| m.body.len()), Some(900));
///
/// // the peer's next flight acknowledges ours implicitly
/// flight.acknowledge_all();
/// timer.disarm(now);
/// assert_eq!(timer.on_timeout(now), TimerAction::Wait);
/// # Ok(()) }
/// # #[cfg(not(feature = "unstable-internals"))]
/// # fn main() {}
/// ```
#[derive(Clone, Debug)]
pub struct Flight {
    config: FlightConfig,
    entries: Vec<Entry>,
    bytes: usize,
    /// Sent fragments by record number, for ACKs.
    sent: BTreeMap<RecordNumber, Vec<SentFragment>>,
    /// The records of `sent`, oldest first, and their fragment count.
    sent_order: VecDeque<RecordNumber>,
    sent_fragments: usize,
    /// The fragments of the last payload from `next_record`.
    last_record: Vec<(usize, usize, usize)>,
    records_left: usize,
    transmissions: u32,
    /// Rounds begun: 1 while no byte was sent twice.
    rounds: u32,
    /// When the current transmission began.
    transmission_at: Option<Instant>,
}

impl Flight {
    /// An empty flight.
    pub fn new(config: FlightConfig) -> Result<Self, FragmentError> {
        config.validate()?;
        Ok(Self {
            config,
            entries: Vec::new(),
            bytes: 0,
            sent: BTreeMap::new(),
            sent_order: VecDeque::new(),
            sent_fragments: 0,
            last_record: Vec::new(),
            records_left: 0,
            transmissions: 0,
            rounds: 0,
            transmission_at: None,
        })
    }

    /// The configuration.
    #[cfg(feature = "unstable-internals")]
    pub fn config(&self) -> &FlightConfig {
        &self.config
    }

    /// Empties the flight for the next one (RFC 9147 §5.8.1, PREPARING:
    /// "buffers them up for transmission (emptying the transmission buffer
    /// first)").
    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        self.sent.clear();
        self.sent_order.clear();
        self.sent_fragments = 0;
        self.last_record.clear();
        self.records_left = 0;
        self.transmissions = 0;
        self.rounds = 0;
        self.transmission_at = None;
    }

    /// The number of entries (messages and ChangeCipherSpec).
    #[cfg(feature = "unstable-internals")]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if the flight has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The bytes of message bodies in the flight. Bodies shared through
    /// an `Arc` are counted in full.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// How many transmissions were begun.
    #[cfg(feature = "unstable-internals")]
    pub fn transmissions(&self) -> u32 {
        self.transmissions
    }

    /// Adds a handshake message, sent in `epoch`. The body is shared, not
    /// copied (for example one Certificate message for many connections).
    /// It is sent in the current round.
    pub fn push(
        &mut self,
        epoch: u64,
        msg_type: HandshakeType,
        message_seq: u16,
        body: Arc<[u8]>,
    ) -> Result<(), FragmentError> {
        let length = message_length(msg_type, &body)?;
        let bytes = self
            .bytes
            .checked_add(body.len())
            .filter(|&b| b <= self.config.max_bytes)
            .ok_or(FragmentError::FlightFull)?;
        self.push_entry(
            epoch,
            Kind::Handshake {
                msg_type,
                message_seq,
                length,
                body,
            },
        )?;
        self.bytes = bytes;
        Ok(())
    }

    /// Adds a ChangeCipherSpec (DTLS 1.2, RFC 6347 §4.2.4: part of flights
    /// 5 and 6), sent in `epoch` as its own record.
    pub fn push_change_cipher_spec(&mut self, epoch: u64) -> Result<(), FragmentError> {
        self.push_entry(epoch, Kind::ChangeCipherSpec)
    }

    fn push_entry(&mut self, epoch: u64, kind: Kind) -> Result<(), FragmentError> {
        if self.entries.len() >= self.config.max_messages {
            return Err(FragmentError::FlightFull);
        }
        let mut entry = Entry {
            epoch,
            kind,
            acked: Ranges::default(),
            pending: Ranges::default(),
        };
        entry.pending = Ranges::full(entry.extent());
        self.entries.push(entry);
        Ok(())
    }

    /// Starts a transmission at `now`: the first one, or a retransmission
    /// after a timeout, a partial ACK or a retransmission by the peer
    /// (RFC 9147 §5.8.1). If the previous round is done, a new round of
    /// every unacknowledged byte begins. Does nothing if every entry is
    /// acknowledged.
    pub fn begin_transmission(&mut self, now: Instant) {
        self.last_record.clear();
        if self.is_fully_acked() {
            self.records_left = 0;
            return;
        }
        self.transmissions = self.transmissions.saturating_add(1);
        self.transmission_at = Some(now);
        self.records_left = self.config.max_records_per_transmission;
        if !self.round_pending() {
            self.rounds = self.rounds.saturating_add(1);
            for e in &mut self.entries {
                e.pending = Ranges::complement(&e.acked, e.extent());
            }
        }
    }

    /// True if the current transmission has more to send.
    pub fn has_pending(&self) -> bool {
        self.records_left > 0 && self.round_pending()
    }

    /// True if part of the current round is neither sent nor acknowledged:
    /// the last transmission stopped at the record cap. The next
    /// [`begin_transmission`](Self::begin_transmission) goes on with it
    /// instead of starting over; a caller may begin one early, for example
    /// once the first records have left, to send the rest without waiting
    /// for an ACK or a timeout.
    pub fn round_pending(&self) -> bool {
        self.rounds > 0 && self.entries.iter().any(|e| !e.pending.is_empty())
    }

    /// Writes the next record's payload of the current transmission into
    /// `out` (its length is the room for the payload in one record) and
    /// says how to seal it, or `None` when the transmission is done.
    ///
    /// A handshake payload holds fragments of consecutive entries of one
    /// epoch, as many as fit; a ChangeCipherSpec payload is the one byte
    /// `1`. Fails with [`FragmentError::BufferTooSmall`] (and changes
    /// nothing) if `out` cannot hold the next piece: 13 bytes always do.
    pub fn next_record(&mut self, out: &mut [u8]) -> Result<Option<RecordPayload>, FragmentError> {
        self.last_record.clear();
        if self.records_left == 0 {
            return Ok(None);
        }
        let Some(first) = self.entries.iter().position(|e| !e.pending.is_empty()) else {
            self.records_left = 0;
            return Ok(None);
        };
        let Some(head) = self.entries.get(first) else {
            return Ok(None);
        };
        let epoch = head.epoch;
        if matches!(head.kind, Kind::ChangeCipherSpec) {
            let dst = out
                .first_mut()
                .ok_or(FragmentError::BufferTooSmall { needed: 1 })?;
            *dst = 1;
            if let Some(e) = self.entries.get_mut(first) {
                e.pending = Ranges::default();
            }
            self.last_record.push((first, 0, 1));
            self.records_left = self.records_left.saturating_sub(1);
            return Ok(Some(RecordPayload {
                epoch,
                content_type: ContentType::CHANGE_CIPHER_SPEC,
                len: 1,
            }));
        }
        let mut pos = 0usize;
        let mut full = false;
        for (i, e) in self.entries.iter_mut().enumerate().skip(first) {
            if e.pending.is_empty() {
                continue;
            }
            let Kind::Handshake {
                msg_type,
                message_seq,
                length,
                body,
            } = &e.kind
            else {
                break;
            };
            if e.epoch != epoch {
                break;
            }
            while let Some((a, b)) = e.pending.first() {
                let room = out.len().saturating_sub(pos);
                let (start, end, data): (usize, usize, &[u8]) = if body.is_empty() {
                    if room < HANDSHAKE_HEADER_LEN {
                        full = true;
                        break;
                    }
                    (0, 1, &[])
                } else {
                    if room <= HANDSHAKE_HEADER_LEN {
                        full = true;
                        break;
                    }
                    let end = b.min(a.saturating_add(room.saturating_sub(HANDSHAKE_HEADER_LEN)));
                    (a, end, body.get(a..end).unwrap_or(&[]))
                };
                let frag = HandshakeFragment {
                    msg_type: *msg_type,
                    length: *length,
                    message_seq: *message_seq,
                    fragment_offset: u32::try_from(start).unwrap_or(u32::MAX),
                    fragment: data,
                };
                let dst = out.get_mut(pos..).unwrap_or(&mut []);
                let n = frag
                    .encode_into(dst)
                    .map_err(|_| FragmentError::BufferTooSmall {
                        needed: HANDSHAKE_HEADER_LEN.saturating_add(1),
                    })?;
                pos = pos.saturating_add(n);
                e.pending.remove(start, end);
                self.last_record.push((i, start, end));
                if end < b {
                    full = true;
                    break;
                }
                if self.config.partial_fragment_ends_record && (start != 0 || end < body.len()) {
                    full = true;
                    break;
                }
            }
            if full {
                break;
            }
        }
        if pos == 0 {
            let needed = if head_kind_is_empty(&self.entries, first) {
                HANDSHAKE_HEADER_LEN
            } else {
                HANDSHAKE_HEADER_LEN.saturating_add(1)
            };
            return Err(FragmentError::BufferTooSmall { needed });
        }
        self.records_left = self.records_left.saturating_sub(1);
        Ok(Some(RecordPayload {
            epoch,
            content_type: ContentType::HANDSHAKE,
            len: pos,
        }))
    }

    /// The record number of the payload [`next_record`](Self::next_record)
    /// gave last, once it was sealed (DTLS 1.3): an ACK naming it then
    /// acknowledges its fragments. Call it before the next `next_record`;
    /// later, or for a record that carried nothing from this flight, it
    /// does nothing.
    pub fn record_sent(&mut self, rn: RecordNumber) {
        let Some(at) = self.transmission_at else {
            self.last_record.clear();
            return;
        };
        if self.last_record.is_empty() {
            return;
        }
        let frags = self.sent.entry(rn).or_default();
        if frags.is_empty() {
            self.sent_order.push_back(rn);
        }
        for (entry, start, end) in self.last_record.drain(..) {
            frags.push(SentFragment {
                entry,
                start,
                end,
                at,
            });
            self.sent_fragments = self.sent_fragments.saturating_add(1);
        }
        // forget the oldest records past the limit
        while self.sent_fragments > self.config.max_tracked_fragments {
            let Some(old) = self.sent_order.pop_front() else {
                break;
            };
            if let Some(v) = self.sent.remove(&old) {
                self.sent_fragments = self.sent_fragments.saturating_sub(v.len());
            }
        }
    }

    /// Applies an ACK received at `now` in a record of epoch `ack_epoch`
    /// (DTLS 1.3, RFC 9147 §7.2): the fragments of every named record we
    /// sent are acknowledged ("Implementations MUST treat a record as
    /// having been acknowledged if it appears in any ACK") and are left
    /// out of later transmissions. Record numbers we did not send (or no
    /// longer remember) are ignored.
    ///
    /// Fails, changing nothing, if a named record has a higher epoch than
    /// `ack_epoch` ([`FragmentError::AckEpochTooHigh`], RFC 9147 §7 and
    /// erratum 8108). An ACK in epoch 0 is not authenticated: the caller
    /// decides whether to take it at all.
    ///
    /// After a partial ACK, RFC 9147 §5.8.1 asks for a retransmission of
    /// the rest ([`begin_transmission`](Self::begin_transmission)), and
    /// §5.8.2 for the timer to be adjusted
    /// ([`AckOutcome::rtt_sample`]).
    pub fn on_ack<I>(
        &mut self,
        now: Instant,
        ack_epoch: u64,
        records: I,
    ) -> Result<AckOutcome, FragmentError>
    where
        I: IntoIterator<Item = RecordNumber>,
        I::IntoIter: Clone,
    {
        let records = records.into_iter();
        if let Some(rn) = records.clone().find(|rn| rn.epoch > ack_epoch) {
            return Err(FragmentError::AckEpochTooHigh {
                ack_epoch,
                acked_epoch: rn.epoch,
            });
        }
        let mut newly_acked = false;
        let mut rtt_sample: Option<Duration> = None;
        for rn in records {
            let Some(frags) = self.sent.get(&rn) else {
                continue;
            };
            for s in frags {
                let Some(e) = self.entries.get_mut(s.entry) else {
                    continue;
                };
                let before = e.acked.total();
                e.acked.add(s.start, s.end);
                e.pending.remove(s.start, s.end);
                if e.acked.total() != before {
                    newly_acked = true;
                    let rtt = now.saturating_duration_since(s.at);
                    rtt_sample = Some(rtt_sample.map_or(rtt, |r| r.min(rtt)));
                }
            }
        }
        if self.rounds != 1 {
            // a byte was sent twice: the sample would be ambiguous
            rtt_sample = None;
        }
        Ok(AckOutcome {
            newly_acked,
            complete: self.is_fully_acked(),
            rtt_sample,
        })
    }

    /// Marks every entry acknowledged: the peer's next flight arrived
    /// (RFC 9147 §7.2, implicit acknowledgement). Nothing is sent again.
    pub fn acknowledge_all(&mut self) {
        for e in &mut self.entries {
            e.acked = Ranges::full(e.extent());
            e.pending = Ranges::default();
        }
        self.records_left = 0;
        self.last_record.clear();
    }

    /// True if every entry is acknowledged (an empty flight is).
    pub fn is_fully_acked(&self) -> bool {
        self.entries.iter().all(Entry::is_acked)
    }

    /// The unacknowledged byte ranges of the entry at `index` (in the
    /// order pushed), or `None` if there is no such entry. An empty
    /// message or a ChangeCipherSpec counts as the one unit `0..1`.
    #[cfg(feature = "unstable-internals")]
    pub fn unacked(&self, index: usize) -> Option<Vec<core::ops::Range<usize>>> {
        let e = self.entries.get(index)?;
        Some(
            Ranges::complement(&e.acked, e.extent())
                .0
                .into_iter()
                .map(|(a, b)| a..b)
                .collect(),
        )
    }
}

/// True if the entry at `i` is an empty handshake message.
fn head_kind_is_empty(entries: &[Entry], i: usize) -> bool {
    matches!(entries.get(i).map(|e| &e.kind), Some(Kind::Handshake { body, .. }) if body.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let mut r = Ranges::default();
        r.add(5, 10);
        r.add(0, 2);
        r.add(2, 5);
        assert_eq!(r.0, [(0, 10)]);
        r.remove(3, 4);
        assert_eq!(r.0, [(0, 3), (4, 10)]);
        r.remove(0, 100);
        assert!(r.is_empty());
        let mut acked = Ranges::default();
        acked.add(2, 4);
        assert_eq!(Ranges::complement(&acked, 6).0, [(0, 2), (4, 6)]);
    }
}
