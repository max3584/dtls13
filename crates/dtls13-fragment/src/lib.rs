//! Handshake fragmentation and reassembly, flights, the retransmission
//! timer and ACK bookkeeping of DTLS 1.3 ([RFC 9147]) and DTLS 1.2
//! ([RFC 6347]). Sans-I/O and keyless: it works on plaintext handshake
//! bytes, time is passed in, and nothing reads a clock or opens a socket.
//!
//! - [`Reassembler`]: received fragments, in any order, duplicated or
//!   overlapping (RFC 9147 §5.5: "DTLS implementations MUST be able to
//!   handle overlapping fragment ranges"), become complete messages in
//!   `message_seq` order (§5.2). Each fragment comes with its record's
//!   [`Protection`]: protected fragments that disagree on the length, the
//!   type or a byte are a fatal error (§5.5); unprotected ones, which
//!   anyone can forge, are only ever dropped and never override protected
//!   data. Memory is bounded by [`ReassemblyLimits`].
//! - [`Fragmenter`] (pure): a message split into fragments that fit a
//!   record, without overlap (§5.5, RFC 6347 §4.2.3).
//! - [`Flight`]: the outgoing flight (§5.7), written record by record,
//!   retransmitted without what the peer acknowledged (§7.2), in the epoch
//!   each message was first sent in (§4.2.1). With
//!   [`FlightConfig::dtls13`], at most 10 records per transmission
//!   (§5.8.3); with [`FlightConfig::dtls12`], the whole flight every time,
//!   ChangeCipherSpec included (RFC 6347 §4.2.4).
//! - [`RetransmitTimer`]: 1 s, doubling to 60 s, a limit on
//!   retransmissions, 1.5 times a measured round trip, the reset after
//!   idleness (§5.8.2, RFC 6347 §4.2.4.1), and a rate limit on resends
//!   caused by the peer's retransmissions.
//! - [`AckTracker`]: the records to acknowledge (§7), bounded, and when an
//!   ACK is due (§7.1).
//! - [`SendSequence`]: the sender's `message_seq`, which never wraps
//!   (§5.2, erratum 8048).
//!
//! The handshake layer composes them into the state machine of RFC 9147
//! §5.8.1 (PREPARING, SENDING, WAITING, FINISHED): it fills a [`Flight`]
//! (PREPARING), writes its records and arms the timer (SENDING), and in
//! WAITING retransmits on a timeout, on a partial ACK or when the peer
//! retransmits, until an ACK or the peer's next flight acknowledges the
//! flight.
//!
//! # Example
//!
//! A flight of two messages crosses a path that loses the first datagram.
//! The receiver acknowledges what it got, and the retransmission carries
//! only the rest.
//!
//! ```
//! use std::sync::Arc;
//! use std::time::Instant;
//!
//! use dtls13_codec::{HandshakeType, RecordNumber, handshake_fragments};
//! use dtls13_fragment::{
//!     AckTracker, Flight, FlightConfig, Protection, Reassembler, ReassemblyLimits, RetransmitTimer,
//!     TimerAction, TimerConfig,
//! };
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let now = Instant::now();
//! let mut flight = Flight::new(FlightConfig::default())?;
//! let mut timer = RetransmitTimer::new(TimerConfig::default())?;
//! flight.push(2, HandshakeType::ENCRYPTED_EXTENSIONS, 0, Arc::from(&[0u8; 30][..]))?;
//! flight.push(2, HandshakeType::CERTIFICATE, 1, Arc::from(&[7u8; 900][..]))?;
//!
//! // SENDING: records of at most 500 bytes of handshake data
//! let mut records = Vec::new();
//! flight.begin_transmission(now);
//! let mut seq = 0;
//! loop {
//!     let mut payload = [0u8; 500];
//!     let Some(p) = flight.next_record(&mut payload)? else { break };
//!     let rn = RecordNumber { epoch: p.epoch, sequence_number: seq };
//!     seq += 1;
//!     flight.record_sent(rn); // the record layer sealed it as `rn`
//!     records.push((rn, payload[..p.len].to_vec()));
//! }
//! timer.arm(now);
//! assert_eq!(records.len(), 2); // EE and the first 446 bytes of Certificate, then the rest
//!
//! // the first record is lost; the peer buffers the others and ACKs them
//! let mut peer = Reassembler::new(ReassemblyLimits::default())?;
//! let mut acks = AckTracker::default();
//! for (rn, payload) in &records[1..] {
//!     for frag in handshake_fragments(payload) {
//!         assert!(peer.push(&frag?, Protection::Protected)?.is_buffered());
//!     }
//!     acks.record(*rn);
//! }
//! let outcome = flight.on_ack(now, 2, acks.records().collect::<Vec<_>>())?;
//! assert!(outcome.newly_acked && !outcome.complete);
//!
//! // WAITING -> SENDING on the partial ACK: only the lost bytes again
//! flight.begin_transmission(now);
//! let mut payload = [0u8; 500];
//! let p = flight.next_record(&mut payload)?.expect("the lost record");
//! for frag in handshake_fragments(&payload[..p.len]) {
//!     peer.push(&frag?, Protection::Protected)?;
//! }
//! assert!(flight.next_record(&mut payload)?.is_none());
//! assert_eq!(peer.pop().map(|m| m.msg_type), Some(HandshakeType::ENCRYPTED_EXTENSIONS));
//! assert_eq!(peer.pop().map(|m| m.body.len()), Some(900));
//!
//! // the peer's next flight acknowledges ours implicitly
//! flight.acknowledge_all();
//! timer.disarm(now);
//! assert_eq!(timer.on_timeout(now), TimerAction::Wait);
//! # Ok(()) }
//! ```
//!
//! # Limits
//!
//! | What | Limit | Why |
//! |---|---|---|
//! | Message length | ClientHello 8 KiB, Certificate 16 KiB, ServerHello, EncryptedExtensions, CertificateRequest, NewSessionTicket 4 KiB, others 1 KiB, by default; never above `2^24 - 1` ([`MAX_HANDSHAKE_LEN`]) | docs/DESIGN.md §5.4; RFC 9147 §5.2 (`uint24 length`) |
//! | Buffered message bodies | 24 KiB, 8 KiB of it ahead of the next message ([`DEFAULT_MAX_BUFFERED_BYTES`], [`DEFAULT_MAX_AHEAD_BYTES`]) | docs/DESIGN.md §5.4; the next message always fits |
//! | Messages ahead of the next | 8 ([`DEFAULT_MAX_MESSAGES_AHEAD`]) | RFC 9147 §5.2: "SHOULD queue the message but MAY discard it" |
//! | Holes in one message | 32 ([`MAX_RANGES_PER_MESSAGE`]) | Bounded bookkeeping |
//! | `message_seq` | 0 to 65535, never wraps | RFC 9147 §5.2, erratum 8048 |
//! | Records per transmission | 10 for DTLS 1.3 ([`DEFAULT_MAX_RECORDS_PER_TRANSMISSION`]); no cap for DTLS 1.2 | RFC 9147 §5.8.3; RFC 6347 §4.2.4 (no ACKs) |
//! | Flight | 16 entries, 64 KiB; 256 sent fragments remembered for ACKs | Bounded memory |
//! | Timer | 1 s initial, doubling, 60 s cap, 100 ms floor, 7 retransmissions | RFC 9147 §5.8.2, RFC 6347 §4.2.4.1, docs/DESIGN.md §5.5 |
//! | ACK tracker | 64 record numbers ([`DEFAULT_MAX_ACK_RECORDS`]) | docs/DESIGN.md §5.4 |
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::arithmetic_side_effects,
        clippy::panic
    )
)]

mod ack;
mod error;
mod flight;
mod fragmenter;
mod reassembly;
mod seq;
mod timer;

pub use ack::{AckTracker, DEFAULT_MAX_ACK_RECORDS, MAX_RECORDS_PER_ACK};
pub use error::{Disposition, FragmentError, UnprotectedReject};
pub use flight::{
    AckOutcome, DEFAULT_MAX_FLIGHT_BYTES, DEFAULT_MAX_FLIGHT_MESSAGES,
    DEFAULT_MAX_RECORDS_PER_TRANSMISSION, DEFAULT_MAX_TRACKED_FRAGMENTS, Flight, FlightConfig,
    RecordPayload,
};
pub use fragmenter::{Fragmenter, Fragments, HANDSHAKE_HEADER_LEN};
pub use reassembly::{
    DEFAULT_MAX_AHEAD_BYTES, DEFAULT_MAX_BUFFERED_BYTES, DEFAULT_MAX_CERTIFICATE_LEN,
    DEFAULT_MAX_CLIENT_HELLO_LEN, DEFAULT_MAX_MESSAGE_LEN, DEFAULT_MAX_MESSAGES_AHEAD,
    DEFAULT_MAX_SERVER_MESSAGE_LEN, MAX_HANDSHAKE_LEN, MAX_RANGES_PER_MESSAGE, Message, Protection,
    Push, Reassembler, ReassemblyLimits,
};
pub use seq::SendSequence;
pub use timer::{
    DEFAULT_INITIAL_TIMEOUT, DEFAULT_MAX_RETRANSMISSIONS, DEFAULT_MAX_TIMEOUT, DEFAULT_MIN_TIMEOUT,
    MAX_TIMEOUT_LIMIT, RetransmitTimer, TimerAction, TimerConfig,
};
