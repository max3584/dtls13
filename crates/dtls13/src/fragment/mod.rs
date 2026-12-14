//! Handshake fragmentation and retransmission of DTLS 1.3 ([RFC 9147]) and
//! DTLS 1.2 ([RFC 6347]), as its users see it: the retransmission timer and
//! the reassembly limits.
//!
//! The machinery itself (reassembly of fragments in any order, duplicated or
//! overlapping, RFC 9147 §5.5; flights and their retransmission without what
//! the peer acknowledged, §5.7, §7.2; ACKs, §7; the state machine of §5.8.1)
//! is internal to the connections. This module has its settings:
//!
//! - [`TimerConfig`]: the retransmission timer (1 s, doubling to 60 s, a
//!   limit on retransmissions; RFC 9147 §5.8.2, RFC 6347 §4.2.4.1), given
//!   with `ServerConfigBuilder::with_timer` or `ClientConfigBuilder::with_timer`.
//!   RFC 9147 §5.8.2 lets profiles differ (DTLS-SRTP: 400 ms).
//! - [`ReassemblyLimits`]: how much of the peer's handshake a connection
//!   buffers (the size of each message type, the bytes held, how far
//!   ahead), in `Limits::reassembly` of the configuration (docs/DESIGN.md
//!   §5.4).
//!
//! # Limits
//!
//! | What | Limit | Why |
//! |---|---|---|
//! | Message length | ClientHello 8 KiB, Certificate 16 KiB, ServerHello, EncryptedExtensions, CertificateRequest, NewSessionTicket 4 KiB, others 1 KiB, by default; never above `2^24 - 1` | docs/DESIGN.md §5.4; RFC 9147 §5.2 (`uint24 length`) |
//! | Buffered message bodies | 24 KiB, 8 KiB of it ahead of the next message, by default | docs/DESIGN.md §5.4; the next message always fits |
//! | Messages ahead of the next | 8 by default | RFC 9147 §5.2: "SHOULD queue the message but MAY discard it" |
//! | Holes in one message | 32 | Bounded bookkeeping |
//! | `message_seq` | 0 to 65535, never wraps | RFC 9147 §5.2, erratum 8048 |
//! | Records per transmission | 10 for DTLS 1.3; no cap for DTLS 1.2 | RFC 9147 §5.8.3; RFC 6347 §4.2.4 (no ACKs) |
//! | Flight | 16 entries, 64 KiB; 256 sent fragments remembered for ACKs | Bounded memory |
//! | Timer | 1 s initial, doubling, 60 s cap, 100 ms floor, 7 retransmissions | RFC 9147 §5.8.2, RFC 6347 §4.2.4.1, docs/DESIGN.md §5.5 |
//! | ACK tracker | 64 record numbers | docs/DESIGN.md §5.4 |
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347

#![forbid(unsafe_code)]
// Most of this module serves the handshake only. A build without part of
// the handshake (no `server`, no `client` or no `dtls12`) leaves some of it
// without a caller; the full build checks that everything has one.
#![cfg_attr(
    not(all(feature = "server", feature = "client", feature = "dtls12")),
    allow(dead_code, unused_imports)
)]
#![deny(missing_docs)]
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

internal_use!(ack::{AckTracker, DEFAULT_MAX_ACK_RECORDS});
internals_only_use!(ack::MAX_RECORDS_PER_ACK);
internal_use!(error::FragmentError);
internals_only_use!(error::{Disposition, UnprotectedReject});
internal_use!(flight::{Flight, FlightConfig});
internals_only_use!(flight::{AckOutcome, DEFAULT_MAX_FLIGHT_BYTES, DEFAULT_MAX_FLIGHT_MESSAGES, DEFAULT_MAX_RECORDS_PER_TRANSMISSION, DEFAULT_MAX_TRACKED_FRAGMENTS, RecordPayload});
internal_use!(fragmenter::HANDSHAKE_HEADER_LEN);
internals_only_use!(fragmenter::{Fragmenter, Fragments});
pub use reassembly::ReassemblyLimits;
internal_use!(reassembly::{Message, Protection, Push, Reassembler});
internals_only_use!(reassembly::{DEFAULT_MAX_AHEAD_BYTES, DEFAULT_MAX_BUFFERED_BYTES, DEFAULT_MAX_CERTIFICATE_LEN, DEFAULT_MAX_CLIENT_HELLO_LEN, DEFAULT_MAX_MESSAGE_LEN, DEFAULT_MAX_MESSAGES_AHEAD, DEFAULT_MAX_SERVER_MESSAGE_LEN, MAX_HANDSHAKE_LEN, MAX_RANGES_PER_MESSAGE});
internal_use!(seq::SendSequence);
pub use timer::TimerConfig;
internal_use!(timer::{RetransmitTimer, TimerAction});
internals_only_use!(timer::{DEFAULT_INITIAL_TIMEOUT, DEFAULT_MAX_RETRANSMISSIONS, DEFAULT_MAX_TIMEOUT, DEFAULT_MIN_TIMEOUT, MAX_TIMEOUT_LIMIT});
